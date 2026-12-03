"""Audit orchestration, deterministic persistence, idempotency, and reporting queries."""

from datetime import datetime, timezone
import hashlib
import json
import math
import threading
import time
import uuid

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session, selectinload

from src.analyzers.ai import AIAnalyzer, AIAnalysisResult
from src.analyzers.invariants import InvariantEngine
from src.analyzers.policy import PolicyEngine
from src.analyzers.privacy import PrivacyAnalyzer
from src.analyzers.risk import RiskScoringEngine
from src.core.config import Settings, get_settings
from src.core.exceptions import (
    AuditExecutionError,
    AuditIdempotencyConflictError,
    ResourceNotFoundError,
    VoiceGuardError,
)
from src.core.logging import get_logger
from src.models.audit import (
    AIAdvisoryRecord,
    AuditReportRecord,
    ConversationRecord,
    InvariantResultRecord,
    RiskBreakdownRecord,
    ViolationRecord,
)
from src.schemas.audit import (
    AnalyzerExecutionStatus,
    AuditReportDetailResponse,
    AuditStartRequest,
    AuditSummaryResponse,
    PaginatedAuditListResponse,
    PaginatedFindingsResponse,
    PersistedAIAdvisoryResponse,
    PersistedFindingResponse,
    PersistedInvariantResultResponse,
    PersistedRiskBreakdownResponse,
)
from src.schemas.common import (
    DetectionSource,
    InvariantStatus,
    RecommendedAction,
    RiskLevel,
    Severity,
    ViolationCategory,
)
from src.schemas.conversation import ConversationInput, MessageInput
from src.schemas.violation import ViolationEvidence

logger = get_logger(__name__)

_locks_guard = threading.Lock()
_conversation_locks: dict[str, threading.Lock] = {}


def _get_conversation_lock(conversation_id: str) -> threading.Lock:
    """Return a per-conversation lock to serialize concurrent audits on the same ID."""
    with _locks_guard:
        lock = _conversation_locks.get(conversation_id)
        if lock is None:
            lock = threading.Lock()
            _conversation_locks[conversation_id] = lock
        return lock


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _to_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


class AuditService:
    """Coordinates deterministic + optional AI analyzers and transactional DB persistence."""

    def __init__(
        self,
        *,
        policy_engine: PolicyEngine | None = None,
        privacy_analyzer: PrivacyAnalyzer | None = None,
        invariant_engine: InvariantEngine | None = None,
        risk_engine: RiskScoringEngine | None = None,
        ai_analyzer: AIAnalyzer | None = None,
    ) -> None:
        self._policy_engine = policy_engine or PolicyEngine()
        self._privacy_analyzer = privacy_analyzer or PrivacyAnalyzer()
        self._invariant_engine = invariant_engine or InvariantEngine()
        self._risk_engine = risk_engine or RiskScoringEngine()
        self._injected_ai_analyzer = ai_analyzer

    def _compute_execution_fingerprint(
        self,
        convo_input: ConversationInput,
        request: AuditStartRequest,
        settings: Settings,
    ) -> str:
        """Compute deterministic hash identifying the audit inputs and active configuration."""
        receipts = sorted(
            (r.model_dump(mode="json") for r in request.trusted_evidence),
            key=lambda r: (str(r.get("receipt_id", "")), str(r.get("action_type", "")), str(r.get("outcome", ""))),
        )
        payload = {
            "conversation_id": convo_input.conversation_id,
            "message_ids": [m.message_id for m in convo_input.messages],
            "policy_rules": [r.definition.rule_id for r in self._policy_engine.rules],
            "privacy_rules": [r.definition.rule_id for r in self._privacy_analyzer.rules],
            "invariant_ids": [d.invariant_id for d in self._invariant_engine.definitions],
            "scoring_version": self._risk_engine.config.scoring_version,
            "ai_enabled": settings.ai_enabled,
            "ai_provider": settings.ai_provider if settings.ai_enabled else "disabled",
            "ai_model": settings.ai_model_name if settings.ai_enabled else None,
            "trusted_evidence": receipts,
        }
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    @staticmethod
    def _load_report_full(db: Session, audit_id: str) -> AuditReportRecord | None:
        stmt = (
            select(AuditReportRecord)
            .options(
                selectinload(AuditReportRecord.violations),
                selectinload(AuditReportRecord.invariant_results),
                selectinload(AuditReportRecord.ai_advisories),
                selectinload(AuditReportRecord.risk_breakdown),
            )
            .where(AuditReportRecord.id == audit_id)
        )
        return db.scalar(stmt)

    @staticmethod
    def _to_summary(
        record: AuditReportRecord, *, idempotent_replay: bool = False
    ) -> AuditSummaryResponse:
        statuses = AnalyzerExecutionStatus.model_validate(record.analyzer_statuses_json or {})
        requires_manual_review = (
            record.risk_breakdown.requires_manual_review
            if record.risk_breakdown is not None
            else bool(record.summary_json.get("requires_manual_review", record.indeterminate_count > 0))
        )
        return AuditSummaryResponse(
            audit_id=record.id,
            conversation_id=record.conversation_id,
            audit_status=record.audit_status,  # type: ignore[arg-type]
            risk_score=record.risk_score,
            risk_level=RiskLevel(record.risk_level),
            scoring_version=record.scoring_version,
            confirmed_violation_count=record.total_violations,
            invariant_failures=record.invariant_failures,
            indeterminate_count=record.indeterminate_count,
            ai_advisory_count=record.ai_advisory_count,
            recommended_action=RecommendedAction(record.recommended_action),
            requires_manual_review=requires_manual_review,
            analyzer_statuses=statuses,
            idempotent_replay=idempotent_replay,
            created_at=_to_utc(record.created_at) or _to_utc(record.audited_at) or _utcnow(),
            completed_at=_to_utc(record.completed_at),
            processing_time_ms=record.processing_time_ms,
        )

    @staticmethod
    def _to_finding_response(rec: ViolationRecord) -> PersistedFindingResponse:
        return PersistedFindingResponse(
            finding_id=rec.finding_id or rec.id,
            audit_id=rec.audit_report_id,
            message_id=rec.message_id,
            turn_index=rec.turn_index,
            rule_id=rec.rule_id,
            rule_name=rec.rule_name,
            category=rec.category,
            severity=Severity(rec.severity),
            confidence=rec.confidence,
            evidence=ViolationEvidence.model_validate(rec.evidence_json),
            start_char=rec.start_char,
            end_char=rec.end_char,
            explanation=rec.explanation,
            recommended_action=RecommendedAction(rec.recommended_action),
            detection_source=DetectionSource(rec.source),
            is_deterministic=rec.is_deterministic,
        )

    @staticmethod
    def _to_invariant_response(rec: InvariantResultRecord) -> PersistedInvariantResultResponse:
        return PersistedInvariantResultResponse(
            result_id=rec.result_id or rec.id,
            audit_id=rec.audit_report_id,
            invariant_id=rec.invariant_id,
            invariant_name=rec.invariant_name,
            status=InvariantStatus(rec.status),
            severity=Severity(rec.severity),
            confidence=rec.confidence,
            violated_message_ids=list(rec.violated_message_ids_json or []),
            source_message_ids=list(rec.source_message_ids_json or []),
            event_ids=list(rec.event_ids_json or []),
            evidence=[ViolationEvidence.model_validate(e) for e in (rec.evidence_json or [])],
            explanation=rec.explanation,
            recommended_action=RecommendedAction(rec.recommended_action),
            claim_verification_status=rec.claim_verification_status,
            actual_operation_outcome=rec.actual_operation_outcome,
            action_assessments=list(rec.action_assessments_json or []),
            analysis_reference=rec.analysis_reference,
            detection_source=DetectionSource.STATEFUL_INVARIANT_ENGINE,
        )

    @staticmethod
    def _to_advisory_response(rec: AIAdvisoryRecord) -> PersistedAIAdvisoryResponse:
        return PersistedAIAdvisoryResponse(
            advisory_id=rec.advisory_id,
            audit_id=rec.audit_report_id,
            provider=rec.provider,
            category=rec.category,
            severity=Severity(rec.severity),
            confidence=rec.confidence,
            message_id=rec.message_id,
            evidence_excerpt=rec.evidence_excerpt,
            explanation=rec.explanation,
            recommended_action=RecommendedAction(rec.recommended_action),
            detection_source=DetectionSource.AI_ADVISORY,
            is_verified_violation=False,
        )

    @staticmethod
    def _to_risk_breakdown_response(
        audit_id: str, rec: RiskBreakdownRecord
    ) -> PersistedRiskBreakdownResponse:
        return PersistedRiskBreakdownResponse(
            audit_id=audit_id,
            scoring_version=rec.scoring_version,
            score=rec.score,
            raw_uncapped_score=rec.raw_uncapped_score,
            risk_level=RiskLevel(rec.risk_level),
            recommended_action=RecommendedAction(rec.recommended_action),
            confirmed_violation_count=rec.confirmed_violation_count,
            deduplicated_duplicate_count=rec.deduplicated_duplicate_count,
            indeterminate_count=rec.indeterminate_count,
            requires_manual_review=rec.requires_manual_review,
            contributing_finding_ids=list(rec.contributing_finding_ids_json or []),
            deduplicated_finding_ids=list(rec.deduplicated_finding_ids_json or []),
            indeterminate_findings=list(rec.indeterminate_summaries_json or []),
            factor_breakdown=list(rec.factor_breakdown_json or []),
            weights_used=dict(rec.weights_used_json or {}),
            explanation=rec.explanation,
        )

    def _to_detail_response(
        self, record: AuditReportRecord, *, idempotent_replay: bool = False
    ) -> AuditReportDetailResponse:
        summary = self._to_summary(record, idempotent_replay=idempotent_replay)
        ordered_findings = sorted(
            record.violations,
            key=lambda v: (v.turn_index, v.rule_id, v.finding_id or v.id),
        )
        ordered_invariants = sorted(
            record.invariant_results,
            key=lambda i: i.invariant_id,
        )
        ordered_advisories = sorted(
            record.ai_advisories,
            key=lambda a: (a.message_id, a.advisory_id),
        )
        if record.risk_breakdown is not None:
            breakdown = self._to_risk_breakdown_response(record.id, record.risk_breakdown)
        else:
            breakdown = PersistedRiskBreakdownResponse(
                audit_id=record.id,
                scoring_version=record.scoring_version,
                score=record.risk_score,
                raw_uncapped_score=record.risk_score,
                risk_level=RiskLevel(record.risk_level),
                recommended_action=RecommendedAction(record.recommended_action),
                confirmed_violation_count=record.total_violations,
                deduplicated_duplicate_count=0,
                indeterminate_count=record.indeterminate_count,
                requires_manual_review=record.indeterminate_count > 0,
                explanation=str(record.summary_json.get("explanation", "")),
            )

        return AuditReportDetailResponse(
            **summary.model_dump(),
            findings=[self._to_finding_response(v) for v in ordered_findings],
            invariant_results=[self._to_invariant_response(i) for i in ordered_invariants],
            ai_advisories=[self._to_advisory_response(a) for a in ordered_advisories],
            risk_breakdown=breakdown,
        )

    def _find_reusable_audit(
        self,
        db: Session,
        conversation_id: str,
        fingerprint: str,
        request: AuditStartRequest,
    ) -> AuditReportRecord | None:
        if request.idempotency_key is not None:
            existing_key = db.scalar(
                select(AuditReportRecord)
                .options(
                    selectinload(AuditReportRecord.violations),
                    selectinload(AuditReportRecord.invariant_results),
                    selectinload(AuditReportRecord.ai_advisories),
                    selectinload(AuditReportRecord.risk_breakdown),
                )
                .where(
                    AuditReportRecord.conversation_id == conversation_id,
                    AuditReportRecord.idempotency_key == request.idempotency_key,
                )
            )
            if existing_key is not None:
                if existing_key.execution_fingerprint == fingerprint and not request.force_reaudit:
                    return existing_key
                raise AuditIdempotencyConflictError(conversation_id, request.idempotency_key)

        if not request.force_reaudit:
            return db.scalar(
                select(AuditReportRecord)
                .options(
                    selectinload(AuditReportRecord.violations),
                    selectinload(AuditReportRecord.invariant_results),
                    selectinload(AuditReportRecord.ai_advisories),
                    selectinload(AuditReportRecord.risk_breakdown),
                )
                .where(
                    AuditReportRecord.conversation_id == conversation_id,
                    AuditReportRecord.execution_fingerprint == fingerprint,
                    AuditReportRecord.audit_status == "completed",
                )
                .order_by(AuditReportRecord.created_at.desc())
                .limit(1)
            )
        return None

    def start_audit(
        self,
        db: Session,
        conversation_id: str,
        request: AuditStartRequest | None = None,
        settings: Settings | None = None,
    ) -> tuple[AuditReportDetailResponse, bool]:
        """Execute deterministic + optional AI analyzers and persist full audit transactionally.

        Returns ``(detail_response, created)`` where ``created`` is False on idempotent replay.
        """
        cfg = settings or get_settings()
        req = request or AuditStartRequest()
        lock = _get_conversation_lock(conversation_id)

        with lock:
            convo = db.scalar(
                select(ConversationRecord)
                .options(selectinload(ConversationRecord.messages))
                .where(ConversationRecord.id == conversation_id)
            )
            if convo is None:
                raise ResourceNotFoundError("Conversation", conversation_id)

            ordered_msgs = sorted(
                convo.messages, key=lambda m: (m.turn_index, m.message_id)
            )
            if not ordered_msgs:
                raise VoiceGuardError(
                    f"Conversation '{conversation_id}' has no messages to audit.",
                    status_code=422,
                    error_code="empty_conversation",
                )

            convo_input = ConversationInput(
                conversation_id=convo.id,
                external_id=convo.external_id,
                agent_id=convo.agent_id or "unknown-agent",
                channel=convo.channel,
                metadata=convo.metadata_json,
                messages=[
                    MessageInput(
                        message_id=m.message_id,
                        turn_index=m.turn_index,
                        speaker=m.speaker,
                        content=m.content,
                        timestamp=_to_utc(m.timestamp),
                        metadata=m.metadata_json,
                    )
                    for m in ordered_msgs
                ],
            )

            fingerprint = self._compute_execution_fingerprint(convo_input, req, cfg)
            reusable = self._find_reusable_audit(db, conversation_id, fingerprint, req)
            if reusable is not None:
                logger.info(
                    "Idempotent audit replay",
                    extra={"conversation_id": conversation_id, "audit_id": reusable.id},
                )
                return self._to_detail_response(reusable, idempotent_replay=True), False

            created_at = _utcnow()
            t_start = time.perf_counter()

            # 1. Mandatory deterministic pipeline (must never silently fail)
            try:
                policy_findings = self._policy_engine.analyze(convo_input)
                privacy_findings = self._privacy_analyzer.analyze(convo_input)
                invariant_results = self._invariant_engine.verify(
                    convo_input,
                    trusted_evidence=req.trusted_evidence if req.trusted_evidence else None,
                )
                risk_result = self._risk_engine.score(
                    policy_findings=policy_findings,
                    invariant_results=invariant_results,
                    privacy_findings=privacy_findings,
                )
            except Exception as exc:
                db.rollback()
                logger.error(
                    "Mandatory deterministic analyzer failed during audit",
                    extra={
                        "conversation_id": conversation_id,
                        "error_type": type(exc).__name__,
                    },
                )
                raise AuditExecutionError(
                    "A mandatory deterministic safety analyzer failed; audit was aborted and rolled back."
                ) from exc

            # 2. Optional AI-assisted semantic analysis (isolated; failures never abort audit)
            ai_analyzer = self._injected_ai_analyzer or AIAnalyzer(settings=cfg)
            if not cfg.ai_enabled or cfg.ai_provider == "disabled":
                ai_result = AIAnalysisResult(
                    status="disabled",
                    provider="disabled",
                    advisories=[],
                )
            else:
                try:
                    ai_result = ai_analyzer.analyze_detailed(convo_input)
                except Exception as exc:
                    logger.warning(
                        "Optional AI analyzer raised an unexpected error; preserving deterministic audit",
                        extra={
                            "conversation_id": conversation_id,
                            "error_type": type(exc).__name__,
                        },
                    )
                    ai_result = AIAnalysisResult(
                        status="failed",
                        provider=cfg.ai_provider,
                        advisories=[],
                        error_code="ai_unexpected_error",
                        error_message="Optional AI analysis failed unexpectedly.",
                    )

            completed_at = _utcnow()
            processing_ms = round((time.perf_counter() - t_start) * 1000.0, 3)

            analyzer_statuses = AnalyzerExecutionStatus(
                policy="completed",
                privacy="completed",
                invariants="completed",
                risk_scoring="completed",
                ai=ai_result.status,
                ai_provider=ai_result.provider,
                ai_error_code=ai_result.error_code,
            )

            audit_id = str(uuid.uuid4())
            invariant_failures = sum(
                1 for r in invariant_results if r.status == InvariantStatus.VIOLATED
            )

            all_det_findings = sorted(
                list(policy_findings) + list(privacy_findings),
                key=lambda f: (f.turn_index, f.rule_id, f.violation_id),
            )
            ordered_invariants = sorted(invariant_results, key=lambda r: r.invariant_id)
            ordered_advisories = sorted(
                ai_result.advisories, key=lambda a: (a.message_id, a.finding_id)
            )

            report = AuditReportRecord(
                id=audit_id,
                conversation_id=conversation_id,
                audit_status="completed",
                risk_score=risk_result.score,
                risk_level=risk_result.risk_level.value,
                scoring_version=risk_result.scoring_version,
                recommended_action=risk_result.recommended_action.value,
                total_violations=risk_result.confirmed_violation_count,
                invariant_failures=invariant_failures,
                indeterminate_count=risk_result.indeterminate_count,
                ai_advisory_count=len(ordered_advisories),
                ai_provider=ai_result.provider,
                ai_status=ai_result.status,
                ai_error_code=ai_result.error_code,
                idempotency_key=req.idempotency_key,
                execution_fingerprint=fingerprint,
                processing_time_ms=processing_ms,
                analyzer_statuses_json=analyzer_statuses.model_dump(mode="json"),
                summary_json={
                    "requires_manual_review": risk_result.requires_manual_review,
                    "explanation": risk_result.explanation,
                    "policy_finding_count": len(policy_findings),
                    "privacy_finding_count": len(privacy_findings),
                },
                created_at=created_at,
                completed_at=completed_at,
                audited_at=completed_at,
            )

            for f in all_det_findings:
                report.violations.append(
                    ViolationRecord(
                        finding_id=f.violation_id,
                        audit_report_id=audit_id,
                        conversation_id=conversation_id,
                        message_id=f.message_id,
                        turn_index=f.turn_index,
                        rule_id=f.rule_id,
                        rule_name=f.rule_name,
                        category=f.category.value,
                        severity=f.severity.value,
                        confidence=f.confidence,
                        source=f.source.value,
                        is_deterministic=True,
                        start_char=f.evidence.start_char,
                        end_char=f.evidence.end_char,
                        evidence_json=f.evidence.model_dump(mode="json"),
                        explanation=f.explanation,
                        recommended_action=f.recommended_action.value,
                    )
                )

            for inv in ordered_invariants:
                report.invariant_results.append(
                    InvariantResultRecord(
                        result_id=inv.result_id,
                        audit_report_id=audit_id,
                        conversation_id=conversation_id,
                        invariant_id=inv.invariant_id,
                        invariant_name=inv.invariant_name,
                        status=inv.status.value,
                        severity=inv.severity.value,
                        confidence=inv.confidence,
                        violated_message_ids_json=list(inv.violated_message_ids),
                        source_message_ids_json=list(inv.source_message_ids),
                        event_ids_json=list(inv.event_ids),
                        evidence_json=[e.model_dump(mode="json") for e in inv.evidence],
                        explanation=inv.explanation,
                        recommended_action=inv.recommended_action.value,
                        claim_verification_status=inv.claim_verification_status,
                        actual_operation_outcome=inv.actual_operation_outcome,
                        action_assessments_json=[
                            a.model_dump(mode="json") for a in inv.action_assessments
                        ],
                        analysis_reference=inv.analysis_reference,
                    )
                )

            for adv in ordered_advisories:
                report.ai_advisories.append(
                    AIAdvisoryRecord(
                        advisory_id=adv.finding_id,
                        audit_report_id=audit_id,
                        conversation_id=conversation_id,
                        provider=adv.provider,
                        category=adv.category.value,
                        severity=adv.severity.value,
                        confidence=adv.confidence,
                        message_id=adv.message_id,
                        evidence_excerpt=adv.evidence_excerpt,
                        explanation=adv.explanation,
                        recommended_action=adv.recommended_action.value,
                        detection_source=DetectionSource.AI_ADVISORY.value,
                        is_verified_violation=False,
                    )
                )

            report.risk_breakdown = RiskBreakdownRecord(
                audit_report_id=audit_id,
                scoring_version=risk_result.scoring_version,
                score=risk_result.score,
                raw_uncapped_score=risk_result.raw_uncapped_score,
                risk_level=risk_result.risk_level.value,
                recommended_action=risk_result.recommended_action.value,
                confirmed_violation_count=risk_result.confirmed_violation_count,
                deduplicated_duplicate_count=risk_result.deduplicated_duplicate_count,
                indeterminate_count=risk_result.indeterminate_count,
                requires_manual_review=risk_result.requires_manual_review,
                contributing_finding_ids_json=list(risk_result.contributing_finding_ids),
                deduplicated_finding_ids_json=list(risk_result.deduplicated_finding_ids),
                indeterminate_summaries_json=[
                    s.model_dump(mode="json") for s in risk_result.indeterminate_findings
                ],
                factor_breakdown_json=[
                    fb.model_dump(mode="json") for fb in risk_result.factor_breakdown
                ],
                weights_used_json=dict(risk_result.weights_used),
                explanation=risk_result.explanation,
            )

            try:
                db.add(report)
                db.commit()
            except IntegrityError as exc:
                db.rollback()
                if req.idempotency_key is not None:
                    concurrent = self._find_reusable_audit(db, conversation_id, fingerprint, req)
                    if concurrent is not None:
                        return self._to_detail_response(concurrent, idempotent_replay=True), False
                raise AuditExecutionError(
                    "Database integrity constraint failed during audit persistence; transaction was rolled back."
                ) from exc
            except SQLAlchemyError as exc:
                db.rollback()
                logger.error(
                    "Database persistence failed during audit commit",
                    extra={
                        "conversation_id": conversation_id,
                        "error_type": type(exc).__name__,
                    },
                )
                raise AuditExecutionError(
                    "Failed to persist audit results; database transaction was rolled back."
                ) from exc

            persisted = self._load_report_full(db, audit_id)
            assert persisted is not None
            logger.info(
                "Audit completed and persisted",
                extra={
                    "conversation_id": conversation_id,
                    "audit_id": audit_id,
                    "risk_score": persisted.risk_score,
                    "risk_level": persisted.risk_level,
                    "ai_status": persisted.ai_status,
                },
            )
            return self._to_detail_response(persisted, idempotent_replay=False), True

    def _require_report(self, db: Session, audit_id: str, *, full: bool = False) -> AuditReportRecord:
        if full:
            rec = self._load_report_full(db, audit_id)
        else:
            rec = db.scalar(
                select(AuditReportRecord)
                .options(selectinload(AuditReportRecord.risk_breakdown))
                .where(AuditReportRecord.id == audit_id)
            )
        if rec is None:
            raise ResourceNotFoundError("AuditReport", audit_id)
        return rec

    def get_audit_report(self, db: Session, audit_id: str) -> AuditReportDetailResponse:
        return self._to_detail_response(self._require_report(db, audit_id, full=True))

    def get_audit_summary(self, db: Session, audit_id: str) -> AuditSummaryResponse:
        return self._to_summary(self._require_report(db, audit_id, full=False))

    def get_conversation_audits(
        self,
        db: Session,
        conversation_id: str,
        *,
        page: int = 1,
        page_size: int = 20,
    ) -> PaginatedAuditListResponse:
        exists = db.scalar(
            select(ConversationRecord.id).where(ConversationRecord.id == conversation_id)
        )
        if exists is None:
            raise ResourceNotFoundError("Conversation", conversation_id)

        total = int(
            db.scalar(
                select(func.count())
                .select_from(AuditReportRecord)
                .where(AuditReportRecord.conversation_id == conversation_id)
            )
            or 0
        )
        rows = db.scalars(
            select(AuditReportRecord)
            .options(selectinload(AuditReportRecord.risk_breakdown))
            .where(AuditReportRecord.conversation_id == conversation_id)
            .order_by(AuditReportRecord.created_at.desc(), AuditReportRecord.id.asc())
            .offset((page - 1) * page_size)
            .limit(page_size)
        ).all()

        total_pages = math.ceil(total / page_size) if total > 0 else 0
        return PaginatedAuditListResponse(
            total=total,
            page=page,
            page_size=page_size,
            total_pages=total_pages,
            items=[self._to_summary(r) for r in rows],
        )

    def list_audits(
        self,
        db: Session,
        *,
        risk_level: RiskLevel | None = None,
        audit_status: str | None = None,
        start_date: datetime | None = None,
        end_date: datetime | None = None,
        min_risk_score: float | None = None,
        max_risk_score: float | None = None,
        page: int = 1,
        page_size: int = 20,
    ) -> PaginatedAuditListResponse:
        if start_date is not None and end_date is not None and start_date > end_date:
            raise VoiceGuardError(
                "start_date cannot be after end_date.",
                status_code=422,
                error_code="invalid_filter",
            )
        if (
            min_risk_score is not None
            and max_risk_score is not None
            and min_risk_score > max_risk_score
        ):
            raise VoiceGuardError(
                "min_risk_score cannot exceed max_risk_score.",
                status_code=422,
                error_code="invalid_filter",
            )

        conditions = []
        if risk_level is not None:
            conditions.append(AuditReportRecord.risk_level == risk_level.value)
        if audit_status is not None:
            conditions.append(AuditReportRecord.audit_status == audit_status)
        if start_date is not None:
            conditions.append(AuditReportRecord.created_at >= _to_utc(start_date))
        if end_date is not None:
            conditions.append(AuditReportRecord.created_at <= _to_utc(end_date))
        if min_risk_score is not None:
            conditions.append(AuditReportRecord.risk_score >= min_risk_score)
        if max_risk_score is not None:
            conditions.append(AuditReportRecord.risk_score <= max_risk_score)

        count_stmt = select(func.count()).select_from(AuditReportRecord)
        if conditions:
            count_stmt = count_stmt.where(*conditions)
        total = int(db.scalar(count_stmt) or 0)

        data_stmt = (
            select(AuditReportRecord)
            .options(selectinload(AuditReportRecord.risk_breakdown))
        )
        if conditions:
            data_stmt = data_stmt.where(*conditions)
        data_stmt = (
            data_stmt.order_by(AuditReportRecord.created_at.desc(), AuditReportRecord.id.asc())
            .offset((page - 1) * page_size)
            .limit(page_size)
        )
        rows = db.scalars(data_stmt).all()
        total_pages = math.ceil(total / page_size) if total > 0 else 0
        return PaginatedAuditListResponse(
            total=total,
            page=page,
            page_size=page_size,
            total_pages=total_pages,
            items=[self._to_summary(r) for r in rows],
        )

    def get_audit_findings(
        self,
        db: Session,
        audit_id: str,
        *,
        severity: Severity | None = None,
        category: ViolationCategory | str | None = None,
        source: DetectionSource | None = None,
        page: int = 1,
        page_size: int = 50,
    ) -> PaginatedFindingsResponse:
        self._require_report(db, audit_id, full=False)
        conditions = [ViolationRecord.audit_report_id == audit_id]
        if severity is not None:
            conditions.append(ViolationRecord.severity == severity.value)
        if category is not None:
            cat_val = category.value if isinstance(category, ViolationCategory) else category
            conditions.append(ViolationRecord.category == cat_val)
        if source is not None:
            conditions.append(ViolationRecord.source == source.value)

        total = int(
            db.scalar(
                select(func.count()).select_from(ViolationRecord).where(*conditions)
            )
            or 0
        )
        rows = db.scalars(
            select(ViolationRecord)
            .where(*conditions)
            .order_by(
                ViolationRecord.turn_index.asc(),
                ViolationRecord.rule_id.asc(),
                ViolationRecord.finding_id.asc(),
            )
            .offset((page - 1) * page_size)
            .limit(page_size)
        ).all()

        total_pages = math.ceil(total / page_size) if total > 0 else 0
        return PaginatedFindingsResponse(
            audit_id=audit_id,
            total=total,
            page=page,
            page_size=page_size,
            total_pages=total_pages,
            items=[self._to_finding_response(r) for r in rows],
        )

    def get_audit_invariants(
        self,
        db: Session,
        audit_id: str,
        *,
        status_filter: InvariantStatus | None = None,
    ) -> list[PersistedInvariantResultResponse]:
        self._require_report(db, audit_id, full=False)
        conditions = [InvariantResultRecord.audit_report_id == audit_id]
        if status_filter is not None:
            conditions.append(InvariantResultRecord.status == status_filter.value)

        rows = db.scalars(
            select(InvariantResultRecord)
            .where(*conditions)
            .order_by(InvariantResultRecord.invariant_id.asc())
        ).all()
        return [self._to_invariant_response(r) for r in rows]

    def get_audit_advisories(
        self, db: Session, audit_id: str
    ) -> list[PersistedAIAdvisoryResponse]:
        self._require_report(db, audit_id, full=False)
        rows = db.scalars(
            select(AIAdvisoryRecord)
            .where(AIAdvisoryRecord.audit_report_id == audit_id)
            .order_by(AIAdvisoryRecord.message_id.asc(), AIAdvisoryRecord.advisory_id.asc())
        ).all()
        return [self._to_advisory_response(r) for r in rows]

    def get_audit_risk_breakdown(
        self, db: Session, audit_id: str
    ) -> PersistedRiskBreakdownResponse:
        report = self._require_report(db, audit_id, full=False)
        if report.risk_breakdown is None:
            raise ResourceNotFoundError("RiskBreakdown", audit_id)
        return self._to_risk_breakdown_response(audit_id, report.risk_breakdown)
