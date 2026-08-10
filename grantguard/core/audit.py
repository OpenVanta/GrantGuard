"""Audit orchestration: documents + tolerance -> AuditReport.

Never understands document internals — it only reads typed results, detects
risk categories, and maps categories to recommendations.
"""
import os
import platform
from collections.abc import Iterable, Mapping
from dataclasses import dataclass

from . import claudepolicy
from .detectors import DetectorResult, apply_detectors
from .types import (
    AuditTolerance, PermissionDocument, PermissionRule, Recommendation,
    RiskCategory, RuleReadResult, RuleReadStatus,
)


@dataclass(frozen=True)
class RuleAssessment:
    rule: PermissionRule
    detection: DetectorResult
    recommendation: Recommendation

    @property
    def category(self) -> RiskCategory:
        return self.detection.category

    @property
    def display_text(self) -> str:
        return self.detection.masked_text

    @property
    def advisory(self) -> bool:
        """True if this names a settings key rather than an allow-list entry.

        Advisory findings are real risk but not safely removable in bulk:
        deleting a hook or an env entry changes what the agent does, unlike
        pruning an accumulated allow rule, which only makes it ask again.
        """
        return claudepolicy.is_advisory_rule(self.rule.text)

    @property
    def should_remove(self) -> bool:
        """Whether a bulk fix may remove this rule.

        Advisory findings are excluded here so no fix path can sweep one up
        silently; they surface through ``needs_review`` instead, which the
        report renders as its own section.
        """
        if self.advisory:
            return False
        return self.recommendation in (Recommendation.TOSS, Recommendation.SIDEYE)

    @property
    def needs_review(self) -> bool:
        """A risky finding the user must act on by hand."""
        return self.advisory and self.recommendation in (
            Recommendation.TOSS, Recommendation.SIDEYE)


@dataclass(frozen=True)
class PermissionDocumentAudit:
    document: PermissionDocument
    read_result: RuleReadResult
    assessments: tuple[RuleAssessment, ...]

    @property
    def total(self) -> int:
        return len(self.assessments)

    @property
    def counts(self) -> Mapping[RiskCategory, int]:
        out: dict[RiskCategory, int] = {}
        for a in self.assessments:
            out[a.category] = out.get(a.category, 0) + 1
        return out

    def flagged(self) -> tuple[RuleAssessment, ...]:
        return tuple(a for a in self.assessments if a.should_remove)

    def needs_review(self) -> tuple[RuleAssessment, ...]:
        """Risky settings-key findings, which a fix never removes for you."""
        return tuple(a for a in self.assessments if a.needs_review)

    def kept(self) -> tuple[RuleAssessment, ...]:
        return tuple(a for a in self.assessments
                     if not a.should_remove and not a.needs_review)

    def removable_rules(self) -> tuple[PermissionRule, ...]:
        return tuple(a.rule for a in self.flagged())


@dataclass(frozen=True)
class AuditReport:
    platform: str
    home: str
    project_root: str | None
    document_audits: tuple[PermissionDocumentAudit, ...]

    def flagged(self) -> tuple[RuleAssessment, ...]:
        out: list[RuleAssessment] = []
        for da in self.document_audits:
            out.extend(da.flagged())
        return tuple(out)

    def needs_review(self) -> tuple[RuleAssessment, ...]:
        out: list[RuleAssessment] = []
        for da in self.document_audits:
            out.extend(da.needs_review())
        return tuple(out)

    def documents_with_findings(self) -> tuple[PermissionDocumentAudit, ...]:
        return tuple(da for da in self.document_audits
                     if da.flagged() or da.needs_review())


def audit_documents(documents: Iterable[PermissionDocument],
                    tolerance: AuditTolerance,
                    project_root: str | None = None) -> AuditReport:
    """Read, detect, and recommend across documents, preserving read failures."""
    audits = []
    for doc in documents:
        read = doc.read_rules()
        assessments = []
        if read.status is RuleReadStatus.OK:
            for rule in read.rules:
                detection = apply_detectors(rule.text)
                recommendation = tolerance.recommendation_for(detection.category)
                assessments.append(RuleAssessment(rule, detection, recommendation))
        audits.append(PermissionDocumentAudit(doc, read, tuple(assessments)))
    return AuditReport(
        platform=platform.system(),
        home=os.path.expanduser("~"),
        project_root=project_root,
        document_audits=tuple(audits),
    )
