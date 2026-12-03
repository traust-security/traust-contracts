"""TriageReport model — from triage.schema.json."""

from __future__ import annotations

from typing import ClassVar

from pydantic import Field, model_validator

from traust_contracts.v1.enums import FindingKind, Severity, Verdict
from traust_contracts.v1.models._base import ContractModel
from traust_contracts.v1.models.report import SeverityCounts


class TriageContext(ContractModel):
    environment: str
    votes_per_finding: int
    repo: str
    harness_version: str
    mode: str | None = None
    threat_model: list[str] | str | None = None
    scoring: str | None = None
    noise_tolerance: str | None = None
    findings_path: str | None = None
    source_report: str | None = None
    rerun_of: str | None = None
    reemitted: str | None = None
    reemit_method: str | None = None


class TriageSummary(ContractModel):
    input_count: int
    true_positives: int
    hardening: int
    false_positives: int
    undetermined: int
    duplicates: int
    by_severity: SeverityCounts
    needs_manual_test: int = 0
    not_affected: int = 0


class VoteBreakdown(ContractModel):
    true_positive: int
    hardening: int
    false_positive: int
    cannot_verify: int
    not_affected: int = 0


class MetricEvidence(ContractModel):
    """One piece of evidence for a changed CVSS metric (`metric_evidence`): a `citation`, a
    bound `impact_row`, a `validation_step` or a `fuzz_reproducer`, by `kind`."""

    kind: str
    citation: str | None = None
    impact_artifact: str | None = None
    module: str | None = None
    installed_version: str | None = None
    step_id: str | None = None
    crasher: str | None = None
    sha256: str | None = None

    _FIELDS: ClassVar[dict[str, frozenset[str]]] = {
        "citation": frozenset({"citation"}),
        "impact_row": frozenset({"impact_artifact", "module", "installed_version"}),
        "validation_step": frozenset({"step_id"}),
        "fuzz_reproducer": frozenset({"crasher", "sha256"}),
    }

    @model_validator(mode="after")
    def _one_kind(self) -> MetricEvidence:
        """The schema's oneOf: a known kind with exactly its own fields."""
        wanted = self._FIELDS.get(self.kind)
        if wanted is None:
            raise ValueError(f"unknown metric evidence kind {self.kind!r}")
        # its own fields all non-null, and no other kind's field supplied, even as null: the
        # schema refuses both
        present = {
            name
            for name in ("citation", "impact_artifact", "module", "installed_version",
                         "step_id", "crasher", "sha256")
            if getattr(self, name) is not None
        }  # fmt: skip
        if present != wanted or not (self.model_fields_set - {"kind"}) <= wanted:
            raise ValueError(f"{self.kind} evidence carries exactly {', '.join(sorted(wanted))}")
        return self


class ChallengedMetric(ContractModel):
    metric: str
    value: str
    rationale: str
    evidence: list[MetricEvidence]


class ChallengedVector(ContractModel):
    """A proposed CVSS vector and the evidence for each metric it changes; never a score."""

    vector: str
    metrics: list[ChallengedMetric]


class TriageFinding(ContractModel):
    explicit_null_fields = frozenset({"kind"})

    id: str
    title: str
    verdict: Verdict
    kind: FindingKind | None = None
    orig_id: str | None = None
    source: str | None = None
    file: str | None = None
    line: int | None = None
    category: str | None = None
    claimed_severity: Severity | str | None = None
    verify_verdict: str | None = None
    confidence: float | None = None
    severity: Severity | None = None
    severity_label: str | None = None
    severity_alignment: str | float | None = None
    preconditions: list[str] = Field(default_factory=list)
    access_level: str | None = None
    threat_match: str | None = None
    rationale: str | None = None
    recommendation: str | None = None
    vote_breakdown: VoteBreakdown | None = None
    refute_reasons: list[str] = Field(default_factory=list)
    exclusion_rule: str | int | None = None
    first_links: list[str] = Field(default_factory=list)
    duplicate_of: str | None = None
    absorbed: list[str] = Field(default_factory=list)
    owner_hint: str | None = None
    component: str | None = None
    missing_fields: list[str] = Field(default_factory=list)
    challenged_vector: ChallengedVector | None = None


class TriageReport(ContractModel):
    """Output of the triage skill."""

    triage_completed: str
    triage_context: TriageContext
    summary: TriageSummary
    findings: list[TriageFinding] = Field(default_factory=list)
