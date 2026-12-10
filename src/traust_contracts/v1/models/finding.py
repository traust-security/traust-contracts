"""Finding model — from report.schema.json#/$defs/finding."""

from __future__ import annotations

from typing import Literal

from pydantic import Field, field_validator, model_validator

from traust_contracts.v1.enums import (
    Assurance,
    Classification,
    DispositionResolution,
    EvidenceGrade,
    FindingKind,
    Severity,
    Validity,
)
from traust_contracts.v1.models._base import ContractModel, CrossFieldModel
from traust_contracts.v1.timestamps import IsoTimestamp


class Location(ContractModel):
    path: str
    lines: str | None = None
    description: str | None = None


class EvidenceBlock(ContractModel):
    code: str
    language: str | None = None
    caption: str | None = None


class CVSS(ContractModel):
    """A CVSS vector and, optionally, its score. traust-core computes the score from the vector
    at intake (the data model's `cvss_score`) and refuses a stated score that differs."""

    vector: str
    score: float | None = Field(default=None, ge=0.0, le=10.0)

    @field_validator("score", mode="before")
    @classmethod
    def _no_null_score(cls, value: object) -> object:
        # The schema's score is a number: absent is allowed, an explicit null is not.
        if value is None:
            raise ValueError("score is a number when present; omit it rather than null")
        return value


class SeverityOverride(ContractModel):
    severity: Severity
    by: str
    at: str
    rationale: str | None = None


class Disposition(ContractModel):
    validity: Validity
    resolution: DispositionResolution
    last_updated: IsoTimestamp
    events: list[str] = Field(default_factory=list)
    conflict: bool | None = None
    refuted_awaiting_signoff: bool | None = None
    assurance: Assurance | None = None
    evidence_grade: EvidenceGrade | str | None = None
    fp_overridden: bool | None = None
    fp_reassertion_blocked: bool | None = None
    severity_override: SeverityOverride | None = None


_ELIMINATING = frozenset({"version_not_in_range", "not_imported"})


class DependencyProvenance(CrossFieldModel):
    """Supply-chain provenance for a dependency finding —
    report.schema.json#/$defs/finding/properties/dependency.

    Makes the finding SELF-DESCRIBING: `impact_artifact` is a pointer, not the
    source of truth, so a finding stays interpretable in object storage where
    the sibling artifact may not resolve by relative path. Also the join key
    for consumers that build their own database rather than reading the local
    SQLite projection.
    """

    explicit_null_fields = frozenset(
        {
            "ecosystem",
            "purl",
            "fork",
            "vulnerable_range",
            "fixed_version",
            "installed_version",
            "evidence_level",
            "classification",
            "impact_artifact",
            "gap",
        }
    )

    advisory: str
    module: str
    ecosystem: str | None = None
    purl: str | None = None
    # forked or vendored code kept in the repository, not an imported package (schema `fork`)
    fork: bool | None = Field(default=None, strict=True)
    vulnerable_range: str | None = None
    fixed_version: str | None = None
    installed_version: str | None = None
    evidence_level: str | None = None
    classification: Classification | None = None
    impact_artifact: str | None = None
    # an out-of-range or not-imported row that doesn't settle the filed match (schema `gap`)
    gap: Literal["undetermined"] | None = None

    @model_validator(mode="after")
    def _gap_beside_an_eliminating_row(self) -> DependencyProvenance:
        if self.gap is not None and (
            str(self.classification) not in _ELIMINATING or not (self.impact_artifact or "").strip()
        ):
            raise ValueError(
                "gap marks a filed match whose impact row (impact_artifact) says "
                "version_not_in_range or not_imported"
            )
        return self


def require_advisory_dependency(advisory_backed: bool | None, dependency: object) -> None:
    """An advisory-backed finding carries its dependency block (schema
    report.schema.json#/$defs/advisory_backed_carries_dependency); traust-core's report checks
    refuse one without it at intake."""
    if advisory_backed is True and dependency is None:
        raise ValueError(
            "an advisory-backed finding (advisory_backed: true) carries finding.dependency"
        )


class Finding(CrossFieldModel):
    """A security finding from an audit report."""

    explicit_null_fields = frozenset(
        {
            "kind",
            "cvss",
            "attack_pattern",
            "category",
            "validation_status",
            "origin",
            "pqc_classification",
            "remediation_effort",
            "blocked_external",
            "isolation_boundary",
            "disposition",
            "fingerprint",
            "fingerprint_algo",
            "effective_severity",
            "advisory_backed",
            "dependency",
        }
    )
    omit_unset_empty_fields = frozenset(
        {"peach_references", "owasp_llm_references", "isolation_dimensions"}
    )

    id: str
    title: str
    kind: FindingKind | None = None
    severity: Severity
    cwes: list[str]
    locations: list[Location]
    description: str
    remediation: str
    asvs_references: list[str] = Field(default_factory=list)
    peach_references: list[str] = Field(default_factory=list)
    owasp_llm_references: list[str] = Field(default_factory=list)
    cvss: CVSS | None = None
    capec: list[str] = Field(default_factory=list)
    evidence: list[EvidenceBlock] = Field(default_factory=list)
    attack_pattern: str | None = None
    category: str | None = None
    validation_status: Validity | None = None
    source_findings: list[str] = Field(default_factory=list)
    origin: str | None = None
    pqc_classification: str | None = None
    remediation_effort: str | None = None
    blocked_external: bool | None = Field(default=None, strict=True)
    isolation_dimensions: list[str] = Field(default_factory=list)
    isolation_boundary: str | None = None
    disposition: Disposition | None = None
    fingerprint: str | None = None
    fingerprint_algo: str | None = None
    effective_severity: Severity | None = None
    passes: list[int] = Field(default_factory=list)
    advisory_backed: bool | None = Field(default=None, strict=True)
    dependency: DependencyProvenance | None = None

    @model_validator(mode="after")
    def _advisory_backed_carries_dependency(self) -> Finding:
        require_advisory_dependency(self.advisory_backed, self.dependency)
        return self
