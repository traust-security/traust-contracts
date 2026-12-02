"""The triage verdict `not_affected`: a real issue judged inapplicable here on bound evidence.
It maps to validity `not_affected`, distinct from `false_positive` (the claim is wrong)."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest
from storage_samples import sample
from test_contracts import _canonical_write_validator

from traust_contracts.v1.enums import Validity, Verdict
from traust_contracts.v1.models.triage import TriageFinding, TriageSummary, VoteBreakdown

ROOT = Path(__file__).parents[1]
RATIONALE = "Bound impact row: vendor not-affected statement covers this release."


def _document(**finding: Any) -> dict[str, Any]:
    document = json.loads(sample("triage")[0])
    document["findings"] = [
        {"id": "f001", "title": "A reported advisory match", "verdict": "not_affected", **finding}
    ]
    return document


def test_the_verdict_and_its_validity_exist_in_the_registries() -> None:
    verdict = json.loads((ROOT / "enums/v1/verdict.json").read_text())
    validity = json.loads((ROOT / "enums/v1/validity.json").read_text())
    assert "not_affected" in verdict["values"]
    assert "validity is not_affected" in verdict["definitions"]["not_affected"]
    assert "not_affected" in validity["values"]
    assert Verdict.NOT_AFFECTED == Validity.NOT_AFFECTED == "not_affected"


def test_a_not_affected_finding_validates_by_default_and_canonically() -> None:
    document = _document(rationale=RATIONALE, severity=None, exclusion_rule=None)
    _canonical_write_validator("triage").validate(document)
    _canonical_write_validator("triage", canonical=True).validate(document)
    assert TriageFinding.from_dict(document["findings"][0]).verdict == Verdict.NOT_AFFECTED


@pytest.mark.parametrize(
    "fields",
    [
        {},  # no rationale: the bound evidence is unstated
        {"rationale": ""},
        {"rationale": RATIONALE, "severity": "high"},
        {"rationale": RATIONALE, "exclusion_rule": 13},
    ],
)
def test_a_canonical_not_affected_states_its_evidence_and_carries_no_severity(
    fields: dict[str, Any],
) -> None:
    document = _document(**fields)
    _canonical_write_validator("triage").validate(document)  # historical reads stay open
    assert not _canonical_write_validator("triage", canonical=True).is_valid(document)


def test_votes_and_summary_count_not_affected_and_stay_optional() -> None:
    document = _document(rationale=RATIONALE)
    finding = document["findings"][0]
    finding["vote_breakdown"] = {
        "true_positive": 0,
        "hardening": 0,
        "false_positive": 0,
        "not_affected": 3,
        "cannot_verify": 0,
    }
    document["summary"]["not_affected"] = 1
    _canonical_write_validator("triage", canonical=True).validate(document)
    assert VoteBreakdown.from_dict(finding["vote_breakdown"]).not_affected == 3
    assert TriageSummary.from_dict(document["summary"]).not_affected == 1
    older = copy.deepcopy(document)
    del older["findings"][0]["vote_breakdown"]["not_affected"]
    del older["summary"]["not_affected"]
    _canonical_write_validator("triage", canonical=True).validate(older)
    assert VoteBreakdown.from_dict(older["findings"][0]["vote_breakdown"]).not_affected == 0
