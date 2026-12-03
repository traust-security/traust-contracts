"""The challenged vector (D13): triage, validation and fuzzing propose changed CVSS metrics,
up or down, each citing its evidence. It never carries a score: traust-core scores it."""

from __future__ import annotations

import copy
import json
from typing import Any

import pytest
from jsonschema import Draft202012Validator, FormatChecker
from storage_samples import sample
from test_contracts import SCHEMA_DIR, _canonical_write_validator, build_registry
from test_fuzz_report import REPORT

from traust_contracts.v1.models.triage import ChallengedVector, TriageFinding
from traust_contracts.v1.models.validation import ValidatedFinding

ENVIRONMENTAL = {
    "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/MAV:L",
    "metrics": [
        {
            "metric": "MAV",
            "value": "L",
            "rationale": "The vulnerable listener binds the loopback interface only.",
            "evidence": [{"kind": "citation", "citation": "pkg/server/listen.go:42"}],
        }
    ],
}


def _triage(**finding: Any) -> dict[str, Any]:
    document = json.loads(sample("triage")[0])
    document["findings"] = [
        {"id": "f001", "title": "A reported advisory match", "verdict": "true_positive", **finding}
    ]
    return document


def _validator(name: str) -> Draft202012Validator:
    schema = json.loads((SCHEMA_DIR / f"{name}.schema.json").read_text(encoding="utf-8"))
    return Draft202012Validator(schema, registry=build_registry(), format_checker=FormatChecker())


@pytest.mark.parametrize("canonical", [False, True])
def test_a_cited_environmental_vector_validates_on_a_triage_true_positive(canonical: bool) -> None:
    document = _triage(challenged_vector=ENVIRONMENTAL)
    _canonical_write_validator("triage", canonical=canonical).validate(document)
    finding = TriageFinding.from_dict(document["findings"][0])
    assert finding.challenged_vector == ChallengedVector.from_dict(ENVIRONMENTAL)
    assert finding.to_dict()["challenged_vector"] == ENVIRONMENTAL


@pytest.mark.parametrize(
    "evidence",
    [
        {
            "kind": "impact_row",
            "impact_artifact": "impact/x.json",
            "module": "m",
            "installed_version": "1.2.3",
        },
        {"kind": "validation_step", "step_id": "s1"},
        {"kind": "fuzz_reproducer", "crasher": "c1", "sha256": "a" * 64},
        {"kind": "citation", "citation": "handler.py:112-118"},
    ],
)
def test_every_evidence_kind_has_its_own_shape(evidence: dict[str, Any]) -> None:
    challenged = copy.deepcopy(ENVIRONMENTAL)
    challenged["metrics"][0]["evidence"] = [evidence]
    _canonical_write_validator("triage").validate(_triage(challenged_vector=challenged))


def _with(change: Any) -> dict[str, Any]:
    challenged = copy.deepcopy(ENVIRONMENTAL)
    change(challenged)
    return _triage(challenged_vector=challenged)


@pytest.mark.parametrize(
    "change",
    [
        pytest.param(lambda c: c.update(score=4.2), id="a stated score"),
        pytest.param(lambda c: c.update(severity="medium"), id="a stated band"),
        pytest.param(lambda c: c.update(metrics=[]), id="no changed metric"),
        pytest.param(lambda c: c["metrics"][0].update(evidence=[]), id="an uncited metric"),
        pytest.param(lambda c: c["metrics"][0].pop("evidence"), id="a metric with no evidence"),
        pytest.param(lambda c: c["metrics"][0].pop("rationale"), id="no rationale"),
        pytest.param(lambda c: c["metrics"][0].update(score=2.0), id="a stated metric score"),
        pytest.param(
            lambda c: c["metrics"][0].update(evidence=[{"kind": "kev"}]), id="KEV as evidence"
        ),
        pytest.param(
            lambda c: c["metrics"][0].update(evidence=[{"kind": "epss", "score": 0.9}]),
            id="EPSS as evidence",
        ),
        pytest.param(
            lambda c: c["metrics"][0].update(evidence=[{"kind": "threat_model", "threat": "T-1"}]),
            id="a threat-model match as evidence",
        ),
        pytest.param(
            lambda c: c["metrics"][0].update(
                evidence=[{"kind": "citation", "citation": "see the listener code"}]
            ),
            id="prose as a citation",
        ),
        pytest.param(
            lambda c: c["metrics"][0].update(
                evidence=[{"kind": "citation", "citation": "a.go:1", "step_id": "s1"}]
            ),
            id="two kinds in one entry",
        ),
        pytest.param(lambda c: c.update(vector="AV:N/AC:L"), id="no CVSS version prefix"),
    ],
)
def test_a_challenge_never_states_a_score_and_every_metric_cites_evidence(change: Any) -> None:
    assert not _canonical_write_validator("triage").is_valid(_with(change))


@pytest.mark.parametrize("verdict", ["false_positive", "not_affected", "undetermined"])
def test_canonically_only_a_true_positive_carries_a_challenge(verdict: str) -> None:
    document = _triage(challenged_vector=ENVIRONMENTAL, rationale="Bound evidence elsewhere.")
    document["findings"][0]["verdict"] = verdict
    assert not _canonical_write_validator("triage", canonical=True).is_valid(document)


def test_a_validated_finding_challenges_with_its_own_steps() -> None:
    document = json.loads(sample("validation")[0])
    challenged = copy.deepcopy(ENVIRONMENTAL)
    challenged["metrics"][0]["evidence"] = [{"kind": "validation_step", "step_id": "s1"}]
    document["validated_findings"][0]["challenged_vector"] = challenged
    _validator("validation").validate(document)
    row = ValidatedFinding.from_dict(document["validated_findings"][0])
    assert row.challenged_vector is not None
    assert row.challenged_vector.metrics[0].evidence[0].step_id == "s1"


def test_a_fuzz_challenge_names_the_finding_it_confirms() -> None:
    report = copy.deepcopy(REPORT)
    crasher = report["crashers"][0]
    challenged = copy.deepcopy(ENVIRONMENTAL)
    challenged["metrics"][0]["evidence"] = [
        {
            "kind": "fuzz_reproducer",
            "crasher": crasher["id"],
            "sha256": crasher["reproducer"]["sha256"],
        }
    ]
    crasher["challenged_vector"] = challenged
    crasher.pop("finding_id", None)
    validator = _validator("fuzz-report")
    assert not validator.is_valid(report)  # a crash that mints a finding has no vector to challenge
    crasher["finding_id"] = "7d8f2c1e-5a4b-4c3d-9e8f-1a2b3c4d5e6f"
    validator.validate(report)


@pytest.mark.parametrize("citation", ["Makefile:12", "deploy/Dockerfile:4-6", "pkg/a.go:3"])
def test_an_extensionless_file_is_citable(citation: str) -> None:
    challenged = copy.deepcopy(ENVIRONMENTAL)
    challenged["metrics"][0]["evidence"] = [{"kind": "citation", "citation": citation}]
    _canonical_write_validator("triage").validate(_triage(challenged_vector=challenged))


def test_a_v4_supplemental_value_validates() -> None:
    challenged = {
        "vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/U:Amber",
        "metrics": [{**ENVIRONMENTAL["metrics"][0], "metric": "U", "value": "Amber"}],
    }
    _canonical_write_validator("triage").validate(_triage(challenged_vector=challenged))


@pytest.mark.parametrize(
    "evidence",
    [
        {"kind": "citation"},
        {"kind": "citation", "citation": "a.go:1", "step_id": "s1"},
        {"kind": "citation", "citation": "a.go:1", "step_id": None},
        {"kind": "citation", "citation": None},
        {"kind": "impact_row", "module": "m"},
        {"kind": "kev"},
    ],
)
def test_the_model_refuses_what_the_schema_refuses(evidence: dict[str, Any]) -> None:
    challenged = copy.deepcopy(ENVIRONMENTAL)
    challenged["metrics"][0]["evidence"] = [evidence]
    with pytest.raises(ValueError):
        ChallengedVector.from_dict(challenged)
