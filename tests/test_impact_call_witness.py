"""Call-witness capability: an entry-to-symbol call path with its producing tier."""

from __future__ import annotations

import pytest
from pydantic import ValidationError
from test_audit_reference_contracts import validator


def witness() -> dict:
    return {
        "path": [
            {"path": "cmd/server/main.go", "function": "main", "line": 41},
            {"path": "internal/proxy/proxy.go", "function": "http.Serve", "line": 90},
        ],
        "tier": "agent_trace",
    }


def test_valid_call_witness_is_accepted() -> None:
    gate = validator("impact-analysis", "#/$defs/evidence")
    assert gate.is_valid({"call_witness": witness()})


@pytest.mark.parametrize(
    "mutation",
    [
        "no producing tier",
        "tool name, not a tier",
        "empty path",
        "over-long path",
        "hop without a function",
        "unknown hop field",
    ],
)
def test_invalid_witnesses_are_rejected(mutation: str) -> None:
    bad = witness()
    if mutation == "no producing tier":
        bad.pop("tier")
    elif mutation == "tool name, not a tier":
        bad["tier"] = "claude"
    elif mutation == "empty path":
        bad["path"] = []
    elif mutation == "over-long path":
        bad["path"] = [dict(hop) for hop in [witness()["path"][0]] * 101]
    elif mutation == "hop without a function":
        del bad["path"][0]["function"]
    elif mutation == "unknown hop field":
        bad["path"][0]["symbol"] = "X"
    else:
        raise AssertionError(mutation)
    gate = validator("impact-analysis", "#/$defs/evidence")
    assert not gate.is_valid({"call_witness": bad})


@pytest.mark.parametrize(
    "field", ["../escape.go", "/etc/passwd", "C:/escape.go", "a\\b.go", "..", ".", ""]
)
def test_call_witness_hops_cannot_escape_the_repository_ref(field: str) -> None:
    bad = witness()
    bad["path"][0]["path"] = field
    gate = validator("impact-analysis", "#/$defs/evidence")
    assert not gate.is_valid({"call_witness": bad})


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("path", "x" * 1025),
        ("function", ""),
        ("function", "x" * 1025),
        ("line", 0),
        ("line", -1),
        ("line", "41"),
        ("line", None),
    ],
)
def test_witness_hops_are_bounded_and_positive(field: str, value: object) -> None:
    bad = witness()
    bad["path"][0][field] = value
    gate = validator("impact-analysis", "#/$defs/evidence")
    assert not gate.is_valid({"call_witness": bad})


def test_the_pydantic_witness_round_trips_the_json_contract() -> None:
    from traust_contracts.v1.models.impact import CallWitness

    assert CallWitness.model_validate(witness()).model_dump(mode="json") == witness()


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("path", "../escape.go"),
        ("path", ""),
        ("function", ""),
        ("line", 0),
        ("line", "41"),
        ("path", []),
        ("tier", "claude"),
    ],
)
def test_the_pydantic_witness_rejects_what_the_schema_rejects(field: str, value: object) -> None:
    from traust_contracts.v1.models.impact import CallWitness

    bad = witness()
    if field == "path" and isinstance(value, list):
        bad["path"] = value
    else:
        bad[field] = value
    with pytest.raises(ValidationError):
        CallWitness.model_validate(bad)


def test_the_pydantic_witness_keeps_nothing_beyond_the_contract() -> None:
    from traust_contracts.v1.models.impact import CallWitness

    with pytest.raises(ValidationError):
        CallWitness.model_validate({**witness(), "note": "unrequested"})
    with pytest.raises(ValidationError):
        CallWitness.model_validate(witness() | {"path": [witness()["path"][0] | {"note": "x"}]})


def test_agent_trace_executes_as_a_registered_tier() -> None:
    document = {
        "metadata": {
            "cve": "CVE-2026-1",
            "module": "example.test/lib",
            "vulnerable_range": "< 1.2.3",
            "harness_version": "1",
            "generated_at": "2026-01-01T00:00:00Z",
            "tiers_executed": ["govulncheck", "agent_trace"],
            "options": {},
        },
        "summary": {
            "repos_in_blast_radius": 0,
            "version_in_range": 0,
            "affected": 0,
            "likely_affected": 0,
            "not_observed": 0,
            "version_not_in_range": 0,
            "not_imported": 0,
            "inconclusive": 0,
        },
        "repos": [],
    }
    gate = validator("impact-analysis")
    assert gate.is_valid(document)
    document["metadata"]["tiers_executed"] = ["claude"]
    assert not gate.is_valid(document)
