"""A report's finding fingerprint is optional: traust-core computes finding identity itself."""

import json

import pytest
from storage_samples import sample
from test_contracts import _canonical_write_validator


def _harness_report(**finding_extra: object) -> dict:
    document = json.loads(sample("report")[0])
    document["metadata"].setdefault("additional", {})["harness_version"] = "0.1.0-abc1234"
    document["remediation_roadmap"][0]["priority"] = "p1"
    document["findings"] = [
        {
            "id": "EXAMPLE_REPO-abc1234-001",
            "title": "SQL built from a request parameter",
            "severity": "high",
            "cwes": ["CWE-89"],
            "locations": [{"path": "pkg/store/query.go", "lines": "10-12"}],
            "description": "The orderBy parameter is concatenated into the query.",
            "remediation": "Bind the column from an allowlist.",
            **finding_extra,
        }
    ]
    return document


@pytest.mark.parametrize("canonical", [False, True], ids=["report", "canonical_write"])
def test_a_harness_report_with_no_fingerprints_validates(canonical: bool) -> None:
    _canonical_write_validator("report", canonical=canonical).validate(_harness_report())


@pytest.mark.parametrize("canonical", [False, True], ids=["report", "canonical_write"])
def test_a_stated_fingerprint_still_has_its_shape(canonical: bool) -> None:
    validator = _canonical_write_validator("report", canonical=canonical)
    validator.validate(_harness_report(fingerprint="a" * 64, fingerprint_algo="v3"))
    assert not validator.is_valid(_harness_report(fingerprint="not-a-digest"))
    assert not validator.is_valid(_harness_report(fingerprint="a" * 64, fingerprint_algo="3"))


def test_a_canonical_write_refuses_an_algorithm_without_its_fingerprint() -> None:
    """A lone `fingerprint_algo` names the recipe of a stamp that is not there."""
    writer = _canonical_write_validator("report", canonical=True)
    assert not writer.is_valid(_harness_report(fingerprint_algo="v3"))
    writer.validate(_harness_report(fingerprint="a" * 64))


def test_no_report_field_still_says_a_harness_version_requires_stamps() -> None:
    from test_contracts import SCHEMA_DIR

    text = (SCHEMA_DIR / "report.schema.json").read_text(encoding="utf-8")
    assert "root allOf rule" not in text
    assert "requires stamped finding identity" not in text


def test_a_harness_report_refuses_an_algorithm_without_its_fingerprint() -> None:
    """The base schema too: a harness-versioned report's lone `fingerprint_algo` is refused."""
    reader = _canonical_write_validator("report")
    assert not reader.is_valid(_harness_report(fingerprint_algo="v3"))
    historical = _harness_report(fingerprint_algo="v3")
    del historical["metadata"]["additional"]["harness_version"]
    reader.validate(historical)
