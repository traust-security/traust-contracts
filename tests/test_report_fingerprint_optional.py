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
