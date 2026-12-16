"""An RPM packaging audit omits the PEACH tenant-isolation review: a packaging repository is no
tenant boundary. The requirement is validator-enforced (traust-core's report checks), so the
schema states it in `$comment`, as it does the canonical-ID gate."""

import json

import pytest
from storage_samples import sample
from test_contracts import SCHEMA_DIR, _canonical_write_validator

REPORT_SCHEMA = json.loads((SCHEMA_DIR / "report.schema.json").read_text(encoding="utf-8"))


def _rpm_report() -> dict:
    document = json.loads(sample("report")[0])
    document.pop("peach_isolation_review", None)
    document["metadata"].update(
        audit_profile="rpm",
        repository="https://git.example.test/rpms/widget",
        ref="c10s",
        ref_kind="stream",
    )
    document["metadata"].setdefault("additional", {})["harness_version"] = "0.61.2"
    document["remediation_roadmap"][0]["priority"] = "p1"
    return document


@pytest.mark.parametrize("canonical", [False, True], ids=["report", "canonical_write"])
def test_an_rpm_report_without_a_peach_review_validates(canonical: bool) -> None:
    _canonical_write_validator("report", canonical=canonical).validate(_rpm_report())


def test_the_peach_requirement_names_the_profiles_it_applies_to() -> None:
    """The validator reads this rule: code and container audits from harness 0.15.0, never rpm."""
    comment = REPORT_SCHEMA["$defs"]["peach_isolation_review"]["$comment"]
    assert "harness >= 0.15.0" in comment
    assert "code and container" in comment
    assert "an rpm-profile report omits it" in comment
