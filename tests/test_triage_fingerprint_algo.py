"""A triage verdict names its finding by the identity traust-core gave it: a path identity from
the identity module's recipe ladder (v1, v2, v3) or an advisory-keyed one (exposure-v1, its
EXPOSURE_ALGO). Nothing else is an identity version."""

from __future__ import annotations

import json
from typing import Any

import pytest
from storage_samples import sample
from test_contracts import _canonical_write_validator

from traust_contracts.v1.models.triage import TriageFinding, TriageReport


def _document(algo: Any) -> dict[str, Any]:
    document = json.loads(sample("triage")[0])
    document["findings"] = [
        {
            "id": "f001",
            "title": "A reported advisory match",
            "verdict": "true_positive",
            "fingerprint": "e" * 64,
            "fingerprint_algo": algo,
        }
    ]
    return document


@pytest.mark.parametrize("algo", ["v3", "exposure-v1", "v1", "v2"])
@pytest.mark.parametrize("canonical", [False, True])
def test_a_verdict_names_a_path_or_an_advisory_keyed_identity(algo: str, canonical: bool) -> None:
    _canonical_write_validator("triage", canonical=canonical).validate(_document(algo))


@pytest.mark.parametrize(
    "algo",
    [
        "exposure-v2",  # no such recipe: Core issues exposure-v1 only
        "v4",  # nor a path recipe past the ladder's v3
        "v0",
        "v03",
        "exposure-v1 ",
        " v3",
        "v3\n",
        "exposure",
        "Exposure-v1",
        "xexposure-v1",
        "exposure-v1v3",
        "v",
        "",
        3,
    ],
)
@pytest.mark.parametrize("canonical", [False, True])
def test_anything_else_is_refused(algo: Any, canonical: bool) -> None:
    assert not _canonical_write_validator("triage", canonical=canonical).is_valid(_document(algo))


@pytest.mark.parametrize("algo", ["v3", "exposure-v1"])
@pytest.mark.parametrize("canonical", [False, True])
def test_the_typed_triage_keeps_a_verdicts_identity_through_a_round_trip(
    algo: str, canonical: bool
) -> None:
    document = _document(algo)
    restored = TriageReport.from_dict(document).to_dict()
    finding = restored["findings"][0]
    assert (finding["fingerprint"], finding["fingerprint_algo"]) == ("e" * 64, algo)
    _canonical_write_validator("triage", canonical=canonical).validate(restored)
    assert TriageFinding.from_dict(document["findings"][0]).fingerprint_algo == algo
