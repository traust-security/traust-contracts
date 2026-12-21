from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator, FormatChecker, ValidationError
from referencing import Registry, Resource

ROOT = Path(__file__).parents[1]
VIEWS = ROOT / "views_schema/v1"
SCHEMA = VIEWS / "container-findings.schema.json"
RECORDS = VIEWS / "finding-records.schema.json"
F, R, A = (f"00000000-0000-4000-8000-00000000000{i}" for i in (1, 2, 3))
AT = "2026-11-16T00:00:00Z"


@pytest.fixture
def validator() -> Draft202012Validator:
    schema = json.loads(SCHEMA.read_text())
    Draft202012Validator.check_schema(schema)
    Draft202012Validator.check_schema(json.loads(RECORDS.read_text()))
    resources = [
        (doc["$id"], Resource.from_contents(doc))
        for doc in (json.loads(p.read_text()) for p in sorted(VIEWS.glob("*.schema.json")))
    ]
    return Draft202012Validator(
        schema, registry=Registry().with_resources(resources), format_checker=FormatChecker()
    )


def _counts() -> dict[str, int]:
    return dict.fromkeys(("critical", "high", "medium", "low", "informational", "unrated"), 0)


def _occurrence() -> dict[str, Any]:
    return {
        "id": "00000000-0000-4000-8000-000000000004",
        "created_at": AT,
        "finding_id": F,
        "assessment_id": A,
        "severity": "high",
        "cvss_vector": None,
        "cvss_score": "7.5",
        "rule": "CVE-2026-0001",
    }


def _decision() -> dict[str, Any]:
    return {
        "id": "00000000-0000-4000-8000-000000000005",
        "created_at": AT,
        "finding_id": F,
        "assessment_id": None,
        "fixed_repository_ref_id": None,
        "repository_ref_id": None,
        "restates_id": None,
        "artifact_id": None,
        "statement_key": "stmt-1",
        "validity": "confirmed",
        "resolution": None,
        "evidence_grade": "E1",
        "reason": None,
        "severity": None,
        "source_channel": "interactive",
        "actor": "human:analyst@example.com",
        "rationale": "Reachable from the image entrypoint.",
        "ticket": None,
        "auto_accept_tier": False,
        "occurred_at": AT,
        "challenged_cvss_vector": None,
        "from_fingerprint_algo": None,
        "from_fingerprint": None,
        "to_fingerprint_algo": None,
        "to_fingerprint": None,
        "move_assessment_id": None,
    }


@pytest.fixture
def document() -> dict[str, Any]:
    tally = {
        "open": _counts() | {"high": 1},
        "hardening": 0,
        "resolved": 0,
        "risk_accepted": 0,
        "false_positive": 0,
        "not_affected": 0,
        "execution_proven": 0,
        "unverified": 0,
        "decided": 1,
        "remediated": _counts(),
        "tracked": 0,
    }
    return {
        "as_of": None,
        "repository_id": R,
        "repository_url": "https://forge.example/o/image",
        "report_stem": "web-container-audit",
        "image_repository": "registry.example/o/web",
        "reports": [
            {
                "assessment_id": A,
                "repository_ref_id": R,
                "occurred_at": AT,
                "image": "registry.example/o/web:1.2",
                "title": "web container audit",
            }
        ],
        "findings": [
            {
                "view": {
                    "finding": {
                        "id": F,
                        "created_at": AT,
                        "updated_at": AT,
                        "repository_id": R,
                        "advisory_id": None,
                        "advisory_match": None,
                        "fingerprint_algo": "v1",
                        "fingerprint": "abc",
                        "kind": "vulnerability",
                        "title": "openssl in the base image",
                    },
                    "occurrence": _occurrence(),
                    "disposition": {
                        "finding_id": F,
                        "line": None,
                        "validity": "confirmed",
                        "resolution": None,
                        "assurance": "human_reviewed",
                        "conflict": False,
                        "fp_overridden": False,
                        "fp_reassertion_blocked": False,
                        "awaiting_signoff": False,
                        "severity": None,
                        "last_decision_at": AT,
                    },
                    "effective_severity": "high",
                    "cvss": {
                        "score": "7.5",
                        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                        "severity": "high",
                        "basis": "computed",
                        "authority_scores": [],
                        "selected": None,
                        "conflict": False,
                        "challenge": None,
                    },
                    "sla_due": None,
                    "first_reported_at": AT,
                    "last_reported_at": AT,
                    "description": "The base image's openssl carries CVE-2026-0001.",
                    "locations": [
                        {
                            "id": "00000000-0000-4000-8000-000000000006",
                            "created_at": AT,
                            "occurrence_id": "00000000-0000-4000-8000-000000000004",
                            "path": "usr/lib/libssl.so.3",
                            "line_start": None,
                            "line_end": None,
                            "language": None,
                            "symbol": None,
                        }
                    ],
                    "cwes": [],
                    "labels": [],
                },
                "occurrences": [_occurrence()],
                "history": [_decision()],
            }
        ],
        "total": tally,
    }


OBJECTS: dict[str, tuple[Any, ...]] = {
    "cvss": ("findings", 0, "view", "cvss"),
    "view": (),
    "report": ("reports", 0),
    "row": ("findings", 0),
    "finding_view": ("findings", 0, "view"),
    "finding": ("findings", 0, "view", "finding"),
    "occurrence": ("findings", 0, "view", "occurrence"),
    "disposition": ("findings", 0, "view", "disposition"),
    "decision": ("findings", 0, "history", 0),
}


def _object(document: dict[str, Any], scope: str) -> dict[str, Any]:
    target: Any = document
    for key in OBJECTS[scope]:
        target = target[key]
    return target


def _set(document: dict[str, Any], path: tuple[Any, ...], value: Any) -> None:
    target: Any = document
    for key in path[:-1]:
        target = target[key]
    target[path[-1]] = value


def test_example_view_is_valid(validator: Draft202012Validator, document: dict[str, Any]) -> None:
    validator.validate(document)


@pytest.mark.parametrize("scope", OBJECTS)
def test_every_serialized_field_is_required(
    validator: Draft202012Validator, document: dict[str, Any], scope: str
) -> None:
    for field in list(_object(document, scope)):
        broken = copy.deepcopy(document)
        del _object(broken, scope)[field]
        with pytest.raises(ValidationError):
            validator.validate(broken)


@pytest.mark.parametrize("scope", OBJECTS)
def test_unknown_fields_are_rejected(
    validator: Draft202012Validator, document: dict[str, Any], scope: str
) -> None:
    _object(document, scope)["unexpected"] = 1
    with pytest.raises(ValidationError):
        validator.validate(document)


LOCATION = ("findings", 0, "view", "locations", 0)


def test_a_claim_location_carries_only_its_four_fields(
    validator: Draft202012Validator, document: dict[str, Any]
) -> None:
    claim = {"path": "Dockerfile", "line_start": None, "line_end": 3, "symbol": None}
    _set(document, LOCATION, claim)
    validator.validate(document)
    del claim["path"]
    with pytest.raises(ValidationError):
        validator.validate(document)


@pytest.mark.parametrize(
    ("path", "invalid"),
    [
        (("report_stem",), "web-audit"),
        (("report_stem",), "web-container-audit\n"),
        (("reports",), []),
        (OBJECTS["row"] + ("occurrences",), []),
        (OBJECTS["occurrence"] + ("severity",), "severe"),
        (OBJECTS["occurrence"] + ("cvss_score",), "high"),
        (OBJECTS["occurrence"] + ("cvss_score",), "-1"),
        (OBJECTS["occurrence"] + ("cvss_score",), "11"),
        (OBJECTS["occurrence"] + ("cvss_score",), "0E-10"),
        (OBJECTS["finding"] + ("id",), None),
        (OBJECTS["occurrence"] + ("created_at",), None),
        (OBJECTS["decision"] + ("id",), None),
        (OBJECTS["disposition"] + ("assurance",), "trusted"),
        (OBJECTS["disposition"] + ("validity",), "probably"),
        (OBJECTS["finding_view"] + ("effective_severity",), "unrated"),
        ((*OBJECTS["finding_view"], "cvss", "basis"), "guessed"),
        ((*OBJECTS["finding_view"], "cvss", "severity"), None),
        ((*OBJECTS["finding_view"], "cvss", "basis"), "unrated"),
        ((*OBJECTS["finding_view"], "cvss", "basis"), "scanner"),
        ((*LOCATION, "line_start"), 0),
        (OBJECTS["decision"] + ("occurred_at",), None),
        (("total", "tracked"), -1),
    ],
)
def test_out_of_contract_values_are_rejected(
    validator: Draft202012Validator, document: dict[str, Any], path: tuple[Any, ...], invalid: Any
) -> None:
    _set(document, path, invalid)
    with pytest.raises(ValidationError):
        validator.validate(document)


@pytest.mark.parametrize(
    ("path", "value"),
    [
        (OBJECTS["finding_view"] + ("occurrence",), None),
        (OBJECTS["finding_view"] + ("disposition",), None),
        (OBJECTS["finding_view"] + ("effective_severity",), None),
        (OBJECTS["finding_view"] + ("cvss",), None),
        (OBJECTS["occurrence"] + ("cvss_score",), "10"),
        (OBJECTS["occurrence"] + ("cvss_score",), "0"),
        (OBJECTS["occurrence"] + ("cvss_score",), None),
        (OBJECTS["finding"] + ("kind",), "legacy-kind"),
        (OBJECTS["decision"] + ("validity",), "not_verified"),
        (OBJECTS["decision"] + ("reason",), "a historical reason"),
        (("as_of",), AT),
    ],
)
def test_raw_values_and_nulls_core_serves_are_accepted(
    validator: Draft202012Validator, document: dict[str, Any], path: tuple[Any, ...], value: Any
) -> None:
    _set(document, path, value)
    validator.validate(document)


def _records() -> dict[str, Any]:
    return json.loads(RECORDS.read_text())["$defs"]


@pytest.mark.parametrize(
    ("registry", "node"),
    [
        ("scanner-severity", ("occurrence", "severity")),
        ("validity", ("disposition", "validity")),
        ("disposition-resolution", ("disposition", "resolution")),
        ("disposition-assurance", ("disposition", "assurance")),
        ("severity", ("disposition", "severity")),
        ("severity", ("finding_view", "effective_severity")),
        ("severity", ("finding_cvss", "severity")),
    ],
)
def test_record_vocabularies_match_their_registries(registry: str, node: tuple[str, str]) -> None:
    values = json.loads((ROOT / f"enums/v1/{registry}.json").read_text())["values"]
    enum = _records()[node[0]]["properties"][node[1]]["enum"]
    assert [v for v in enum if v is not None] == values


def test_finding_records_are_shared_definitions_not_a_view() -> None:
    records = json.loads(RECORDS.read_text())
    assert "type" not in records and "properties" not in records
    view = SCHEMA.read_text()
    for definition in ("finding_view", "occurrence", "decision"):
        assert f"finding-records.schema.json#/$defs/{definition}" in view


@pytest.mark.parametrize("partial", ["id", "created_at", "occurrence_id", "language"])
def test_a_location_is_a_claim_or_a_whole_recorded_one(
    validator: Draft202012Validator, document: dict[str, Any], partial: str
) -> None:
    recorded = {"id": F, "created_at": AT, "occurrence_id": F, "language": None}
    claim = {"path": "Dockerfile", "line_start": None, "line_end": 3, "symbol": None}
    _set(document, LOCATION, claim | {partial: recorded[partial]})
    with pytest.raises(ValidationError):
        validator.validate(document)
    _set(document, LOCATION, claim | recorded)
    validator.validate(document)


NIST = {
    "source": "nist",
    "version": "3.1",
    "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "score": "9.8",
    "band": "critical",
    "scored_by": "nvd@nist.gov",
    "document": "nvd:CVE-2026-0001",
    "acquired_at": AT,
    "publisher": None,
    "product_scope": None,
}


def _authority(document: dict[str, Any]) -> dict[str, Any]:
    """The example's finding scored by an authority: NIST's statement selected over the scanner."""
    cvss = _object(document, "cvss")
    cvss.update(
        basis="authority",
        # copies: a test that edits a statement must not edit NIST for the tests after it
        authority_scores=[{**NIST}, {**NIST, "source": "cna", "scored_by": "example-cna"}],
        selected={**NIST, "reason": "precedence"},
    )
    _object(document, "finding_view")["effective_severity"] = "critical"
    return document


def test_an_authority_selected_score_is_valid(
    validator: Draft202012Validator, document: dict[str, Any]
) -> None:
    validator.validate(_authority(document))


@pytest.mark.parametrize(
    ("field", "invalid"),
    [
        ("selected", None),  # an authority basis names its statement
        ("reason", "guessed"),
        ("source", "osv"),
        ("version", "2.0"),
        ("band", "severe"),
        ("conflict", "yes"),
        ("effective_severity", None),  # an authority band is a severity
        ("effective_severity", "low"),  # it counts at the selected band, nothing else
        ("selected_score", None),  # a statement with no score is never selected
        ("selected_band", None),
        ("selected_source", "scanner"),  # the scanner's statement is the scanner basis
        ("authority_scores", []),  # the selected statement is one of them
    ],
)
def test_an_authority_score_out_of_contract_is_rejected(
    validator: Draft202012Validator, document: dict[str, Any], field: str, invalid: Any
) -> None:
    cvss = _object(_authority(document), "cvss")
    if field == "selected":
        cvss["selected"] = invalid
    elif field == "reason":
        cvss["selected"]["reason"] = invalid
    elif field == "conflict":
        cvss["conflict"] = invalid
    elif field == "effective_severity":
        _object(document, "finding_view")["effective_severity"] = invalid
    elif field.startswith("selected_"):
        cvss["selected"][field.removeprefix("selected_")] = invalid
    elif field == "authority_scores":
        cvss["authority_scores"] = invalid
    else:
        cvss["authority_scores"][0][field] = invalid
    with pytest.raises(ValidationError):
        validator.validate(document)


@pytest.mark.parametrize("field", [*NIST, "reason"])
def test_every_statement_field_is_required(
    validator: Draft202012Validator, document: dict[str, Any], field: str
) -> None:
    cvss = _object(_authority(document), "cvss")
    target = cvss["selected"] if field == "reason" else cvss["authority_scores"][0]
    del target[field]
    with pytest.raises(ValidationError):
        validator.validate(document)


def test_a_statement_carries_nothing_unknown(
    validator: Draft202012Validator, document: dict[str, Any]
) -> None:
    _object(_authority(document), "cvss")["authority_scores"][0]["reason"] = "precedence"
    with pytest.raises(ValidationError):
        validator.validate(document)


# A fictional vendor's CSAF/VEX score that covers twelve products, two of which matched the
# finding's package: the package as a component of two platforms, each a relationship product
# whose component end carries the package URL. The view carries those, the package and the two
# platforms they name (each identified by its CPE alone), and the count; the other products
# stay in Core's stored authority build.
WIDGET = "example-platform-2:example-widget-0:1.4.2-1.noarch"
SUITE = "example-suite-3"
PACKAGE = "example-widget-0:1.4.2-1.noarch"
ON_SUITE = f"{SUITE}:{PACKAGE}"
PLATFORM = "example-platform-2"
SCORED_COUNT = 12
# The package the scoped finding is filed against, declared apart from the vendor's tree: the
# purl type, namespace (its distribution) and name a matched product must name.
FINDING_PACKAGE = ("rpm", "example", "example-widget")


def _leaf(purl: str | None = None, cpe: str | None = None) -> dict[str, Any]:
    return {"purl": purl, "cpe": cpe, "relationship": None}


def _related(category: str, product: str, relates_to: str) -> dict[str, Any]:
    relationship = {
        "category": category,
        "product_reference": product,
        "relates_to_product_reference": relates_to,
    }
    return {"purl": None, "cpe": None, "relationship": relationship}


SCOPED = {
    **NIST,
    "source": "vendor",
    "vector": "CVSS:3.1/AV:N/AC:H/PR:H/UI:N/S:U/C:L/I:L/A:L",
    "score": "4.1",
    "band": "medium",
    "scored_by": "example-vendor",
    "document": "csaf:CVE-2026-0001",
    "publisher": {"name": "Example Vendor Product Security", "namespace": "https://vendor.example"},
    "product_scope": {
        "matched": [WIDGET, ON_SUITE],
        "products": {
            WIDGET: _related("default_component_of", PACKAGE, PLATFORM),
            ON_SUITE: _related("default_component_of", PACKAGE, SUITE),
            SUITE: _leaf(cpe="cpe:2.3:a:example:suite:3:*:*:*:*:*:*:*"),
            PACKAGE: _leaf(purl="pkg:rpm/example/example-widget@1.4.2-1?arch=noarch"),
            PLATFORM: _leaf(cpe="cpe:/a:example:platform:2"),
        },
        "scored_count": SCORED_COUNT,
    },
}

# The same vendor's score for other products only: it matched nothing in the finding's package,
# so the view carries none of its products, only how many it covers.
UNMATCHED = {
    **SCOPED,
    "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "score": "9.8",
    "band": "critical",
    "product_scope": {"matched": [], "products": {}, "scored_count": 3},
}


def _as_the_widget(document: dict[str, Any]) -> dict[str, Any]:
    """The example's finding filed against FINDING_PACKAGE, the package the vendor scores."""
    kind, distribution, name = FINDING_PACKAGE
    view = _object(document, "finding_view")
    _object(document, "finding")["title"] = f"{name} in the base image"
    view["description"] = f"The base image's {name} ({kind} from {distribution}) carries it."
    view["locations"][0]["path"] = f"usr/lib/{name}/lib{name}.so.1"
    return document


def _scoped(document: dict[str, Any]) -> dict[str, Any]:
    """The authority example, its finding the vendor's package, with the vendor's
    product-scoped statement selected (D2) beside NIST's, which is still kept."""
    _authority(_as_the_widget(document))
    cvss = _object(document, "cvss")
    cvss["authority_scores"].append(copy.deepcopy(SCOPED))
    cvss["selected"] = {**copy.deepcopy(SCOPED), "reason": "precedence"}
    _object(document, "finding_view")["effective_severity"] = "medium"
    return document


def _products(statement: dict[str, Any]) -> dict[str, Any]:
    products: dict[str, Any] = statement["product_scope"]["products"]
    return products


def test_a_vendor_statement_carries_its_matched_products_and_the_scored_count(
    validator: Draft202012Validator, document: dict[str, Any]
) -> None:
    validator.validate(_scoped(document))


def _package_url(products: dict[str, Any], product_id: str) -> str | None:
    """The package URL a product names for a match: its own, else its component end's (a
    relationship's `product_reference`), never its platform end's or a CPE."""
    product = products[product_id]
    if product["purl"] is not None:
        return str(product["purl"])
    relationship = product["relationship"]
    return _package_url(products, relationship["product_reference"]) if relationship else None


def _names(purl: str | None, package: tuple[str, str, str]) -> bool:
    """Whether a package URL names `package` (type, namespace, name), whatever its version,
    qualifiers or subpath."""
    if purl is None or not purl.startswith("pkg:"):
        return False
    path = purl[4:].split("?", 1)[0].split("#", 1)[0].split("@", 1)[0].strip("/")
    kind, _, rest = path.partition("/")
    namespace, _, name = rest.rpartition("/")
    return (kind, namespace, name) == package


@pytest.mark.parametrize(
    ("purl", "names"),
    [
        ("pkg:rpm/example/example-widget@1.4.2-1?arch=noarch", True),
        ("pkg:rpm/example/example-gadget@1.4.2-1?arch=noarch", False),  # another package
        ("pkg:rpm/example-b/example-widget@1.4.2-1?arch=noarch", False),  # another distribution
        ("pkg:deb/example/example-widget@1.4.2-1", False),  # another type
    ],
)
def test_the_fixture_package_check_tells_packages_and_distributions_apart(
    purl: str, names: bool
) -> None:
    assert _names(purl, FINDING_PACKAGE) is names


def test_each_matched_fixture_product_names_the_findings_own_package(
    validator: Draft202012Validator, document: dict[str, Any]
) -> None:
    """Core matches a scored product by a package URL, its own or its component end's, never by
    a CPE: each matched product, in both copies of the scoped statement, names the package the
    scoped finding is filed against, so the valid cases are reports Core can produce."""
    cvss = _object(_scoped(document), "cvss")
    validator.validate(document)
    assert FINDING_PACKAGE[2] in _object(document, "finding")["title"]
    for statement in (cvss["authority_scores"][-1], cvss["selected"]):
        scope = statement["product_scope"]
        assert scope["matched"]
        for product_id in scope["matched"]:
            purl = _package_url(scope["products"], product_id)
            assert _names(purl, FINDING_PACKAGE), (product_id, purl)


def test_a_vendor_statement_that_matched_nothing_is_kept_with_its_count(
    validator: Draft202012Validator, document: dict[str, Any]
) -> None:
    """Scored only for other products: kept beside the selected one, with no products and the
    count, never null (null is a statement scoped to no product, which is eligible)."""
    _authority(document)
    _object(document, "cvss")["authority_scores"].append(copy.deepcopy(UNMATCHED))
    validator.validate(document)


def test_a_vendor_statement_that_matched_nothing_is_never_selected(
    validator: Draft202012Validator, document: dict[str, Any]
) -> None:
    _authority(document)
    cvss = _object(document, "cvss")
    cvss["authority_scores"].append(copy.deepcopy(UNMATCHED))
    validator.validate(document)
    cvss["selected"] = {**copy.deepcopy(UNMATCHED), "reason": "precedence"}
    with pytest.raises(ValidationError):
        validator.validate(document)


def test_the_selected_vendor_statement_names_a_matched_product(
    validator: Draft202012Validator, document: dict[str, Any]
) -> None:
    """The selected statement carries the products it matched; emptying them while keeping the
    count is the matched-nothing shape, which is never selected."""
    cvss = _object(_scoped(document), "cvss")
    validator.validate(document)
    cvss["selected"]["product_scope"].update(matched=[], products={})
    with pytest.raises(ValidationError):
        validator.validate(document)


@pytest.mark.parametrize(
    ("product", "field", "value"),
    [
        (PLATFORM, "cpe", None),  # a referenced product its tree gives no identifier
        (SUITE, "cpe", "cPe:/a:example:platform:2"),  # CSAF's 2.2 URI is case-insensitive
        (SUITE, "cpe", "cpe:/a:example:platform"),
        (SUITE, "purl", "pkg:npm/%40example/widget@1.0.0"),
        (SUITE, "purl", "pkg:npm/@example/widget@1.0.0"),  # an unencoded npm scope
        (SUITE, "purl", "pkg:generic/widget/"),  # a trailing slash
        (SUITE, "purl", "pkg:maven/org.example/widget"),  # no version
        (SUITE, "purl", "pkg:oci/example-widget?repository_url=registry.example.com/x/widget"),
        (WIDGET, "purl", "pkg:rpm/example/example-widget@1.4.2-1?distro=p-2"),  # its own
        (PLATFORM, "purl", "pkg:rpm/example/example-runtime@2.0"),  # installed_with's package
    ],
)
def test_a_scoped_product_accepts_what_csaf_allows(
    validator: Draft202012Validator, document: dict[str, Any], product: str, field: str, value: Any
) -> None:
    cvss = _object(_scoped(document), "cvss")
    for statement in (cvss["authority_scores"][-1], cvss["selected"]):  # one statement, both copies
        products = _products(statement)
        products[product][field] = value
        if product == PLATFORM and field == "purl":
            products[WIDGET]["relationship"]["category"] = "installed_with"
    validator.validate(document)


def test_a_relationship_over_a_relationship_keeps_each_product_once(
    validator: Draft202012Validator, document: dict[str, Any]
) -> None:
    """A scored relationship whose component is itself an identifier-free relationship product,
    shared with a second matched product: the scope names each product once, by id."""
    cvss = _object(_scoped(document), "cvss")
    bundle = "example-widget-with-runtime"
    runtime = "example-runtime-2.0"
    on_suite = f"{SUITE}:{bundle}"
    scope = {
        "matched": [WIDGET, on_suite],
        "products": {
            WIDGET: _related("default_component_of", bundle, PLATFORM),
            on_suite: _related("default_component_of", bundle, SUITE),
            bundle: _related("installed_with", PACKAGE, runtime),
            PACKAGE: _leaf(purl="pkg:rpm/example/example-widget@1.4.2-1?arch=noarch"),
            runtime: _leaf(purl="pkg:rpm/example/example-runtime@2.0"),
            PLATFORM: _leaf(cpe="cpe:/a:example:platform:2"),
            SUITE: _leaf(cpe="cpe:/a:example:suite:3"),
        },
        "scored_count": SCORED_COUNT,
    }
    cvss["authority_scores"][-1]["product_scope"] = copy.deepcopy(scope)
    cvss["selected"]["product_scope"] = copy.deepcopy(scope)
    validator.validate(document)


def test_a_container_row_picks_its_platform_among_the_matched_products(
    validator: Draft202012Validator, document: dict[str, Any]
) -> None:
    """The finding's package matched the vendor's product on two platforms; both are in the
    finding's one scope, so a container row selects for its image's platform from the view
    without the vendor's unmatched products."""
    cvss = _object(_scoped(document), "cvss")
    other = "example-platform-3"
    on_other = f"{other}:{PACKAGE}"
    scope = {
        "matched": [WIDGET, on_other],
        "products": {
            WIDGET: _related("default_component_of", PACKAGE, PLATFORM),
            on_other: _related("default_component_of", PACKAGE, other),
            PACKAGE: _leaf(purl="pkg:rpm/example/example-widget@1.4.2-1?arch=noarch"),
            PLATFORM: _leaf(cpe="cpe:/a:example:platform:2"),
            other: _leaf(cpe="cpe:/a:example:platform:3"),
        },
        "scored_count": SCORED_COUNT,
    }
    cvss["authority_scores"][-1]["product_scope"] = copy.deepcopy(scope)
    cvss["selected"]["product_scope"] = copy.deepcopy(scope)
    validator.validate(document)


def test_the_selected_statement_requires_its_product_scope(
    validator: Draft202012Validator, document: dict[str, Any]
) -> None:
    del _object(_scoped(document), "cvss")["selected"]["product_scope"]
    with pytest.raises(ValidationError):
        validator.validate(document)


def _set_product(product: str, field: str, value: Any) -> Any:
    return lambda s: _products(s)[product].update({field: value})


def _end(field: str, value: Any) -> Any:
    return lambda s: _products(s)[WIDGET]["relationship"].update({field: value})


@pytest.mark.parametrize("target", ["authority_scores", "selected"])
@pytest.mark.parametrize(
    "change",
    [
        pytest.param(lambda s: s.update(product_scope={}), id="an empty scope"),
        pytest.param(lambda s: s["product_scope"].pop("matched"), id="no matched field"),
        pytest.param(lambda s: s["product_scope"].update(matched=[WIDGET, WIDGET]), id="twice"),
        pytest.param(lambda s: s["product_scope"].update(matched=[""]), id="an empty matched id"),
        pytest.param(lambda s: s["product_scope"].pop("products"), id="no products"),
        pytest.param(
            lambda s: s["product_scope"].update(products={}), id="matched with no product named"
        ),
        pytest.param(
            lambda s: s["product_scope"].update(matched=[]), id="products with nothing matched"
        ),
        pytest.param(lambda s: s["product_scope"].pop("scored_count"), id="no scored count"),
        pytest.param(
            lambda s: s["product_scope"].update(scored_count=None), id="a null scored count"
        ),
        pytest.param(lambda s: s["product_scope"].update(scored_count=0), id="none scored"),
        pytest.param(lambda s: s["product_scope"].update(scored_count=-1), id="a negative count"),
        pytest.param(lambda s: s["product_scope"].update(scored_count=1.5), id="a partial count"),
        pytest.param(lambda s: s["product_scope"].update(scored_count="12"), id="a count as text"),
        pytest.param(
            lambda s: s["product_scope"].update(scored=[WIDGET, SUITE]),
            id="the full scored list, not only the matched",
        ),
        pytest.param(lambda s: _products(s).update({"": _leaf()}), id="an empty product id"),
        pytest.param(lambda s: s["product_scope"].update(tree={}), id="an unknown scope field"),
        pytest.param(lambda s: _products(s)[SUITE].pop("purl"), id="no purl field"),
        pytest.param(lambda s: _products(s)[SUITE].pop("cpe"), id="no cpe field"),
        pytest.param(lambda s: _products(s)[SUITE].pop("relationship"), id="no relationship"),
        pytest.param(_set_product(SUITE, "name", "Example"), id="an unknown product field"),
        pytest.param(_set_product(SUITE, "purl", "widget"), id="not a purl"),
        pytest.param(_set_product(SUITE, "purl", "pkg:maven/@1.3.4"), id="a nameless purl"),
        pytest.param(_set_product(SUITE, "purl", "pkg:rpm/ "), id="a blank purl"),
        pytest.param(
            _set_product(SUITE, "purl", "pkg:maven/org.example/widget\n"), id="purl newline"
        ),
        pytest.param(_set_product(SUITE, "cpe", "example:2"), id="not a cpe"),
        pytest.param(_set_product(SUITE, "cpe", "cpe:2.3:"), id="a truncated cpe"),
        pytest.param(
            _set_product(SUITE, "cpe", "urn:cpe:/a:example:platform"), id="text before a cpe"
        ),
        pytest.param(
            _set_product(SUITE, "cpe", "cpe:2.3:a:example:suite:3:*:*:*:*:*:*:*:extra"),
            id="text after a cpe",
        ),
        pytest.param(_set_product(SUITE, "cpe", "cpe:/a:example:platform:2\n"), id="cpe newline"),
        pytest.param(_end("category", "bundled_with"), id="not a CSAF relationship category"),
        pytest.param(_end("product_reference", ""), id="an end with an empty id"),
        pytest.param(_end("product_reference", _leaf()), id="an end inlined, not by id"),
        pytest.param(
            lambda s: _products(s)[WIDGET]["relationship"].pop("relates_to_product_reference"),
            id="a relationship with one end",
        ),
        pytest.param(_end("via", PACKAGE), id="an unknown relationship field"),
        pytest.param(lambda s: s.update(source="nist"), id="a scope on a non-vendor statement"),
    ],
)
def test_a_product_scope_out_of_contract_is_rejected(
    validator: Draft202012Validator, document: dict[str, Any], target: str, change: Any
) -> None:
    cvss = _object(_scoped(document), "cvss")
    validator.validate(document)
    change(cvss["selected"] if target == "selected" else cvss["authority_scores"][-1])
    with pytest.raises(ValidationError):
        validator.validate(document)


@pytest.mark.parametrize("target", ["authority_scores", "selected"])
@pytest.mark.parametrize(
    "change",
    [
        pytest.param(lambda s: s.update(publisher=None), id="a vendor with no publisher"),
        pytest.param(lambda s: s.pop("publisher"), id="no publisher field"),
        pytest.param(lambda s: s["publisher"].pop("namespace"), id="a publisher with no namespace"),
        pytest.param(lambda s: s["publisher"].update(name=""), id="a publisher with no name"),
        pytest.param(
            lambda s: s["publisher"].update(namespace="vendor.example"), id="a namespace not a URL"
        ),
        pytest.param(
            lambda s: s["publisher"].update(namespace="/security"), id="a relative namespace"
        ),
        pytest.param(
            lambda s: s["publisher"].update(namespace="https://vendor.example\n"),
            id="a namespace with a trailing newline",
        ),
        pytest.param(lambda s: s["publisher"].update(category="vendor"), id="an unknown field"),
    ],
)
def test_a_vendor_statement_names_its_publisher(
    validator: Draft202012Validator, document: dict[str, Any], target: str, change: Any
) -> None:
    cvss = _object(_scoped(document), "cvss")
    change(cvss["selected"] if target == "selected" else cvss["authority_scores"][-1])
    with pytest.raises(ValidationError):
        validator.validate(document)


@pytest.mark.parametrize("target", ["authority_scores", "selected"])
def test_the_retired_vendor_named_source_is_rejected(
    validator: Draft202012Validator, document: dict[str, Any], target: str
) -> None:
    """An otherwise valid statement scoped to nothing and naming no publisher: only its source
    can reject it."""
    cvss = _object(_authority(document), "cvss")
    statement = cvss["selected"] if target == "selected" else cvss["authority_scores"][0]
    validator.validate(document)
    statement["source"] = "red-hat"
    with pytest.raises(ValidationError):
        validator.validate(document)


@pytest.mark.parametrize("namespace", ["ftp://vendor.example/security", "urn:example:vendor"])
def test_a_publisher_namespace_is_any_absolute_url(
    validator: Draft202012Validator, document: dict[str, Any], namespace: str
) -> None:
    cvss = _object(_scoped(document), "cvss")
    for statement in (cvss["authority_scores"][-1], cvss["selected"]):
        statement["publisher"]["namespace"] = namespace
    validator.validate(document)


@pytest.mark.parametrize("target", ["authority_scores", "selected"])
def test_only_a_vendor_statement_names_a_publisher(
    validator: Draft202012Validator, document: dict[str, Any], target: str
) -> None:
    cvss = _object(_authority(document), "cvss")
    statement = cvss["selected"] if target == "selected" else cvss["authority_scores"][0]
    statement["publisher"] = copy.deepcopy(SCOPED["publisher"])
    with pytest.raises(ValidationError):
        validator.validate(document)


def _local_references(node: Any) -> list[str]:
    if isinstance(node, list):
        return [ref for item in node for ref in _local_references(item)]
    if not isinstance(node, dict):
        return []
    own = node.get("$ref")
    found = [own] if isinstance(own, str) and own.startswith("#") else []
    return found + [ref for value in node.values() for ref in _local_references(value)]


def test_a_product_scope_references_whole_definitions() -> None:
    """Generators that type a schema from its `$defs` (the Go SDK's) take a local reference only
    to a whole definition, `#/$defs/<name>`, never a pointer into one."""
    definitions = json.loads(RECORDS.read_text())["$defs"]
    scope = (
        "cvss_statement",
        "selected_cvss",
        "cvss_product_scope",
        "cvss_product",
        "cvss_product_relationship",
        "cvss_purl",
        "cvss_cpe",
    )
    references = [ref for name in scope for ref in _local_references(definitions[name])]
    assert "#/$defs/cvss_purl" in references
    for ref in references:
        assert ref.count("/") == 2 and ref.removeprefix("#/$defs/") in definitions, ref


def _scanner_selected(document: dict[str, Any]) -> dict[str, Any]:
    """The example's scanner-scored finding, its own statement kept and selected."""
    scanner = {
        **NIST,
        "source": "scanner",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "score": "7.5",
        "band": "high",
        "scored_by": None,
        "document": "occurrence",
        "acquired_at": None,
    }
    _object(document, "cvss").update(
        authority_scores=[], selected={**scanner, "reason": "precedence"}
    )
    return document


def test_the_scanner_s_statement_is_never_product_scoped(
    validator: Draft202012Validator, document: dict[str, Any]
) -> None:
    validator.validate(_scanner_selected(document))
    _object(document, "cvss")["selected"]["product_scope"] = copy.deepcopy(SCOPED["product_scope"])
    with pytest.raises(ValidationError):
        validator.validate(document)


def test_a_vendor_cve_wide_statement_is_kept_beside_the_selected_one(
    validator: Draft202012Validator, document: dict[str, Any]
) -> None:
    _authority(document)
    _object(document, "cvss")["authority_scores"].append({**SCOPED, "product_scope": None})
    validator.validate(document)


def test_a_vendor_cve_wide_statement_can_be_the_one_selected(
    validator: Draft202012Validator, document: dict[str, Any]
) -> None:
    _authority(document)
    wide = {**SCOPED, "product_scope": None}
    _object(document, "cvss").update(
        authority_scores=[wide], selected={**wide, "reason": "precedence"}
    )
    _object(document, "finding_view")["effective_severity"] = "medium"
    validator.validate(document)


D = "6c0a3f1e-2b4d-4e5f-8a9b-0c1d2e3f4a5b"
ADVISORY = "1b2c3d4e-5f60-4718-9a2b-3c4d5e6f7a8b"


def _challenged(document: dict[str, Any], status: str = "applied") -> dict[str, Any]:
    """The authority example with an admitted Environmental challenge: MAV:L lowers NIST's
    9.8 to 8.4, and the authority's Base statement stays visible beside it."""
    _authority(document)
    _object(document, "finding_view")["finding"]["advisory_id"] = ADVISORY
    cvss = _object(document, "cvss")
    cvss["challenge"] = {
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/MAV:L",
        "score": "8.4",
        "severity": "high",
        "basis": "environmental",
        "status": status,
        "decision_id": D,
        "dropped": [],
    }
    if status == "applied":
        cvss["basis"] = "environmental"
        _object(document, "finding_view")["effective_severity"] = "high"
    return document


def _base_lost(document: dict[str, Any]) -> dict[str, Any]:
    """The challenged example after its Base became ineligible: the only scored statement is a
    vendor's for other products (it matched nothing), so nothing is selected, the finding is
    unscored at the published level, and the challenge stays recorded, waiting for a Base."""
    _challenged(document, status="awaiting_base")
    cvss = _object(document, "cvss")
    cvss.update(
        score=None,
        vector=None,
        severity=None,
        basis="unrated",
        authority_scores=[copy.deepcopy(UNMATCHED)],
        selected=None,
    )
    _object(document, "finding_view")["effective_severity"] = None
    return document


def test_a_challenge_with_no_eligible_base_stays_recorded_unapplied(
    validator: Draft202012Validator, document: dict[str, Any]
) -> None:
    validator.validate(_base_lost(document))


@pytest.mark.parametrize(
    "change",
    [
        pytest.param(
            lambda d: _object(d, "cvss").update(selected={**NIST, "reason": "precedence"}),
            id="waiting for a Base beside a selected one",
        ),
        pytest.param(
            lambda d: _object(d, "cvss").update(basis="environmental"),
            id="applied while waiting for a Base",
        ),
        pytest.param(
            lambda d: _object(d, "cvss")["challenge"].update(status="applied"),
            id="applied with no Base",
        ),
        pytest.param(
            lambda d: _object(d, "cvss")["challenge"].update(status="no_base"),
            id="an unregistered status",
        ),
        pytest.param(
            lambda d: _object(d, "cvss")["authority_scores"].append(copy.deepcopy(NIST)),
            id="waiting beside an eligible unscoped authority score",
        ),
        pytest.param(
            lambda d: _object(d, "cvss")["authority_scores"].append(copy.deepcopy(SCOPED)),
            id="waiting beside a vendor score that matched the finding",
        ),
        pytest.param(
            lambda d: _object(d, "cvss").update(
                score="7.5", vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
            ),
            id="waiting with the report's own scored vector",
        ),
        pytest.param(
            lambda d: _object(d, "cvss").update(severity="high"), id="waiting with a computed band"
        ),
        pytest.param(
            lambda d: (
                _object(d, "cvss").update(basis="computed", severity="high"),
                _object(d, "finding_view").update(effective_severity="high"),
            ),
            id="waiting with a computed basis and no vector",
        ),
        pytest.param(
            lambda d: (
                _object(d, "occurrence").update(severity="high"),
                _object(d, "cvss").update(basis="scanner", severity="high"),
                _object(d, "finding_view").update(effective_severity="high"),
            ),
            id="waiting with a computed band beside a scanner word",
        ),
        pytest.param(
            lambda d: _object(d, "cvss").update(
                vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
            ),
            id="waiting with the report's own vector",
        ),
    ],
)
def test_a_challenge_waiting_for_a_base_out_of_contract_is_rejected(
    validator: Draft202012Validator, document: dict[str, Any], change: Any
) -> None:
    validator.validate(_base_lost(document))
    change(document)
    with pytest.raises(ValidationError):
        validator.validate(document)


def _scanner_base(document: dict[str, Any]) -> dict[str, Any]:
    """The lost-Base example whose report has its own scored vector: that is the scanner's
    statement, which Core selects, so the challenge applies over it instead of waiting."""
    _base_lost(document)
    vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    scanner = {
        **NIST,
        "vector": vector,
        "source": "scanner",
        "scored_by": None,
        "document": "occurrence",
        "acquired_at": None,
    }
    cvss = _object(document, "cvss")
    cvss.update(
        vector=vector,
        score="9.8",
        severity="critical",
        basis="environmental",
        selected={**scanner, "reason": "precedence"},
    )
    cvss["challenge"]["status"] = "applied"
    _object(document, "occurrence").update(cvss_vector=vector, cvss_score="9.8")
    _object(document, "finding_view")["effective_severity"] = "high"
    return document


def test_a_report_s_own_vector_is_selected_and_the_challenge_applies(
    validator: Draft202012Validator, document: dict[str, Any]
) -> None:
    validator.validate(_scanner_base(document))


@pytest.mark.parametrize("status", ["applied", "awaiting_signoff", "awaiting_base"])
def test_nothing_selected_beside_the_report_s_own_vector_is_rejected(
    validator: Draft202012Validator, document: dict[str, Any], status: str
) -> None:
    """With the report's own vector nothing is unselected: no status, waiting included, holds
    an environmental challenge with no statement selected beside it."""
    cvss = _object(_scanner_base(document), "cvss")
    validator.validate(document)
    cvss["selected"] = None
    cvss["challenge"]["status"] = status
    with pytest.raises(ValidationError):
        validator.validate(document)


def test_a_score_only_report_still_waits_for_a_base(
    validator: Draft202012Validator, document: dict[str, Any]
) -> None:
    """A report that stated a score with no vector gives no Base to re-apply on, so the challenge
    waits; the view still shows the occurrence's stated score."""
    _object(_base_lost(document), "cvss")["score"] = "7.5"
    validator.validate(document)


def test_a_waiting_finding_may_keep_its_scanner_word(
    validator: Draft202012Validator, document: dict[str, Any]
) -> None:
    _base_lost(document)
    _object(document, "occurrence")["severity"] = "high"
    _object(document, "cvss")["basis"] = "scanner"
    _object(document, "finding_view")["effective_severity"] = "high"
    validator.validate(document)


def test_a_corrected_base_never_waits_for_a_published_base(
    validator: Draft202012Validator, document: dict[str, Any]
) -> None:
    """A finding with no advisory has no published Base to wait for: its corrected Base is
    applied or awaiting countersign, never `awaiting_base`."""
    _base_lost(document)
    _object(document, "finding_view")["finding"]["advisory_id"] = None
    cvss = _object(document, "cvss")
    cvss.update(authority_scores=[])
    cvss["challenge"].update(basis="corrected_base", status="awaiting_signoff")
    validator.validate(document)
    cvss["challenge"]["status"] = "awaiting_base"
    with pytest.raises(ValidationError):
        validator.validate(document)


def test_an_applied_challenge_sets_the_effective_severity_and_keeps_the_authority(
    validator: Draft202012Validator, document: dict[str, Any]
) -> None:
    validator.validate(_challenged(document))
    assert _object(document, "cvss")["selected"]["band"] == "critical"  # still visible


def test_a_lowering_awaiting_countersign_leaves_the_authority_band(
    validator: Draft202012Validator, document: dict[str, Any]
) -> None:
    validator.validate(_challenged(document, status="awaiting_signoff"))
    assert _object(document, "finding_view")["effective_severity"] == "critical"


def test_a_reapplied_challenge_lists_its_dropped_metrics(
    validator: Draft202012Validator, document: dict[str, Any]
) -> None:
    _challenged(document)
    _object(document, "cvss")["challenge"]["dropped"] = [
        {"metric": "MPR", "prior_value": "H", "reason": "commit_mismatch"}
    ]
    validator.validate(document)


@pytest.mark.parametrize(
    "change",
    [
        pytest.param(lambda d: _object(d, "cvss").update(challenge=None), id="no challenge"),
        pytest.param(
            lambda d: _object(d, "cvss")["challenge"].update(status="awaiting_signoff"),
            id="an environmental basis on a waiting lowering",
        ),
        pytest.param(
            lambda d: _object(d, "finding_view").update(effective_severity="critical"),
            id="a severity other than the challenge's band",
        ),
        pytest.param(
            lambda d: _object(d, "cvss").update(basis="corrected_base"),
            id="a basis other than the challenge's",
        ),
        pytest.param(
            lambda d: _object(d, "cvss")["challenge"].pop("score"), id="no calculator score"
        ),
        pytest.param(
            lambda d: _object(d, "cvss")["challenge"].update(score=None), id="a null score"
        ),
        pytest.param(
            lambda d: _object(d, "finding_view")["finding"].update(advisory_id=None),
            id="an environmental challenge with no advisory",
        ),
        pytest.param(lambda d: _object(d, "cvss").update(selected=None), id="no published Base"),
        pytest.param(
            lambda d: _object(d, "cvss").update(basis="authority"),
            id="an applied challenge beside another basis",
        ),
        pytest.param(
            lambda d: _object(d, "cvss")["challenge"].update(kev=True), id="an unknown field"
        ),
        pytest.param(
            lambda d: _object(d, "cvss")["challenge"].update(
                dropped=[{"metric": "MAV", "prior_value": "L", "reason": "different_commit"}]
            ),
            id="an unregistered drop reason",
        ),
    ],
)
def test_a_challenge_out_of_contract_is_rejected(
    validator: Draft202012Validator, document: dict[str, Any], change: Any
) -> None:
    _challenged(document)
    change(document)
    with pytest.raises(ValidationError):
        validator.validate(document)


def test_a_decision_carries_its_challenged_vector_never_a_score(
    validator: Draft202012Validator, document: dict[str, Any]
) -> None:
    decision = _object(document, "decision")
    decision["challenged_cvss_vector"] = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/MAV:L"
    validator.validate(document)
    decision["challenged_cvss_vector"] = "8.4"  # a score is never a vector
    with pytest.raises(ValidationError):
        validator.validate(document)


MOVE = (
    "from_fingerprint_algo",
    "from_fingerprint",
    "to_fingerprint_algo",
    "to_fingerprint",
    "move_assessment_id",
)


AUDIT = "00000000-0000-4000-8000-000000000009"  # the assessment the move was settled from


def _moving(document: dict[str, Any], reason: str | None = "baseline_rewrite") -> dict[str, Any]:
    """A fresh copy of the document whose decision is a whole, valid move."""
    moved = copy.deepcopy(document)
    decision = _object(moved, "decision")
    decision["reason"] = reason
    decision.update(dict(zip(MOVE, ("v2", "a" * 64, "v3", "b" * 64, AUDIT), strict=True)))
    return moved


def test_a_decision_carries_its_rebaseline_move(
    validator: Draft202012Validator, document: dict[str, Any]
) -> None:
    """The baseline_rewrite decision that confirms a move names both fingerprints and their
    recipes; every other decision serializes the four as null, never omits them. Each negative
    case starts from a fresh valid move, so it fails for its own reason."""
    validator.validate(_moving(document))
    validator.validate(document)  # no move: all four null, any reason
    blank = _moving(document)
    _object(blank, "decision")["to_fingerprint"] = ""
    with pytest.raises(ValidationError):
        validator.validate(blank)
    for name in MOVE:
        omitted = _moving(document)
        del _object(omitted, "decision")[name]
        errors = list(validator.iter_errors(omitted))
        assert any(e.validator == "required" and name in e.message for e in errors), name


@pytest.mark.parametrize("kept", range(1, 5))
def test_a_decision_never_carries_part_of_a_move(
    validator: Draft202012Validator, document: dict[str, Any], kept: int
) -> None:
    """All five or none, as the store's CHECK holds: a partial move, its audit included,
    is refused."""
    partial = _moving(document)
    for name in MOVE[kept:]:
        _object(partial, "decision")[name] = None
    with pytest.raises(ValidationError):
        validator.validate(partial)


@pytest.mark.parametrize("reason", ["data_error", "schema_migration", None])
def test_only_a_baseline_rewrite_decision_carries_a_move(
    validator: Draft202012Validator, document: dict[str, Any], reason: str | None
) -> None:
    with pytest.raises(ValidationError):
        validator.validate(_moving(document, reason))


def test_a_corrected_base_is_only_a_finding_with_no_advisory(
    validator: Draft202012Validator, document: dict[str, Any]
) -> None:
    cvss = _object(document, "cvss")
    cvss["basis"] = "corrected_base"
    cvss["challenge"] = {
        "vector": "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:N/A:N",
        "score": "4.9",
        "severity": "medium",
        "basis": "corrected_base",
        "status": "applied",
        "decision_id": D,
        "dropped": [],
    }
    _object(document, "finding_view")["effective_severity"] = "medium"
    validator.validate(document)
    _object(document, "finding_view")["finding"]["advisory_id"] = ADVISORY
    with pytest.raises(ValidationError):
        validator.validate(document)


def test_the_decision_record_names_its_vector_challenged(
    validator: Draft202012Validator, document: dict[str, Any]
) -> None:
    decision = _object(document, "decision")
    decision["cvss_vector"] = decision.pop("challenged_cvss_vector")
    with pytest.raises(ValidationError):  # the scanner's name means the observed vector
        validator.validate(document)


def test_a_move_without_its_first_field_is_refused(
    validator: Draft202012Validator, document: dict[str, Any]
) -> None:
    """With no from recipe, every other move field is null: a move's other fields alone, or
    its audit alone, never pass."""
    for name in MOVE[1:]:
        stray = copy.deepcopy(document)
        _object(stray, "decision")["reason"] = "baseline_rewrite"
        _object(stray, "decision")[name] = AUDIT if name == "move_assessment_id" else "x"
        with pytest.raises(ValidationError):
            validator.validate(stray)


def test_the_advisory_match_description_names_the_registry() -> None:
    registry = json.loads((ROOT / "enums/v1/advisory-match.json").read_text())
    match = json.loads(RECORDS.read_text())["$defs"]["finding"]["properties"]["advisory_match"]
    assert "advisory-match registry" in match["description"]
    assert registry["values"] == ["confirmed", "probable"]
    assert registry["schema_enforced"] is False  # a live DDL consumer, not a schema enum site


def test_a_severity_word_recorded_before_the_refusal_still_labels_as_judgement(
    validator: Draft202012Validator, document: dict[str, Any]
) -> None:
    _object(document, "decision")["severity"] = "low"
    _object(document, "disposition")["severity"] = "low"
    _object(document, "cvss").update(vector=None, severity=None, basis="judgement")
    _object(document, "finding_view")["effective_severity"] = "low"
    validator.validate(document)


def test_a_pre_d16_level_may_stand_beside_the_vectors_band(
    validator: Draft202012Validator, document: dict[str, Any]
) -> None:
    _object(document, "decision")["severity"] = "low"
    _object(document, "disposition")["severity"] = "low"
    _object(document, "cvss")["basis"] = "judgement"  # the vector computes high: history
    _object(document, "finding_view")["effective_severity"] = "low"
    validator.validate(document)
