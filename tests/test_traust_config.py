"""traust.yaml: one schema for everything an adopter sets, and the audit over it."""

from __future__ import annotations

import json
from pathlib import Path

import jsonschema
import pytest
import yaml

from traust_contracts.config import (
    MANIFEST,
    DeploymentConfigMissing,
    config_completeness_audit,
    load_context,
    load_section,
)
from traust_contracts.paths import config_schema_dir, config_schema_path

REGISTRY = {
    "version": 1,
    "updated": "2026-10-28",
    "tiers": {"haiku-class": {"description": "h"}},
    "providers": {
        "anthropic": {
            "data_handling": "test",
            "models": {"m": {"tier": "haiku-class", "batch_eligible": True}},
        }
    },
    "roles": {
        "r": {
            "floor": "haiku-class",
            "approved": ["m"],
            "candidates": [],
            "ledger_validity_writer": False,
        }
    },
}

# The plan's example traust.yaml, with core's names for remediation and campaign.
EXAMPLE = {
    "database": {
        "url": "postgresql+psycopg://traust@db.example.invalid/traust",
        "password_env": "TRAUST_DB_PASSWORD",
    },
    "artifacts": {"path": "artifacts"},
    "retention": {"artifacts": {"repo-liveness": "7d", "insight-builds": "3d"}},
    "identity": {"trust_local": True, "admins": ["alice@example.com"]},
    "ledger": {"key_path": "keys/ledger.pem", "public_key_path": "keys/ledger.pub"},
    "budgets": [{"lane": "diff-scan", "monthly_usd": "200", "enforcement": "enforced"}],
    "forge_hosts": {"github.com": "github", "gitlab.example.invalid": "gitlab"},
    "forge_tokens": {"github.com": "GITHUB_TOKEN"},
    "locations": {
        "workspace": "~/work/traust",
        "analysis_results": "/srv/ar",
        "progress_tracker": "/srv/pt",
        "mirror_cache": "/srv/mirrors",
    },
    "feeds": {"osv_access": "air-gapped", "api_keys": {"nvd": "NVD_API_KEY"}},
    "execution": {"sandbox": "podman"},
    "remediation": {
        "fork_org": "my-org-security-mirrors",
        "private_forge_hosts": ["gitlab.example.invalid"],
    },
    "campaign": {"tracking_reference": "SEC-2026-Q4", "display_name": "Q4"},
    "overrides": {"rule_pack_allowlist": "./rule-pack-allowlist.yaml"},
    "process": {"timeout_seconds": 600},
}


def _validate(document: object) -> None:
    schema = json.loads(config_schema_path("traust").read_text())
    jsonschema.Draft202012Validator(schema).validate(document)


def _home(tmp_path: Path, traust: dict | str | None = None) -> Path:
    (tmp_path / "model-registry.yaml").write_text(yaml.safe_dump(REGISTRY))
    if traust is not None:
        text = traust if isinstance(traust, str) else yaml.safe_dump(traust)
        (tmp_path / "traust.yaml").write_text(text)
    return tmp_path


def test_the_config_home_holds_traust_yaml_and_the_model_registry() -> None:
    assert [(e.name, e.required) for e in MANIFEST] == [
        ("traust.yaml", False),
        ("model-registry.yaml", True),
    ]


@pytest.mark.parametrize(
    "name",
    ["corpus-config", "storage", "ledger", "budget-policy", "rpm-distgit-watch", "locations"],
)
def test_retired_schemas_are_gone(name: str) -> None:
    assert not (config_schema_dir() / f"{name}.schema.json").exists()
    with pytest.raises(FileNotFoundError):
        config_schema_path(name)


@pytest.mark.parametrize("document", [{}, EXAMPLE], ids=["empty", "example"])
def test_the_schema_accepts(document: dict) -> None:
    _validate(document)


@pytest.mark.parametrize(
    "artifacts",
    [
        {"path": "artifacts"},
        {"s3": {"bucket": "test-artifacts"}},
        {"s3": {"bucket": "test-artifacts", "prefix": "deploy-a", "region": "us-east-1"}},
        {"s3": {"bucket": "test-artifacts", "endpoint_url": "https://rgw.example.com"}},
        {"s3": {"bucket": "test-artifacts", "endpoint_url": "http://[::1]:9000"}},
        {
            "s3": {
                "bucket": "test-artifacts",
                "endpoint_url": "http://localhost:9000",
                "access_key_env": "TEST_ACCESS_KEY",
                "secret_key_env": "TEST_SECRET_KEY",
            }
        },
    ],
)
def test_artifact_storage_config_is_selectable(artifacts: dict) -> None:
    _validate({"artifacts": artifacts})


@pytest.mark.parametrize(
    "artifacts",
    [
        {"path": "local", "s3": {"bucket": "test-artifacts"}},
        {"s3": {}},
        {"s3": {"bucket": ""}},
        {"s3": {"bucket": "test-artifacts", "secret_access_key": "secret"}},
        {"s3": {"bucket": "test-artifacts", "access_key_env": "NOT_PAIRED"}},
        {"s3": {"bucket": "test-artifacts", "secret_key_env": "NOT_PAIRED"}},
        {"s3": {"bucket": "test-artifacts", "access_key_env": "1BAD", "secret_key_env": "OK"}},
        {"s3": {"bucket": "test-artifacts", "endpoint_url": "ftp://invalid"}},
        {
            "s3": {
                "bucket": "test-artifacts",
                "endpoint_url": "https://user:password@rgw.example.com",
            }
        },
        {"s3": {"bucket": "test-artifacts", "endpoint_url": "http://bad host"}},
        {"s3": {"bucket": "test-artifacts", "endpoint_url": "http://bad..host"}},
        {"s3": {"bucket": "test-artifacts", "endpoint_url": "http://localhost:notaport"}},
    ],
)
def test_artifact_storage_config_rejects_invalid_or_ambiguous_values(artifacts: dict) -> None:
    with pytest.raises(jsonschema.ValidationError):
        _validate({"artifacts": artifacts})


@pytest.mark.parametrize(
    "artifacts",
    [
        {"repo-liveness": "7d"},
        {"repo-liveness": "7d", "insight-builds": "3d"},
        {"report": "90d", "code-facts": "12h", "session-task": "30m"},
        {},
    ],
)
def test_artifact_retention_windows_are_selectable(artifacts: dict) -> None:
    _validate({"retention": {"artifacts": artifacts}})


def test_artifact_retention_takes_days_no_other_section_sets() -> None:
    """The duration vocabulary is the pack's: minutes, hours, days, a positive whole number."""
    for window in ("1m", "24h", "7d", "365d"):
        _validate({"retention": {"artifacts": {"repo-liveness": window}}})
    for window in ("7", "0d", "07d", "1w", "1.5d", "-7d", "7D", "d7", "", 7, None):
        with pytest.raises(jsonschema.ValidationError):
            _validate({"retention": {"artifacts": {"repo-liveness": window}}})


@pytest.mark.parametrize(
    "retention",
    [
        {"artifacts": {"Repo_Liveness": "7d"}},
        {"artifacts": {"repo/liveness": "7d"}},
        {"artifacts": {"1repo": "7d"}},
        {"artifacts": {"": "7d"}},
        {"artifacts": {"repo-liveness": "7d"}, "bytes": "7d"},
        {"artifact": {"repo-liveness": "7d"}},
        {"artifacts": ["repo-liveness"]},
        [],
    ],
)
def test_retention_rejects_unknown_keys_and_kind_names(retention: object) -> None:
    with pytest.raises(jsonschema.ValidationError):
        _validate({"retention": retention})


@pytest.mark.parametrize("outputs", [["stderr"], ["file"], ["stderr", "file"]])
def test_logging_outputs_are_selectable(outputs: list[str]) -> None:
    _validate({"logging": {"outputs": outputs}})


@pytest.mark.parametrize("outputs", [[], ["stdout"], ["stderr", "stderr"]])
def test_logging_outputs_are_nonempty_known_and_unique(outputs: list[str]) -> None:
    with pytest.raises(jsonschema.ValidationError):
        _validate({"logging": {"outputs": outputs}})


@pytest.mark.parametrize("committer", ["traust-remediation", "sci-remediation"])
def test_a_machine_committer_is_accepted(committer: str) -> None:
    _validate({"remediation": {"committer": committer}})


PRODUCT = "6f1c2a8e-3b7d-4c55-9a10-2d4e8b7f0c31"
REPOSITORY = "0b9e4d72-8a15-4f3c-b6e2-71c0d5a9e844"


@pytest.mark.parametrize(
    "countersign",
    [
        {},
        {"default": {"audit_one_in": 5}},
        {"default": {"false_positive": {"auto_accept": False}}},
        {
            "default": {
                "false_positive": {
                    "auto_accept": {
                        "min_votes": 3,
                        "min_confidence": 9,
                        "claimed_severities": ["informational"],
                        "require_clean_citations": True,
                        "allow_dissent": False,
                    }
                },
                "audit_one_in": 1,
            },
            "products": {PRODUCT: {"false_positive": {"auto_accept": {"min_votes": 2}}}},
            "repositories": {REPOSITORY: {"audit_one_in": 20}},
        },
        {
            "default": {"validation_refutation": {"auto_accept": True}},
            "repositories": {REPOSITORY: {"validation_refutation": {"auto_accept": False}}},
        },
        {"products": {PRODUCT: {"validation_refutation": {}}}},
    ],
    ids=[
        "empty",
        "audit-rate",
        "no-auto-accept",
        "levels",
        "validation-refutations",
        "validation-unset",
    ],
)
def test_countersign_policies_are_selectable(countersign: dict) -> None:
    _validate({"review": {"valve_salt_env": "TRAUST_VALVE_SALT", "countersign": countersign}})


@pytest.mark.parametrize(
    "countersign",
    [
        {"products": {"my-product": {}}},
        {"repositories": {"https://example.invalid/repo": {}}},
        {"default": {"audit_one_in": 0}},
        {"default": {"false_positive": {"auto_accept": True}}},
        {"default": {"false_positive": {"auto_accept": {"min_votes": 0}}}},
        {"default": {"false_positive": {"auto_accept": {"min_confidence": 11}}}},
        {"default": {"false_positive": {"auto_accept": {"claimed_severities": []}}}},
        {"default": {"false_positive": {"auto_accept": {"claimed_severities": ["minor"]}}}},
        {"default": {"not_affected": {"auto_accept": {}}}},
        {"tenants": {}},
        {"default": {"validation_refutation": {"auto_accept": "yes"}}},
        {"default": {"validation_refutation": {"auto_accept": {"min_votes": 2}}}},
        {"default": {"validation_refutation": True}},
        {"default": {"validation_refutation": {"audit_one_in": 1}}},
    ],
    ids=[
        "product-not-a-uuid",
        "repository-not-a-uuid",
        "audit-rate-zero",
        "auto-accept-true-is-not-a-bar",
        "no-votes",
        "confidence-off-scale",
        "no-severities",
        "unknown-severity",
        "unknown-verdict",
        "unknown-level",
        "validation-auto-accept-not-a-bool",
        "validation-takes-no-bar",
        "validation-not-an-object",
        "validation-unknown-key",
    ],
)
def test_countersign_policies_reject(countersign: dict) -> None:
    with pytest.raises(jsonschema.ValidationError):
        _validate({"review": {"countersign": countersign}})


@pytest.mark.parametrize(
    "document",
    [
        {"storage": {"dsn": "sqlite://"}},
        {"impact": {"analyzers": ["govulncheck"]}},
        {"database": {"password": "secret"}},
        {"forge_tokens": {"github.com": "ghp_not-an-env-name!"}},
        {"forge_tokens": {"github.com": 5}},
        {"database": {"password_env": "1BAD"}},
        {"feeds": {"osv_access": "disabled"}},
        {"feeds": {"endpoints": {}}},
        {"feeds": {"api_keys": {"nvd": "not-an-env-name!"}}},  # a variable's name, not a key
        {"feeds": {"api_keys": {"NVD": "NVD_API_KEY"}}},  # a registry source name
        {"feeds": {"api_keys": {"nvd": 5}}},
        {"execution": {"sandbox": "docker"}},
        {"budgets": [{"lane": "x", "monthly_usd": "1", "enforcement": "withhold"}]},
        {"budgets": [{"lane": "x", "monthly_usd": "1"}]},
        {"remediation": {"fix_branch_prefix": "a/b"}},
        {"remediation": {"patch_prefix": "patch prefix"}},
        {"remediation": {"patch_prefix": "-patch"}},
        {"remediation": {"committer": "Shaun Smith"}},
        {"remediation": {"committer": "-remediation"}},
        {"remediation": {"committer": "a.b-remediation"}},
        {"overrides": {"model_registry": "./m.yaml"}},
        {"overrides": {"external_tools": "./tools.yaml"}},
        {"overrides": {"safe_exec_profiles": "./profiles.yaml"}},
        {"overrides": {"feeds": "./feeds.yaml"}},
        {"identity": {"login": {"issuer": "https://i.example.invalid"}}},
        [],
    ],
    ids=[
        "retired-section",
        "retired-impact-section",
        "inline-secret",
        "token-not-env-name",
        "token-not-string",
        "env-name-leading-digit",
        "osv-access",
        "feeds-endpoints-are-shipped",
        "api-key-not-env-name",
        "api-key-source-not-a-registry-name",
        "api-key-not-string",
        "sandbox",
        "budget-enforcement",
        "budget-missing-enforcement",
        "fix-branch-prefix",
        "patch-prefix",
        "patch-prefix-leading-hyphen",
        "committer-a-person",
        "committer-no-name",
        "committer-not-a-machine-name",
        "override-unknown-file",
        "tool-pins-are-not-configurable",
        "safe-exec-is-not-configurable",
        "feeds-registry-is-not-configurable",
        "login-without-client",
        "not-a-mapping",
    ],
)
def test_the_schema_rejects(document: object) -> None:
    with pytest.raises(jsonschema.ValidationError):
        _validate(document)


def test_locations_keep_unknown_keys_as_before() -> None:
    _validate({"locations": {"workspace": "/w", "something_else": 3}})


def test_an_absent_traust_yaml_is_zero_config(tmp_path: Path) -> None:
    ctx = load_context(config_home=_home(tmp_path))
    assert ctx.traust is None
    assert config_completeness_audit(config_home=tmp_path) == (
        [],
        [
            "traust.yaml: absent — zero-config local defaults (SQLite under ~/.traust); "
            "copy traust.example.yaml to set locations and the ledger key"
        ],
    )


def test_an_empty_traust_yaml_loads_as_no_settings(tmp_path: Path) -> None:
    section = load_section("traust.yaml", config_home=_home(tmp_path, ""))
    assert section.locations is None and section.source_sha


def test_relative_locations_resolve_against_the_home(tmp_path: Path) -> None:
    home = _home(
        tmp_path,
        {
            "locations": {
                "workspace": "ws",
                "analysis_results": "s3://b/ar",
                "opengrep_adopter_rules": "rules/adopter",
                "mirror_cache": "mirrors",
            }
        },
    )
    locations = load_context(config_home=home).traust.locations
    assert locations.workspace == str((home / "ws").resolve())
    assert locations.analysis_results == "s3://b/ar"
    assert locations.opengrep_adopter_rules == str((home / "rules/adopter").resolve())
    assert locations.mirror_cache == str((home / "mirrors").resolve())


def test_the_audit_of_a_filled_traust_yaml_is_clean(tmp_path: Path) -> None:
    assert config_completeness_audit(config_home=_home(tmp_path, EXAMPLE)) == ([], [])


def test_the_audit_names_unset_locations_and_the_ledger_key(tmp_path: Path) -> None:
    home = _home(tmp_path, {"locations": {"workspace": "/w"}, "ledger": {"key_path": "/k"}})
    assert config_completeness_audit(config_home=home) == (
        [],
        [
            "traust.yaml: locations.analysis_results unset",
            "traust.yaml: locations.progress_tracker unset",
            "traust.yaml: ledger.public_key_path unset — layer signatures are not verified",
        ],
    )


def test_the_audit_without_a_model_registry_is_one_error(tmp_path: Path) -> None:
    (tmp_path / "traust.yaml").write_text(yaml.safe_dump(EXAMPLE))
    errors, warnings = config_completeness_audit(config_home=tmp_path)
    assert len(errors) == 1 and "'model-registry.yaml' not found" in errors[0]
    assert warnings == []


def test_a_malformed_traust_yaml_fails_the_audit(tmp_path: Path) -> None:
    with pytest.raises(jsonschema.ValidationError):
        config_completeness_audit(config_home=_home(tmp_path, {"locations": {"workspace": 5}}))


COUNTERSIGN_BAR = """\
review:
  countersign:
    default:
      false_positive:
        auto_accept:
          min_confidence: {value}
"""


@pytest.mark.parametrize(
    ("value", "path"),
    [
        (".nan", "review.countersign.default.false_positive.auto_accept.min_confidence"),
        (".inf", "review.countersign.default.false_positive.auto_accept.min_confidence"),
        ("-.inf", "review.countersign.default.false_positive.auto_accept.min_confidence"),
    ],
)
def test_a_non_finite_number_in_traust_yaml_is_refused_by_its_path(
    tmp_path: Path, value: str, path: str
) -> None:
    """NaN compares neither below nor above min_confidence's 0..10 bounds, so the schema alone
    admits `.nan`; the loader refuses any non-finite number and names where it sits."""
    home = _home(tmp_path, COUNTERSIGN_BAR.format(value=value))
    _validate(yaml.safe_load(COUNTERSIGN_BAR.format(value=".nan")))  # the schema's own gap
    with pytest.raises(jsonschema.ValidationError, match=f"^{path}: .* not a finite number"):
        load_section("traust.yaml", config_home=home)
    with pytest.raises(jsonschema.ValidationError, match="not a finite number"):
        config_completeness_audit(config_home=home)


def test_a_non_finite_number_in_a_list_is_refused_by_its_index(tmp_path: Path) -> None:
    home = _home(tmp_path, "budgets:\n  - lane: diff-scan\n    monthly_usd: .inf\n")
    with pytest.raises(jsonschema.ValidationError, match=r"^budgets\.0\.monthly_usd: "):
        load_section("traust.yaml", config_home=home)


def test_a_finite_min_confidence_loads(tmp_path: Path) -> None:
    home = _home(tmp_path, COUNTERSIGN_BAR.format(value="7.5"))
    section = load_section("traust.yaml", config_home=home)
    assert section.source_sha
    assert config_completeness_audit(config_home=home)[0] == []


def test_retired_files_in_the_home_are_not_read(tmp_path: Path) -> None:
    home = _home(tmp_path, EXAMPLE)
    for name in ("corpus-config.yaml", "storage.yaml", "ledger.yaml", "locations.yaml"):
        (home / name).write_text("not: [valid\n")
    assert config_completeness_audit(config_home=home) == ([], [])
    with pytest.raises(KeyError):
        load_section("storage", config_home=home)
    with pytest.raises(DeploymentConfigMissing):
        load_section("traust", config_home=tmp_path / "nowhere", required=True)


def test_a_self_referential_alias_is_a_validation_error_not_a_crash(tmp_path: Path) -> None:
    home = _home(tmp_path, "junk: &junk {self: *junk}\n")
    with pytest.raises(jsonschema.ValidationError, match="refers to itself"):
        load_section("traust.yaml", config_home=home)


def test_a_reused_alias_is_not_a_cycle(tmp_path: Path) -> None:
    text = (
        "review:\n"
        "  countersign:\n"
        "    default: &strict {audit_one_in: 2}\n"
        "    products:\n"
        "      6f1c2a8e-3b7d-4c55-9a10-2d4e8b7f0c31: *strict\n"
        "      0b9e4d72-8a15-4f3c-b6e2-71c0d5a9e844: *strict\n"
    )
    assert load_section("traust.yaml", config_home=_home(tmp_path, text)) is not None


@pytest.mark.parametrize(
    "component_target",
    [
        {},
        {"release_ref_prefixes": []},
        {"release_ref_prefixes": [{"prefix": "releases"}, {"prefix": "streams/lts"}]},
        {
            "release_ref_prefixes": [
                {"prefix": "builds", "allow_rebuild_suffix": True},
                {"prefix": "staging", "allow_rebuild_suffix": False},
                {"prefix": "releases"},
            ],
            "rebuild_version_suffix": r"vendor-\d+(?:-[a-z0-9]+)*",
        },
    ],
    ids=["empty", "empty-prefixes", "prefixes-only", "ordered-with-rebuild-suffix"],
)
def test_component_target_config_is_selectable(component_target: dict) -> None:
    _validate({"component_target": component_target})


@pytest.mark.parametrize(
    "component_target",
    [
        {"release_ref_prefixes": [{"prefix": ""}]},
        {"release_ref_prefixes": [{"prefix": "/builds"}]},
        {"release_ref_prefixes": [{"prefix": "builds/"}]},
        {"release_ref_prefixes": [{"prefix": "releases//builds"}]},
        {"release_ref_prefixes": [{"prefix": "builds..x"}]},
        {"release_ref_prefixes": [{"prefix": ".builds"}]},
        {"release_ref_prefixes": [{"prefix": "builds."}]},
        {"release_ref_prefixes": [{"prefix": "."}]},
        {"release_ref_prefixes": [{"prefix": ".."}]},
        {"release_ref_prefixes": [{"prefix": "builds^{}"}]},
        {"release_ref_prefixes": [{"prefix": "builds name"}]},
        {"release_ref_prefixes": [{"prefix": "builds", "allow_rebuild_suffix": "yes"}]},
        {"release_ref_prefixes": [{"prefix": "builds", "unknown": True}]},
        {"release_ref_prefixes": [{"prefix": "builds", "allow_rebuild_suffix": True}]},
        {"rebuild_version_suffix": r"vendor-\d+"},
        {"release_ref_prefixes": [], "rebuild_version_suffix": r"vendor-\d+"},
        {
            "release_ref_prefixes": [{"prefix": "releases"}],
            "rebuild_version_suffix": r"vendor-\d+",
        },
        {"unknown": 1},
    ],
    ids=[
        "empty-prefix",
        "leading-slash",
        "trailing-slash",
        "double-slash",
        "dotdot-in-prefix",
        "leading-dot-segment",
        "trailing-dot-segment",
        "dot-segment",
        "dotdot-segment",
        "git-rev-syntax",
        "whitespace-in-prefix",
        "allow-rebuild-not-bool",
        "unknown-prefix-key",
        "allow-rebuild-without-suffix",
        "suffix-without-prefixes",
        "suffix-with-empty-prefixes",
        "suffix-without-allow-rebuild",
        "unknown-top-key",
    ],
)
def test_component_target_config_rejects(component_target: dict) -> None:
    with pytest.raises(jsonschema.ValidationError):
        _validate({"component_target": component_target})


def test_a_malformed_rebuild_version_suffix_is_refused_at_load(tmp_path: Path) -> None:
    """An uncompilable suffix never reaches the matcher: the contract loader refuses it with a
    static, path-bearing error without echoing the pattern."""
    home = _home(
        tmp_path,
        {
            "component_target": {
                "release_ref_prefixes": [{"prefix": "builds", "allow_rebuild_suffix": True}],
                "rebuild_version_suffix": "[",
            },
        },
    )
    with pytest.raises(jsonschema.ValidationError, match="rebuild_version_suffix"):
        load_section("traust.yaml", config_home=home)


def test_a_consumer_dialect_regex_compiles_under_the_suffix_contract(tmp_path: Path) -> None:
    """traust-core matches suffixes with the `regex` module; a `\\p{L}`-class pattern that works
    there must pass the loader too (stdlib `re` would reject it)."""
    home = _home(
        tmp_path,
        {
            "component_target": {
                "release_ref_prefixes": [{"prefix": "builds", "allow_rebuild_suffix": True}],
                "rebuild_version_suffix": r"vendor-\p{L}+",
            },
        },
    )
    section = load_section("traust.yaml", config_home=home)
    assert section is not None


def test_an_empty_matching_suffix_is_refused_at_load(tmp_path: Path) -> None:
    home = _home(
        tmp_path,
        {
            "component_target": {
                "release_ref_prefixes": [{"prefix": "builds", "allow_rebuild_suffix": True}],
                "rebuild_version_suffix": r"a*",
            },
        },
    )
    with pytest.raises(jsonschema.ValidationError, match="rebuild_version_suffix"):
        load_section("traust.yaml", config_home=home)


def test_an_empty_probe_timeout_is_reported_as_a_static_validation_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The empty-input probe in the loader shares the consumer's per-match bound; if the
    deployment's pattern stalls that probe, the loader must fail with the same static,
    path-bearing message and never the pattern text."""

    from traust_contracts import config as _config_module

    class _TimeoutProbe:
        def fullmatch(self, _other, *, timeout: float):
            raise TimeoutError("probe exceeded", "pattern body secret")

    def _raise(_pattern: str) -> _TimeoutProbe:
        return _TimeoutProbe()

    monkeypatch.setattr(_config_module.regex, "compile", _raise)
    home = _home(
        tmp_path,
        {
            "component_target": {
                "release_ref_prefixes": [{"prefix": "builds", "allow_rebuild_suffix": True}],
                "rebuild_version_suffix": "vendor-\\d+",
            },
        },
    )
    with pytest.raises(jsonschema.ValidationError) as exc:
        load_section("traust.yaml", config_home=home)
    assert list(exc.value.path) == ["component_target", "rebuild_version_suffix"]
    assert "probe exceeded" in str(exc.value)
    assert "secret" not in str(exc.value)
    assert exc.value.cause is None
