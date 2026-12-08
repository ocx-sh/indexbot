"""`core/validate_entry.py` — pure semantic checks + the PackageRoot <-> dict
codec. DAMP, self-contained (no shared fixture module beyond `tests/fakes/`,
CONTRACTS.md §2).
"""

from __future__ import annotations

import hashlib
import json
import re
import time

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from ocx_indexbot.core import validate_entry
from ocx_indexbot.core.grammar import (
    NAMESPACE_SHAPE,
    PACKAGE_SHAPE,
    package_id_max_length,
)
from ocx_indexbot.core.registry_checks import check_digest_in_scope
from ocx_indexbot.errors import AnomalyError, ValidationError
from ocx_indexbot.model import (
    Desc,
    ManifestFetch,
    Owner,
    OwnershipProbeResult,
    PackageId,
    PackageRoot,
    TagEntry,
    Upstream,
    Yank,
)
from tests.fakes import make_policy


def _minimal_root(**overrides: object) -> PackageRoot:
    defaults: dict[str, object] = {
        "name": "ocx.sh/kitware/cmake",
        "repository": "oci://ghcr.io/ocx-contrib/cmake",
        "owners": (Owner(login="alice", id=123456),),
        "status": "active",
        "deprecated_message": None,
        "created": "2026-07-17",
        "desc": None,
        "upstream": None,
        "superseded_by": None,
        "tags": {},
    }
    defaults.update(overrides)
    return PackageRoot(**defaults)  # type: ignore[arg-type]


# --- check_name_matches_path -------------------------------------------------


def test_check_name_matches_path_ok() -> None:
    package_id = PackageId(segments=("kitware", "cmake"))
    root = _minimal_root(name="ocx.sh/kitware/cmake")
    validate_entry.check_name_matches_path(package_id, root, index_name="ocx.sh")  # no raise


def test_check_name_matches_path_mismatch_raises() -> None:
    package_id = PackageId(segments=("kitware", "cmake"))
    root = _minimal_root(name="ocx.sh/astral-sh/uv")
    with pytest.raises(ValidationError, match="G-02"):
        validate_entry.check_name_matches_path(package_id, root, index_name="ocx.sh")


# --- check_superseded_by -----------------------------------------------------


def test_check_superseded_by_none_is_a_noop() -> None:
    root = _minimal_root(superseded_by=None)
    validate_entry.check_superseded_by(root, index_name="ocx.sh", name_segments=2)  # no raise


def test_check_superseded_by_valid_successor_ok() -> None:
    root = _minimal_root(name="ocx.sh/kitware/cmake", superseded_by="kitware/cmake-ng")
    validate_entry.check_superseded_by(root, index_name="ocx.sh", name_segments=2)  # no raise


def test_check_superseded_by_bad_shape_raises() -> None:
    root = _minimal_root(superseded_by="not-a-valid-id")
    with pytest.raises(ValidationError, match="not a valid"):
        validate_entry.check_superseded_by(root, index_name="ocx.sh", name_segments=2)


def test_check_superseded_by_self_reference_raises() -> None:
    root = _minimal_root(name="ocx.sh/kitware/cmake", superseded_by="kitware/cmake")
    with pytest.raises(ValidationError, match="cannot reference its own package"):
        validate_entry.check_superseded_by(root, index_name="ocx.sh", name_segments=2)


# --- check_upstream_repository_url_scheme (review-round-1 finding #1) -------


def test_check_upstream_repository_url_scheme_upstream_none_is_a_noop() -> None:
    root = _minimal_root(upstream=None)
    validate_entry.check_upstream_repository_url_scheme(root)  # no raise


def test_check_upstream_repository_url_scheme_repository_url_none_is_a_noop() -> None:
    root = _minimal_root(upstream=Upstream(org="Kitware", repository_url=None))
    validate_entry.check_upstream_repository_url_scheme(root)  # no raise


def test_check_upstream_repository_url_scheme_https_ok() -> None:
    root = _minimal_root(
        upstream=Upstream(org="Kitware", repository_url="https://github.com/Kitware/CMake")
    )
    validate_entry.check_upstream_repository_url_scheme(root)  # no raise


def test_check_upstream_repository_url_scheme_http_ok() -> None:
    root = _minimal_root(upstream=Upstream(org="Kitware", repository_url="http://example.com/x"))
    validate_entry.check_upstream_repository_url_scheme(root)  # no raise


def test_check_upstream_repository_url_scheme_javascript_scheme_raises() -> None:
    root = _minimal_root(upstream=Upstream(org="Evil", repository_url="javascript:alert(1)"))
    with pytest.raises(ValidationError, match="http or https"):
        validate_entry.check_upstream_repository_url_scheme(root)


def test_check_upstream_repository_url_scheme_data_scheme_raises() -> None:
    root = _minimal_root(
        upstream=Upstream(org="Evil", repository_url="data:text/html,<script>alert(1)</script>")
    )
    with pytest.raises(ValidationError, match="http or https"):
        validate_entry.check_upstream_repository_url_scheme(root)


def test_check_upstream_repository_url_scheme_no_scheme_raises() -> None:
    root = _minimal_root(
        upstream=Upstream(org="Kitware", repository_url="github.com/Kitware/CMake")
    )
    with pytest.raises(ValidationError, match="http or https"):
        validate_entry.check_upstream_repository_url_scheme(root)


# --- check_tag_timestamps_z_anchored (review-round-1 finding #3) -----------


def test_check_tag_timestamps_z_anchored_no_tags_is_a_noop() -> None:
    root = _minimal_root(tags={})
    validate_entry.check_tag_timestamps_z_anchored(root)  # no raise


def test_check_tag_timestamps_z_anchored_ok() -> None:
    tag = TagEntry(content="sha256:" + "a" * 64, observed="2026-07-17T00:00:00Z")
    root = _minimal_root(tags={"3.28.1": tag})
    validate_entry.check_tag_timestamps_z_anchored(root)  # no raise


def test_check_tag_timestamps_z_anchored_yanked_at_ok() -> None:
    yank = Yank(reason="cve", at="2026-07-18T00:00:00Z")
    tag = TagEntry(content="sha256:" + "a" * 64, observed="2026-07-17T00:00:00Z", yanked=yank)
    root = _minimal_root(tags={"3.27.0": tag})
    validate_entry.check_tag_timestamps_z_anchored(root)  # no raise


def test_check_tag_timestamps_z_anchored_observed_offset_raises() -> None:
    tag = TagEntry(content="sha256:" + "a" * 64, observed="2026-07-17T00:00:00+02:00")
    root = _minimal_root(tags={"3.28.1": tag})
    with pytest.raises(ValidationError, match=r"tags\[3\.28\.1\]\.observed"):
        validate_entry.check_tag_timestamps_z_anchored(root)


def test_check_tag_timestamps_z_anchored_yanked_at_offset_raises() -> None:
    yank = Yank(reason="cve", at="2026-07-18T00:00:00+02:00")
    tag = TagEntry(content="sha256:" + "a" * 64, observed="2026-07-17T00:00:00Z", yanked=yank)
    root = _minimal_root(tags={"3.27.0": tag})
    with pytest.raises(ValidationError, match=r"tags\[3\.27\.0\]\.yanked\.at"):
        validate_entry.check_tag_timestamps_z_anchored(root)


# --- check_namespace_not_reserved -------------------------------------------

_BRAND = make_policy().reserved_namespaces
"""The public index's own `reserved_namespaces` — brand segments. Package
constants no longer carry these: `ocx-sh` is OCX's to reserve and means
nothing on a corporate index."""


def _check(package_id: PackageId, *, allow_reserved: bool = False) -> None:
    validate_entry.check_namespace_not_reserved(
        package_id, operator_reserved=_BRAND, allow_reserved=allow_reserved
    )


def test_check_namespace_not_reserved_ok() -> None:
    _check(PackageId(segments=("kitware", "cmake")))


def test_first_segment_reserved_raises() -> None:
    with pytest.raises(ValidationError, match="ADR-2 ND-4"):
        _check(PackageId(segments=("ocx-contrib", "cmake")))


def test_last_segment_reserved_raises() -> None:
    with pytest.raises(ValidationError, match="ADR-2 ND-4"):
        _check(PackageId(segments=("kitware", "admin")))


def test_a_middle_segment_is_checked_too() -> None:
    """The N-segment shape privileges no position: `p/team/docs/tool.json`
    collides with a served route exactly as `p/docs/tool.json` would."""
    with pytest.raises(ValidationError, match="ADR-2 ND-4"):
        _check(PackageId(segments=("team", "docs", "tool")))


def test_always_reserved_covers_control_paths_and_generic_words() -> None:
    """Locks the unconditional list against drift. Brand segments are
    deliberately absent — they are per-deployment policy now."""
    always = validate_entry.ALWAYS_RESERVED_SEGMENTS
    assert {"p", "o", "c", "config", "schema", "admin", "root", "test"} <= always
    assert "kitware" not in always
    assert not (always & _BRAND), "brand segments belong to policy, not to the package"


def test_allow_reserved_default_false_blocks_the_operator_list() -> None:
    with pytest.raises(ValidationError, match="ADR-2 ND-4"):
        _check(PackageId(segments=("ocx", "cli")))


def test_allow_reserved_admits_an_operator_reserved_first_segment() -> None:
    _check(PackageId(segments=("ocx", "cli")), allow_reserved=True)  # no raise


def test_allow_reserved_admits_an_operator_reserved_later_segment() -> None:
    _check(PackageId(segments=("kitware", "ocx-rs")), allow_reserved=True)  # no raise


def test_allow_reserved_never_admits_a_control_path_segment() -> None:
    with pytest.raises(ValidationError, match="ADR-2 ND-4"):
        _check(PackageId(segments=("p", "cmake")), allow_reserved=True)


def test_allow_reserved_never_admits_a_generic_segment() -> None:
    """`admin` under a flag would hand out exactly the ambiguity the
    reservation exists to stop, so the flag cannot reach it."""
    with pytest.raises(ValidationError, match="ADR-2 ND-4"):
        _check(PackageId(segments=("admin", "cmake")), allow_reserved=True)


def test_an_index_reserving_nothing_still_blocks_the_unconditional_set() -> None:
    """A deployment with an empty `reserved_namespaces` is a coherent policy
    and must not lose the structural guard with it."""
    with pytest.raises(ValidationError, match="ADR-2 ND-4"):
        validate_entry.check_namespace_not_reserved(
            PackageId(segments=("schema", "tool")), operator_reserved=frozenset()
        )


# --- check_repository_allowlisted (G-03, SSRF ordering) ---------------------

_ALLOWED_HOSTS = frozenset({"ghcr.io"})
"""The shipped `.github/index-policy.json` policy — the argument every case
below passes, since G-03's allowlist is now a per-deployment input rather
than a constant this module owns."""


def test_check_repository_allowlisted_ok() -> None:
    validate_entry.check_repository_allowlisted("oci://ghcr.io/ocx-contrib/cmake", _ALLOWED_HOSTS)


def test_check_repository_allowlisted_uppercase_host_lowercase_folds() -> None:
    validate_entry.check_repository_allowlisted("oci://GHCR.IO/ocx-contrib/cmake", _ALLOWED_HOSTS)


def test_check_repository_allowlisted_wrong_scheme_raises() -> None:
    with pytest.raises(ValidationError):
        validate_entry.check_repository_allowlisted(
            "https://ghcr.io/ocx-contrib/cmake", _ALLOWED_HOSTS
        )


def test_check_repository_allowlisted_no_scheme_at_all_raises() -> None:
    with pytest.raises(ValidationError):
        validate_entry.check_repository_allowlisted("ghcr.io/ocx-contrib/cmake", _ALLOWED_HOSTS)


def test_check_repository_allowlisted_empty_netloc_raises() -> None:
    with pytest.raises(ValidationError):
        validate_entry.check_repository_allowlisted("oci:///ocx-contrib/cmake", _ALLOWED_HOSTS)


def test_check_repository_allowlisted_hostless_netloc_raises() -> None:
    # netloc is non-empty (":8080") but urlsplit resolves no hostname from it.
    with pytest.raises(ValidationError):
        validate_entry.check_repository_allowlisted("oci://:8080/ocx-contrib/cmake", _ALLOWED_HOSTS)


def test_check_repository_allowlisted_unlisted_host_raises() -> None:
    with pytest.raises(ValidationError, match="G-03"):
        validate_entry.check_repository_allowlisted(
            "oci://evil.example.com/ocx-contrib/cmake", _ALLOWED_HOSTS
        )


def test_check_repository_allowlisted_honors_a_different_deployments_policy() -> None:
    """The allowlist is the caller's input, not this module's constant: a
    corporate index copy's own policy admits its own host and still rejects
    everything else, `ghcr.io` included."""
    corporate = frozenset({"harbor.corp.internal"})
    validate_entry.check_repository_allowlisted("oci://harbor.corp.internal/team/tool", corporate)
    with pytest.raises(ValidationError, match="G-03"):
        validate_entry.check_repository_allowlisted("oci://ghcr.io/ocx-contrib/cmake", corporate)


def test_check_repository_allowlisted_ignores_the_port_when_matching_the_host() -> None:
    """`urlsplit().hostname` never carries the port, so a policy entry is a
    bare host — `.github/index-policy.json` cannot (and need not) name one."""
    validate_entry.check_repository_allowlisted(
        "oci://harbor.corp:5000/team/tool", frozenset({"harbor.corp"})
    )


class _PoisonRegistry:
    """A `RegistryPort` whose every method raises — proves a code path never
    reaches for the network (SSRF ordering, ADR-4 BD-1)."""

    def list_tags(self, repository: str) -> list[str]:
        raise AssertionError("registry.list_tags must never be called (SSRF ordering)")

    def get_manifest(self, repository: str, reference: str) -> ManifestFetch:
        raise AssertionError("registry.get_manifest must never be called (SSRF ordering)")

    def get_desc_tag_digest(self, repository: str) -> str | None:
        raise AssertionError("registry.get_desc_tag_digest must never be called (SSRF ordering)")

    def get_blob(self, repository: str, digest: str) -> bytes:
        raise AssertionError("registry.get_blob must never be called (SSRF ordering)")

    def probe_ownership(self, repository: str, expected_name: str) -> OwnershipProbeResult:
        raise AssertionError("registry.probe_ownership must never be called (SSRF ordering)")


def test_ssrf_ordering_allowlist_rejection_precedes_every_registry_call() -> None:
    """Simulates the real caller pipeline (`cli/validate.py`): allowlist
    check first, network-touching checks only afterward. A poisoned registry
    that raises on any call proves zero port calls happen once the allowlist
    check has already rejected the repository.
    """
    poison = _PoisonRegistry()
    bad_repository = "oci://evil.example.com/ocx-contrib/cmake"

    with pytest.raises(ValidationError, match="G-03"):
        validate_entry.check_repository_allowlisted(bad_repository, _ALLOWED_HOSTS)
        # Unreachable below by construction — documents that a correctly
        # ordered pipeline never gets far enough to touch `poison`.
        check_digest_in_scope(bad_repository, "sha256:" + "a" * 64, poison)


# --- check_repository_shape --------------------------------------------------


def test_check_repository_shape_ok() -> None:
    validate_entry.check_repository_shape("oci://ghcr.io/ocx-contrib/cmake")


def test_check_repository_shape_multi_segment_ok() -> None:
    validate_entry.check_repository_shape("oci://ghcr.io/ocx-contrib/nested/cmake")


def test_check_repository_shape_empty_path_raises() -> None:
    with pytest.raises(ValidationError):
        validate_entry.check_repository_shape("oci://ghcr.io")


def test_check_repository_shape_uppercase_raises() -> None:
    with pytest.raises(ValidationError):
        validate_entry.check_repository_shape("oci://ghcr.io/Ocx-Contrib/CMake")


def test_check_repository_shape_empty_segment_raises() -> None:
    with pytest.raises(ValidationError):
        validate_entry.check_repository_shape("oci://ghcr.io/ocx-contrib//cmake")


# --- parse_digest -------------------------------------------------------------


def test_parse_digest_ok() -> None:
    digest = "sha256:" + "a" * 64
    assert validate_entry.parse_digest(digest) == digest


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "sha256:",
        "sha256:" + "a" * 63,  # too short
        "sha256:" + "a" * 65,  # too long
        "sha256:" + "A" * 64,  # uppercase hex not allowed
        "sha256:" + "g" * 64,  # non-hex char
        "md5:" + "a" * 32,  # wrong algorithm
        "sha256:" + "a" * 64 + "/../../etc/passwd",  # path traversal suffix
        "../../../etc/passwd",  # path traversal, no digest shape at all
        "sha256:" + "a" * 64 + "\x00",  # embedded NUL
    ],
)
def test_parse_digest_rejects_malformed_and_malicious_input(raw: str) -> None:
    with pytest.raises(ValidationError):
        validate_entry.parse_digest(raw)


# --- cas_relpath (finding #6: re-add the direct unit test lost in the
# core/catalog_md.py -> validate_entry.py relocation) -----------------------


def test_cas_relpath_builds_the_p_ns_pkg_o_sha256_hex_ext_shape() -> None:
    digest = "sha256:" + "a" * 64
    assert (
        validate_entry.cas_relpath(PackageId(segments=("kitware", "cmake")), digest, "json")
        == f"p/kitware/cmake/o/sha256/{'a' * 64}.json"
    )


def test_cas_relpath_varies_extension() -> None:
    digest = "sha256:" + "b" * 64
    assert validate_entry.cas_relpath(
        PackageId(segments=("kitware", "cmake")), digest, "md"
    ).endswith(".md")
    assert validate_entry.cas_relpath(
        PackageId(segments=("kitware", "cmake")), digest, "svg"
    ).endswith(".svg")


# --- check_content_digest_self_consistent ------------------------------------

_INDEX_BYTES = (
    b'{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json",'
    b'"manifests":[{"digest":"sha256:' + b"a" * 64 + b'"}]}'
)
"""What a tag's CAS object actually is: the registry's image index bytes.

These checks hash without parsing, so any payload would pass — which is
precisely why the fixture has to be the real shape. A reader learns the CAS
object's form from here, and D4(c)'s whole point is that a hash-correct
object of the wrong kind is still invalid."""


def test_check_content_digest_self_consistent_ok() -> None:
    digest = f"sha256:{hashlib.sha256(_INDEX_BYTES).hexdigest()}"
    tag = TagEntry(content=digest, observed="2026-07-17T00:00:00Z")
    validate_entry.check_content_digest_self_consistent(tag, _INDEX_BYTES)  # no raise


def test_check_content_digest_self_consistent_mismatch_raises_anomaly() -> None:
    tag = TagEntry(content="sha256:" + "0" * 64, observed="2026-07-17T00:00:00Z")
    with pytest.raises(AnomalyError):
        validate_entry.check_content_digest_self_consistent(tag, _INDEX_BYTES)


# --- check_digest_self_consistent (generalized, fork-PR announce revamp) ----


def test_check_digest_self_consistent_ok() -> None:
    digest = f"sha256:{hashlib.sha256(_INDEX_BYTES).hexdigest()}"
    validate_entry.check_digest_self_consistent(digest, _INDEX_BYTES)  # no raise


def test_check_digest_self_consistent_mismatch_raises_anomaly() -> None:
    object_bytes = b"# readme body"
    with pytest.raises(AnomalyError):
        validate_entry.check_digest_self_consistent("sha256:" + "0" * 64, object_bytes)


# --- check_no_dangling_references --------------------------------------------


def test_check_no_dangling_references_clean() -> None:
    digest = "sha256:" + "a" * 64
    root = _minimal_root(tags={"latest": TagEntry(content=digest, observed="2026-07-17T00:00:00Z")})
    validate_entry.check_no_dangling_references(root, frozenset({digest}))  # no raise


def test_check_no_dangling_references_missing_tag_content_raises() -> None:
    digest = "sha256:" + "a" * 64
    root = _minimal_root(tags={"latest": TagEntry(content=digest, observed="2026-07-17T00:00:00Z")})
    with pytest.raises(AnomalyError, match="tags\\[latest\\]"):
        validate_entry.check_no_dangling_references(root, frozenset())


def test_check_no_dangling_references_missing_desc_readme_raises() -> None:
    digest = "sha256:" + "a" * 64
    readme_digest = "sha256:" + "b" * 64
    desc = Desc(digest=digest, title="CMake", description="build tool", readme=readme_digest)
    root = _minimal_root(desc=desc)
    with pytest.raises(AnomalyError, match=r"desc\.readme"):
        validate_entry.check_no_dangling_references(root, frozenset())


def test_check_no_dangling_references_missing_desc_logo_raises() -> None:
    digest = "sha256:" + "a" * 64
    logo_digest = "sha256:" + "c" * 64
    desc = Desc(digest=digest, title="CMake", description="build tool", logo=logo_digest)
    root = _minimal_root(desc=desc)
    with pytest.raises(AnomalyError, match=r"desc\.logo"):
        validate_entry.check_no_dangling_references(root, frozenset())


def test_check_no_dangling_references_desc_none_only_checks_tags() -> None:
    digest = "sha256:" + "a" * 64
    root = _minimal_root(
        desc=None, tags={"latest": TagEntry(content=digest, observed="2026-07-17T00:00:00Z")}
    )
    validate_entry.check_no_dangling_references(root, frozenset({digest}))  # no raise


def test_check_no_dangling_references_reports_every_missing_reference() -> None:
    tag_digest = "sha256:" + "a" * 64
    readme_digest = "sha256:" + "b" * 64
    logo_digest = "sha256:" + "c" * 64
    desc = Desc(
        digest=tag_digest, title="CMake", description="x", readme=readme_digest, logo=logo_digest
    )
    root = _minimal_root(
        desc=desc, tags={"latest": TagEntry(content=tag_digest, observed="2026-07-17T00:00:00Z")}
    )
    with pytest.raises(AnomalyError) as excinfo:
        validate_entry.check_no_dangling_references(root, frozenset())
    message = str(excinfo.value)
    assert "tags[latest]" in message
    assert "desc.readme" in message
    assert "desc.logo" in message


# --- PackageRoot <-> dict codec ----------------------------------------------


def test_serialize_package_root_full_shape_and_key_order() -> None:
    owner = Owner(login="alice", id=123456)
    upstream = Upstream(org="Kitware", repository_url="https://github.com/Kitware/CMake")
    desc = Desc(
        digest="sha256:" + "9" * 64,
        title="CMake",
        description="Cross-platform build system generator.",
        keywords=("build", "cmake", "cpp"),
        readme="sha256:" + "1" * 64,
        logo="sha256:" + "3" * 64,
    )
    tag = TagEntry(content="sha256:" + "a" * 64, observed="2026-07-17T00:00:00Z")
    root = PackageRoot(
        name="ocx.sh/kitware/cmake",
        repository="oci://ghcr.io/ocx-contrib/cmake",
        owners=(owner,),
        status="active",
        deprecated_message=None,
        created="2026-07-17",
        desc=desc,
        upstream=upstream,
        superseded_by="kitware/cmake-ng",
        tags={"3.28.1": tag},
    )
    raw = validate_entry.serialize_package_root(root)
    assert raw.endswith(b"\n")
    parsed = json.loads(raw)
    assert list(parsed.keys()) == [
        "name",
        "repository",
        "owners",
        "status",
        "deprecated_message",
        "created",
        "desc",
        "upstream",
        "superseded_by",
        "tags",
    ]
    assert parsed["upstream"] == {
        "org": "Kitware",
        "repository_url": "https://github.com/Kitware/CMake",
        "disclaimer": None,
    }
    assert parsed["superseded_by"] == "kitware/cmake-ng"


def test_serialize_package_root_omits_upstream_when_none() -> None:
    root = _minimal_root(upstream=None)
    parsed = json.loads(validate_entry.serialize_package_root(root))
    assert "upstream" not in parsed
    assert list(parsed.keys()) == [
        "name",
        "repository",
        "owners",
        "status",
        "deprecated_message",
        "created",
        "desc",
        "tags",
    ]


def test_serialize_package_root_omits_superseded_by_when_none() -> None:
    root = _minimal_root(superseded_by=None)
    parsed = json.loads(validate_entry.serialize_package_root(root))
    assert "superseded_by" not in parsed
    assert list(parsed.keys()) == [
        "name",
        "repository",
        "owners",
        "status",
        "deprecated_message",
        "created",
        "desc",
        "tags",
    ]


def test_serialize_package_root_includes_superseded_by_when_set() -> None:
    root = _minimal_root(superseded_by="kitware/cmake-ng")
    parsed = json.loads(validate_entry.serialize_package_root(root))
    assert parsed["superseded_by"] == "kitware/cmake-ng"


def test_serialize_package_root_writes_desc_null_when_none() -> None:
    root = _minimal_root(desc=None)
    parsed = json.loads(validate_entry.serialize_package_root(root))
    assert parsed["desc"] is None


def test_serialize_package_root_desc_omits_absent_readme_and_logo() -> None:
    desc = Desc(digest="sha256:" + "9" * 64, title="CMake", description="x")
    root = _minimal_root(desc=desc)
    parsed = json.loads(validate_entry.serialize_package_root(root))
    assert "readme" not in parsed["desc"]
    assert "logo" not in parsed["desc"]
    assert parsed["desc"]["keywords"] == []


def test_serialize_package_root_tag_omits_yanked_when_absent_and_includes_when_present() -> None:
    unyanked = TagEntry(content="sha256:" + "a" * 64, observed="2026-07-17T00:00:00Z")
    yank = Yank(reason="cve", at="2026-07-18T00:00:00Z")
    yanked = TagEntry(content="sha256:" + "b" * 64, observed="2026-07-17T00:00:00Z", yanked=yank)
    root = _minimal_root(tags={"3.28.1": unyanked, "3.27.0": yanked})
    parsed = json.loads(validate_entry.serialize_package_root(root))
    assert "yanked" not in parsed["tags"]["3.28.1"]
    assert parsed["tags"]["3.27.0"]["yanked"] == {"reason": "cve", "at": "2026-07-18T00:00:00Z"}


def test_serialize_package_root_tag_emits_ephemeral_only_when_set_after_yanked() -> None:
    """Key order is byte-visible and shared with `ocx package announce`'s
    writer: `content, observed, yanked, ephemeral`."""
    yank = Yank(reason="cve", at="2026-07-18T00:00:00Z")
    durable = TagEntry(content="sha256:" + "a" * 64, observed="2026-07-17T00:00:00Z")
    marked = TagEntry(
        content="sha256:" + "b" * 64, observed="2026-07-17T00:00:00Z", yanked=yank, ephemeral=True
    )
    root = _minimal_root(tags={"3.28.1": durable, "snap-1": marked})
    parsed = json.loads(validate_entry.serialize_package_root(root))
    assert list(parsed["tags"]["3.28.1"]) == ["content", "observed"]
    assert list(parsed["tags"]["snap-1"]) == ["content", "observed", "yanked", "ephemeral"]
    assert parsed["tags"]["snap-1"]["ephemeral"] is True


def test_parse_package_root_round_trips_ephemeral_marker() -> None:
    tags = {
        "1.0.0": TagEntry(content="sha256:" + "a" * 64, observed="2026-07-17T00:00:00Z"),
        "snap-1": TagEntry(
            content="sha256:" + "b" * 64, observed="2026-07-17T00:00:00Z", ephemeral=True
        ),
    }
    raw = validate_entry.serialize_package_root(_minimal_root(tags=tags))
    parsed = validate_entry.parse_package_root(raw)
    assert parsed.tags["snap-1"].ephemeral is True
    assert parsed.tags["1.0.0"].ephemeral is False
    assert validate_entry.serialize_package_root(parsed) == raw


@pytest.mark.parametrize("value", [False, None, "true", 1, 0, {}, [True]])
def test_parse_package_root_rejects_a_non_true_ephemeral_value(value: object) -> None:
    """Schema `const: true`: one spelling. `1` is checked because Python's
    `1 == True` would let an `==` comparison through."""
    raw = json.loads(validate_entry.serialize_package_root(_minimal_root()))
    raw["tags"] = {
        "1.0.0": {
            "content": "sha256:" + "a" * 64,
            "observed": "2026-07-17T00:00:00Z",
            "ephemeral": value,
        }
    }
    with pytest.raises(ValidationError, match="ephemeral"):
        validate_entry.parse_package_root(json.dumps(raw).encode())


def test_serialize_package_root_upstream_repository_url_omitted_when_none() -> None:
    root = _minimal_root(upstream=Upstream(org="OCX"))
    parsed = json.loads(validate_entry.serialize_package_root(root))
    assert "repository_url" not in parsed["upstream"]
    assert parsed["upstream"]["disclaimer"] is None


def test_parse_package_root_round_trips_serialize_output() -> None:
    owner = Owner(login="alice", id=123456)
    upstream = Upstream(
        org="Kitware", repository_url="https://github.com/Kitware/CMake", disclaimer="Unofficial."
    )
    desc = Desc(
        digest="sha256:" + "9" * 64,
        title="CMake",
        description="Cross-platform build system generator.",
        keywords=("build", "cmake"),
        readme="sha256:" + "1" * 64,
        logo="sha256:" + "3" * 64,
    )
    yank = Yank(reason="cve", at="2026-07-18T00:00:00Z")
    tags = {
        "3.28.1": TagEntry(content="sha256:" + "a" * 64, observed="2026-07-17T00:00:00Z"),
        "3.27.0": TagEntry(
            content="sha256:" + "b" * 64, observed="2026-07-16T00:00:00Z", yanked=yank
        ),
    }
    root = PackageRoot(
        name="ocx.sh/kitware/cmake",
        repository="oci://ghcr.io/ocx-contrib/cmake",
        owners=(owner,),
        status="active",
        deprecated_message=None,
        created="2026-07-17",
        desc=desc,
        upstream=upstream,
        tags=tags,
    )
    raw = validate_entry.serialize_package_root(root)
    round_tripped = validate_entry.parse_package_root(raw)
    assert round_tripped == root


def test_parse_package_root_round_trips_minimal_root_no_upstream_null_desc() -> None:
    root = _minimal_root()
    raw = validate_entry.serialize_package_root(root)
    assert validate_entry.parse_package_root(raw) == root


def _root_payload_with_owners(owners: list[dict[str, object]]) -> bytes:
    """A root in this module's exact canonical form except for `owners[]`,
    which is written in the requested spelling — isolates the owner codec from
    every other serializer concern."""
    return (
        json.dumps(
            {
                "name": "ocx.sh/kitware/cmake",
                "repository": "oci://ghcr.io/ocx-contrib/cmake",
                "owners": owners,
                "status": "active",
                "deprecated_message": None,
                "created": "2026-07-17",
                "desc": None,
                "tags": {},
            },
            indent=2,
        ).encode("utf-8")
        + b"\n"
    )


def test_a_two_key_owner_root_round_trips_byte_identically() -> None:
    """The bytes `ocx package claim` writes. Before 0.6.2 this round-trip grew
    the two derived legacy keys and the byte-exact discipline
    (`cli/validate.py`) rejected every fresh claim."""
    raw = _root_payload_with_owners([{"login": "alice", "id": 1}])

    assert validate_entry.serialize_package_root(validate_entry.parse_package_root(raw)) == raw


def test_a_legacy_only_owner_root_re_serializes_to_the_canonical_pair() -> None:
    """A root published before 0.5.0 still parses; the first write that touches
    it normalizes it to `login`/`id`, carrying the numeric id across
    unchanged."""
    raw = _root_payload_with_owners([{"github": "alice", "github_id": 1}])

    emitted = validate_entry.serialize_package_root(validate_entry.parse_package_root(raw))

    assert emitted == _root_payload_with_owners([{"login": "alice", "id": 1}])


def test_parse_package_root_superseded_by_absent_key_defaults_to_none() -> None:
    # Older wire payload predating this field entirely -- `.get` fallback,
    # not just the round-trip of this module's own serializer output.
    payload = json.dumps(
        {
            "name": "ocx.sh/kitware/cmake",
            "repository": "oci://ghcr.io/ocx-contrib/cmake",
            "owners": [{"github": "alice", "github_id": 1}],
            "status": "active",
            "deprecated_message": None,
            "created": "2026-07-17",
            "desc": None,
            "tags": {},
        }
    ).encode("utf-8")
    assert validate_entry.parse_package_root(payload).superseded_by is None


def test_parse_package_root_malformed_json_raises() -> None:
    with pytest.raises(ValidationError, match="malformed root JSON"):
        validate_entry.parse_package_root(b"{not json")


def test_parse_package_root_non_utf8_bytes_raise_a_validation_error() -> None:
    with pytest.raises(ValidationError, match="malformed root JSON"):
        validate_entry.parse_package_root(b"\xff\xfe\x00")


def test_parse_package_root_non_object_json_raises() -> None:
    with pytest.raises(ValidationError, match="JSON object"):
        validate_entry.parse_package_root(b"[1, 2, 3]")


def test_parse_package_root_missing_required_key_raises() -> None:
    payload = json.dumps({"name": "ocx.sh/kitware/cmake"}).encode("utf-8")
    with pytest.raises(ValidationError, match="malformed root structure"):
        validate_entry.parse_package_root(payload)


def test_parse_package_root_wrong_type_for_tags_raises() -> None:
    payload = json.dumps(
        {
            "name": "ocx.sh/kitware/cmake",
            "repository": "oci://ghcr.io/ocx-contrib/cmake",
            "owners": [{"github": "alice", "github_id": 1}],
            "status": "active",
            "deprecated_message": None,
            "created": "2026-07-17",
            "desc": None,
            "tags": ["not", "a", "mapping"],
        }
    ).encode("utf-8")
    with pytest.raises(ValidationError, match="malformed root structure"):
        validate_entry.parse_package_root(payload)


def test_parse_package_root_wrong_type_for_owners_raises() -> None:
    payload = json.dumps(
        {
            "name": "ocx.sh/kitware/cmake",
            "repository": "oci://ghcr.io/ocx-contrib/cmake",
            "owners": "not-a-list",
            "status": "active",
            "deprecated_message": None,
            "created": "2026-07-17",
            "desc": None,
            "tags": {},
        }
    ).encode("utf-8")
    with pytest.raises(ValidationError, match="malformed root structure"):
        validate_entry.parse_package_root(payload)


# --- parse_package_root tag-name grammar enforcement (A-5) -----------------


def _root_payload_with_tag(tag_name: str) -> bytes:
    """A structurally valid root payload whose one tag key is `tag_name` —
    isolates the tag-name-grammar check from every other `parse_package_root`
    concern."""
    return json.dumps(
        {
            "name": "ocx.sh/kitware/cmake",
            "repository": "oci://ghcr.io/ocx-contrib/cmake",
            "owners": [{"github": "alice", "github_id": 1}],
            "status": "active",
            "deprecated_message": None,
            "created": "2026-07-17",
            "desc": None,
            "tags": {
                tag_name: {"content": "sha256:" + "a" * 64, "observed": "2026-07-17T00:00:00Z"}
            },
        }
    ).encode("utf-8")


@pytest.mark.parametrize(
    "tag_name",
    [
        "../blobs/sha256:" + "a" * 64,  # the A-5 exploit shape itself
        "1.0/../../etc",
        "tag/with/slash",
        "tag%2Ftraversal",
        "tag with space",
        "",  # the pattern requires at least one character
        "x" * 129,  # one over the 128-character cap
    ],
)
def test_parse_package_root_rejects_tag_name_outside_oci_grammar(tag_name: str) -> None:
    with pytest.raises(ValidationError, match="tag name"):
        validate_entry.parse_package_root(_root_payload_with_tag(tag_name))


def test_parse_package_root_accepts_the_widest_legal_tag_name() -> None:
    # Exactly 128 characters — the pattern's cap — and legal throughout.
    tag_name = "a" * 128
    root = validate_entry.parse_package_root(_root_payload_with_tag(tag_name))
    assert tag_name in root.tags


# --- parse_image_index_digests (D4(c): the committed CAS object's kind) ----


def test_parse_image_index_digests_reads_every_descriptor_in_order() -> None:
    raw = json.dumps(
        {
            "schemaVersion": 2,
            "manifests": [
                {"platform": {"architecture": "amd64", "os": "linux"}, "digest": "sha256:aaa"},
                {"digest": "sha256:bbb"},
            ],
        }
    ).encode("utf-8")
    assert validate_entry.parse_image_index_digests(raw) == ("sha256:aaa", "sha256:bbb")


def test_parse_image_index_digests_empty_manifests_is_an_empty_tuple() -> None:
    assert validate_entry.parse_image_index_digests(b'{"manifests":[]}') == ()


def test_parse_image_index_digests_ignores_unknown_index_fields() -> None:
    """The registry's bytes are stored verbatim, so the parse must tolerate
    `subject`, `artifactType`, `annotations` and any future spec field."""
    raw = json.dumps(
        {
            "schemaVersion": 2,
            "artifactType": "application/vnd.example+type",
            "subject": {"digest": "sha256:ccc"},
            "annotations": {"org.opencontainers.image.source": "https://example.test"},
            "manifests": [{"digest": "sha256:aaa", "unknownField": 1}],
        }
    ).encode("utf-8")
    assert validate_entry.parse_image_index_digests(raw) == ("sha256:aaa",)


def test_parse_image_index_digests_malformed_json_raises() -> None:
    with pytest.raises(ValidationError, match="malformed CAS object JSON"):
        validate_entry.parse_image_index_digests(b"{not json")


def test_parse_image_index_digests_non_object_json_raises() -> None:
    with pytest.raises(ValidationError, match="JSON object"):
        validate_entry.parse_image_index_digests(b'"just a string"')


def test_parse_image_index_digests_bare_manifest_is_rejected() -> None:
    """A single image manifest hashes to its filename just as well as an
    index does — the document-kind check is the only thing that catches it."""
    raw = json.dumps({"schemaVersion": 2, "config": {"digest": "sha256:aaa"}}).encode("utf-8")
    with pytest.raises(ValidationError, match="not an OCI image index"):
        validate_entry.parse_image_index_digests(raw)


def test_parse_image_index_digests_non_list_manifests_is_rejected() -> None:
    with pytest.raises(ValidationError, match="not an OCI image index"):
        validate_entry.parse_image_index_digests(b'{"manifests":{"digest":"sha256:aaa"}}')


def test_parse_image_index_digests_descriptor_without_digest_is_rejected() -> None:
    with pytest.raises(ValidationError, match="no string `digest`"):
        validate_entry.parse_image_index_digests(b'{"manifests":[{"size":42}]}')


def test_parse_image_index_digests_non_object_descriptor_is_rejected() -> None:
    with pytest.raises(ValidationError, match="no string `digest`"):
        validate_entry.parse_image_index_digests(b'{"manifests":["sha256:aaa"]}')


def test_parse_image_index_digests_non_string_digest_is_rejected() -> None:
    with pytest.raises(ValidationError, match="no string `digest`"):
        validate_entry.parse_image_index_digests(b'{"manifests":[{"digest":42}]}')


# --- parse_package_id (re-homed from the deleted core/validate_payload.py) --

# A crafted input must validate well under this bound regardless of shape or
# length — the length cap (BD-4) makes regex work non-catastrophic even for
# an adversarial, far-over-cap input, and the two-segment shape has no
# nested quantifiers so even an at-cap adversarial input is cheap.
_WALL_CLOCK_BOUND_SECONDS = 0.1


def test_parse_package_id_happy_path() -> None:
    assert validate_entry.parse_package_id("ocx-contrib/cmake", name_segments=2) == PackageId(
        segments=("ocx-contrib", "cmake")
    )


def test_parse_package_id_accepts_dotted_underscored_package_segment() -> None:
    # Exercises every separator the package shape allows: ".", "_", "__", "-+".
    assert validate_entry.parse_package_id(
        "acme/lib.core_v2__beta-tools", name_segments=2
    ) == PackageId(segments=("acme", "lib.core_v2__beta-tools"))


@pytest.mark.parametrize(
    "raw",
    [
        "/cmake",  # empty first segment
        "ocx-contrib/",  # empty last segment
        "OCX-Contrib/cmake",  # uppercase not allowed
        "ocx_contrib/cmake",  # namespace forbids "_"
        "-ocx/cmake",  # namespace can't start with "-"
        "ocx-/cmake",  # namespace can't end with "-"
        "ocx--contrib/cmake",  # namespace forbids consecutive "-"
        "ocx.contrib/cmake",  # namespace forbids "."
        "ocx-contrib/.cmake",  # package can't start with a separator
        "ocx-contrib/cmake.",  # package can't end with a separator
    ],
)
def test_parse_package_id_rejects_shape_violations(raw: str) -> None:
    with pytest.raises(ValidationError, match="does not match the expected shape"):
        validate_entry.parse_package_id(raw, name_segments=2)


@pytest.mark.parametrize(
    "raw",
    [
        "",  # zero segments
        "cmake",  # one segment
        "ocx-contrib/cmake/extra",  # three
    ],
)
def test_parse_package_id_rejects_the_wrong_segment_count(raw: str) -> None:
    """A depth mismatch is its own diagnosis, not a generic shape failure:
    the same string is perfectly valid on an index that declares a different
    `name_segments`, and saying so is the difference between "fix your id"
    and "fix your policy"."""
    with pytest.raises(ValidationError, match="this index declares name_segments = 2"):
        validate_entry.parse_package_id(raw, name_segments=2)


def test_parse_package_id_accepts_a_flat_one_segment_index() -> None:
    assert validate_entry.parse_package_id("cmake", name_segments=1) == PackageId(
        segments=("cmake",)
    )


def test_parse_package_id_accepts_a_three_segment_index() -> None:
    assert validate_entry.parse_package_id("platform/tools/mycli", name_segments=3) == PackageId(
        segments=("platform", "tools", "mycli")
    )


def test_parse_package_id_rejects_over_combined_length_before_regex() -> None:
    # 70-char namespace + "/" + 70-char package = 141 chars, one over the
    # combined 140-char budget (ADR-2 ND-3) — must fail on length, not shape.
    raw = ("a" * 70) + "/" + ("b" * 70)
    assert len(raw) == package_id_max_length(2) + 1
    with pytest.raises(ValidationError, match="exceeds max length 140"):
        validate_entry.parse_package_id(raw, name_segments=2)


def test_parse_package_id_rejects_namespace_over_its_own_cap() -> None:
    # 40-char namespace (over the 39-char per-segment cap) + short package;
    # combined length (46) is well under 140, so only the per-segment check
    # can catch this (CONTRACTS.md §4 step 3).
    raw = ("a" * 40) + "/pkg"
    with pytest.raises(ValidationError, match="exceeds max length 39"):
        validate_entry.parse_package_id(raw, name_segments=2)


def test_parse_package_id_rejects_package_over_its_own_cap_within_combined_budget() -> None:
    # 1-char namespace + 138-char package = 140 chars total, satisfying the
    # combined budget while still violating the 100-char package cap — the
    # exact scenario CONTRACTS.md §4 step 3 calls out.
    raw = "a/" + ("b" * 138)
    assert len(raw) == package_id_max_length(2)
    with pytest.raises(ValidationError, match="exceeds max length 100"):
        validate_entry.parse_package_id(raw, name_segments=2)


# --- hypothesis: acceptance property ---------------------------------------


def _within_all_caps(raw: str) -> bool:
    if len(raw) > package_id_max_length(2):
        return False
    namespace, package = raw.split("/", 1)
    return len(namespace) <= 39 and len(package) <= 100


_TWO_SEGMENT_ID_RE = re.compile(rf"^{NAMESPACE_SHAPE}/{PACKAGE_SHAPE}$")
"""Rebuilt here, in the test, from the same two shapes
`parse_package_id` validates segment-by-segment. The combined pattern is
deliberately no longer a production constant — an index declares its own
depth, so there is no one combined shape to compile."""


@given(st.from_regex(_TWO_SEGMENT_ID_RE, fullmatch=True).filter(_within_all_caps))
@settings(max_examples=200)
def test_parse_package_id_accepts_every_in_budget_regex_match(raw: str) -> None:
    namespace, package = raw.split("/", 1)
    assert validate_entry.parse_package_id(raw, name_segments=2) == PackageId(
        segments=(namespace, package)
    )


# --- hypothesis: traversal / injection rejection property -------------------

_TRAVERSAL_AND_INJECTION_PAYLOADS = (
    "..",
    "../../etc/passwd",
    "/etc/passwd",
    "ocx/..",
    "ocx/../../etc/passwd",
    "ocx/pkg/../../../etc/passwd",
    "ocx/pkg; rm -rf /",
    "ocx/pkg`whoami`",
    "ocx/pkg$(whoami)",
    "ocx/%s%s%s%s",
    "ocx/{0.__class__.__mro__}",
    "ocx/pkg\x00trailing-null",
    "ocx//pkg",
    "\\\\server\\share",
    "C:\\Windows\\System32",
)


@given(st.sampled_from(_TRAVERSAL_AND_INJECTION_PAYLOADS))
def test_parse_package_id_rejects_traversal_and_injection_payloads(raw: str) -> None:
    with pytest.raises(ValidationError):
        validate_entry.parse_package_id(raw, name_segments=2)


# --- ReDoS wall-clock cap -----------------------------------------------


@pytest.mark.parametrize(
    "raw",
    [
        # At the exact 140-char combined cap, deliberately shaped as a long
        # run of package-shape separators with no trailing match — the
        # closest thing to a worst case for the (non-nested) package
        # quantifier, still processed by the actual regex (length check
        # alone can't short-circuit this one).
        "a/" + "a" + "-" * 137,
        # Same idea for the namespace shape, at its own boundary.
        "a" + "-a" * 40 + "/pkg",
        # Far beyond the length cap — must be rejected by the length check
        # alone, before the regex engine ever sees it.
        ("a" * 500_000) + "/" + ("b" * 500_000),
        # A pathological, non-matching separator run far beyond the cap.
        "-" * 1_000_000,
    ],
)
def test_parse_package_id_rejects_adversarial_input_within_wall_clock_bound(raw: str) -> None:
    start = time.monotonic()
    with pytest.raises(ValidationError):
        validate_entry.parse_package_id(raw, name_segments=2)
    elapsed = time.monotonic() - start
    assert elapsed < _WALL_CLOCK_BOUND_SECONDS


# --- dangling_references / closure_counts ------------------------------------


def test_dangling_references_lists_only_the_absent_ones_in_root_order() -> None:
    present = "sha256:" + "a" * 64
    absent = "sha256:" + "b" * 64
    root = _minimal_root(
        tags={
            "1.0": TagEntry(content=present, observed="2026-07-17T00:00:00Z"),
            "2.0": TagEntry(content=absent, observed="2026-07-17T00:00:00Z"),
        }
    )

    assert validate_entry.dangling_references(root, frozenset({present})) == [
        f"tags[2.0].content -> {absent}"
    ]


def test_closure_counts_complete_closure() -> None:
    raw = b"{}"
    digest = "sha256:" + hashlib.sha256(raw).hexdigest()
    root = _minimal_root(tags={"1.0": TagEntry(content=digest, observed="2026-07-17T00:00:00Z")})

    counts = validate_entry.closure_counts(root, {digest: raw})

    assert counts == validate_entry.ClosureCounts(referenced=1, missing=0, bad=0)


def test_closure_counts_separates_missing_from_bad_and_dedups_shared_objects() -> None:
    good_raw = b"{}"
    good = "sha256:" + hashlib.sha256(good_raw).hexdigest()
    corrupt = "sha256:" + "c" * 64
    absent = "sha256:" + "d" * 64
    stamp = "2026-07-17T00:00:00Z"
    desc = Desc(digest=good, title="CMake", description="x", readme=absent)
    root = _minimal_root(
        desc=desc,
        tags={
            "1.0": TagEntry(content=good, observed=stamp),
            "1.1": TagEntry(content=good, observed=stamp),
            "2.0": TagEntry(content=corrupt, observed=stamp),
        },
    )

    counts = validate_entry.closure_counts(root, {good: good_raw, corrupt: b"not that hash"})

    assert counts == validate_entry.ClosureCounts(referenced=3, missing=1, bad=1)


def test_closure_counts_of_an_empty_root() -> None:
    assert validate_entry.closure_counts(_minimal_root(), {}) == validate_entry.ClosureCounts(
        referenced=0, missing=0, bad=0
    )


# --- publishers --------------------------------------------------------------

_KEYLESS = {
    "kind": "keyless",
    "oidc_issuer": "https://token.actions.githubusercontent.com",
    "claims": {
        "build_signer_uri": "https://github.com/o/r/.github/workflows/w.yml@refs/heads/main",
        "source_repository_identifier": "1",
    },
}


def test_publishers_round_trip_byte_canonical() -> None:
    root = _minimal_root(publishers=(_KEYLESS, {"kind": "key", "key_pem": "PEM"}))
    raw = validate_entry.serialize_package_root(root)
    parsed = validate_entry.parse_package_root(raw)
    assert parsed.publishers == root.publishers
    assert validate_entry.serialize_package_root(parsed) == raw
    validate_entry.check_publishers(parsed)  # no raise


def test_publishers_omitted_when_empty() -> None:
    raw = validate_entry.serialize_package_root(_minimal_root())
    assert b"publishers" not in raw
    assert validate_entry.parse_package_root(raw).publishers == ()


@pytest.mark.parametrize("bad", [[], {}, "x", None, [1], [[]]])
def test_parse_rejects_malformed_publishers_container(bad: object) -> None:
    data = json.loads(validate_entry.serialize_package_root(_minimal_root()))
    data["publishers"] = bad
    with pytest.raises(ValidationError, match="publishers must be"):
        validate_entry.parse_package_root(json.dumps(data).encode())


_BAD_PUBLISHERS: list[tuple[dict[str, object], str]] = [
    ({}, "no string `kind`"),
    ({"kind": 3}, "no string `kind`"),
    ({"kind": "x509"}, "unknown kind"),
    ({**_KEYLESS, "extra": "1"}, "unknown field"),
    ({"kind": "key", "key_pem": "P", "key": "f"}, "unknown field"),
    ({"kind": "keyless", "oidc_issuer": 1, "identity": "x"}, "must be a string"),
    ({"kind": "key"}, "no `key_pem`"),
    ({"kind": "keyless", "identity": "x"}, "no `oidc_issuer`"),
    (
        {"kind": "keyless", "oidc_issuer": "i", "identity": "x", "identity_regexp": "y"},
        "mutually exclusive",
    ),
    ({"kind": "keyless", "oidc_issuer": "i", "claims": []}, "claims must be an object"),
    ({"kind": "keyless", "oidc_issuer": "i", "claims": {"issuer": 1}}, "must be a string"),
    ({"kind": "keyless", "oidc_issuer": "i", "claims": {"nope": "1"}}, "unknown claim name"),
    (
        {"kind": "keyless", "oidc_issuer": "i", "claims": {"1.3.6.1.4.1.57264.1.7": "1"}},
        "unknown claim name",
    ),
    ({"kind": "keyless", "oidc_issuer": "i"}, "needs `identity`"),
    ({"kind": "keyless", "oidc_issuer": "i", "claims": {}}, "needs `identity`"),
]


@pytest.mark.parametrize(("entry", "message"), _BAD_PUBLISHERS)
def test_check_publishers_rejects(entry: dict[str, object], message: str) -> None:
    with pytest.raises(ValidationError, match=message):
        validate_entry.check_publishers(_minimal_root(publishers=(entry,)))


def test_check_publishers_accepts_oid_claim_and_identity() -> None:
    entry = {"kind": "keyless", "oidc_issuer": "i", "claims": {"1.3.6.1.4.1.57264.1.9": "u"}}
    validate_entry.check_publishers(_minimal_root(publishers=(entry,)))
    validate_entry.check_publishers(
        _minimal_root(publishers=({"kind": "keyless", "oidc_issuer": "i", "identity": "x"},))
    )
