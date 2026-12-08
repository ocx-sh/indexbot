from __future__ import annotations

from dataclasses import replace

from ocx_indexbot.core.diff import classify_change, diff, tag_diff_summary
from ocx_indexbot.core.observe import Observation
from ocx_indexbot.model import (
    Owner,
    PackageId,
    PackageRoot,
    Status,
    TagEntry,
    Upstream,
    Yank,
)

_OWNER = Owner(login="alice", id=1)
_PKG = PackageId(segments=("kitware", "cmake"))
_DIGEST_A = "sha256:" + "a" * 64
_DIGEST_B = "sha256:" + "b" * 64


def _root(
    tags: dict[str, TagEntry],
    *,
    status: Status = "active",
    repository: str = "oci://ghcr.io/ocx-contrib/cmake",
    superseded_by: str | None = None,
    created: str = "2026-07-17",
    upstream: Upstream | None = None,
) -> PackageRoot:
    return PackageRoot(
        name="ocx.sh/kitware/cmake",
        repository=repository,
        owners=(_OWNER,),
        status=status,
        deprecated_message=None,
        created=created,
        desc=None,
        upstream=upstream,
        superseded_by=superseded_by,
        tags=dict(tags),
    )


def _index_bytes(digest: str) -> bytes:
    """Distinct registry bytes per content digest — the fixture stands in for
    what a registry served, so two different digests must not share bytes."""
    return b'{"manifests":[{"digest":"' + digest.encode() + b'"}]}'


def _observation(tag: str, digest: str) -> Observation:
    return Observation(tag=tag, content_digest=digest, raw=_index_bytes(digest))


def test_diff_returns_none_for_identical_roots() -> None:
    root = _root({"3.28.1": TagEntry(content=_DIGEST_A, observed="T0")})
    assert diff(_PKG, root, root, (_observation("3.28.1", _DIGEST_A),)) is None


def test_diff_new_objects_excludes_already_reachable_digests() -> None:
    current = _root({"3.28.1": TagEntry(content=_DIGEST_A, observed="T0")})
    target = _root(
        {
            "3.28.1": TagEntry(content=_DIGEST_A, observed="T0"),
            "3.29.0": TagEntry(content=_DIGEST_B, observed="T1"),
        }
    )
    observations = (_observation("3.28.1", _DIGEST_A), _observation("3.29.0", _DIGEST_B))
    patch = diff(_PKG, current, target, observations)
    assert patch is not None
    assert [digest for digest, _ in patch.new_objects] == [_DIGEST_B]


def test_diff_new_objects_carries_raw_bytes() -> None:
    current = _root({})
    target = _root({"3.28.1": TagEntry(content=_DIGEST_A, observed="T0")})
    patch = diff(_PKG, current, target, (_observation("3.28.1", _DIGEST_A),))
    assert patch is not None
    assert patch.new_objects == ((_DIGEST_A, _index_bytes(_DIGEST_A)),)


def test_diff_shared_digest_cascade_produces_no_new_objects() -> None:
    current = _root({"3.28.1": TagEntry(content=_DIGEST_A, observed="T0")})
    target = _root(
        {
            "3.28.1": TagEntry(content=_DIGEST_A, observed="T0"),
            "latest": TagEntry(content=_DIGEST_A, observed="T1"),
        }
    )
    observations = (_observation("3.28.1", _DIGEST_A), _observation("latest", _DIGEST_A))
    patch = diff(_PKG, current, target, observations)
    assert patch is not None
    assert patch.new_objects == ()


def test_diff_summary_reports_additions_changes_removals() -> None:
    current = _root(
        {
            "3.28.0": TagEntry(content=_DIGEST_A, observed="T0"),
            "latest": TagEntry(content=_DIGEST_A, observed="T0"),
        }
    )
    target = _root(
        {
            "latest": TagEntry(content=_DIGEST_B, observed="T1"),
            "3.29.0": TagEntry(content=_DIGEST_B, observed="T1"),
        }
    )
    observations = (_observation("latest", _DIGEST_B), _observation("3.29.0", _DIGEST_B))
    patch = diff(_PKG, current, target, observations)
    assert patch is not None
    assert "+3.29.0" in patch.summary
    assert "-3.28.0" in patch.summary
    assert "~latest" in patch.summary


def test_diff_metadata_only_change_has_fallback_summary() -> None:
    current = _root({"3.28.1": TagEntry(content=_DIGEST_A, observed="T0")}, status="active")
    target = _root({"3.28.1": TagEntry(content=_DIGEST_A, observed="T0")}, status="deprecated")
    patch = diff(_PKG, current, target, ())
    assert patch is not None
    assert patch.summary == "metadata updated"
    assert patch.new_objects == ()


def test_diff_patch_carries_package_id_and_target_root() -> None:
    current = _root({})
    target = _root({"3.28.1": TagEntry(content=_DIGEST_A, observed="T0")})
    patch = diff(_PKG, current, target, (_observation("3.28.1", _DIGEST_A),))
    assert patch is not None
    assert patch.package_id == _PKG
    assert patch.root is target


def test_classify_change_before_none_is_new_package() -> None:
    after = _root({})
    assert classify_change(None, after) == "new-package"


def test_classify_change_repository_diff_is_human_review() -> None:
    before = _root({}, repository="oci://ghcr.io/ocx-contrib/cmake")
    after = _root({}, repository="oci://ghcr.io/ocx-contrib/cmake2")
    assert classify_change(before, after) == "human-review-required"


def test_classify_change_superseded_by_diff_is_human_review() -> None:
    before = _root({}, superseded_by=None)
    after = _root({}, superseded_by="kitware/cmake-ng")
    assert classify_change(before, after) == "human-review-required"


def test_classify_change_created_diff_is_human_review() -> None:
    before = _root({}, created="2026-07-17")
    after = _root({}, created="2026-07-18")
    assert classify_change(before, after) == "human-review-required"


def test_classify_change_upstream_diff_is_human_review() -> None:
    before = _root({}, upstream=None)
    after = _root({}, upstream=Upstream(org="Kitware"))
    assert classify_change(before, after) == "human-review-required"


def test_classify_change_refresh_plus_upstream_edit_is_human_review() -> None:
    # A tag-content change alone would be "refresh" — an upstream edit
    # riding along in the same PR must still force human-review-required,
    # never silently auto-merge through the machine lane.
    before = _root(
        {"3.28.1": TagEntry(content=_DIGEST_A, observed="T0")}, upstream=Upstream(org="Kitware")
    )
    after = _root(
        {"3.28.1": TagEntry(content=_DIGEST_B, observed="T1")},
        upstream=Upstream(org="Kitware", repository_url="https://github.com/Kitware/CMake"),
    )
    assert classify_change(before, after) == "human-review-required"


def test_classify_change_yanked_diff_is_human_review() -> None:
    before = _root({"3.28.1": TagEntry(content=_DIGEST_A, observed="T0")})
    after = _root(
        {"3.28.1": TagEntry(content=_DIGEST_A, observed="T0", yanked=Yank(reason="cve", at="T1"))}
    )
    assert classify_change(before, after) == "human-review-required"


def test_classify_change_content_only_diff_is_refresh() -> None:
    before = _root({"3.28.1": TagEntry(content=_DIGEST_A, observed="T0")})
    after = _root({"3.28.1": TagEntry(content=_DIGEST_B, observed="T1")})
    assert classify_change(before, after) == "refresh"


def test_classify_change_new_tag_only_is_refresh() -> None:
    before = _root({})
    after = _root({"3.28.1": TagEntry(content=_DIGEST_A, observed="T0")})
    assert classify_change(before, after) == "refresh"


def test_classify_change_ephemeral_marker_added_is_human_review() -> None:
    before = _root({"3.28.1": TagEntry(content=_DIGEST_A, observed="T0")})
    after = _root({"3.28.1": TagEntry(content=_DIGEST_A, observed="T0", ephemeral=True)})
    assert classify_change(before, after) == "human-review-required"


def test_classify_change_ephemeral_marker_removed_is_human_review() -> None:
    before = _root({"3.28.1": TagEntry(content=_DIGEST_A, observed="T0", ephemeral=True)})
    after = _root({"3.28.1": TagEntry(content=_DIGEST_A, observed="T0")})
    assert classify_change(before, after) == "human-review-required"


def test_classify_change_leaves_a_removal_to_the_registry_aware_caller() -> None:
    """A removed row is `refresh` here: `cli/classify_pr.py` decides whether
    it may merge unreviewed, because that needs the registry."""
    before = _root({"3.28.1": TagEntry(content=_DIGEST_A, observed="T0")})
    assert classify_change(before, _root({})) == "refresh"


def test_classify_change_new_ephemeral_tag_is_refresh() -> None:
    after = _root({"snap-1": TagEntry(content=_DIGEST_A, observed="T0", ephemeral=True)})
    assert classify_change(_root({}), after) == "refresh"


def test_tag_diff_summary_names_removals_and_marker_changes() -> None:
    before = _root(
        {
            "1.0.0": TagEntry(content=_DIGEST_A, observed="T0"),
            "2.0.0": TagEntry(content=_DIGEST_A, observed="T0"),
            "snap-1": TagEntry(content=_DIGEST_A, observed="T0", ephemeral=True),
            "snap-2": TagEntry(content=_DIGEST_A, observed="T0", ephemeral=True),
        }
    )
    after = _root(
        {
            "2.0.0": TagEntry(content=_DIGEST_A, observed="T0", ephemeral=True),
            "snap-2": TagEntry(content=_DIGEST_B, observed="T1"),
            "snap-3": TagEntry(content=_DIGEST_B, observed="T1", ephemeral=True),
        }
    )
    assert tag_diff_summary(before, after) == (
        "2.0.0: ephemeral marker added, "
        f"~snap-2 -> sha256:{'b' * 12}, snap-2: ephemeral marker removed, "
        "+snap-3 (ephemeral), -1.0.0, -snap-1 (ephemeral)"
    )


def test_classify_change_publishers_diff_is_human_review() -> None:
    before = _root({})
    after = replace(
        before, publishers=({"kind": "keyless", "oidc_issuer": "https://i", "identity": "x"},)
    )
    assert classify_change(before, after) == "human-review-required"
    assert classify_change(after, replace(after, publishers=())) == "human-review-required"
