"""`indexbot validate` — the unprivileged `schema-validate` PR-gate subcommand
(CONTRACTS.md §12).

Takes changed `p/<namespace>/<package>.json` root paths as CLI positional
args (the workflow's `git diff` step passes them — no `ForgePort`, no
write-scoped token, this runs in a job with anonymous GHCR reads only).
Per changed root: every `core/validate_entry.py` structural check, then
(unless `--offline`) `core/registry_checks.py`'s two G-15 network checks
(digest-in-scope per observed platform manifest, ownership probe). Results
aggregate across every path given — one structured line per file (plus any
warnings) on stderr, one overall `ExitCode`.

Ports are required keyword-only arguments on `run`, and nothing in this
module constructs one. `cli/_wiring.py` is the single construction site for
every adapter in this package: its `_run_validate` builds the ports at call
time and passes them in. That is what keeps this module testable against
fakes with no monkeypatching, and what makes "which adapter does the
credentialed path use" answerable by reading one file.

`add_arguments` exists so `cli/main.py`'s `subparsers.add_parser("validate")`
can populate this subcommand's parser without restating its arg shape by
hand — the parser and the handler stay in the same module.
"""

from __future__ import annotations

import sys
from dataclasses import dataclass
from typing import TYPE_CHECKING, cast

from ocx_indexbot.cli.reconcile import discover_package_ids
from ocx_indexbot.core.diff import classify_change
from ocx_indexbot.core.policy import IndexPolicy, registry_credential_env
from ocx_indexbot.core.registry_checks import check_digest_in_scope, check_ownership
from ocx_indexbot.core.validate_entry import (
    check_digest_self_consistent,
    check_name_matches_path,
    check_namespace_not_reserved,
    check_no_dangling_references,
    check_no_reserved_tags,
    check_publishers,
    check_repository_allowlisted,
    check_repository_shape,
    check_superseded_by,
    check_tag_timestamps_z_anchored,
    check_upstream_repository_url_scheme,
    check_variants_match_tags,
    parse_digest,
    parse_image_index_digests,
    parse_package_id,
    parse_package_root,
    serialize_package_root,
)
from ocx_indexbot.core.verify_claims import verify_claims
from ocx_indexbot.errors import AnomalyError, ValidationError
from ocx_indexbot.exit_codes import ExitCode

if TYPE_CHECKING:
    import argparse
    from collections.abc import Sequence

    from ocx_indexbot.model import PackageId, PackageRoot
    from ocx_indexbot.ports import FilePort, RegistryPort


@dataclass(frozen=True, slots=True)
class FileReport:
    """One changed root's validation outcome — `run`'s structured per-file
    report unit.

    `exit_code` is `ExitCode.OK`, `ExitCode.VALIDATION_FAILURE`, or
    `ExitCode.ANOMALY` — never `ExitCode.TRANSIENT`, which propagates
    uncaught out of `run` instead of being aggregated (backoff-exhausted is
    a "give up entirely" signal, not a per-file outcome; see
    `core/observe.py`'s identical treatment, CONTRACTS.md §7).
    """

    path: str
    exit_code: ExitCode
    error: str | None = None
    warnings: tuple[str, ...] = ()
    registry_checks_skipped: bool = False
    """True when the G-15 registry checks did not run for this root (`--offline`,
    or a registry whose credential this lane does not hold). An `OK` report with
    this set is a pass that never asked the registry. Set only on `OK` reports."""


def add_arguments(parser: argparse.ArgumentParser) -> None:
    """Populate `parser` with `validate`'s CLI surface."""
    parser.add_argument(
        "paths", nargs="*", help="changed p/<namespace>/<package>.json root paths (or use --all)"
    )
    parser.add_argument(
        "--all",
        action="store_true",
        help=(
            "validate every committed root instead of named paths; zero roots is a pass, and "
            "a root under a reserved segment is admitted because it is already on the base ref"
        ),
    )
    parser.add_argument(
        "--offline",
        action="store_true",
        help="skip core/registry_checks.py's G-15 network checks (digest-in-scope, ownership)",
    )
    parser.add_argument(
        "--allow-reserved-namespace",
        action="store_true",
        help=(
            "admit this index's own reserved_namespaces segments only — control-path and "
            "generic reserved segments (p, admin, ...) stay blocked"
        ),
    )
    parser.add_argument(
        "--base-dir",
        default=None,
        help=(
            "directory holding the base-ref copy of each validated root, so an announce-shaped "
            "update to a root already committed under a reserved segment is not treated as a "
            "new claim (ADR-2 ND-4 gates claiming, not updating)"
        ),
    )


def _package_id_from_root_path(path: str, *, name_segments: int) -> PackageId:
    """`p/<segments>.json` -> a validated `PackageId`.

    Reuses `validate_entry.parse_package_id` for the namespace/package
    shape check (length caps + `PACKAGE_ID_RE`) rather than hand-rolling a
    second regex — the two-regex rule (ADR-4 BD-4) forbids sharing a
    *pattern* between the namespace/package shape and the OCI repository
    shape, not reusing this already-tested shape check for a second input
    that is meant to carry the same shape.
    """
    parts = path.split("/")
    if len(parts) != name_segments + 1 or parts[0] != "p" or not parts[-1].endswith(".json"):
        raise ValidationError(
            f"{path!r} is not a root path for an index declaring name_segments = {name_segments}"
        )
    return parse_package_id("/".join(parts[1:]).removesuffix(".json"), name_segments=name_segments)


def _is_announce_shaped_update(root: PackageRoot, base_root: PackageRoot | None) -> bool:
    """True iff this root is ALREADY committed on the base ref and this PR's
    change to it is announce-shaped.

    ADR-2 ND-4's reserved segments exist so a stranger cannot *claim*
    `p/ocx/**`. An announce that only moves `tags` (and the bot-derived
    `desc`/`source` that ride with them) on a root already committed under
    such a segment is not a claim, and gating it broke the operator's own
    re-announce lane: `ocx package announce --fork` can only ever open a
    FORK PR, which is exactly where `--allow-reserved-namespace` is withheld.

    The scope is `core/diff.classify_change`'s own `"refresh"` verdict, not a
    second hand-rolled field list — the same predicate G-04/G-05 already use
    to decide the machine lane. That bounds the exemption to precisely the
    fields an announce touches: `repository`, `owners`, `status`,
    `deprecated_message`, `created`, `upstream`, `superseded_by`, `publishers`, or a yank
    marker differing makes this `"human-review-required"`, so a fork PR that
    repoints a first-party root's `repository` (redirecting every future
    pull) or writes itself into `owners[]` is still rejected here, by a
    REQUIRED check — not merely routed to a human lane behind
    `governance/review-required`, which is not a required check and cannot
    block a careless merge. `name` needs no clause: `check_name_matches_path`
    already pins it to the path.

    Fail-closed by construction: no `--base-dir`, no such root at the base
    ref, or base bytes this version cannot parse all yield `base_root=None`
    — "new claim", which is what ND-4 is for. This predicate answers "is this
    an update?" only — the caller still narrows the admitted set to the
    deployment's own `reserved_namespaces`, so no base-ref state ever unlocks
    a control-path or generic segment.
    """
    if base_root is None:
        return False
    return classify_change(base_root, root) == "refresh"


def _base_root(path: str, base_files: FilePort | None) -> PackageRoot | None:
    """`path` as it stands on the PR's base ref, or `None` when there is no
    base-ref copy to read.

    Read once per validated root and handed to both consumers — ND-4's
    update-vs-claim predicate above, and `verify_claims`'s carried-over-claim
    narrowing — rather than each re-reading and re-parsing the same bytes.

    Unparseable base bytes read as `None`, not as an error: this is the
    ALREADY-MERGED copy, so a version of the bot that can no longer parse it
    must not fail the pull request over it. Both consumers treat `None` as
    the strict side — a new claim for ND-4, verify-everything for
    `verify_claims` — so degrading here can only ever tighten the gate.
    """
    if base_files is None:
        return None
    base_raw = base_files.read_bytes(path)
    if base_raw is None:
        return None
    try:
        return parse_package_root(base_raw)
    except ValidationError:
        return None


def _cas_prefix(package_id: PackageId) -> str:
    return f"p/{package_id}/o/sha256/"


def _cas_paths_by_digest(files: FilePort, package_id: PackageId) -> dict[str, str]:
    """digest string -> its CAS file path, for every file actually present
    under this package's `o/sha256/` tree. Built once per validated root so
    `desc.readme`/`desc.logo` byte lookups (extension unknown ahead of time,
    unlike a tag's always-`.json` object) don't re-list the same prefix per
    field, and so the byte-exact-discipline blanket hash-check below can walk
    every present file exactly once."""
    prefix = _cas_prefix(package_id)
    return {
        f"sha256:{file_path.rsplit('/', 1)[-1].split('.', 1)[0]}": file_path
        for file_path in files.list_files(prefix)
    }


def _validate_one(
    path: str,
    *,
    files: FilePort,
    registry: RegistryPort,
    policy: IndexPolicy,
    offline: bool,
    allow_reserved: bool,
    base_files: FilePort | None,
    committed: bool,
) -> FileReport:
    """Runs the full structural pipeline for one changed root, catching
    `ValidationError`/`AnomalyError` into a `FileReport` (first failure wins
    — checks are guard-style, sequential, per CONTRACTS.md §5). A
    `TransientError` (backoff exhausted mid-registry-check) is deliberately
    not caught here — it propagates out of `run` uncaught.
    """
    warnings: list[str] = []
    registry_checks_skipped = False
    base_root = _base_root(path, base_files)
    try:
        raw = files.read_bytes(path)
        if raw is None:
            raise ValidationError(f"{path!r} does not exist")
        root = parse_package_root(raw)
        if serialize_package_root(root) != raw:
            # Byte-exact discipline (fork-PR announce revamp): CI re-derives
            # the canonical serialization of the PR's own parsed root and
            # byte-compares against the committed bytes — a root that
            # doesn't already sit in that exact canonical form is rejected
            # rather than silently re-canonicalized on merge.
            raise ValidationError(
                f"{path!r}: committed bytes are not the canonical root serialization "
                "(byte-exact discipline)"
            )
        package_id = _package_id_from_root_path(path, name_segments=policy.name_segments)

        check_name_matches_path(package_id, root, index_name=policy.name)
        check_superseded_by(root, index_name=policy.name, name_segments=policy.name_segments)
        check_publishers(root)
        check_upstream_repository_url_scheme(root)
        check_tag_timestamps_z_anchored(root)
        check_no_reserved_tags(root)
        check_variants_match_tags(root)
        if allow_reserved:
            print(
                f"{path}: --allow-reserved-namespace used (brand-segment carve-out — "
                "control-path and generic segments still blocked)",
                file=sys.stderr,
            )
        try:
            check_namespace_not_reserved(
                package_id,
                operator_reserved=policy.reserved_namespaces,
                allow_reserved=allow_reserved,
            )
        except ValidationError:
            # ND-4 gates CLAIMING a reserved segment, not UPDATING a root
            # already committed under one. Re-raise unless this is an
            # announce-shaped update to such a root — see
            # `_is_announce_shaped_update` for why that scope, and why it is
            # narrower than "the path exists at the base ref".
            if not (committed or _is_announce_shaped_update(root, base_root)):
                raise
            # Exactly the carve-out `--allow-reserved-namespace` opens, never
            # wider: brand segments only. Control-path (`p`, `o`) and generic
            # (`admin`, `root`, ...) segments stay blocked no matter what the
            # base ref holds — the collision they guard is with the URL layout
            # itself, not with a brand, so "already committed" is no argument.
            check_namespace_not_reserved(
                package_id,
                operator_reserved=policy.reserved_namespaces,
                allow_reserved=True,
            )
            print(
                f"{path}: reserved segment admitted — "
                + (
                    "root already committed (`validate --all`)"
                    if committed
                    else "announce-shaped update to a root already committed on the base ref "
                    "(ADR-2 ND-4 gates claiming, not updating)"
                ),
                file=sys.stderr,
            )
        # SSRF ordering (G-03, ADR-4 BD-1): must run before any RegistryPort
        # call reachable below.
        check_repository_allowlisted(root.repository, policy.registry_hosts)
        check_repository_shape(root.repository)

        for entry in root.tags.values():
            parse_digest(entry.content)
        if root.desc is not None:
            parse_digest(root.desc.digest)
            if root.desc.readme is not None:
                parse_digest(root.desc.readme)
            if root.desc.logo is not None:
                parse_digest(root.desc.logo)

        paths_by_digest = _cas_paths_by_digest(files, package_id)
        cas_digests = frozenset(paths_by_digest)
        check_no_dangling_references(root, cas_digests)

        # Byte-exact discipline (fork-PR announce revamp): hash-check EVERY
        # committed CAS file under this package's tree — tag objects and
        # desc readme/logo blobs alike, not only the ones a tag/desc field
        # happens to reference — so an orphaned or mislabeled CAS file is
        # caught too. Closes a real gap: previously only referenced tag
        # objects were ever byte-verified, desc blobs never were.
        for digest, cas_path in paths_by_digest.items():
            object_bytes = cast(bytes, files.read_bytes(cas_path))
            check_digest_self_consistent(digest, object_bytes)

        object_bytes_by_tag = {
            tag_name: cast(bytes, files.read_bytes(paths_by_digest[entry.content]))
            for tag_name, entry in root.tags.items()
        }

        # D4(c): every committed CAS object must be an OCI image index. The
        # blanket hash-check above proves the bytes are the bytes their
        # filename claims; this proves they are the *kind* of document this
        # index records at all. Deliberately outside the `--offline` branch —
        # document kind is a pure parse, and a governance gate that a flag can
        # turn off is not a gate.
        index_digests_by_tag = {
            tag_name: parse_image_index_digests(object_bytes)
            for tag_name, object_bytes in object_bytes_by_tag.items()
        }

        # Never conditional on what happens to be in this process's
        # environment: `validate` is the lane that reads a policy out of
        # PR-head content, so a credentialed client here would let that
        # content name both the address to send a credential to (`base_url`)
        # and the variable to read it from. It is built anonymous by
        # construction in `cli/_wiring.py`, and this says so per root.
        credential_env = "" if offline else registry_credential_env(policy, root.repository)
        if offline:
            registry_checks_skipped = True
            warnings.append("G-15 registry checks skipped (--offline)")
        elif credential_env:
            registry_checks_skipped = True
            # The fork lane, against a private registry. A pull request's own
            # pipeline holds no secret — that is the point of the split, not
            # an oversight — so the claims that need registry truth are left
            # to `reconcile`, which holds the credential and refuses to run
            # without it. Said out loud, per root, so a green check here is
            # never mistaken for "the registry agreed".
            warnings.append(
                f"G-15 registry checks skipped for {root.repository!r}: its registry needs "
                f"credentials (${credential_env}), which this lane does not hold — "
                "verified by the privileged reconcile lane instead"
            )
        else:
            for tag_name in sorted(index_digests_by_tag):
                for manifest_digest in index_digests_by_tag[tag_name]:
                    # digest-hex fullmatch before it ever reaches a
                    # RegistryPort call (validate_entry.py's rule) — a CAS
                    # object's `manifests[*].digest` is PR-submitted content,
                    # not yet schema-validated at this point in the pipeline.
                    check_digest_in_scope(root.repository, parse_digest(manifest_digest), registry)
            ownership = check_ownership(root.repository, root.name, registry)
            if ownership == "mismatch":
                raise ValidationError(
                    f"{root.repository!r} ownership does not match {root.name!r} (G-15)"
                )
            if ownership == "unconfirmed":
                warnings.append("ownership unconfirmed (G-15) — WARN, not blocking (ADR-4 Risk 2)")

            # Fork-PR announce revamp: re-derive every claimed tag/desc-blob
            # digest from registry truth (subset semantics — verifies each
            # claim individually, never a full-set equality against the
            # registry's actual tag list, since owner curation legitimately
            # publishes a subset). A finding here means the PR's claim isn't
            # actually true right now — a validation failure for THIS PR,
            # not an anomaly against already-committed history (that's
            # `cli/reconcile.py`'s nightly-sweep disposition for the exact
            # same `verify_claims` findings). `base=` scopes the two REGISTRY
            # checks to the claims this PR actually makes — a tag/digest pair
            # byte-identical to the base ref is not asserted here and is the
            # sweep's business, not this gate's. Local CAS byte checks stay
            # unconditional; see `verify_claims`.
            cas_bytes_by_digest = {
                entry.content: object_bytes_by_tag[tag_name]
                for tag_name, entry in root.tags.items()
            }
            if root.desc is not None:
                if root.desc.readme is not None:
                    cas_bytes_by_digest[root.desc.readme] = cast(
                        bytes, files.read_bytes(paths_by_digest[root.desc.readme])
                    )
                if root.desc.logo is not None:
                    cas_bytes_by_digest[root.desc.logo] = cast(
                        bytes, files.read_bytes(paths_by_digest[root.desc.logo])
                    )
            findings = verify_claims(
                package_id, root, cas_bytes_by_digest, registry, base=base_root
            )
            if findings:
                detail = "; ".join(f"{finding.kind}: {finding.detail}" for finding in findings)
                raise ValidationError(f"claim verification failed for {package_id}: {detail}")
    except AnomalyError as exc:
        return FileReport(
            path=path, exit_code=ExitCode.ANOMALY, error=str(exc), warnings=tuple(warnings)
        )
    except ValidationError as exc:
        return FileReport(
            path=path,
            exit_code=ExitCode.VALIDATION_FAILURE,
            error=str(exc),
            warnings=tuple(warnings),
        )
    return FileReport(
        path=path,
        exit_code=ExitCode.OK,
        warnings=tuple(warnings),
        registry_checks_skipped=registry_checks_skipped,
    )


def print_report(report: FileReport) -> None:
    """One structured stderr line per file, plus one per warning.

    Public because `cli/validate_pr.py` runs the same validation over a file
    set it computes itself and must present it identically — the PR gate is
    the same check whether the workflow or the bot resolved the diff.
    """
    if report.exit_code == ExitCode.OK:
        print(f"{report.path}: OK", file=sys.stderr)
    else:
        print(f"{report.path}: FAIL ({report.exit_code.name}) - {report.error}", file=sys.stderr)
    for warning in report.warnings:
        print(f"{report.path}: WARN - {warning}", file=sys.stderr)


def validate_paths(
    paths: Sequence[str],
    *,
    files: FilePort,
    registry: RegistryPort,
    policy: IndexPolicy,
    offline: bool,
    allow_reserved: bool,
    base_files: FilePort | None,
    committed: bool = False,
) -> list[FileReport]:
    """Every path's `FileReport`, in the order given — the whole of what this
    subcommand does, with argparse and stderr peeled off.

    `run` below is the `indexbot validate` binding; `cli/validate_pr.py` is
    the `indexbot validate-pr` one, which resolves `paths`, `base_files` and
    `allow_reserved` from the pull request itself instead of taking them from
    a workflow's shell step. Both call THIS, so a rule can never hold on one
    lane and not the other.

    `committed` marks paths that are already on the base ref (`validate --all`
    sweeping the tree), so a reserved segment is not read as a fresh claim.
    The PR lanes leave it off: they name files a pull request changed.
    """
    return [
        _validate_one(
            path,
            files=files,
            registry=registry,
            policy=policy,
            offline=offline,
            allow_reserved=allow_reserved,
            base_files=base_files,
            committed=committed,
        )
        for path in paths
    ]


def worst_exit_code(reports: Sequence[FileReport]) -> ExitCode:
    """The worst outcome across `reports` (`OK` < `VALIDATION_FAILURE` <
    `ANOMALY`), or `OK` for an empty set."""
    return max((report.exit_code for report in reports), default=ExitCode.OK)


def run(
    args: argparse.Namespace,
    *,
    files: FilePort,
    registry: RegistryPort,
    policy: IndexPolicy,
    base_files: FilePort | None = None,
) -> ExitCode:
    """`indexbot validate (<path> [<path> ...] | --all) [--offline] [--allow-reserved-namespace]`
    (CONTRACTS.md §12).

    Aggregates every path's `FileReport`: prints one structured stderr line
    per file (plus warnings — a `--offline` run's skipped G-15 checks always
    surface as a WARN line, never a silent omission), then returns the worst
    `ExitCode` seen across all files (`OK` < `VALIDATION_FAILURE` <
    `ANOMALY` — this module's own escalation of CONTRACTS.md §12's "any
    ValidationError -> exit 1" to also cover the `AnomalyError`-tier
    `validate_entry` checks it runs, e.g. dangling CAS references or a
    tampered content digest; not explicitly resolved by CONTRACTS.md/either
    ADR, flagged in `open_questions`). `--allow-reserved-namespace` narrows
    `check_namespace_not_reserved` to OCX's own brand carve-out (mechanism
    only, policy PR-gated — same flag/semantics as `cli/seed_import.py`).
    """
    paths = cast(list[str], args.paths)
    sweep = cast(bool, getattr(args, "all", False))
    if sweep == bool(paths):
        raise ValidationError("pass exactly one of root paths or --all")
    if sweep:
        paths = [
            f"p/{package_id}.json"
            for package_id in discover_package_ids(
                files, scope=None, name_segments=policy.name_segments
            )
        ]
        print(f"validate --all: {len(paths)} root(s)", file=sys.stderr)
    offline = cast(bool, args.offline)
    allow_reserved = cast(bool, args.allow_reserved_namespace)

    reports = validate_paths(
        paths,
        files=files,
        registry=registry,
        policy=policy,
        offline=offline,
        allow_reserved=allow_reserved,
        base_files=base_files,
        committed=sweep,
    )
    for report in reports:
        print_report(report)

    return worst_exit_code(reports)
