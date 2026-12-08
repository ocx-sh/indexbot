"""Schema-adjacent semantic checks on a committed `PackageRoot` / CAS object.

Everything JSON Schema *can* express (`schema/root.schema.json`,
`schema/image-index.schema.json`) runs via `check-jsonschema`, never
imported here (ADR-4 BD-1). This module owns the checks a schema cannot
express: path<->name derivation (G-02), repository host allowlisting (G-03,
checked before any network intent — SSRF ordering; the allowlist itself is
this deployment's committed policy, `core/policy.py`, passed in by
`cli/_wiring.py` rather than hardcoded here), reserved-namespace
rejection (ADR-2 ND-4), reserved-tag rejection (D7 — the one implementation
`core/observe.py`'s sweep exclusion imports rather than restating), digest-hex
`fullmatch` before any path join, content-digest self-consistency (CAS
integrity), dangling-reference detection, the `PackageRoot` <-> `dict` codec
every other module reuses (CONTRACTS.md §5.6) rather than hand-rolling a second
encoder, and `cas_relpath` — the one CAS relative-path builder every writer
(`core/render.py`, `cli/reconcile.py`) reuses rather than hand-rolling the
`p/<ns>/<pkg>/o/sha256/<hex>.<ext>` shape a second time (relocated here from
the now-deleted `core/catalog_md.py`, site redesign plan_site_redesign
WP-bot — `core/validate_entry.py` is this repo's one shared foundation
module, not `core/catalog_md.py`, whose only other export was VitePress
wrapper-page markdown the site redesign's dynamic routes retire).

`OCI_REPOSITORY_RE` and `PACKAGE_ID_RE` below are two structurally distinct
constants (ADR-4 BD-4's two-regex rule) — one governs the physical,
N-segment OCI repository grammar; the other governs the logical,
fixed-two-segment package id. Never shared, never guessed at runtime.
`parse_package_id`/`PACKAGE_ID_RE`/`PACKAGE_ID_MAX_LENGTH` re-home here
(fork-PR announce revamp) from the now-deleted `core/validate_payload.py` —
this module was already `PACKAGE_ID_RE`'s only in-tree consumer beyond the
callers that import `parse_package_id` directly, so it is the sensible
single home for both regexes rather than a standalone module for one
function.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Final, cast
from urllib.parse import urlsplit

from ocx_indexbot.core.grammar import (
    NAMESPACE_MAX_LENGTH,
    NAMESPACE_RE,
    PACKAGE_MAX_LENGTH,
    PACKAGE_RE,
    package_id_max_length,
)
from ocx_indexbot.core.policy import INDEX_POLICY_PATH
from ocx_indexbot.core.version_order import variant_names
from ocx_indexbot.errors import AnomalyError, ValidationError
from ocx_indexbot.model import (
    Desc,
    Owner,
    PackageId,
    PackageRoot,
    TagEntry,
    Upstream,
    Yank,
)

# --- N-segment OCI repository grammar (BD-4's two-regex rule: never shared
# with PACKAGE_ID_RE below, the fixed-two-segment package-id shape). --------
_COMPONENT = r"[a-z0-9]+(?:(?:\.|_|__|-+)[a-z0-9]+)*"
OCI_REPOSITORY_RE: Final[re.Pattern[str]] = re.compile(rf"^{_COMPONENT}(?:/{_COMPONENT})*$")

_DIGEST_RE: Final[re.Pattern[str]] = re.compile(r"sha256:[a-f0-9]{64}")


# --- fixed-two-segment package-id grammar (BD-4's two-regex rule: never
# shared with OCI_REPOSITORY_RE above). Re-homed from the deleted
# core/validate_payload.py. ---------------------------------------------
def parse_package_id(raw: str, *, name_segments: int) -> PackageId:
    """Validate and parse `raw` as this index's package id.

    `name_segments` comes from the deployment's committed policy, so the
    accepted depth is configuration rather than a constant: a two-segment
    index takes `kitware/cmake`, a three-segment one
    `platform/tools/mycli`.

    Raises `ValidationError` if `raw` exceeds the derived maximum length
    (checked first, before any regex evaluation — BD-4), splits into the
    wrong number of segments, or has a segment that fails its own alphabet
    or per-segment cap (ADR-2 ND-3).

    Validated segment-by-segment rather than against one combined pattern:
    a pattern built per declared depth would be a regex assembled from
    configuration on every call, and the per-segment form reports *which*
    segment is wrong instead of failing the whole id anonymously.
    """
    max_length = package_id_max_length(name_segments)
    if len(raw) > max_length:
        raise ValidationError(f"package id exceeds max length {max_length} characters")

    segments = raw.split("/")
    if len(segments) != name_segments:
        raise ValidationError(
            f"package id {raw!r} has {len(segments)} segment(s); this index declares "
            f"name_segments = {name_segments}"
        )

    for position, segment in enumerate(segments):
        first = position == 0
        pattern = NAMESPACE_RE if first else PACKAGE_RE
        cap = NAMESPACE_MAX_LENGTH if first else PACKAGE_MAX_LENGTH
        if len(segment) > cap:
            raise ValidationError(f"segment {segment!r} exceeds max length {cap} characters")
        if pattern.fullmatch(segment) is None:
            raise ValidationError(
                f"segment {segment!r} of package id {raw!r} does not match the expected shape"
            )
    return PackageId(segments=tuple(segments))


ALWAYS_RESERVED_SEGMENTS: Final[frozenset[str]] = frozenset(
    {
        # Control paths — top-level directories in the index git tree and/or
        # top-level URL paths on a colocated site deployment. These follow
        # from the served URL shapes, so they hold for every index alike and
        # are deliberately not expressible in a deployment's policy.
        "p",
        "o",
        "docs",
        "assets",
        "config",
        "schema",
        "api",
        "static",
        "data",
        "index",
        "c",
        # Generic/ambiguous — words implying a privileged or non-existent-
        # vendor status the namespace model explicitly refuses to grant
        # (ADR-2 ND-2). Package-wide opinion, and never lifted by
        # `allow_reserved`: an index that could hand out `admin` under a flag
        # would be handing out the ambiguity the reservation exists to stop.
        "admin",
        "root",
        "system",
        "std",
        "core",
        "official",
        "public",
        "test",
        "example",
        "internal",
    }
)
"""ADR-2 ND-4's unconditional reservations — checked against *every* segment
of a `PackageId`, since the N-segment shape does not privilege one position.

An operator's own reservations (a brand, an internal prefix) live in
`.github/index-policy.json`'s `reserved_namespaces` instead, because they
differ per deployment: `ocx-sh` is OCX's to reserve and means nothing on a
corporate index. Those are the ones `allow_reserved` lifts.
"""


def check_name_matches_path(package_id: PackageId, root: PackageRoot, *, index_name: str) -> None:
    """G-02: `root.name` must equal the path-derived logical name.

    `index_name` is the deployment's committed prefix (policy `name`), never
    a constant — a corporate index publishes `acme.corp/team/tool`, and a bot
    that hardcoded `ocx.sh` here would refuse every root it wrote itself.
    """
    expected = f"{index_name}/{package_id}"
    if root.name != expected:
        raise ValidationError(
            f"root name {root.name!r} does not match path-derived name {expected!r} (G-02)"
        )


def check_superseded_by(root: PackageRoot, *, index_name: str, name_segments: int) -> None:
    """`root.superseded_by`, when set, must be a shape-valid package id for
    *this* index (reused via this module's own `parse_package_id` — never a
    second hand-rolled regex, ADR-4 BD-4) that does not name `root` itself.

    `root.superseded_by is None` is a no-op — a package that has not been
    superseded carries no constraint here.

    Deliberately **not** checked (do not silently add these — they are
    scope decisions, not oversights):

    - **No status coupling**: `superseded_by` is independent of
      `root.status` — a package can name a successor while still `active`,
      or be `deprecated`/`yanked` with no successor at all. `superseded ≠
      deprecated`.
    - **No existence/reserved-namespace check**: the named successor is not
      required to already exist as a committed root, nor is it checked
      against the reserved sets — a dangling or not-yet-claimed
      successor is allowed, the same free-text-pointer treatment
      `deprecated_message` already gets.
    """
    if root.superseded_by is None:
        return
    try:
        parse_package_id(root.superseded_by, name_segments=name_segments)
    except ValidationError as exc:
        raise ValidationError(
            f"superseded_by {root.superseded_by!r} is not a valid package id: {exc}"
        ) from exc
    this_id = root.name.removeprefix(f"{index_name}/")
    if root.superseded_by == this_id:
        raise ValidationError(
            f"superseded_by {root.superseded_by!r} cannot reference its own package ({root.name!r})"
        )


_PUBLISHER_KINDS: Final[dict[str, frozenset[str]]] = {
    "keyless": frozenset(
        {"kind", "identity", "identity_regexp", "oidc_issuer", "claims", "sigstore"}
    ),
    "key": frozenset({"kind", "key_pem"}),
}
"""Allowed fields per `publishers[*].kind` — the `ocx` client's own set
(`ocx_trust/src/publishers.rs`: `KEYLESS_FIELDS`, `KEY_FIELDS`)."""

_CLAIM_NAMES: Final[frozenset[str]] = frozenset(
    {
        "issuer",
        "build_signer_uri",
        "build_signer_digest",
        "runner_environment",
        "source_repository_uri",
        "source_repository_digest",
        "source_repository_ref",
        "source_repository_identifier",
        "source_repository_owner_uri",
        "source_repository_owner_identifier",
        "build_config_uri",
        "build_config_digest",
        "build_trigger",
        "run_invocation_uri",
        "source_repository_visibility_at_signing",
        "deployment_environment",
        "token_subject",
    }
)
"""Fulcio extension names the client resolves (`ocx_trust/src/claims.rs` NAMES)."""

_CLAIM_OID_RE: Final[re.Pattern[str]] = re.compile(
    r"^1\.3\.6\.1\.4\.1\.57264\.1\.(?!7$)[1-9][0-9]*$"
)
"""A raw Fulcio extension OID; arc 7 is not a claim."""


def _publishers_from_raw(raw: object) -> tuple[dict[str, Any], ...]:
    """The `publishers` value as stored: a non-empty array of objects, else
    `ValidationError` (an empty array has no canonical spelling — the key is
    omitted when there are no publishers)."""
    items = cast("list[object]", raw) if isinstance(raw, list) else []
    if not items or not all(isinstance(item, dict) for item in items):
        raise ValidationError("publishers must be a non-empty array of objects")
    return tuple(cast("list[dict[str, Any]]", items))


def _check_publisher(index: int, entry: dict[str, Any]) -> None:
    where = f"publishers[{index}]"
    kind = entry.get("kind")
    if not isinstance(kind, str):
        raise ValidationError(f"{where} has no string `kind`")
    allowed = _PUBLISHER_KINDS.get(kind)
    if allowed is None:
        raise ValidationError(
            f"{where} has unknown kind {kind!r} (expected one of {sorted(_PUBLISHER_KINDS)})"
        )
    unknown = sorted(set(entry) - allowed)
    if unknown:
        raise ValidationError(f"{where} ({kind}) has unknown field(s): {', '.join(unknown)}")
    for name, value in entry.items():
        if name != "claims" and not isinstance(value, str):
            raise ValidationError(f"{where}.{name} must be a string")
    if kind == "key":
        if "key_pem" not in entry:
            raise ValidationError(f"{where} (key) has no `key_pem`")
        return
    if "oidc_issuer" not in entry:
        raise ValidationError(f"{where} (keyless) has no `oidc_issuer`")
    if "identity" in entry and "identity_regexp" in entry:
        raise ValidationError(f"{where}: `identity` and `identity_regexp` are mutually exclusive")
    claims_raw = entry.get("claims", {})
    if not isinstance(claims_raw, dict):
        raise ValidationError(f"{where}.claims must be an object")
    claims = cast("dict[str, object]", claims_raw)
    for key, expected in claims.items():
        if not isinstance(expected, str):
            raise ValidationError(f"{where}.claims.{key} must be a string")
        if key not in _CLAIM_NAMES and _CLAIM_OID_RE.fullmatch(key) is None:
            raise ValidationError(f"{where}.claims has unknown claim name {key!r}")
    if "identity" not in entry and "identity_regexp" not in entry and not claims:
        raise ValidationError(
            f"{where} (keyless) needs `identity`, `identity_regexp` or non-empty `claims`"
        )


def check_publishers(root: PackageRoot) -> None:
    """Every `root.publishers` entry must be one the `ocx` client can use.

    Mirrors `ocx_trust/src/publishers.rs`, but stricter: the client drops an
    entry it does not recognise (a newer ocx's), whereas a hand-authored root
    naming one is almost certainly a typo that would silently narrow trust, so
    it fails here. Empty `publishers` is a no-op. Regex/PEM contents are not
    compiled here — the client is the authority on those.
    """
    for index, entry in enumerate(root.publishers):
        _check_publisher(index, entry)


_UPSTREAM_URL_SCHEMES: Final[frozenset[str]] = frozenset({"http", "https"})

_TIMESTAMP_RE: Final[re.Pattern[str]] = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
"""Z-anchored, fixed-width ISO 8601 UTC timestamp — the exact shape
`adapters/system_clock.py`'s `SystemClock.now_iso8601` always writes.
`schema/root.schema.json`'s `tagEntry.observed`/`yanked.at` pattern mirrors
this constant; kept as two literal strings, not a shared import, so the
schema stays `check-jsonschema`-standalone (ADR-4 BD-1: schema never imports
bot code)."""


def check_upstream_repository_url_scheme(root: PackageRoot) -> None:
    """Input-boundary guard (review-round-1 finding #1): `upstream.repository_url`,
    when present, must have scheme `http` or `https`.

    `schema/root.schema.json`'s `format: uri` alone admits `javascript:`,
    `data:`, or scheme-less values — the site renders this field as an
    unescaped `href` (client-side guard is the parallel site-redesign
    branch's concern; this closes the server-side input boundary). Pure
    string parsing only (`urllib.parse`, mirroring
    `check_repository_allowlisted`'s `urlsplit` pattern) — never touches a
    `RegistryPort`.

    `root.upstream is None` or `root.upstream.repository_url is None` is a
    no-op — no upstream, or an upstream with no repository URL, carries no
    constraint here.
    """
    if root.upstream is None or root.upstream.repository_url is None:
        return
    scheme = urlsplit(root.upstream.repository_url).scheme
    if scheme not in _UPSTREAM_URL_SCHEMES:
        raise ValidationError(
            f"upstream.repository_url {root.upstream.repository_url!r} must use "
            f"http or https scheme, got {scheme!r}"
        )


def check_variants_match_tags(root: PackageRoot) -> None:
    """A *present* `variants` must equal the derivation over this root's own
    `tags`. An absent or empty one is always accepted.

    What this guarantees: no root asserts a variant set its own tags cannot
    produce. Neither existing gate can express that — the schema constrains
    the shape but not the relationship, and the byte gate is a parse ->
    serialize round-trip, so it accepts any well-formed value a human typed.
    Without this check a hand-authored root could claim a variant set no
    derivation could produce and survive until the next announce silently
    overwrote it. That is the anti-tamper property, and it is untouched.

    Why absence is safe: an absent field asserts nothing, so there is nothing
    to tamper with, and `core/render.py` derives the catalog's `variants`
    from `tags` regardless of what the root stores. Requiring presence would
    instead red every announce from a variant-shipping package the moment
    `ocx` stops writing the field — the field is being retired, and a gate
    that demands a vestigial key is the thing that would break.

    Calls `version_order.variant_names` — the same function `core/render.py`
    derives the catalog's value with, so the gate and the only remaining reader
    cannot disagree by construction. No writer computes it any more: neither
    `regenerate` nor `ocx package announce` records the field, so in practice
    this check now only ever sees a hand-authored one.
    """
    derived = variant_names(root.tags)
    if root.variants and root.variants != derived:
        raise ValidationError(
            f"variants {list(root.variants)} does not match the set derived from tags "
            f"{list(derived)} — the field is a projection of `tags`, not an independent claim"
        )


def check_tag_timestamps_z_anchored(root: PackageRoot) -> None:
    """Input-boundary guard (review-round-1 finding #3): every
    `tags[*].observed` and `tags[*].yanked.at` must match `_TIMESTAMP_RE`.

    The bot itself always writes this exact shape
    (`adapters/system_clock.py`); `yanked.at` is the one sub-field of
    `tags[*]` a human sets directly via PR (`schema/root.schema.json`'s
    `yanked` field, human-set, bot never writes it) and could otherwise
    supply a schema-legal `+02:00`-offset timestamp that silently breaks
    `core/render.py`'s `_generated_timestamp` lexicographic string max (that
    max is valid *only* when every candidate string shares this fixed,
    Z-anchored shape).
    """
    for tag_name, entry in root.tags.items():
        if _TIMESTAMP_RE.fullmatch(entry.observed) is None:
            raise ValidationError(
                f"tags[{tag_name}].observed {entry.observed!r} is not a "
                "Z-anchored UTC timestamp (YYYY-MM-DDThh:mm:ssZ)"
            )
        if entry.yanked is not None and _TIMESTAMP_RE.fullmatch(entry.yanked.at) is None:
            raise ValidationError(
                f"tags[{tag_name}].yanked.at {entry.yanked.at!r} is not a "
                "Z-anchored UTC timestamp (YYYY-MM-DDThh:mm:ssZ)"
            )


def check_namespace_not_reserved(
    package_id: PackageId,
    *,
    operator_reserved: frozenset[str],
    allow_reserved: bool = False,
) -> None:
    """ADR-2 ND-4: reject a reserved segment anywhere in `package_id` — a
    routing-collision guard, not a trademark denylist.

    Every segment is checked, not just the first: the N-segment shape does
    not privilege one position, and `p/team/docs/tool.json` collides with a
    served route exactly as `p/docs/tool.json` would.

    `operator_reserved` is this deployment's own list (policy
    `reserved_namespaces`) — a brand, an internal prefix.
    `allow_reserved=True` lifts *those* and only those: an explicit,
    caller-opted-in carve-out for the operator's own first-party packages
    (`ocx/cli` on the public index). `ALWAYS_RESERVED_SEGMENTS` is never
    admitted by this flag.
    """
    blocked = (
        ALWAYS_RESERVED_SEGMENTS if allow_reserved else ALWAYS_RESERVED_SEGMENTS | operator_reserved
    )
    for segment in package_id.segments:
        if segment in blocked:
            raise ValidationError(f"segment {segment!r} is reserved (ADR-2 ND-4)")


TAG_NAME_RE: Final[re.Pattern[str]] = re.compile(r"^[a-zA-Z0-9_][a-zA-Z0-9._-]{0,127}$")
"""The OCI distribution tag grammar — byte-identical to
`schema/root.schema.json`'s `tags.propertyNames.pattern`. Kept as a literal
string, not a shared import, for the same reason `_TIMESTAMP_RE` above is:
the schema stays `check-jsonschema`-standalone (ADR-4 BD-1). If you change
one, change both.

Enforced in `parse_package_root` (A-5), not left to the schema alone: the
schema is the served contract, but no generated pipeline runs it over a PR's
diff, so a tag key could otherwise reach `adapters/registry_v2.py`'s
`get_manifest`/`get_blob` URL builders — via `core/observe.py`'s
`observe_one_tag` — carrying characters the OCI distribution API never
intended a tag to hold. `parse_package_root` is the one place every
*committed* tag key first becomes data, so it is the choke point on that
path. `cli/announce.py` reuses this exact constant at its own, earlier
boundary — the `--tags`/`--tags-file` CLI input — because that path calls
`observe_one_tag` directly, before any committed root exists to check. Two
choke points, one grammar: never restate the pattern, import this. Bounded
quantifier, no
alternation — a length cap ahead of the regex (BD-4's untrusted-input order)
would be redundant here, since the pattern itself rejects anything over 128
characters without backtracking."""

_RESERVED_TAG_PREFIX: Final[str] = "__ocx"
"""Case-insensitive prefix OCX reserves for its own metadata tags on a
physical registry (`__ocx.desc` today). Reserved by *prefix*, not by exact
name — `__ocxfoo` is reserved too, so a future metadata tag never needs a
second governance decision."""

_CANONICAL_TAG_RE: Final[re.Pattern[str]] = re.compile(
    r"sha256\.[0-9a-fA-F]{64}|sha384\.[0-9a-fA-F]{96}|sha512\.[0-9a-fA-F]{128}"
)
"""`<algo>.<hex>` — the tag form `ocx package push` writes for every published
manifest so a digest reference is fetchable by tag. Hex is matched
case-insensitively even though OCX only ever emits lowercase: a hand-authored
PR is untrusted input, and the client's digest parser accepts either case.
The per-algorithm hex length is exact, so `sha384.<64 hex>` is *not* reserved
— a prefix-only check would over-reject a legitimate tag."""


def is_reserved_tag(tag: str) -> bool:
    """D7: is `tag` a name this index refuses to record?

    Two classes, both of which a physical registry legitimately carries and
    neither of which is package content: OCX's own `__ocx*` metadata tags,
    and the canonical `<algo>.<hex>` tags `ocx package push` writes.

    The one implementation of this rule. `check_no_reserved_tags` rejects a
    hand-authored root carrying such a tag; `core/observe.py`'s sweep imports
    this same predicate to exclude them instead of refusing the whole
    repository. Two copies of the rule would drift, and the drift would be
    invisible until a published package stopped reconciling.
    """
    return (
        tag.lower().startswith(_RESERVED_TAG_PREFIX) or _CANONICAL_TAG_RE.fullmatch(tag) is not None
    )


def check_no_reserved_tags(root: PackageRoot) -> None:
    """D7 at the index layer: no `tags` key may be a reserved tag name.

    This is the layer a hand-authored PR passes through, and the only one —
    `schema/root.schema.json`'s `propertyNames` documents the same intent but
    cannot express the full rule. Every offending key is listed, not just the
    first, so one PR round-trip fixes them all.
    """
    reserved = sorted(tag for tag in root.tags if is_reserved_tag(tag))
    if reserved:
        raise ValidationError(
            "reserved tag name(s) in tags: "
            + ", ".join(repr(tag) for tag in reserved)
            + f" — the {_RESERVED_TAG_PREFIX}* prefix and the canonical "
            "sha256./sha384./sha512.<hex> forms are reserved (D7)"
        )


def check_repository_allowlisted(repository: str, allowed_hosts: frozenset[str]) -> None:
    """G-03: `repository`'s host must be one of `allowed_hosts`.

    `allowed_hosts` is this deployment's committed registry-host policy
    (`core/policy.py`, `.github/index-policy.json`), loaded once by
    `cli/_wiring.py` and passed down — deliberately a required argument with
    no default rather than a constant compiled in here, so no caller can
    silently run G-03 against a policy nobody stated (OCX's index is one
    format, many copies; the public index's `ghcr.io` is not a corporate
    copy's Harbor/Artifactory host).

    Pure string parsing only (`urllib.parse`, no regex needed for the
    scheme/host split) — this function never touches a `RegistryPort`, so it
    is structurally impossible for it to make a network call. Callers must
    run this **before** any `RegistryPort` call (SSRF ordering, BD-1).
    """
    parsed = urlsplit(repository)
    if parsed.scheme != "oci" or not parsed.netloc:
        raise ValidationError(f"repository {repository!r} is not a valid oci://<host>/<path> URI")
    host = parsed.hostname
    if host is None or host not in allowed_hosts:
        raise ValidationError(
            f"repository host {host!r} is not on this index's registry-host allowlist "
            f"{sorted(allowed_hosts)} (G-03; policy: {INDEX_POLICY_PATH})"
        )


def check_repository_shape(repository: str) -> None:
    """Validate the `<path>` portion of `oci://<host>/<path>` against
    `OCI_REPOSITORY_RE` — the N-segment grammar, never `PACKAGE_ID_RE`.
    """
    parsed = urlsplit(repository)
    path = parsed.path.lstrip("/")
    if not path or OCI_REPOSITORY_RE.fullmatch(path) is None:
        raise ValidationError(f"repository path {path!r} does not match the OCI repository grammar")


def parse_digest(raw: str) -> str:
    """`re.fullmatch(r"sha256:[a-f0-9]{64}", raw)` or `ValidationError`.

    Every digest-shaped string anywhere in the bot is validated through this
    one function before it is ever used to build a filesystem path —
    digest-hex `fullmatch` before path join, no exceptions.
    """
    if _DIGEST_RE.fullmatch(raw) is None:
        raise ValidationError(f"{raw!r} is not a valid sha256 digest")
    return raw


def cas_relpath(package_id: PackageId, digest: str, ext: str) -> str:
    """Deployed relative path (no leading `/`) of a CAS object.

    `p/<segments>/o/sha256/<hex>.<ext>` per the wire path map
    (`plan_index_v1.md`). `digest` is the full `sha256:<hex>` string; only
    the hex half appears in the path itself.
    """
    hex_digest = digest.removeprefix("sha256:")
    return f"p/{package_id}/o/sha256/{hex_digest}.{ext}"


def check_digest_self_consistent(digest: str, object_bytes: bytes) -> None:
    """CAS integrity: `object_bytes` must hash to `digest` — the bytes as
    committed, which for a tag object are the registry's own (§1). Mismatch
    is `AnomalyError` — the file's name (or the field claiming this digest)
    lies about its own content, not a routine validation failure.

    Generalizes the original `TagEntry`-shaped check below to any claimed
    digest string (fork-PR announce revamp: `Desc.readme`/`Desc.logo` blobs
    need the identical self-consistency guarantee a tag's CAS object always
    got — closing a real gap where only tag digests were ever byte-verified,
    `core/verify_claims.py` and `cli/validate.py`'s blanket per-file scan).
    """
    computed = f"sha256:{hashlib.sha256(object_bytes).hexdigest()}"
    if computed != digest:
        raise AnomalyError(
            f"content digest self-consistency violated: claimed {digest!r}, "
            f"object bytes hash to {computed!r}"
        )


def check_content_digest_self_consistent(tag: TagEntry, object_bytes: bytes) -> None:
    """CAS integrity for one `TagEntry`: `object_bytes` must hash to
    `tag.content`. Thin wrapper over `check_digest_self_consistent` — kept
    for its existing callers/tests rather than churning every call site onto
    the more general signature."""
    check_digest_self_consistent(tag.content, object_bytes)


def dangling_references(root: PackageRoot, cas_digests: frozenset[str]) -> list[str]:
    """Every `TagEntry.content` and `Desc.readme`/`Desc.logo` of `root` that
    is absent from `cas_digests`, as `"<field> -> <digest>"` strings in root
    order -- empty when the root's closure is complete."""
    return [
        f"{field} -> {digest}" for field, digest in _references(root) if digest not in cas_digests
    ]


def _references(root: PackageRoot) -> list[tuple[str, str]]:
    """`(field, digest)` for every CAS object `root` points at."""
    references = [(f"tags[{tag}].content", entry.content) for tag, entry in root.tags.items()]
    if root.desc is not None:
        if root.desc.readme is not None:
            references.append(("desc.readme", root.desc.readme))
        if root.desc.logo is not None:
            references.append(("desc.logo", root.desc.logo))
    return references


def check_no_dangling_references(root: PackageRoot, cas_digests: frozenset[str]) -> None:
    """Every `TagEntry.content` and `Desc.readme`/`Desc.logo` must appear in
    `cas_digests` (this package's `o/sha256/` tree, per `FilePort.list_files`).

    A root pointing at a CAS object that doesn't exist is corruption, not a
    routine PR mistake -- `AnomalyError`, listing every dangling reference
    found (not just the first) so a human fixing the PR sees the whole
    picture in one pass.
    """
    missing = dangling_references(root, cas_digests)
    if missing:
        raise AnomalyError("dangling CAS reference(s): " + "; ".join(missing))


@dataclass(frozen=True, slots=True)
class ClosureCounts:
    """How complete one root's CAS closure is: distinct objects it
    `referenced`, how many are `missing` from the tree, and how many are
    present but `bad` (their bytes do not hash to their digest)."""

    referenced: int
    missing: int
    bad: int


def closure_counts(root: PackageRoot, cas: Mapping[str, bytes]) -> ClosureCounts:
    """Pure closure census of `root` against `cas` (digest -> object bytes).

    Counts distinct digests, so two tags sharing one object count once. Never
    raises: a caller that wants to refuse acts on the counts.
    """
    referenced = {digest for _, digest in _references(root)}
    present = referenced & cas.keys()
    bad = 0
    for digest in present:
        try:
            check_digest_self_consistent(digest, cas[digest])
        except AnomalyError:
            bad += 1
    return ClosureCounts(referenced=len(referenced), missing=len(referenced - present), bad=bad)


# --- PackageRoot <-> dict codec (CONTRACTS.md §5.6) -------------------------


def _owner_to_dict(owner: Owner) -> dict[str, Any]:
    """The canonical pair only — `login`/`id` (ocx `adr_index_claim_command.md`
    decision W-B, superseding `adr_forge_neutral_owners.md` D2's emit-both).

    `ocx package claim` is the other writer of this exact byte form, and it
    renders two keys. Emitting the derived pre-0.5.0 pair beside them made
    every fresh claim fail the byte-exact discipline
    (`cli/validate.py`), so the duplication ends on the write side.

    No `format_version` bump: a client MUST treat an unrecognised higher
    `format_version` as a hard error, so spending one on a governance field no
    client parses would break every deployed ocx. D2's "gated on
    `format_version`" clause is written for client-visible URL and semantic
    shape; `owners[]` is neither — `IndexRoot` models no `owners` field at all.
    The read side keeps the legacy pair (`_owner_from_dict`), which is what
    makes this invisible to an index published before 0.5.0.
    """
    return {"login": owner.login, "id": owner.id}


def _owner_from_dict(data: dict[str, Any]) -> Owner:
    """`login`/`id` win; the pre-0.5.0 `github`/`github_id` are the fallback.

    A root carrying only the legacy pair parses unchanged, which is what makes
    this migration a non-event for an index published before 0.5.0. A root
    carrying both is accepted only when they agree: the alternative is a root
    that shows one identity to a human reader and hands a different one to the
    G-19 auto-merge gate, which is a privilege-relevant divergence, not a
    formatting nit.
    """
    login = data["login"] if "login" in data else data["github"]
    owner_id = data["id"] if "id" in data else data["github_id"]
    legacy_login = data.get("github", login)
    legacy_id = data.get("github_id", owner_id)
    if legacy_login != login or legacy_id != owner_id:
        raise ValidationError(
            f"owners[] entry carries both spellings and they disagree: "
            f"login={login!r}/id={owner_id!r} vs "
            f"github={legacy_login!r}/github_id={legacy_id!r}. "
            f"The canonical pair is login/id; github/github_id is derived from it."
        )
    return Owner(login=login, id=owner_id)


def _upstream_to_dict(upstream: Upstream) -> dict[str, Any]:
    data: dict[str, Any] = {"org": upstream.org}
    if upstream.repository_url is not None:
        data["repository_url"] = upstream.repository_url
    data["disclaimer"] = upstream.disclaimer  # schema allows null here (unlike repository_url)
    return data


def _upstream_from_dict(data: dict[str, Any]) -> Upstream:
    return Upstream(
        org=data["org"],
        repository_url=data.get("repository_url"),
        disclaimer=data.get("disclaimer"),
    )


def _desc_to_dict(desc: Desc) -> dict[str, Any]:
    data: dict[str, Any] = {
        "digest": desc.digest,
        "title": desc.title,
        "description": desc.description,
        "keywords": list(desc.keywords),
    }
    if desc.readme is not None:
        data["readme"] = desc.readme
    if desc.logo is not None:
        data["logo"] = desc.logo
    return data


def _desc_from_dict(data: dict[str, Any]) -> Desc:
    return Desc(
        digest=data["digest"],
        title=data["title"],
        description=data["description"],
        keywords=tuple(data.get("keywords", ())),
        readme=data.get("readme"),
        logo=data.get("logo"),
    )


def _yank_to_dict(yank: Yank) -> dict[str, Any]:
    return {"reason": yank.reason, "at": yank.at}


def _yank_from_dict(data: dict[str, Any]) -> Yank:
    return Yank(reason=data["reason"], at=data["at"])


def _tag_entry_to_dict(entry: TagEntry) -> dict[str, Any]:
    data: dict[str, Any] = {"content": entry.content, "observed": entry.observed}
    if entry.yanked is not None:
        data["yanked"] = _yank_to_dict(entry.yanked)
    if entry.ephemeral:
        data["ephemeral"] = True
    return data


def _tag_entry_from_dict(data: dict[str, Any]) -> TagEntry:
    yanked_raw = data.get("yanked")
    yanked = None if yanked_raw is None else _yank_from_dict(yanked_raw)
    # One spelling (schema `const: true`): a `false` or `"true"` would parse
    # as durable here and still read as a marker to a human reviewer.
    if data.get("ephemeral", True) is not True:
        raise ValidationError(
            f"tag entry `ephemeral` must be JSON true when present, got {data['ephemeral']!r}"
        )
    return TagEntry(
        content=data["content"],
        observed=data["observed"],
        yanked=yanked,
        ephemeral="ephemeral" in data,
    )


def serialize_package_root(root: PackageRoot) -> bytes:
    """The exact bytes committed to `p/<ns>/<pkg>.json` — pretty-printed,
    preserving `model.PackageRoot`'s declared field order (matching
    `schema/root.schema.json`'s `required` order once `upstream` is
    omitted), plus a trailing newline. The root is the one document in this
    index whose bytes this bot authors — CAS objects beside it are the
    registry's own bytes, copied. Optimized for PR review; the root's own
    bytes are never digested.
    """
    data: dict[str, Any] = {
        "name": root.name,
        "repository": root.repository,
        "owners": [_owner_to_dict(o) for o in root.owners],
        "status": root.status,
        "deprecated_message": root.deprecated_message,
        "created": root.created,
        "desc": None if root.desc is None else _desc_to_dict(root.desc),
    }
    if root.upstream is not None:
        data["upstream"] = _upstream_to_dict(root.upstream)
    if root.superseded_by is not None:
        data["superseded_by"] = root.superseded_by
    if root.publishers:
        data["publishers"] = list(root.publishers)
    if root.source is not None:
        data["source"] = root.source
    if root.variants:
        data["variants"] = list(root.variants)
    data["tags"] = {tag: _tag_entry_to_dict(entry) for tag, entry in root.tags.items()}
    text = json.dumps(data, indent=2, sort_keys=False) + "\n"
    return text.encode("utf-8")


def parse_package_root(raw: bytes) -> PackageRoot:
    """The `dict` <-> dataclass codec's read side.

    Raises `ValidationError` on any structurally malformed input (missing
    required key, wrong JSON type). Does not re-validate shape-schema
    concerns already covered by `check-jsonschema` (regex patterns, enum
    membership) — only needs to not crash on well-formed-but-unexpected JSON
    and to fail loudly (never partially construct a `PackageRoot`) on
    malformed JSON.

    One deliberate exception to that division of labor: every `tags` key is
    checked against `TAG_NAME_RE`, the schema's own tag grammar, restated
    here (A-5). No generated pipeline runs `check-jsonschema` over a PR's
    diff, so this is the only gate a tag name passes through before it can
    reach `adapters/registry_v2.py`'s URL builders via `core/observe.py`'s
    `observe_one_tag` — a tag shaped to retarget that request (`../blobs/…`)
    is rejected here rather than relying solely on that adapter's own
    percent-encoding.
    """
    try:
        parsed: Any = json.loads(raw)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise ValidationError(f"malformed root JSON: {exc}") from exc
    if not isinstance(parsed, dict):
        raise ValidationError("root JSON must be a JSON object")
    data = cast("dict[str, Any]", parsed)
    try:
        owners = tuple(_owner_from_dict(o) for o in data["owners"])
        desc_raw = data["desc"]
        desc = None if desc_raw is None else _desc_from_dict(desc_raw)
        upstream_raw = data.get("upstream")
        upstream = None if upstream_raw is None else _upstream_from_dict(upstream_raw)
        superseded_by = data.get("superseded_by")
        source = data.get("source")
        publishers = _publishers_from_raw(data["publishers"]) if "publishers" in data else ()
        # An absent key and an empty array both mean "no variants"; the
        # serializer only ever emits the former, so `[]` on the wire
        # round-trips to an omitted key. That normalization is deliberate —
        # one spelling for one state — and is exactly what the byte gate
        # rejects a hand-authored `"variants": []` for.
        variants = tuple(data.get("variants") or ())
        tags = {name: _tag_entry_from_dict(t) for name, t in data["tags"].items()}
        bad_tag_names = sorted(name for name in tags if TAG_NAME_RE.fullmatch(name) is None)
        if bad_tag_names:
            raise ValidationError(
                "tag name(s) do not match the OCI distribution tag grammar "
                "(schema/root.schema.json's tags.propertyNames.pattern): "
                + ", ".join(repr(name) for name in bad_tag_names)
            )
        return PackageRoot(
            name=data["name"],
            repository=data["repository"],
            owners=owners,
            status=data["status"],
            deprecated_message=data["deprecated_message"],
            created=data["created"],
            desc=desc,
            upstream=upstream,
            superseded_by=superseded_by,
            publishers=publishers,
            source=source,
            variants=variants,
            tags=tags,
        )
    except (KeyError, TypeError, AttributeError) as exc:
        raise ValidationError(f"malformed root structure: {exc}") from exc


# --- image-index CAS object ------------------------------------------------


def parse_image_index_digests(raw: bytes) -> tuple[str, ...]:
    """Every `manifests[*].digest` of one committed CAS object.

    Doubles as the document-kind gate (D4(c)): the bytes under a package's
    `o/sha256/` prefix are the registry's OCI image index, stored verbatim, so
    a CAS object that hashes correctly to its own filename but is not an image
    index is still a rejected root. Nothing here re-serializes — the returned
    digests are read out of the committed bytes, which stay untouched.

    Raises `ValidationError` on anything that is not an image index carrying a
    `manifests` list of objects with string `digest` fields. The digests
    themselves are *not* shape-checked here; the caller runs `parse_digest`
    before using one (digest-hex `fullmatch` before any path join or
    `RegistryPort` call).
    """
    try:
        parsed: Any = json.loads(raw)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise ValidationError(f"malformed CAS object JSON: {exc}") from exc
    if not isinstance(parsed, dict):
        raise ValidationError("CAS object JSON must be a JSON object")
    manifests = cast("dict[str, Any]", parsed).get("manifests")
    if not isinstance(manifests, list):
        raise ValidationError(
            "CAS object is not an OCI image index (no `manifests` list); this index "
            "records image indices only"
        )
    digests: list[str] = []
    for descriptor in cast("list[object]", manifests):
        digest = (
            cast("dict[str, object]", descriptor).get("digest")
            if isinstance(descriptor, dict)
            else None
        )
        if not isinstance(digest, str):
            raise ValidationError("image-index descriptor has no string `digest`")
        digests.append(digest)
    return tuple(digests)
