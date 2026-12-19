# Specification

> Status: `git-bolt` `2.0` specification — canonicalization profile `git-bolt-blake3-v1` is stable and permanent (§0.1). See [README.md](README.md).

For the new, one-way-compatible commit header format, see [the v3 specification](SPEC-v3.md). Historical labels and artifacts retain the exact meanings below.

## How this spec is organized (four layers)

This spec is written so machine-checked proofs (Lean 4) can link code to it. It has four layers:

1. **Core canonical object model (§1–§2):** what `b3_blob`, `b3_tree`, and `b3_commit` *are* — pure functions of stored object bytes.
2. **Overlay commitment & verifier spec (§3.1–§3.2, §5):** when a commit history *satisfies* a commitment — verifier soundness and completeness, stated in §5 in problem vocabulary (commits, trees, digests).
3. **Hook & refname policy (§3.3–§4):** operational behavior (`reference-transaction`, `bolt.missing`, digest-pinned ref names).
4. **Anchor, Notebook, and pin formats (§6):** the zero-commit-mutation formats that carry and record BLAKE3 digests outside commits.

Canonical encodings, verification outcomes, coverage reporting, and explicitly stated operational caps are normative. Descriptions of traversal order, memoization, and session-cache organization are informative reference implementation details (also summarized in [DESIGN.md](DESIGN.md)) unless expressly marked otherwise. Two terms are kept distinct throughout: a **digest pin** is an expected `b3_commit` carried in a ref name (§4) or `--expect`; a **gitlink assertion** is a `bolt-gitlink` header's claimed submodule digest (§2.2).

## 0. Conventions

The key words MUST, MUST NOT, SHOULD, and MAY in this document are to be interpreted as in RFC 2119.

Unless stated otherwise:

- All hexadecimal encodings in commit headers, refs, and CLI inputs MUST use lowercase ASCII hex (`0`–`9`, `a`–`f`). Uppercase hex MUST be rejected.
- Line endings in text headers and canonical commits are single ASCII line feeds (`0x0A`, `\n`).
- `||` denotes byte concatenation.
- `B3Digest` denotes a 32-byte BLAKE3 digest.
- "Raw object bytes" means the exact uncompressed Git object payload stored under an object ID — excluding Git's object framing header (`<type> SP <decimal-size> NUL`), storage compression, and pack/delta encoding — never a pretty-printed rendering. Git computes its native SHA-1 or SHA-256 OID over the framing header concatenated with this payload; this specification hashes the payload alone unless expressly stated otherwise. This spec applies to both **SHA-1** (`extensions.objectFormat = sha1`) and **SHA-256** (`extensions.objectFormat = sha256`) Git object-format repositories; unrecognized object formats MUST be refused, not reinterpreted.

### 0.1 Canonicalization profile (`git-bolt-blake3-v1`)

This specification defines canonicalization profile **`git-bolt-blake3-v1`**, which pins:

- The three `BLAKE3_derive_key` context strings in §1 (`"git-bolt 2026-11-28 file"`, `"git-bolt 2026-11-28 directory"`, and `"git-bolt 2026-11-28 commit"`);
- The canonical blob, tree (including gitlink `0x01`/`0x02`/`0x03` tagging), and commit encodings in §2; and
- The `bolt-tree` / `bolt-parent` / `bolt-gitlink` overlay interpretation in §3.

**Header-token mapping and upgrade rules:**

- The existing commit-header algorithm token **`blake3`** maps **permanently** to profile `git-bolt-blake3-v1`.
- Any future incompatible change to canonical encoding, domain-separation strings, or overlay semantics MUST allocate a distinct profile identifier AND a distinct commit-header algorithm token (for example, `blake3-v2`).
- Verifiers MUST check the header algorithm token before interpreting a commitment and MUST NOT conflate commitments from different profiles; a verifier that only implements `git-bolt-blake3-v1` treats headers carrying unknown algorithm tokens as unsupported rather than verifying them under `git-bolt-blake3-v1` rules.
- Machine-readable conformance test vectors for `git-bolt-blake3-v1` (raw hex Git object payloads, object kinds, explicit `target_sha1`, expected canonical bytes, expected digests, and negative rejection cases) are published in [`vectors/v1.json`](vectors/v1.json) for SHA-1 repositories and in [`vectors/v1-sha256.json`](vectors/v1-sha256.json) for SHA-256 repositories, and verified in `tests/conformance.rs`. `v1-sha256.json` uses the same layout with `"object_format": "sha256"`, `target_oid`, and `objects[].oid` in place of `target_sha1` and `objects[].sha1`; a vector MAY name its `v1.json` counterpart in `sha1_vector` with `sha1_digest_relation` set to `equal` or `differs`, following §5.1 (digests agree unless kept bytes name native object IDs or an unasserted gitlink changes from `0x01 || sha1[20]` to `0x03 || sha256[32]`).

### 0.2 Assumptions

Every guarantee in this spec is conditional on exactly these assumptions — nothing else is taken as given:

1. **Hash function:** BLAKE3 `derive_key` is a deterministic function of (context, input); all binding/uniqueness claims are conditional on its 256-bit collision and second-preimage resistance. (BLAKE3's compression function itself is verified separately in `blake3-servil`; it is not re-proved here.)
2. **Object-store oracle:** object reads return the true bytes stored under the requested ID, with replace-refs disabled (`GIT_NO_REPLACE_OBJECTS=1` is a protocol requirement, not a hardening option) and no lazy-fetch substitution during a verification run.
3. **Local shallow boundary:** the contents of `.git/shallow` are a local declaration by the repository owner; they are not authenticated by anything in this spec (see the weaker shallow guarantee in §5.1).

## 1. Hash function and domain separation

Every hash in git-bolt uses BLAKE3 `derive_key` mode (`BLAKE3_derive_key(context, input)`) with a 32-byte output.

The date `2026-11-28` embedded in each context string is a fixed version label, not a release date or timestamp. Implementations MUST use these exact ASCII strings:

| Constant | Context string | Input |
|---|---|---|
| `CTX_FILE` | `"git-bolt 2026-11-28 file"` | Raw blob bytes |
| `CTX_DIR` | `"git-bolt 2026-11-28 directory"` | `CanonicalTree` bytes (§2.2) |
| `CTX_COMMIT` | `"git-bolt 2026-11-28 commit"` | `CanonicalCommit` bytes (§2.3) |

## 2. Canonical object model

### 2.1 Blob (`b3_blob`)

`b3_blob = BLAKE3_derive_key(CTX_FILE, raw_blob_bytes)`

### 2.2 Tree (`CanonicalTree` and `b3_tree`)

A `CanonicalTree` is the concatenation of zero or more sorted entries.

Entry validation rules:

- Mode: ASCII octal digits (`'0'`–`'7'`) representing a valid 16-bit POSIX mode (`<= 0o177777`) whose Git `canon_mode()` classification agrees with `git-bolt`. Leading `'0'` digits from stock Git trees MUST be stripped (for example, `040000` becomes `40000`). Valid modes are exact `40000` (directory), exact `160000` (gitlink / submodule), `S_IFREG` (`100000`–`107777`, including standard `100644`, `100755`, and historical `100664`), and `S_IFLNK` (`120000`–`127777`, including standard `120000`). Modes outside those exact classes — including modes whose Git `canon_mode()` classification differs (such as `0`, `644`, `10064`, or `1000000`) and non-canonical directory/gitlink permission bits (such as `40755` or `160755`) — MUST be rejected fail-closed as malformed.
- Name: MUST be non-empty, MUST NOT be `.` or `..`, and MUST NOT contain `/` (`0x2F`) or NUL (`0x00`).
- Sorting and uniqueness: entries MUST be strictly ascending under Git's tree sort order (raw byte comparison where directory entries with mode `40000` sort as if suffixed with `'/'`). Duplicate raw entry names MUST be rejected even when non-adjacent in sort order (for example, file `"a"`, file `"a.c"`, directory `"a"`).
- Maximum recursion depth while traversing trees MUST be bounded at `4096`; cycles or deeper trees MUST be rejected.

Each encoded entry has the form:

- Blob (`mode != 40000` and `mode != 160000`):
  `mode_ascii || 0x20 || name_bytes || 0x00 || b3_blob[32]`
- Directory (`mode == 40000`):
  `mode_ascii || 0x20 || name_bytes || 0x00 || b3_tree[32]`
- Gitlink (`mode == 160000`), carrying a 1-byte tag before the target ID:
  - Unmigrated legacy SHA-1 submodule: `160000 || 0x20 || name_bytes || 0x00 || 0x01 || sha1[20]`
  - Resolved BLAKE3 submodule: `160000 || 0x20 || name_bytes || 0x00 || 0x02 || b3_commit[32]`
  - Unmigrated SHA-256 submodule: `160000 || 0x20 || name_bytes || 0x00 || 0x03 || sha256[32]`

How a verifier selects `0x01`/`0x03` vs. `0x02`: when computing the tree digest of a carrying commit, if the commit includes a `bolt-gitlink blake3 <sub_oid> <sub_b3>` header matching the gitlink's `<sub_oid>` (20-byte SHA-1 in SHA-1 repositories, 32-byte SHA-256 in SHA-256 repositories), the verifier MUST encode that entry with tag `0x02 || sub_b3`. Otherwise (including for all plain commits), the verifier MUST encode it with tag `0x01 || sha1[20]` in SHA-1 repositories or `0x03 || sha256[32]` in SHA-256 repositories.

When writing `bolt-gitlink` headers for locally checked-out submodules, a writer MUST verify the submodule commit chain before recording `<sub_b3>` so a forged submodule header is never copied into the parent commit.

`b3_tree = BLAKE3_derive_key(CTX_DIR, canonical_tree_bytes)`

### 2.3 Commit (`CanonicalCommit` and `b3_commit`)

A raw Git commit splits at the first `\n\n` into `header_bytes` and optional `body_bytes` (everything after `\n\n`). If `\n\n` is absent, `header_bytes` is the entire object and `body_bytes` is absent.

Header validation rules (applied before canonicalization):

- The first line of `header_bytes` MUST be `tree <git_oid>`. An empty `header_bytes`, a continuation line (beginning with ASCII space, `0x20`) before the `tree` line, or any other header before the `tree` line MUST be rejected.
- `header_bytes` MUST NOT contain a second line beginning with `tree `.
- Every `parent <git_oid>` line MUST directly follow the `tree` line or another `parent` line. A `parent ` line after any other line (for example, after `author` or `committer`) MUST be rejected: stock Git does not record such a line as a parent, so binding it into `b3_commit` would commit to a parent that Git does not see.
- `<git_oid>` in `tree` and `parent` lines is the repository's native lowercase hexadecimal Git object ID (40 hex characters in SHA-1 repositories; 64 hex characters in SHA-256 repositories).

A commit that fails these rules has no `b3_commit`: implementations MUST apply them before building a `CanonicalCommit`, and verifiers MUST reject such a commit as `malformed` (§3.1).

A `CanonicalCommit` is constructed from `(b3_tree, ordered parent b3_commit list, raw_commit)` as follows:

1. Emit `tree <64-hex b3_tree>\n`.
2. For each parent in commit parent order, emit `parent <64-hex b3_parent>\n`.
3. Scan `header_bytes` line by line (split on `\n`). Strip every header whose name (including its trailing space) is one of:
   - `tree `
   - `parent `
   - `bolt-tree `
   - `bolt-parent `
   - `bolt-gitlink `
   - `signet-tree ` and `signet-parent ` (headers written by the sibling `git-signet` tool)
   - `gpgsig ` and `gpgsig-sha256 `
   Along with each stripped header, strip all immediately following continuation lines beginning with ASCII space (`0x20`). As a byte transform, steps 3–5 are defined for any input: a continuation line appearing before any header line is not attached to any header and is copied unchanged, as is an otherwise empty header line. The transform itself checks no header semantics, which is why the header validation rules above come first; a commit that passed them starts with its `tree` line, so it never has a continuation line before its first header.
4. Copy every remaining header line (such as `author`, `committer`, `encoding`, `mergetag`, and any other custom headers) and its continuation lines unchanged, each followed by `\n`. Note: `mergetag` headers are not stripped; if a commit embeds a signed SHA-1 merge tag, that raw `mergetag` block remains part of the canonical commit bytes.
5. Body and trailing newline:
   - If `body_bytes` is present (including empty `body_bytes = ""`), emit `\n` followed by `body_bytes` verbatim (preserving whether `body_bytes` ends with `\n` or not).
   - If `body_bytes` is absent (no `\n\n` separator in `raw_commit`), `header_bytes.split('\n')` emits any trailing empty element as a blank line, and if at least one header line or parent line was emitted, strip the single trailing `\n`.

Note on tree mode classification: exact octal mode `40000` is classified as a directory (`tree` object), exact octal mode `160000` is classified as a gitlink (submodule), `S_IFREG` (`100000`–`107777`) and `S_IFLNK` (`120000`–`127777`) modes are hashed as `blob` objects (failing closed if the target object is not a blob), and any other mode (which Git's `canon_mode()` classifies differently from a blob) MUST be rejected as malformed.

Note on `bolt-gitlink` headers: every `bolt-gitlink` header on a carrying commit MUST match at least one `160000` gitlink entry in that commit's tree; unmatched `bolt-gitlink` headers are rejected as `malformed`.

`b3_commit = BLAKE3_derive_key(CTX_COMMIT, canonical_commit_bytes)`

## 3. Overlay headers and verification

*Peeling, defined once:* `peel(obj)` follows annotated tag objects (validating each tag's declared target type against its target's actual type, rejecting cycles and chains longer than 64 tags) until a non-tag object; it is undefined (a peel error) on type mismatch, cycles, overlong chains, or missing objects. In commit-chain verification (§3.2), verification of a tag is verification of `peel(tag)` only; no tag-object field is bound by `b3_commit` (§5.1). (Signed anchor-tag verification additionally checks tag signatures, tag-name headers, and body trailers per §6.1.) The *order* of the verification walk (breadth-first, depth-first, or any other) cannot change any verification outcome or reported coverage set: outcomes are a function of the stored objects, the shallow set, and the expected digest (if any) alone.

### 3.1 Commit headers

In the rules below, `<git_oid>` is the repository's native lowercase hexadecimal Git object ID (40 hex characters in SHA-1 repositories; 64 hex characters in SHA-256 repositories). A commit is classified by its `bolt-*` headers:

- Plain commit (`status: absent`): contains no `bolt-tree`, `bolt-parent`, or `bolt-gitlink` headers of any algorithm. (Under frozen `git-bolt-blake3-v1`, a `bolt-links` header is NOT a v1 overlay header: §2.3 copies it verbatim as ordinary commit bytes bound by H1, and a commit carrying only `bolt-links` has H1 status `absent`; see `SPEC-v3.md` for `git-bolt-blake3-v3`.)
- Carrying commit (`status: verified` once checked): contains exactly one `bolt-tree blake3 <tree_oid> <64-hex b3_tree>` whose `<tree_oid>` equals the commit's `tree` line, one `bolt-parent blake3 <64-hex b3_parent>` line per `parent` line (in parent order), and zero or more `bolt-gitlink blake3 <sub_oid> <64-hex sub_b3>` lines (conflicting duplicate entries for the same `<sub_oid>` MUST be rejected).
- Stale commit (`status: stale`): contains one `bolt-tree blake3 <tree_oid> <b3_tree>` whose `<tree_oid>` does NOT equal the commit's `tree` line, and whose `bolt-parent` count matches the commit's `parent` count. Repeating `<tree_oid>` lets verifiers distinguish a commit amended without the hook active (non-carrying in transparent mode, rejected by strict callers via `require_verified()`) from a corrupted tree.
- Unsupported-only commit (`status: unsupported`): contains no `blake3` v1 headers, and one or more `bolt-tree`, `bolt-parent`, or `bolt-gitlink` headers whose algorithm token is valid ASCII graphic text other than `blake3` (for example, `blake3-v2`).

**Mixed recognized and unrecognized headers:** If a commit carries BOTH `blake3` headers and companion `bolt-*` headers for one or more unrecognized algorithm tokens:
- Any valid supported `blake3` commitment yields `status: verified` while reporting the unrecognized companion tokens separately (`unknown_companion_algorithms`), so a policy requiring `git-bolt-blake3-v1` may accept it or inspect companion tokens as needed.
- Any malformed `blake3` header set (`status: malformed`) or digest mismatch (`status: digest_mismatch`) MUST fail EVEN WHEN unrecognized companion algorithm headers are also present.
- Missing or unreadable Git objects MUST be reported as a store error distinct from `CommitmentStatus` so strict callers always distinguish incomplete verification from cryptographic or structural failures.

The literal token `blake3` maps permanently to profile `git-bolt-blake3-v1` (§0.1); unrecognized algorithm payloads do not require UTF-8 validity, though their algorithm token itself MUST be non-empty ASCII graphic characters. Any `bolt-parent` or `bolt-gitlink` header without a `bolt-tree` header, duplicate `bolt-tree blake3` headers, or mismatched `bolt-parent` count (even on a stale commit) MUST be rejected as `malformed`.

When commit stamping is enabled on a v1/v2 writer (historical behavior; v3 writers emit only `bolt-links blake3-v3` per `SPEC-v3.md`), inserting headers into a new local commit placed them immediately after the `committer ` header block (including any space-prefixed continuation lines, or at the end of headers if `committer ` is absent), replacing prior `bolt-*` headers while preserving unrelated headers intact. Already-carrying commits are left untouched without modifying or re-verifying any signature they carry. For non-carrying signed commits stamped by hooks with the default `bolt.resign = true`, git-bolt cryptographically verifies the native signature (`gpgsig` in SHA-1 repositories, `gpgsig-sha256` in SHA-256 repositories), inserts the stamp header, and re-signs with the same key (§5.2); when `bolt.resign = false`, a commit carries a foreign signature header, re-signing fails, or stamping is invoked via the non-resigning library API, the original commit bytes and signature coverage are preserved untouched. Annotated tag objects are never modified.

### 3.2 Chain verification algorithm

Starting from a target object (peeling up to 64 annotated tag layers, validating each tag's declared target type against the target object's actual type before classifying non-commits, and rejecting cycles):

1. Maintain a fresh, memory-only memoization map for blobs, plain trees, and commits for the duration of the operation.
2. Perform a post-order depth-first walk from `tip`:
   - For a carrying commit:
     a. Compute `actual_tree` from the commit's `tree` object using the commit's `bolt-gitlink` map (rejecting unmatched `bolt-gitlink` entries as `malformed`). If `actual_tree != expected_tree`, fail.
     b. Compute and memoize `b3_commit` using `expected_tree` and `expected_parents`.
     c. If `allow_shallow` is true and the commit's `<git_oid>` appears in `.git/shallow`, stop walking its parents (recording that a shallow graft was reached).
     d. Otherwise, for each `(parent_oid, expected_parent_b3)` pair, compute `actual_parent_b3` (which walks any plain ancestor history once if the parent is not carrying) and fail if `actual_parent_b3 != expected_parent_b3`. Enqueue `parent_oid` if not yet visited.
   - For a plain or stale commit: read its tree object to report legacy gitlink submodule coverage, and unless stopped at a permitted shallow graft, enqueue all `parent` commits to check whether any carrying commits exist deeper in history.
3. If an expected BLAKE3 tip digest was supplied (via `--expect` or a refname pin) or explicitly requested by the caller, compute `tip`'s `b3_commit` if not yet memoized and fail if it differs.

**Raw objects required & verification coverage reporting:**
- Recomputing and verifying a commit requires reading: (a) every reachable commit object up to root commits (or `.git/shallow` grafts when `allow_shallow = true`), (b) every tree and subtree object of verified carrying commits (plus trees of plain ancestors when computing a parent digest), and (c) every blob object referenced by those trees. Missing or unreadable objects cause an explicit store error (incomplete verification).
- Verification results report **ancestry coverage** per target tip (`CompleteToRoots` vs. `ShallowBoundary { grafts }`), including across shared multi-ref sessions (`VerifySession`) on cache hits and regardless of tip verification order.
- Verification results report **submodule coverage** for the target commit's tree using three distinct counters:
  1. Legacy gitlinks (Rust 1.x field `legacy_sha1_gitlinks`; JSON key `legacy_sha1_gitlinks` on SHA-1 repos and `legacy_sha256_gitlinks` on SHA-256 repos): `mode 160000` entries encoded with legacy `0x01 || sha1[20]` or `0x03 || sha256[32]` (partial coverage — no BLAKE3 binding).
  2. `asserted_blake3_gitlinks`: `mode 160000` entries encoded with `0x02 || sub_b3` bound in the verified superproject tree via `bolt-gitlink`, without inspecting the submodule's own raw objects.
  3. `verified_submodules`: submodules whose own raw objects were independently verified locally against `sub_b3` (via `verify_checked_out_submodules` / `git bolt check --verify-submodules`).

### 3.3 `reference-transaction` hook and `bolt.missing` policy

In the `prepared` phase, Git passes lines of the form `<old_id> <new_id> <refname>` separated by exact ASCII spaces (`0x20`) on stdin (capped at 64 MiB), where `<old_id>` and `<new_id>` are each either a lowercase hex `<git_oid>` matching the repository's object format (40 hex for SHA-1, 64 hex for SHA-256) or `ref:<non-empty-target>`. Malformed lines or format mismatches MUST fail the transaction. (*Note:* when `bolt.notebook = true`, the hook also records and checks every verified commit, tree, and blob in the session — plus direct tree/blob refs — against the local Notebook per §6.2.)

Read `bolt.missing` verbatim from repository config (stripping only Git's trailing line terminator; surrounding whitespace is rejected). Default is `ignore`; valid values are `ignore`, `warn`, and `error`; any other value fails. After validating transaction stdin lines, apply the index-ref rule in §6.4 rule 5: direct updates to exact `refs/bolt/index` are skipped, while any symbolic ref update targeting or naming `refs/bolt/index` MUST fail. For each remaining update whose target changes to a non-zero object ID:

1. Extract any optional digest pin from `<refname>` (§4).
2. In a non-bare repository, local/operational refs are `HEAD`, `AUTO_MERGE`, names ending in `_HEAD` with no `/`, `refs/heads/*`, `refs/stash`, `refs/notes/*`, `refs/bisect/*`, `refs/rewritten/*`, and `refs/jj/*`. No other refs are local/operational. This distinction affects only the missing-header policy in step 5, not digest pins or chain verification.
3. Peel the target object to a commit. If peeling reports a non-commit target (`NotACommit`), fail if a digest pin is present and otherwise ignore. Any other peel error (such as a tag type mismatch, tag cycle, or missing object) MUST fail.
4. Run chain verification (§3.2) with `allow_shallow = true`. A plain tip does not exempt its ancestors from verification, even for a local branch with `bolt.missing = ignore`. A previous Notebook observation of a Git object ID alone is not evidence that verification can stop there.
5. If the peeled tip commit is not a carrying commit and the ref is NOT a local/operational ref (that is, any remote-tracking ref `refs/remotes/*`, tag `refs/tags/*`, `refs/replace/*`, or any ref in a bare repository):
   - `ignore`: allow.
   - `warn`: print a warning to stderr and allow.
   - `error`: abort the transaction.

## 4. Optional digest-pinned ref names

To parse an optional commit pin from a ref name:

1. Split the ref name on `'/'` into path segments, and split each segment on `'.'` or `'+'` into tokens.
2. For any token starting with `"blake3-"`, let `payload` be the remainder:
   - If `payload` is exactly 64 ASCII hex characters, decode it strictly as lowercase hex (rejecting uppercase). If multiple pins appear in the same ref name and disagree, reject.
   - Otherwise, reject as a malformed pin if `payload` has length `>= 8` consisting exclusively of ASCII hex digits, OR begins with `>= 8` ASCII hex digits followed by `'-'`, `'~'`, `'^'`, `'@'`, or `':'`, OR contains any `'~'`/`'^'`/`'@'`/`':'`/`'-'`-separated segment of length `>= 40` consisting exclusively of ASCII hex digits (catching truncated/mistyped hashes and double-hyphen prefixes while allowing descriptive hyphenated branch names such as `blake3-migrate-hashing-subsystem-to-new-streaming-api`).
3. If a valid pin was found and the ref string contains `'^'`, `'~'`, or `".."`, reject as an ambiguous revision walk. Digest-pinned refs MUST be direct refs (symbolic targets under a pinned refname are rejected).

When enforced on an annotated tag ref (such as `refs/tags/v1.0+blake3-<64-hex>`), the pin binds the peeled target commit's `b3_commit` ID.

## 5. What a Git Bolt commitment binds (and reliance boundaries)

A verified `b3_commit` digest supports specific content-integrity claims and leaves other security claims outside its scope. Integrators MUST understand this boundary so they do not over-rely on a commit digest for claims that require separate authenticated evidence.

### 5.1 Commit scope, replacement, stripped headers, and tag peeling

Given a verified `b3_commit = H`:

- **Bound by `H` (256-bit BLAKE3 collision resistance):**
  - Every blob in the commit's tree (`CTX_FILE`) and the complete sorted directory hierarchy (`CTX_DIR`), including normalized octal file modes and validated non-duplicate entry names (§2.1–§2.2).
  - The ordered list of parent commits (`parent <64-hex b3_parent>`), recursively binding ancestor trees and commits down to the root commits — **except** where verification stops at a `.git/shallow` graft under `allow_shallow = true` (use `--no-shallow` to require roots). A shallow graft yields a strictly **weaker guarantee**: the graft commit's own tree and headers remain bound, but its ancestry below the graft is explicitly *not* covered, and missing parent objects are acceptable if and only if the graft commit itself is listed in `.git/shallow` (whose contents are a local, unauthenticated declaration; §0.2). When `allow_shallow = true` encounters a plain shallow graft below a carrying commit, that branch's `bolt-parent` edge cannot be recomputed above the graft; callers requiring complete parent-edge verification across plain history MUST pass `--no-shallow`.
  - Every non-stripped commit header verbatim (`author`, `committer`, `encoding`, `change-id`, `mergetag`, and any other unstripped custom header) and the exact raw commit message body bytes, including whether a trailing `\n` is present (§2.3). Note that `mergetag` is **not** stripped, so any embedded signed SHA-1 merge tag remains part of `CanonicalCommit`.
  - Submodule gitlink entries (`mode 160000`), with an explicit coverage distinction:
    - If a matching `bolt-gitlink blake3 <sub_oid> <sub_b3>` header is present, the canonical tree encodes `0x02 || sub_b3`. Verifying the superproject alone proves that `b3_tree` commits to that **asserted** `<sub_b3>` value; it does **not** verify the submodule's own raw objects unless the submodule repository is independently checked out and verified.
    - Otherwise (plain commits or submodules without a `bolt-gitlink` header), the canonical tree encodes `0x01 || sha1[20]` (SHA-1 repositories) or `0x03 || sha256[32]` (SHA-256 repositories), binding only the unmigrated Git submodule commit ID.
- **NOT bound by `H`:**
  - **Raw Git `tree` and `parent` IDs:** these are replaced by `b3_tree` and `b3_parent` in `CanonicalCommit`. Any two raw Git commit objects whose canonical trees, ordered parent `b3_commit`s, non-stripped headers, and message bodies agree map to the same `b3_commit` (for example, a plain commit and its `bolt-tree`/`bolt-parent`-carrying counterpart, or a SHA-1 repository migrated to SHA-256 without unasserted submodules; note that an unasserted submodule changes from `0x01 || sha1[20]` to `0x03 || sha256[32]` across object formats, and adding or removing a `bolt-gitlink` assertion changes legacy `0x01`/`0x03` to `0x02 || b3_commit`).
  - **Overlay headers:** `bolt-tree`, `bolt-parent`, `bolt-gitlink`, `signet-tree`, and `signet-parent` (and their continuation lines) are stripped by exact header-name prefix regardless of algorithm token. Adding or removing `bolt-tree`, `bolt-parent`, `signet-tree`, or `signet-parent` headers never changes `b3_commit` (provided the commit remains otherwise valid and its effective tree/parent digests are unchanged). Adding, removing, or modifying a `bolt-gitlink` header changes `b3_tree` and `b3_commit` whenever it changes the effective gitlink assertion map for a referenced submodule OID (§2.2); adding or removing an identical duplicate assertion leaves that map unchanged, while conflicting duplicate assertions are malformed. Under frozen `git-bolt-blake3-v1`, `bolt-links` is **not** stripped and remains part of `CanonicalCommit` (`SPEC-v3.md`).
  - **Signature headers:** `gpgsig` and `gpgsig-sha256` (and their continuation lines) are stripped. An unsigned commit, a GPG-signed commit, and an SSH-signed commit by a different key share the exact same `b3_commit`.
  - **Annotated tag objects:** `peel_to_commit` peels up to 64 annotated tag layers to the target commit (§3.2). Consequently, `b3_commit` binds **none** of an annotated tag's own fields — not the tag name, tagger identity, tag timestamp, tag message, or tag signature. Even on a digest-pinned annotated tag (`refs/tags/v1.0+blake3-<64-hex>`), the pin binds the peeled target commit's `b3_commit`, not the tag object wrapper.

### 5.2 Binding independent signature and approval evidence to the same raw commit

Because `b3_commit` strips `gpgsig` and `gpgsig-sha256`, it proves content integrity only — never signer identity, key identity, or human/CI approval. Integrators combining `git-bolt` with signatures or approvals have two distinct patterns with different security properties:

1. **Direct BLAKE3 attestation (recommended):** Sign an explicit, domain-separated statement (for example, an in-toto/DSSE attestation, release manifest, multisig approval, or post-quantum signature) that binds the **signer/key identity**, any **policy claims** (§5.3), and **`b3_commit = H`**. On verification, check the signature against `H` and locally recompute `b3_commit` from the **exact raw commit and tree objects** consumed by the build or deployment. Because the signature directly covers 256-bit BLAKE3 `H`, even a complete SHA-1 collision break cannot substitute different canonical content covered by the profile (noting that raw commits differing only in omitted headers such as `gpgsig` share `H`, and legacy `0x01` gitlinks bind only the submodule SHA-1; a consumer requiring literal raw-object byte identity can additionally authenticate a digest of the exact raw commit bytes and verify it against the bytes consumed).
2. **Legacy commit signature (`gpgsig` / `gpgsig-sha256`) on the raw commit:** Stock Git signatures sign raw commit bytes (excluding the signature header itself). Because multiple distinct raw commits (e.g., signed vs. unsigned or carrying) can share one `b3_commit`, and because mutable refnames can move between steps, a verifier MUST NOT resolve a ref name separately for signature verification and digest verification. Instead, read the raw commit bytes **once** by immutable object ID, verify the signature against those exact raw commit bytes, and compute/verify `b3_commit` from those **same raw commit bytes**. When a hook stamps a non-carrying signed commit under the default `bolt.resign = true`, `git-bolt` cryptographically verifies the native signature (`gpgsig` in SHA-1 repositories; `gpgsig-sha256` in SHA-256 repositories), inserts its commitment header (`bolt-links blake3-v3` on v3 writers; `bolt-tree`/`bolt-parent`/`bolt-gitlink` on historical v1/v2 writers), and re-signs with the same key so the new signature covers the inserted commitment as well; when a commit is already carrying, `bolt.resign = false`, re-signing fails, or the commit carries a foreign signature header (`gpgsig-sha256` in a SHA-1 repo or `gpgsig` in a SHA-256 repo), `git-bolt` leaves the original commit bytes and existing signature coverage unchanged.

### 5.3 Separate claims requiring authenticated bindings

`b3_commit` does **not** bind any of the following claims; any policy enforcing them MUST supply separate authenticated evidence binding the claim together with `b3_commit`:

- **Repository identity:** `b3_commit` contains no repository URL, organization, or tenant identifier. A verified commit from an attacker's fork or an unrelated repository produces the identical `b3_commit` (cross-repository replay). Likewise, `signed-tag <owner/repo>` (§6.3) delegates signature verification to stock `git verify-tag` with no per-repository key scoping: any key Git is configured to accept (`gpg.ssh.allowedSignersFile`, OpenPGP keys, or X.509 certificates) can satisfy `signed-tag` across repositories unless the caller separates signers into separate Git configurations or CI jobs.
- **Branch identity:** `b3_commit` contains no branch name (`main` vs. `staging` vs. `experimental`) and provides no monotonicity or rollback prevention on mutable branches.
- **Release-tag identity:** `b3_commit` contains no tag name, version string, or annotated tag metadata. An adversary who controls an unsigned Git host can rename `v1.0.0-rc1+blake3-<H>` to `v1.0.0+blake3-<H>` and `git-bolt` will still verify `H`.
- **Ordered-stack and review approval:** Although `b3_commit` commits to the ordered parent DAG, it does not attest which base commit a reviewer inspected, whether each commit in an ordered stack was individually approved for a target branch, or whether CI passed. Furthermore, server-side **Squash and Merge** synthesizes a new commit with a different `b3_commit` (retaining only `b3_tree` equivalence, not commit-chain continuity).

**Digest-bound tags (`<tag>+blake3-<64-hex>`):** For releases, dependency pins, and CI pipelines operating over stock Git hosts, digest-bound tags such as `v1.2.3+blake3-<64-hex>` (§4, [ADVANCED.md](ADVANCED.md#4-digest-bound-tags-tagblake3-64-hex)) are valid Git tag names and valid SemVer build metadata, require zero server changes, and are checked by the `reference-transaction` hook during `git fetch` as well as by `git bolt verify`, `git bolt verify history` (alias `check`), and `git bolt fsck` even while a repository stays in default `bolt.missing = ignore` mode. For signed releases with plain SemVer names, see §6.1; a name pin and a `Bolt-Commit:` trailer MUST agree when both are present (§6.1 rule 4). Be explicit about the reliance boundary: `git-bolt` enforces that the fetched commit matches `<64-hex>`, while reliance on the mapping from `(repository, release version)` to the string `v1.2.3+blake3-<64-hex>` comes from whichever authenticated channel delivered that tag string (such as a signed release announcement, signed attestation, or pinned manifest).

### 5.4 Local-inspection scope vs. claims about a host

A `git-bolt` verification run describes **only the exact objects read from the local object store during that invocation** (bounded by `.git/shallow` grafts when `allow_shallow = true` and excluding uninspected submodule repositories).

Passing `git bolt verify history` (alias `check`) or `git bolt fsck` locally makes **no claim** about:

- What a remote Git host serves to other clients (split-view / equivocation attacks);
- What the host serves at a later time (time-of-check/time-of-use ref changes or rollbacks); or
- Whether the local store was modified between a fetch and a subsequent build unless verification runs over the exact commit/tree consumed by the build.

Any claim about what a remote host serves requires authenticated evidence from that host or independent observers — such as host-signed ref advertisements/receipts, host-issued OIDC/SLSA build provenance, or an append-only transparency log / multi-vantage witness monitoring advertised refs.

## 6. Anchors, Notebook & Lookup Index formats (zero commit mutation)

The canonical `git-bolt-blake3-v1` object digests (§1–§2) are unchanged and work identically on plain untouched Git repositories without `bolt-*` commit headers. Layer 4 adds three strictly parsed text formats (§6.1–§6.3) plus the binary `GBIX` v1 commit lookup index (§6.4) over those exact digests:

### 6.1 Signed BLAKE3 anchor tags (`Bolt-Tree:` and `Bolt-Commit:`)

An annotated or signed Git tag object carries its canonical single-commit tree digest and full-history commit digest as trailer lines in the tag message body (strictly before any signature armor delimiter `-----BEGIN `):

```text
Bolt-Tree: blake3:<64-lowercase-hex>
Bolt-Commit: blake3:<64-lowercase-hex>
```

Normative verification rules:
1. Ignore all bytes at and after the first line starting with `-----BEGIN ` (so unsigned text appended after signature armor cannot spoof or inject a trailer).
2. Duplicate `Bolt-Tree:` or duplicate `Bolt-Commit:` lines before signature armor, or any malformed line, MUST be rejected.
3. The tag object's signed `tag <name>` header MUST exactly equal the ref name stripped of `refs/tags/` (rejecting server-side tag-rename spoofing).
4. If the tag name ALSO carries a §4 digest pin (`+blake3-<64-hex>`, `/blake3-<64-hex>`, or `.blake3-<64-hex>`), it commits strictly to `b3_commit` and MUST agree with `Bolt-Commit:` when present (and in shallow `--tree-only` mode MUST be accompanied by a matching signed `Bolt-Commit:` body trailer).
5. In default full-history verification, recompute `b3_tree` (when `Bolt-Tree:` is present) and `b3_commit` (when `Bolt-Commit:` or a §4 name pin is present) of the peeled target commit (§2) and verify exact equality. In shallow `--tree-only` mode, `Bolt-Tree:` MUST be present and match the freshly computed `b3_tree`.
6. Signature verification delegates directly to Git's native `git verify-tag` (supporting SSH, OpenPGP, and X.509 via the user's or CI runner's Git configuration; `git-bolt` owns no key files). Signatures are checked on exact immutable tag OIDs before parsing trailers so unsigned or unauthorized decoy tags cannot DoS a valid signed tag.

### 6.2 Local append-only observation Notebook (`# git-bolt-notebook-v1`)

A 256-way sharded directory of UTF-8 TSV files (default `~/.local/share/git-bolt/notebook/<00..ff>.tsv`, shard selected by the first byte of `<git-oid>`, mode `0700` dir / `0600` files on Unix; explicit single `.tsv` files are also supported):

```text
# git-bolt-notebook-v1
<kind>\t<git-oid>\t<64-lowercase-hex-blake3>
```

where `<kind>` is one of `blob`, `tree`, or `commit`, and `<git-oid>` is 40 lowercase hex (SHA-1) or 64 lowercase hex (SHA-256). Blank lines and `#`-prefixed comments after line 1 are ignored; truncated 0-byte existing files MUST be rejected. Duplicate `<git-oid>` rows with either a different BLAKE3 digest or a different `<kind>` (cross-type OID reuse) MUST be rejected as a disagreement (exit `2`; only two distinct objects hashed by Git to one Git ID constitute proof of a hash collision, exit `4`). Concurrent writers MUST acquire an exclusive OS directory advisory lock, reload and verify all touched shards BEFORE writing any shard (failing atomically with zero partial writes on collision), and refuse symlink targets.

### 6.3 External pin policy (`.bolt/policy`) and lockfile (`.bolt/pins.lock`)

Workflow YAML files (`.github/workflows/*.yml` and `.github/workflows/*.yaml`) are strictly read-only — `git-bolt` never writes into workflow YAML. Default `.bolt/policy`, `.bolt/pins.lock`, and `.github/workflows` paths are resolved relative to the repository worktree root.

- **Policy file (`.bolt/policy`, header `# git-bolt-policy-v2`):** Human-authored line-oriented policy:
  ```text
  # git-bolt-policy-v2
  unlisted = error | ignore
  signed-tag <owner/repo> [tree|commit]
  pin <owner/repo> [tree|commit]
  ```
  - `unlisted` defaults to `error`; duplicate `unlisted`, duplicate `signed-tag <repo>`, duplicate `pin <repo>`, or unknown directives MUST fail closed.
  - Scope defaults to `tree` (fast `--depth=1` `b3_tree` verification via `git ls-remote --tags` + ephemeral shallow fetch); `commit` (or CLI `--full-history`) requires full-history `b3_commit` verification back to root. `verify pins` and `lock` share the exact same effective scope derivation (elevating to `commit` whenever either `pin <repo> commit` or `signed-tag <repo> commit` applies across any active policy layer).
  - `signed-tag` delegates signature verification directly to Git's native `git verify-tag` (zero key files or signer paths inside `.bolt/`).
  - Optional personal policy layers (`.git/bolt/policy` and `$XDG_CONFIG_HOME/git-bolt/policy`, enabled via `--personal`) compose with `.bolt/policy` by **additive AND** (a personal layer can only tighten requirements, never weaken repo policy).
- **Lockfile (`.bolt/pins.lock`, header `# git-bolt-pins-v2`):** Machine-maintained strict UTF-8 TSV:
  ```text
  # git-bolt-pins-v2
  <repo-spec>\t<git-oid>\t(tree|commit):blake3:<64-lowercase-hex>
  ```
  where `<repo-spec>` is `owner/repo` (case-insensitive, normalized to ASCII lowercase and resolved via `--github-base` or CLI `--map`) by default; raw URL remotes (`https://`, `http://`, `ssh://`, `file://`) require explicit opt-in via `--allow-custom-remotes` or CLI `--map`. Empty files, symlinks, non-regular files, and conflicting entries for the same `(repo-spec, git-oid)` MUST be rejected. `git bolt lock` MUST refuse to overwrite an existing `(repo-spec, git-oid)` with a different digest at its recorded scope (exit code `2`), MUST refuse to downgrade a `commit`-scoped entry to `tree`, and MUST preserve standalone repository entries (entries whose `<repo-spec>` is not rewritten by any scanned workflow, including signed-only repositories) while pruning obsolete SHAs of lock-governed workflow repositories on Dependabot bumps, and `verify pins` enforces policy rules against standalone entries identically to workflow entries.
- **Workflow `uses:` parser:** Tracks non-`uses:` YAML block scalars (`run: |`, including sequence-item headers `- name: |`) cleanly while failing closed on floating refs (unless ignored by `unlisted = ignore`), bare CR / Unicode line separators / C0 control characters, `${{` expressions inside `uses:`, and unsupported `uses:` forms (flow mappings/sequences `{ uses: ... }` / `[ { uses: ... } ]`, quoted `"uses":`/`'uses':`, explicit mapping keys `? uses`, block scalars `|`/`>`, empty multi-line `uses:`, or anchors/tags/aliases).

### 6.4 Unobtrusive `BLAKE3 -> Git OID` commit lookup index (`refs/bolt/index`, `GBIX` v1)

An optional, canonical, deterministic, strictly **untrusted** 256-way sharded binary commit index stored as an orphan Git commit under the hidden non-branch ref `refs/bolt/index` (invisible to working trees, `git log`, and default `git clone` refspecs). It is a pure materialized view of all commits reachable from `refs/heads/*` and `refs/tags/*` (excluding detached `HEAD`). It maps **commits only** — once a commit's native SHA-1 or SHA-256 Git OID is resolved, stock Git fetches and addresses its trees and blobs natively and `git-bolt` verifies every byte.

- **Tree layout (1-level flat root tree):**
  - Root tree contains at most 256 `100644 blob` entries named `<00..ff>` (two lowercase hex characters matching byte `0` of the 32-byte BLAKE3 digest; empty shards are omitted, and an empty repository's index uses Git's canonical empty tree). Conformant v1 writers MUST emit only `<00..ff>` `100644 blob` entries. Any entry named `<00..ff>` that is not `100644 blob`, or any duplicate `<00..ff>` name, MUST be rejected; non-`<00..ff>` root entries are ignored by v1 readers as a forward-compatibility extension point.
- **Canonical deterministic orphan commit:**
  - `refs/bolt/index` points to a parentless commit constructed directly with LF line endings, fixed `0 +0000` timestamps, and a single trailing LF after the fixed message so any two v1 writers indexing the same commit set produce the bit-for-bit identical index commit OID:
    ```text
    tree <root-tree-oid>
    author git-bolt <git-bolt@localhost> 0 +0000
    committer git-bolt <git-bolt@localhost> 0 +0000

    git-bolt index v1
    ```
- **Shard binary format (`GBIX` v1 — 8-byte endianless header, capped at `16 MiB` per shard):**
  ```text
  bytes 0..4 : magic      = "GBIX"
  byte  4    : version    = 1
  byte  5    : oid_len    = 20 (SHA-1) or 32 (SHA-256)
  byte  6    : shard_byte = 0x00..=0xff (MUST equal the <00..ff> shard filename)
  byte  7    : flags      = 0x00 (MUST be zero in v1)
  bytes 8..  : `count >= 1` fixed-width records of stride `32 + oid_len` bytes
               (`52` bytes for SHA-1; `64` bytes for SHA-256):
                 [ blake3[1..32] (31 bytes) ] [ git_oid (oid_len bytes) ] [ kinds (1 byte) ]
  ```
  - `kinds` is a non-zero bitmask: `0x01` = canonical H1 commit (§2), `0x02` = canonical `blake3-v3` H3 commit (`SPEC-v3.md`), `0x03` = both (all plain/v1/v2 commits where `H1 == H3` collapse into one row). Conformant v1 writers MUST emit only `kinds ∈ {0x01, 0x02, 0x03}`. Bits `0x04..0x80` are reserved for forward compatibility: v1 readers MUST reject `kinds == 0`, tolerate unknown higher bits on read, and filter rows by `(kinds & requested_bit) != 0` *before* ambiguity detection and candidate capping.
  - Record count is `(blob_len - 8) / (32 + oid_len)` (zero multi-byte integers, zero endianness). Shards with `blob_len <= 8` or `(blob_len - 8) % stride != 0` MUST be rejected.
- **Normative validation & security rules:**
  1. Readers MUST enforce `<= 256 KiB` bounded full root-tree enumeration (NUL-delimited, independent of caller working directory, rejecting any non-`100644 blob` or duplicate `<00..ff>` entry anywhere in the root tree while ignoring non-`<00..ff>` byte filenames) and `<= 16 MiB` bounded shard reads (verifying object type `blob` and declared size before buffering the shard body), valid header bytes (`magic`, `version == 1`, `oid_len` matching repository object format, `shard_byte` matching the requested `<00..ff>` path, `flags == 0`), non-empty exact-multiple body length, `kinds != 0`, and **strict lexicographic ascending order with zero duplicates** on the `(31 + oid_len)`-byte key `(blake3[1..32], git_oid)` across all rows. Readers ignore index commit metadata outside its root tree.
  2. Queries match H1 (`0x01`) by default (`<hex>` or `blake3:<hex>`) and H3 (`0x02`) when prefixed with `blake3-v3:`. Prefix lookups accept `8..=64` lowercase hex characters (even or odd length) and MUST fail closed on ambiguous prefixes matching more than one distinct BLAKE3 digest for the requested kind; interactive lookups cap returned candidates per digest at `8` in ascending raw OID byte order (while raw shard decoders preserve all rows losslessly). Local H1 `index lookup` falls back to scanning the local Observation Notebook (§6.2) whenever `refs/bolt/index` is absent, has no matching H1 entry, or yields only locally unavailable/policy-failing candidates (never masking exit `2`/`3`/`4`); `--hint-only` MUST fail closed if combined with `--strict` or `--allow-shallow`. Remote `index fetch` MUST require a full 64-hex (256-bit) digest, validate `--into <ref>` as a direct `check-ref-format`-valid ref under `refs/` outside `refs/bolt/` (ASCII case-insensitive) without a `+blake3-` suffix, and update `--into` atomically via compare-and-swap against its pre-fetch target. If `--into <ref>` already resolves to a commit locally and cryptographically verifies against the requested digest (and `--strict` if set), `index fetch` MAY succeed offline (`shard_bytes == 0`); during that offline probe, only policy/shallow misses or clean tip-digest inequality fall through to remote fetch (exit `3` `OwnFiles`, exit `4` `CollisionProof`, and Notebook disagreements MUST propagate immediately).
  3. **Untrusted hint boundary:** Neither local `index lookup` (default) nor remote `index fetch` may ever accept an unverified hint as valid. Every locally available candidate commit MUST be cryptographically verified to produce the exact 256-bit BLAKE3 digest (rejecting shallow histories by default unless `--allow-shallow` is passed to `index lookup`); JSON output emits bare 64-hex `"blake3"` alongside `"kind"` (`"blake3"` or `"blake3-v3"`) and distinguishes exact 256-bit caller queries (`"exact": true`) from shorter prefix queries (`"exact": false`). Any non-policy failure (exit `2`, `3`, or `4`) during candidate verification MUST fail fast and must never be masked or downgraded to exit `1`, and must never create or modify any target `--into` ref or `.git/FETCH_HEAD`.
  4. **Incremental build consistency:** `index update` MUST refuse shallow clones, index strictly `refs/heads/*` and `refs/tags/*`, verify inspected commits (failing closed on broken commitments and replaying any cache cuts before persisting frontier facts), write raw shard blobs with Git attribute/smudge filters disabled, separate trusted local incremental checkpoints from untrusted published refs, automatically rebuild whenever reachable history shrinks (branch/tag deletion or rewind) or an existing index contains forward-compat extensions so incremental updates and clean `--rebuild` produce the bit-for-bit identical deterministic `refs/bolt/index` commit, and publish atomically via compare-and-swap `--no-deref` ref update on `refs/bolt/index`.
  5. **Hook & audit isolation:** Strictly direct updates to exact `refs/bolt/index` alone (never any ref under `refs/remotes/`, `refs/heads/`, or `refs/tags/`) are skipped by `reference-transaction` (without touching Notebook or frontier state on index-only transactions), `fsck`, `coverage`, and `scan`; symbolic refs naming or targeting `refs/bolt/index` (including `HEAD -> refs/bolt/index`) MUST fail closed. Remote `index fetch` runs partial-clone index fetches (`--depth=1 --filter=blob:none`) inside an isolated, hook-disabled scratch repository (preserving user global transport/auth config while explicitly disabling hooks, `ext::` transport, and submodule recursion), applies the same hooks/`ext::`/submodule restrictions and suppresses `FETCH_HEAD` writes on target candidate fetches, bounds and sanitizes remote stderr, and never mutates the target repository's `promisor` / `partialclonefilter` configuration. Like `git fetch`, `index fetch` MUST refuse an `--into` branch that is checked out, being rebased, or being bisected in any worktree of the repository (a bare repository's own `HEAD` is not a checkout), unless that branch already points at a commit that verifies for the requested digest, in which case it succeeds offline without moving it.
