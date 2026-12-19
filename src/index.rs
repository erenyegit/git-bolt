//! Compact, unobtrusive, deterministic `BLAKE3 -> native Git OID` commit lookup index
//! (`refs/bolt/index`, `GBIX` v1). See `SPEC.md §6.4` for the normative wire and tree format.

use crate::cache::Scope;
use crate::canonical::{B3Digest, ContextKeys, H3Digest, sanitize_for_tty};
use crate::chain::{CommitmentStatus, VerifySession, inspect_commit_chain_in_session_oid};
use crate::error::{BoltError, FailureKind};
use crate::fsutil::{atomic_write_new_file, read_bounded_regular_bytes_opt};
use crate::git::{GitOid, GitRepo, ObjectFormat, TempDirGuard, scrubbed_git_cmd};
use crate::hex::{is_lower_hex, to_hex};
use crate::hooks::inspect_revision_links;
use crate::notebook::Notebook;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{ChildStderr, Command, Stdio};

/// Dedicated hidden Git ref storing the 256-way sharded `GBIX` v1 commit lookup index.
pub const INDEX_REF: &str = "refs/bolt/index";

/// `kinds` bitmask bit for canonical historical H1 commit digests (`git-bolt-blake3-v1`).
pub const KIND_H1: u8 = 0x01;
/// `kinds` bitmask bit for canonical v3 `bolt-links` commit digests (`git-bolt-blake3-v3`).
pub const KIND_H3: u8 = 0x02;

const SHARD_MAGIC: &[u8; 4] = b"GBIX";
const SHARD_VERSION: u8 = 1;
const HEADER_LEN: usize = 8;
const MAX_SHARD_BYTES: usize = 16 * 1024 * 1024;
const MAX_TREE_LIST_BYTES: usize = 256 * 1024;
const MAX_CHECKPOINT_BYTES: u64 = 16 * 1024 * 1024;
const MAX_STDERR_BYTES: usize = 8192;
const MAX_CANDIDATES_PER_DIGEST: usize = 8;
const MAX_AMBIGUOUS_REPORTED: usize = 8;
const MIN_PREFIX_HEX: usize = 8;
const CHECKPOINT_HEADER: &str = "# git-bolt-index-checkpoint-v2";
const NULL_GIT_CONFIG: &str = if cfg!(windows) { "NUL" } else { "/dev/null" };

/// True strictly for the hidden `refs/bolt/index` ref (never matching any branch, tag,
/// or remote-tracking branch under `refs/remotes/*`).
pub fn is_index_ref(refname: &str) -> bool {
    refname == INDEX_REF
}

/// Which canonical BLAKE3 commit identity family a query targets.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum IndexKind {
    /// Canonical historical H1 commit digest (`git bolt id <rev>`, `+blake3-<64-hex>`).
    H1,
    /// Canonical v3 `bolt-links` commit digest (`git bolt id --v3 <rev>`, `blake3-v3:<64-hex>`).
    H3,
}

impl IndexKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::H1 => "blake3",
            Self::H3 => "blake3-v3",
        }
    }

    pub fn bit(self) -> u8 {
        match self {
            Self::H1 => KIND_H1,
            Self::H3 => KIND_H3,
        }
    }

    pub fn format_hex(self, hex: &str) -> String {
        match self {
            Self::H1 => hex.to_owned(),
            Self::H3 => format!("blake3-v3:{hex}"),
        }
    }

    pub fn format_digest(self, digest: &[u8; 32]) -> String {
        self.format_hex(&to_hex(digest))
    }
}

/// One decoded `GBIX` v1 shard record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IndexRow {
    pub digest: [u8; 32],
    pub oid: GitOid,
    pub kinds: u8,
}

/// Parsed, validated BLAKE3 commit lookup query (`<8..=64-hex>`, `blake3:<hex>`, or `blake3-v3:<hex>`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IndexQuery {
    kind: IndexKind,
    prefix_hex: String,
}

impl IndexQuery {
    pub fn parse(raw: &str) -> Result<Self, BoltError> {
        let (kind, hex) = if let Some(rest) = raw.strip_prefix("blake3-v3:") {
            (IndexKind::H3, rest)
        } else if let Some(rest) = raw.strip_prefix("blake3:") {
            (IndexKind::H1, rest)
        } else {
            (IndexKind::H1, raw)
        };
        if !(MIN_PREFIX_HEX..=64).contains(&hex.len()) || !is_lower_hex(hex) {
            return Err(BoltError::policy(format!(
                "invalid BLAKE3 index query {:?}: expected {MIN_PREFIX_HEX}..=64 lowercase hex characters (optional `blake3:` or `blake3-v3:` prefix)",
                sanitize_for_tty(raw)
            )));
        }
        Ok(Self { kind, prefix_hex: hex.to_owned() })
    }

    pub fn kind(&self) -> IndexKind {
        self.kind
    }

    pub fn prefix_hex(&self) -> &str {
        &self.prefix_hex
    }

    pub fn shard_byte(&self) -> u8 {
        u8::from_str_radix(&self.prefix_hex[..2], 16).expect("validated lowercase hex")
    }

    pub fn shard_name(&self) -> &str {
        &self.prefix_hex[..2]
    }

    pub fn is_exact(&self) -> bool {
        self.prefix_hex.len() == 64
    }

    pub fn display_id(&self) -> String {
        self.kind.format_hex(&self.prefix_hex)
    }
}

/// Result of searching a single validated `GBIX` v1 shard blob.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ShardLookup {
    NotFound,
    Ambiguous(Vec<[u8; 32]>),
    Found { digest: [u8; 32], oids: Vec<GitOid> },
}

/// Where a local `lookup_index` resolution obtained its hint.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LookupSource {
    Index,
    Notebook(PathBuf),
}

impl LookupSource {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Index => "index",
            Self::Notebook(_) => "notebook",
        }
    }

    fn describe(&self) -> String {
        match self {
            Self::Index => INDEX_REF.to_owned(),
            Self::Notebook(p) => format!("notebook {}", p.display()),
        }
    }
}

fn key_len(fmt: ObjectFormat) -> usize {
    31 + fmt.oid_len()
}

fn row_len(fmt: ObjectFormat) -> usize {
    32 + fmt.oid_len()
}

/// Encode `IndexRow` records for one shard into canonical `GBIX` v1 binary format.
///
/// Merges identical `(digest, oid)` keys in place by bitwise-ORing `kinds` (so plain/v1/v2
/// commits where `H1 == H3` occupy a single row with `kinds = 0x03`). Enforces v1 writer
/// canonicality (`kinds ∈ {0x01, 0x02, 0x03}`, non-empty shard).
pub fn encode_shard(fmt: ObjectFormat, shard_byte: u8, entries: &[IndexRow]) -> Result<Vec<u8>, BoltError> {
    if entries.is_empty() {
        return Err(BoltError::policy(format!("refusing to encode empty GBIX shard {shard_byte:02x}")));
    }
    for e in entries {
        if e.digest[0] != shard_byte {
            return Err(BoltError::policy(format!("index entry digest {:02x}.. does not belong in shard {shard_byte:02x}", e.digest[0])));
        }
        if e.oid.format() != fmt {
            return Err(BoltError::policy(format!("index entry OID format {} does not match shard format {}", e.oid.format().as_str(), fmt.as_str())));
        }
        if e.kinds == 0 || (e.kinds & !(KIND_H1 | KIND_H3)) != 0 {
            return Err(BoltError::policy(format!("invalid GBIX v1 writer kinds bitmask {:#04x}", e.kinds)));
        }
    }
    let mut rows = entries.to_vec();
    rows.sort_unstable_by(|a, b| a.digest.cmp(&b.digest).then_with(|| a.oid.as_bytes().cmp(b.oid.as_bytes())));
    rows.dedup_by(|later, kept| {
        if later.digest != kept.digest || later.oid != kept.oid {
            return false;
        }
        kept.kinds |= later.kinds;
        true
    });
    let total = HEADER_LEN + rows.len() * row_len(fmt);
    if total > MAX_SHARD_BYTES {
        return Err(BoltError::policy(format!("index shard {shard_byte:02x} ({total} bytes) exceeds {MAX_SHARD_BYTES}-byte limit")));
    }
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(SHARD_MAGIC);
    out.push(SHARD_VERSION);
    out.push(fmt.oid_len() as u8);
    out.push(shard_byte);
    out.push(0x00);
    for r in rows {
        out.extend_from_slice(&r.digest[1..32]);
        out.extend_from_slice(r.oid.as_bytes());
        out.push(r.kinds);
    }
    debug_assert_eq!(out.len(), total);
    Ok(out)
}

fn validate_shard(raw: &[u8], fmt: ObjectFormat, shard_byte: u8) -> Result<usize, BoltError> {
    if raw.len() > MAX_SHARD_BYTES {
        return Err(BoltError::policy(format!("index shard exceeds {MAX_SHARD_BYTES}-byte limit ({} bytes)", raw.len())));
    }
    if raw.len() < HEADER_LEN {
        return Err(BoltError::policy(format!("truncated GBIX shard header ({} bytes)", raw.len())));
    }
    if &raw[0..4] != SHARD_MAGIC {
        return Err(BoltError::policy("invalid GBIX shard magic"));
    }
    if raw[4] != SHARD_VERSION {
        return Err(BoltError::policy(format!("unsupported GBIX shard version {}", raw[4])));
    }
    if usize::from(raw[5]) != fmt.oid_len() {
        return Err(BoltError::policy(format!("GBIX shard OID length {} does not match repository format {} ({} bytes)", raw[5], fmt.as_str(), fmt.oid_len())));
    }
    if raw[6] != shard_byte {
        return Err(BoltError::policy(format!("GBIX shard byte {:02x} does not match path shard {shard_byte:02x}", raw[6])));
    }
    if raw[7] != 0 {
        return Err(BoltError::policy(format!("GBIX shard has non-zero header flags ({:#04x})", raw[7])));
    }
    let body = &raw[HEADER_LEN..];
    let stride = row_len(fmt);
    if body.is_empty() || !body.len().is_multiple_of(stride) {
        return Err(BoltError::policy(format!("GBIX shard {shard_byte:02x} body length {} is empty or not a multiple of row width {stride}", body.len())));
    }
    let count = body.len() / stride;
    let klen = key_len(fmt);
    for i in 0..count {
        let row = &body[i * stride..(i + 1) * stride];
        if row[klen] == 0 {
            return Err(BoltError::policy(format!("GBIX shard {shard_byte:02x} row {i} has zero kinds bitmask")));
        }
        if i > 0 {
            let prev_key = &body[(i - 1) * stride..(i - 1) * stride + klen];
            let cur_key = &row[..klen];
            if prev_key >= cur_key {
                return Err(BoltError::policy(format!("GBIX shard {shard_byte:02x} is unsorted or has duplicate key at row {i}")));
            }
        }
    }
    Ok(count)
}

/// Decode and strictly validate every row in a `GBIX` v1 shard blob (losslessly preserving
/// all rows and forward-compatible `kinds` bits).
pub fn decode_shard(raw: &[u8], fmt: ObjectFormat, shard_byte: u8) -> Result<Vec<IndexRow>, BoltError> {
    let count = validate_shard(raw, fmt, shard_byte)?;
    let stride = row_len(fmt);
    let klen = key_len(fmt);
    let body = &raw[HEADER_LEN..];
    let mut out = Vec::with_capacity(count);
    for row in body.chunks_exact(stride) {
        let mut digest = [0u8; 32];
        digest[0] = shard_byte;
        digest[1..32].copy_from_slice(&row[..31]);
        let oid = GitOid::from_bytes(&row[31..klen], fmt).map_err(BoltError::policy)?;
        out.push(IndexRow { digest, oid, kinds: row[klen] });
    }
    Ok(out)
}

/// Binary search a validated `GBIX` v1 shard blob (without decoding the full shard) for an
/// exact or prefix BLAKE3 commit query (`8..=64` lowercase hex chars). Filters rows strictly
/// by `(row.kinds & query.kind.bit()) != 0` before ambiguity detection and candidate capping.
pub fn lookup_shard(raw: &[u8], fmt: ObjectFormat, query: &IndexQuery) -> Result<ShardLookup, BoltError> {
    let shard_byte = query.shard_byte();
    let count = validate_shard(raw, fmt, shard_byte)?;
    let stride = row_len(fmt);
    let klen = key_len(fmt);
    let body = &raw[HEADER_LEN..];
    let suffix = &query.prefix_hex[2..];
    let full_bytes = suffix.len() / 2;
    let mut lo_tail = [0x00u8; 31];
    let mut hi_tail = [0xffu8; 31];
    for i in 0..full_bytes {
        let b = u8::from_str_radix(&suffix[2 * i..2 * i + 2], 16).expect("validated hex");
        lo_tail[i] = b;
        hi_tail[i] = b;
    }
    if suffix.len() % 2 == 1 {
        let hi_nib = u8::from_str_radix(&suffix[2 * full_bytes..2 * full_bytes + 1], 16).expect("validated hex") << 4;
        lo_tail[full_bytes] = hi_nib;
        hi_tail[full_bytes] = hi_nib | 0x0f;
    }

    let row_tail = |idx: usize| -> &[u8] { &body[idx * stride..idx * stride + 31] };
    let (mut lo, mut hi) = (0usize, count);
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        if row_tail(mid) < &lo_tail[..] {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }

    let want_bit = query.kind.bit();
    let mut matched_digest: Option<[u8; 32]> = None;
    let mut oids: Vec<GitOid> = Vec::new();
    let mut ambiguous: Vec<[u8; 32]> = Vec::new();
    for idx in lo..count {
        let row = &body[idx * stride..(idx + 1) * stride];
        let tail = &row[..31];
        if tail > &hi_tail[..] {
            break;
        }
        if (row[klen] & want_bit) == 0 {
            continue;
        }
        let mut full_dig = [0u8; 32];
        full_dig[0] = shard_byte;
        full_dig[1..32].copy_from_slice(tail);
        let first = *matched_digest.get_or_insert(full_dig);
        if first == full_dig {
            if oids.len() < MAX_CANDIDATES_PER_DIGEST {
                oids.push(GitOid::from_bytes(&row[31..klen], fmt).map_err(BoltError::policy)?);
            }
        } else {
            if ambiguous.is_empty() {
                ambiguous.push(first);
            }
            if ambiguous.last() != Some(&full_dig) {
                ambiguous.push(full_dig);
                if ambiguous.len() >= MAX_AMBIGUOUS_REPORTED {
                    break;
                }
            }
        }
    }

    if !ambiguous.is_empty() {
        return Ok(ShardLookup::Ambiguous(ambiguous));
    }
    Ok(match matched_digest {
        None => ShardLookup::NotFound,
        Some(digest) => ShardLookup::Found { digest, oids },
    })
}

/// Options for `git bolt index update`.
#[derive(Clone, Debug, Default)]
pub struct UpdateOptions {
    pub rebuild: bool,
}

/// Summary of published changes returned by `update_index`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UpdateSummary {
    pub index_commit: GitOid,
    pub updated: bool,
    pub incremental: bool,
    /// Commits newly published by this update (`0` when `updated == false`).
    pub new_commits: usize,
    /// Shards newly published by this update (`0` when `updated == false`).
    pub shards_written: usize,
    pub total_shards: usize,
}

/// Options for `git bolt index lookup`.
#[derive(Clone, Debug, Default)]
pub struct LookupOptions {
    pub hint_only: bool,
    pub allow_shallow: bool,
    pub strict: bool,
}

/// Verified or hint-only local resolution result.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LookupResult {
    pub kind: IndexKind,
    pub digest: [u8; 32],
    pub git_oid: GitOid,
    pub source: LookupSource,
    pub verified: bool,
    pub exact: bool,
}

/// Options for `git bolt index fetch`.
#[derive(Clone, Debug, Default)]
pub struct FetchOptions {
    pub into_ref: Option<String>,
    pub strict: bool,
}

/// Verified remote fetch result.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FetchResult {
    pub kind: IndexKind,
    pub digest: [u8; 32],
    pub git_oid: GitOid,
    pub into_ref: Option<String>,
    /// Shard blob bytes downloaded (`0` on an offline `--into` fast-path hit).
    pub shard_bytes: usize,
    pub partial_clone: bool,
}

fn validate_target_ref(repo: &GitRepo, refname: &str) -> Result<(), BoltError> {
    if !refname.starts_with("refs/") || refname.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(BoltError::policy(format!("invalid --into ref {:?}: must be a full ref under refs/", sanitize_for_tty(refname))));
    }
    let lower = refname.to_ascii_lowercase();
    if lower == INDEX_REF || lower.starts_with("refs/bolt/") {
        return Err(BoltError::policy(format!("--into ref {:?} must not target reserved refs/bolt/ namespace", sanitize_for_tty(refname))));
    }
    if crate::hex::extract_blake3_pin_from_refname(refname).map_err(BoltError::policy)?.is_some() {
        return Err(BoltError::policy(format!("--into ref {:?} must not carry a +blake3- suffix", sanitize_for_tty(refname))));
    }
    let out = repo.run_output(["check-ref-format", refname]).map_err(BoltError::policy)?;
    if !out.status.success() {
        return Err(BoltError::policy(format!("invalid Git refname for --into: {:?}", sanitize_for_tty(refname))));
    }
    Ok(())
}

/// Where `refname` is in use by a worktree of this repository: checked out, or being rebased or
/// bisected. `git fetch` refuses to update such a branch, because moving it would leave that
/// worktree's index and files describing the old commit. A bare repository's own `HEAD` is not a
/// checkout, so it never counts.
fn branch_in_use_by_worktree(repo: &GitRepo, refname: &str) -> Result<Option<String>, BoltError> {
    let Some(short) = refname.strip_prefix("refs/heads/") else {
        return Ok(None);
    };
    let listing = run_git_checked(repo, &["worktree", "list", "--porcelain", "-z"], None, "git worktree list")?;
    let mut path = String::new();
    for field in listing.split(|&b| b == 0) {
        let field = String::from_utf8_lossy(field);
        if let Some(p) = field.strip_prefix("worktree ") {
            path = p.to_owned();
        } else if field.strip_prefix("branch ") == Some(refname) {
            return Ok(Some(format!("checked out at {}", sanitize_for_tty(&path))));
        }
    }
    let mut admin_dirs = vec![repo.common_dir.clone()];
    if let Ok(entries) = fs::read_dir(repo.common_dir.join("worktrees")) {
        admin_dirs.extend(entries.filter_map(Result::ok).map(|e| e.path()));
    }
    for dir in admin_dirs {
        for (file, what) in [("rebase-merge/head-name", "being rebased"), ("rebase-apply/head-name", "being rebased"), ("BISECT_START", "being bisected")] {
            let Ok(Some(raw)) = read_bounded_regular_bytes_opt(&dir.join(file), 4096, file) else {
                continue;
            };
            let named = String::from_utf8_lossy(&raw);
            let named = named.trim();
            if named == refname || named == short {
                return Ok(Some(format!("{what} in a worktree")));
            }
        }
    }
    Ok(None)
}

fn drain_bounded_stderr(stderr: Option<ChildStderr>) -> Vec<u8> {
    let mut kept = Vec::new();
    if let Some(mut s) = stderr {
        let _ = s.by_ref().take(MAX_STDERR_BYTES as u64).read_to_end(&mut kept);
        let _ = std::io::copy(&mut s, &mut std::io::sink());
    }
    kept
}

fn spawn_bounded_stderr(stderr: Option<ChildStderr>) -> std::thread::JoinHandle<Vec<u8>> {
    std::thread::spawn(move || drain_bounded_stderr(stderr))
}

fn format_stderr(bytes: &[u8]) -> String {
    sanitize_for_tty(String::from_utf8_lossy(bytes).trim())
}

fn run_git_checked(repo: &GitRepo, args: &[&str], stdin: Option<&[u8]>, label: &str) -> Result<Vec<u8>, BoltError> {
    let out = match stdin {
        Some(inp) => repo.run_output_with_input(args, inp),
        None => repo.run_output(args),
    }
    .map_err(BoltError::policy)?;
    if !out.status.success() {
        return Err(BoltError::policy(format!("{label} failed: {}", format_stderr(&out.stderr))));
    }
    Ok(out.stdout)
}

fn parse_oid_lines(raw: &[u8], fmt: ObjectFormat) -> Result<Vec<GitOid>, BoltError> {
    String::from_utf8_lossy(raw).lines().map(str::trim).filter(|s| !s.is_empty()).map(|s| GitOid::from_hex(s, fmt).map_err(BoltError::policy)).collect()
}

/// Run a Git command discarding stdout and synchronously capturing up to 8 KiB of sanitized stderr.
fn run_bounded_status_stderr(mut cmd: Command, args: &[&str], label: &str) -> Result<(bool, String), BoltError> {
    cmd.args(args).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::piped());
    let mut child = cmd.spawn().map_err(|e| BoltError::policy(format!("spawn {label}: {e}")))?;
    let err_bytes = drain_bounded_stderr(child.stderr.take());
    let status = child.wait().map_err(|e| BoltError::policy(format!("wait {label}: {e}")))?;
    Ok((status.success(), format_stderr(&err_bytes)))
}

/// Bounded capture of a subprocess's stdout (kills and reaps child immediately on overflow).
fn run_bounded_stdout(mut cmd: Command, args: &[&str], limit: usize, label: &str) -> Result<Vec<u8>, BoltError> {
    cmd.args(args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = cmd.spawn().map_err(|e| BoltError::policy(format!("spawn {label}: {e}")))?;
    let stdout = child.stdout.take().ok_or_else(|| BoltError::policy(format!("missing stdout pipe for {label}")))?;
    let err_h = spawn_bounded_stderr(child.stderr.take());
    let mut buf = Vec::new();
    let res = match stdout.take(limit.saturating_add(1) as u64).read_to_end(&mut buf) {
        Err(e) => Err(format!("read {label}: {e}")),
        Ok(_) if buf.len() > limit => Err(format!("{label} output exceeded {limit}-byte limit")),
        Ok(_) => Ok(buf),
    };
    if res.is_err() {
        let _ = child.kill();
    }
    let status = child.wait();
    let err_bytes = err_h.join().unwrap_or_default();
    let buf = res.map_err(BoltError::policy)?;
    let status = status.map_err(|e| BoltError::policy(format!("wait {label}: {e}")))?;
    if !status.success() {
        return Err(BoltError::policy(format!("{label} failed: {}", format_stderr(&err_bytes))));
    }
    Ok(buf)
}

/// Strictly bounded single-command `git cat-file --batch` blob reader:
/// verifies `type == "blob"` and `size <= MAX_SHARD_BYTES` BEFORE allocating the body,
/// and kills/reaps the child immediately on any protocol or size violation.
fn read_blob_bounded_in(mut cmd: Command, spec: &str) -> Result<Option<Vec<u8>>, BoltError> {
    if spec.contains('\n') || spec.contains('\r') || spec.contains('\0') {
        return Err(BoltError::policy("invalid object spec containing control bytes"));
    }
    cmd.args(["cat-file", "--batch"]).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = cmd.spawn().map_err(|e| BoltError::policy(format!("spawn git cat-file --batch: {e}")))?;
    let mut stdin = child.stdin.take().ok_or_else(|| BoltError::policy("missing stdin for git cat-file --batch"))?;
    let stdout = child.stdout.take().ok_or_else(|| BoltError::policy("missing stdout for git cat-file --batch"))?;
    let err_h = spawn_bounded_stderr(child.stderr.take());

    let res = (|| -> Result<Option<Vec<u8>>, String> {
        stdin.write_all(spec.as_bytes()).and_then(|()| stdin.write_all(b"\n")).map_err(|e| format!("write git cat-file --batch: {e}"))?;
        drop(stdin);
        let mut reader = BufReader::new(stdout);
        let mut header = String::new();
        (&mut reader).take(512).read_line(&mut header).map_err(|e| format!("read git cat-file header: {e}"))?;
        if !header.ends_with('\n') {
            return Err("truncated or oversized git cat-file --batch header".to_owned());
        }
        let trimmed = header.trim_end_matches(['\r', '\n']);
        if trimmed.ends_with(" missing") {
            return Ok(None);
        }
        let parts: Vec<&str> = trimmed.split(' ').collect();
        if parts.len() != 3 {
            return Err(format!("unexpected git cat-file header {trimmed:?}"));
        }
        if parts[1] != "blob" {
            return Err(format!("expected blob for index shard {spec:?}, got {}", parts[1]));
        }
        let size: usize = parts[2].parse().map_err(|_| format!("invalid blob size {:?}", parts[2]))?;
        if size > MAX_SHARD_BYTES {
            return Err(format!("index shard {spec:?} ({size} bytes) exceeds {MAX_SHARD_BYTES}-byte limit"));
        }
        let mut body = vec![0u8; size];
        reader.read_exact(&mut body).map_err(|e| format!("read index shard body ({size} bytes): {e}"))?;
        let mut lf = [0u8; 1];
        reader.read_exact(&mut lf).map_err(|e| format!("read index shard trailer: {e}"))?;
        if lf[0] != b'\n' {
            return Err("malformed git cat-file --batch trailer".to_owned());
        }
        Ok(Some(body))
    })();

    if res.is_err() {
        let _ = child.kill();
    }
    let status = child.wait();
    let err_bytes = err_h.join().unwrap_or_default();
    let body = res.map_err(BoltError::policy)?;
    let status = status.map_err(|e| BoltError::policy(format!("wait git cat-file --batch: {e}")))?;
    if !status.success() {
        return Err(BoltError::policy(format!("git cat-file --batch failed: {}", format_stderr(&err_bytes))));
    }
    Ok(body)
}

/// Strictly validate NUL-delimited `git ls-tree --full-tree -z` output for the flat 1-level
/// `<00..ff>` index root tree. Non-`<00..ff>` entries (including non-UTF-8 or newline-bearing
/// filenames) are ignored by v1 readers as the forward-compatibility extension point; returns
/// `(shards, has_extension_entries)`.
fn parse_index_tree_ex(raw: &[u8], fmt: ObjectFormat) -> Result<(BTreeMap<u8, GitOid>, bool), BoltError> {
    let mut shards = BTreeMap::new();
    let mut has_extensions = false;
    for rec in raw.split(|&b| b == 0) {
        if rec.is_empty() {
            continue;
        }
        let Some(tab) = rec.iter().position(|&b| b == b'\t') else {
            return Err(BoltError::policy("malformed index ls-tree record"));
        };
        let (meta_bytes, name_bytes) = (&rec[..tab], &rec[tab + 1..]);
        if name_bytes.len() != 2 || !name_bytes.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            has_extensions = true;
            continue;
        }
        let name = std::str::from_utf8(name_bytes).expect("validated ASCII lowercase hex");
        let meta = std::str::from_utf8(meta_bytes).map_err(|_| BoltError::policy("non-UTF-8 index tree metadata"))?;
        let parts: Vec<&str> = meta.split_whitespace().collect();
        if parts.len() != 3 || parts[0] != "100644" || parts[1] != "blob" {
            return Err(BoltError::policy(format!("unexpected non-blob shard entry in index tree: {} {name}", sanitize_for_tty(meta))));
        }
        let shard = u8::from_str_radix(name, 16).expect("validated hex");
        let oid = GitOid::from_hex(parts[2], fmt).map_err(BoltError::policy)?;
        if shards.insert(shard, oid).is_some() {
            return Err(BoltError::policy(format!("duplicate shard {name} in index tree")));
        }
    }
    Ok((shards, has_extensions))
}

fn parse_index_tree(raw: &[u8], fmt: ObjectFormat) -> Result<BTreeMap<u8, GitOid>, BoltError> {
    Ok(parse_index_tree_ex(raw, fmt)?.0)
}

fn read_index_shards(repo: &GitRepo, index_commit: &GitOid) -> Result<(BTreeMap<u8, GitOid>, bool), BoltError> {
    let raw = run_bounded_stdout(repo.cmd(), &["ls-tree", "--full-tree", "-z", &index_commit.to_hex()], MAX_TREE_LIST_BYTES, "git ls-tree (index)")?;
    parse_index_tree_ex(&raw, repo.object_format)
}

#[derive(Clone, Debug)]
struct IndexCheckpoint {
    index_commit: GitOid,
    tips: Vec<GitOid>,
}

fn checkpoint_path(repo: &GitRepo) -> PathBuf {
    repo.common_dir.join("bolt-index.state")
}

fn load_checkpoint(repo: &GitRepo) -> Option<IndexCheckpoint> {
    let raw = read_bounded_regular_bytes_opt(&checkpoint_path(repo), MAX_CHECKPOINT_BYTES, "index checkpoint").ok()??;
    let text = std::str::from_utf8(&raw).ok()?;
    let mut lines = text.lines();
    if lines.next()? != CHECKPOINT_HEADER {
        return None;
    }
    let index_commit = GitOid::from_hex(lines.next()?.strip_prefix("commit=")?, repo.object_format).ok()?;
    let mut tips = Vec::new();
    for line in lines {
        tips.push(GitOid::from_hex(line.strip_prefix("tip=")?, repo.object_format).ok()?);
    }
    Some(IndexCheckpoint { index_commit, tips })
}

fn save_checkpoint(repo: &GitRepo, cp: &IndexCheckpoint) {
    let mut buf = format!("{CHECKPOINT_HEADER}\ncommit={}\n", cp.index_commit.to_hex());
    for tip in &cp.tips {
        buf.push_str("tip=");
        buf.push_str(&tip.to_hex());
        buf.push('\n');
    }
    let _ = atomic_write_new_file(&checkpoint_path(repo), true, |w| w.write_all(buf.as_bytes()).map_err(|e| format!("write index checkpoint: {e}")));
}

fn resolve_exact_ref_opt(repo: &GitRepo, refname: &str) -> Result<Option<GitOid>, BoltError> {
    Ok(repo.for_each_ref_oid(Some(refname)).map_err(BoltError::policy)?.into_iter().find_map(|(n, o)| (n == refname).then_some(o)))
}

/// Verify in ONE batched `git cat-file --batch-check` subprocess which OIDs exist as commits.
fn existing_commit_mask(repo: &GitRepo, oids: &[GitOid]) -> Result<Vec<bool>, BoltError> {
    if oids.is_empty() {
        return Ok(Vec::new());
    }
    let mut stdin = String::with_capacity(oids.len() * (repo.object_format.hex_len() + 1));
    for oid in oids {
        stdin.push_str(&oid.to_hex());
        stdin.push('\n');
    }
    let stdout = run_git_checked(repo, &["cat-file", "--batch-check=%(objecttype)"], Some(stdin.as_bytes()), "git cat-file --batch-check")?;
    let lines: Vec<&str> = std::str::from_utf8(&stdout).map_err(|_| BoltError::policy("non-UTF-8 batch-check output"))?.lines().collect();
    if lines.len() != oids.len() {
        return Err(BoltError::policy(format!("git cat-file --batch-check returned {} lines for {} OIDs", lines.len(), oids.len())));
    }
    Ok(lines.into_iter().map(|t| t.trim() == "commit").collect())
}

/// Collect commits reachable from `refs/heads/*` and `refs/tags/*` (excluding detached `HEAD`).
fn collect_user_commit_tips(repo: &mut GitRepo) -> Result<Vec<GitOid>, BoltError> {
    let mut tips = BTreeSet::new();
    for (pattern, allow_non_commit) in [(Some("refs/heads"), false), (Some("refs/tags"), true)] {
        for (refname, oid) in repo.for_each_ref_oid(pattern).map_err(BoltError::policy)? {
            match crate::chain::peel_to_commit_oid(repo, &oid) {
                Ok(commit) => {
                    tips.insert(commit);
                }
                Err(e) if allow_non_commit && e.kind == crate::chain::ChainErrorKind::NotACommit => {}
                Err(e) => return Err(BoltError::from(e).prefix(format_args!("ref {}", sanitize_for_tty(&refname)))),
            }
        }
    }
    Ok(tips.into_iter().collect())
}

fn rev_list_commits(repo: &GitRepo, include: &[GitOid], exclude: &[GitOid], max_count: Option<usize>) -> Result<Vec<GitOid>, BoltError> {
    if include.is_empty() {
        return Ok(Vec::new());
    }
    let mut stdin_buf = String::new();
    for oid in include {
        stdin_buf.push_str(&oid.to_hex());
        stdin_buf.push('\n');
    }
    for oid in exclude {
        stdin_buf.push('^');
        stdin_buf.push_str(&oid.to_hex());
        stdin_buf.push('\n');
    }
    let max_arg = max_count.map(|n| format!("--max-count={n}"));
    let mut args = vec!["rev-list", "--stdin"];
    if let Some(ref a) = max_arg {
        args.push(a);
    }
    let stdout = run_git_checked(repo, &args, Some(stdin_buf.as_bytes()), "git rev-list")?;
    parse_oid_lines(&stdout, repo.object_format)
}

fn hash_shard_files_batched(repo: &GitRepo, shard_dir: &Path, shards: &[u8]) -> Result<Vec<GitOid>, BoltError> {
    if shards.is_empty() {
        return Ok(Vec::new());
    }
    let out = repo
        .cmd()
        .args(["hash-object", "-w", "--no-filters", "--"])
        .args(shards.iter().map(|s| shard_dir.join(format!("{s:02x}"))))
        .output()
        .map_err(|e| BoltError::policy(format!("spawn git hash-object: {e}")))?;
    if !out.status.success() {
        return Err(BoltError::policy(format!("git hash-object failed: {}", format_stderr(&out.stderr))));
    }
    let oids = parse_oid_lines(&out.stdout, repo.object_format)?;
    if oids.len() != shards.len() {
        return Err(BoltError::policy(format!("git hash-object returned {} OIDs for {} shards", oids.len(), shards.len())));
    }
    Ok(oids)
}

fn write_root_tree(repo: &GitRepo, shards: &BTreeMap<u8, GitOid>) -> Result<GitOid, BoltError> {
    let mut buf = String::new();
    for (&shard, oid) in shards {
        buf.push_str("100644 blob ");
        buf.push_str(&oid.to_hex());
        buf.push('\t');
        buf.push_str(&format!("{shard:02x}\n"));
    }
    let out = run_git_checked(repo, &["mktree"], Some(buf.as_bytes()), "git mktree")?;
    GitOid::from_hex(String::from_utf8_lossy(&out).trim(), repo.object_format).map_err(BoltError::policy)
}

fn write_deterministic_index_commit(repo: &GitRepo, root_tree: &GitOid) -> Result<GitOid, BoltError> {
    let raw = format!(
        "tree {}\nauthor git-bolt <git-bolt@localhost> 0 +0000\ncommitter git-bolt <git-bolt@localhost> 0 +0000\n\ngit-bolt index v1\n",
        root_tree.to_hex()
    );
    let out = run_git_checked(repo, &["hash-object", "-t", "commit", "-w", "--stdin"], Some(raw.as_bytes()), "git hash-object -t commit")?;
    GitOid::from_hex(String::from_utf8_lossy(&out).trim(), repo.object_format).map_err(BoltError::policy)
}

/// Build or incrementally update the canonical 256-way sharded `GBIX` v1 commit index at `refs/bolt/index`.
pub fn update_index(repo: &mut GitRepo, opts: &UpdateOptions) -> Result<UpdateSummary, BoltError> {
    if repo.has_shallow_grafts() {
        return Err(BoltError::policy("cannot build BLAKE3 index in a shallow clone (unshallow first)"));
    }
    let tips = collect_user_commit_tips(repo)?;
    let existing_commit = resolve_exact_ref_opt(repo, INDEX_REF)?;

    let (incremental, mut shards, target_commits) = if !opts.rebuild
        && let Some(idx_oid) = existing_commit
        && let Some(cp) = load_checkpoint(repo)
        && cp.index_commit == idx_oid
        && let Ok((shard_map, false)) = read_index_shards(repo, &idx_oid)
        && (if cp.tips.is_empty() {
            shard_map.is_empty()
        } else {
            !shard_map.is_empty()
                && existing_commit_mask(repo, &cp.tips).is_ok_and(|m| m.into_iter().all(|b| b))
                && rev_list_commits(repo, &cp.tips, &tips, Some(1))?.is_empty()
        }) {
        let delta = rev_list_commits(repo, &tips, &cp.tips, None)?;
        (true, shard_map, delta)
    } else {
        let all = rev_list_commits(repo, &tips, &[], None)?;
        (false, BTreeMap::new(), all)
    };

    if incremental && target_commits.is_empty() {
        let idx_oid = existing_commit.expect("checked Some");
        return Ok(UpdateSummary { index_commit: idx_oid, updated: false, incremental: true, new_commits: 0, shards_written: 0, total_shards: shards.len() });
    }

    let ctx = ContextKeys::new();
    let mut dirty: BTreeMap<u8, Vec<IndexRow>> = BTreeMap::new();
    for reuse in [true, false] {
        dirty.clear();
        let mut session = VerifySession::hook(repo, Scope::Storage, reuse);
        for oid in &target_commits {
            let (h1, h3) = if let Some(pair) = session.cached_commit_ids(oid) {
                pair
            } else {
                let rep = inspect_commit_chain_in_session_oid(repo, &ctx, oid, None, true, &mut session).map_err(BoltError::from)?;
                if let Some(msg) = rep.status.failure_message() {
                    return Err(BoltError::stated_digest(format!("refusing to index commit {} with invalid BLAKE3 commitment: {msg}", oid.to_hex())));
                }
                let h3 = session.links(oid).and_then(|l| l.digest);
                (rep.digest, h3)
            };
            let h3 = h3.map(|d| *d.as_bytes());
            if let Some(d1) = h1 {
                let kinds = if h3 == Some(d1) { KIND_H1 | KIND_H3 } else { KIND_H1 };
                dirty.entry(d1[0]).or_default().push(IndexRow { digest: d1, oid: *oid, kinds });
            }
            if let Some(d3) = h3
                && h1 != Some(d3)
            {
                dirty.entry(d3[0]).or_default().push(IndexRow { digest: d3, oid: *oid, kinds: KIND_H3 });
            }
        }
        if reuse && session.needs_replay() {
            continue;
        }
        session.into_cache().persist_stamp();
        break;
    }

    let fmt = repo.object_format;
    let tmp = TempDirGuard::create("gbix-write").map_err(BoltError::policy)?;
    let mut pending_shards: Vec<u8> = Vec::with_capacity(dirty.len());

    for (shard, mut added) in dirty {
        if let Some(prev_oid) = shards.get(&shard) {
            let raw = read_blob_bounded_in(repo.cmd(), &prev_oid.to_hex())?
                .ok_or_else(|| BoltError::policy(format!("existing index shard {shard:02x} ({}) is missing; rerun with --rebuild", prev_oid.to_hex())))?;
            let mut prev = decode_shard(&raw, fmt, shard)?;
            if prev.iter().any(|r| (r.kinds & !(KIND_H1 | KIND_H3)) != 0) {
                return update_index(repo, &UpdateOptions { rebuild: true });
            }
            prev.append(&mut added);
            added = prev;
        }
        let encoded = encode_shard(fmt, shard, &added)?;
        fs::write(tmp.path().join(format!("{shard:02x}")), &encoded).map_err(|e| BoltError::policy(format!("write temp shard: {e}")))?;
        pending_shards.push(shard);
    }

    let shards_written = pending_shards.len();
    let written_oids = hash_shard_files_batched(repo, tmp.path(), &pending_shards)?;
    drop(tmp);
    for (shard, oid) in pending_shards.into_iter().zip(written_oids) {
        shards.insert(shard, oid);
    }

    let root_tree = write_root_tree(repo, &shards)?;
    let index_commit = write_deterministic_index_commit(repo, &root_tree)?;

    if existing_commit == Some(index_commit) {
        save_checkpoint(repo, &IndexCheckpoint { index_commit, tips });
        return Ok(UpdateSummary { index_commit, updated: false, incremental, new_commits: 0, shards_written: 0, total_shards: shards.len() });
    }

    let expected_old = existing_commit.map_or_else(|| "0".repeat(fmt.hex_len()), |o| o.to_hex());
    let new_hex = index_commit.to_hex();
    run_git_checked(repo, &["update-ref", "--no-deref", INDEX_REF, &new_hex, &expected_old], None, &format!("publish {INDEX_REF}"))?;

    save_checkpoint(repo, &IndexCheckpoint { index_commit, tips });
    Ok(UpdateSummary { index_commit, updated: true, incremental, new_commits: target_commits.len(), shards_written, total_shards: shards.len() })
}

fn verify_candidate_commit(
    repo: &mut GitRepo,
    kind: IndexKind,
    expected_digest: &[u8; 32],
    oid: &GitOid,
    no_shallow: bool,
    strict: bool,
) -> Result<(), BoltError> {
    let oid_hex = oid.to_hex();
    let (exp_h1, exp_h3) = match kind {
        IndexKind::H1 => (Some(*expected_digest), None),
        IndexKind::H3 => (None, Some(H3Digest::from_bytes(*expected_digest))),
    };
    let (report, links) = inspect_revision_links(repo, &oid_hex, exp_h1.as_ref(), exp_h3.as_ref(), no_shallow, false)?;
    if let Some(msg) = report.status.failure_message() {
        return Err(BoltError::stated_digest(format!("untrusted index hint {} disagrees with {}: {msg}", oid_hex, kind.format_digest(expected_digest))));
    }
    if strict && report.status != CommitmentStatus::Verified {
        return Err(BoltError::policy(format!("commit {oid_hex} lacks strict BLAKE3 headers (status: {})", report.status.kind_name())));
    }
    match kind {
        IndexKind::H1 => match report.digest {
            Some(d) if d == *expected_digest => Ok(()),
            Some(d) => {
                Err(BoltError::stated_digest(format!("untrusted index hint {oid_hex} computed H1 {} instead of {}", to_hex(&d), to_hex(expected_digest))))
            }
            None => Err(BoltError::policy(format!("could not verify H1 digest for candidate {oid_hex} (incomplete or shallow history)"))),
        },
        IndexKind::H3 => match links.and_then(|l| l.digest) {
            Some(d) if d == H3Digest::from_bytes(*expected_digest) => Ok(()),
            Some(d) => Err(BoltError::stated_digest(format!(
                "untrusted index hint {oid_hex} computed blake3-v3:{} instead of {}",
                d.to_hex(),
                kind.format_digest(expected_digest)
            ))),
            None => Err(BoltError::policy(format!("could not verify blake3-v3 digest for candidate {oid_hex} (incomplete or shallow history)"))),
        },
    }
}

/// Fail-closed candidate verification: immediately surfaces any non-policy failure
/// (exit 2/3/4) and never succeeds unless at least one candidate verified locally.
fn verify_candidates_locally(
    repo: &mut GitRepo,
    kind: IndexKind,
    digest: &[u8; 32],
    oids: &[GitOid],
    no_shallow: bool,
    strict: bool,
    hint_suggestion: bool,
) -> Result<GitOid, BoltError> {
    let present = existing_commit_mask(repo, oids)?;
    let mut verified: Option<GitOid> = None;
    let mut first_policy_err: Option<BoltError> = None;
    for (oid, is_commit) in oids.iter().zip(present) {
        if !is_commit {
            continue;
        }
        match verify_candidate_commit(repo, kind, digest, oid, no_shallow, strict) {
            Ok(()) => {
                if verified.is_none() {
                    verified = Some(*oid);
                }
            }
            Err(e) if e.kind() != FailureKind::PolicyOrInvalid => return Err(e),
            Err(e) => {
                if first_policy_err.is_none() {
                    first_policy_err = Some(e);
                }
            }
        }
    }
    if let Some(oid) = verified {
        return Ok(oid);
    }
    Err(first_policy_err.unwrap_or_else(|| {
        let suffix = if hint_suggestion { " (pass `--hint-only` to inspect unverified hints)" } else { "" };
        BoltError::policy(format!("no locally available commit could be verified for {}{suffix}", kind.format_digest(digest)))
    }))
}

fn group_notebook_matches(matches: Vec<(B3Digest, GitOid)>) -> ShardLookup {
    if matches.is_empty() {
        return ShardLookup::NotFound;
    }
    let mut by_dig: BTreeMap<[u8; 32], Vec<GitOid>> = BTreeMap::new();
    for (d, oid) in matches {
        by_dig.entry(d).or_default().push(oid);
    }
    if by_dig.len() > 1 {
        return ShardLookup::Ambiguous(by_dig.keys().take(MAX_AMBIGUOUS_REPORTED).copied().collect());
    }
    let (digest, mut oids) = by_dig.into_iter().next().expect("non-empty");
    oids.sort_unstable_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
    oids.dedup();
    oids.truncate(MAX_CANDIDATES_PER_DIGEST);
    ShardLookup::Found { digest, oids }
}

/// Resolve a BLAKE3 commit ID (or unambiguous `8..=64`-hex prefix) to a native Git OID
/// using `refs/bolt/index`, falling back to the local Observation Notebook for H1 when
/// either `refs/bolt/index` is absent or the commit is not yet indexed there.
pub fn lookup_index(repo: &mut GitRepo, query: &IndexQuery, opts: &LookupOptions) -> Result<LookupResult, BoltError> {
    if opts.hint_only && (opts.strict || opts.allow_shallow) {
        return Err(BoltError::policy("`--hint-only` cannot be combined with `--strict` or `--allow-shallow`"));
    }
    let mut lookup = ShardLookup::NotFound;
    let mut source = LookupSource::Index;
    if let Some(idx_oid) = resolve_exact_ref_opt(repo, INDEX_REF)? {
        let (mut shards, _) = read_index_shards(repo, &idx_oid)?;
        if let Some(blob_oid) = shards.remove(&query.shard_byte()) {
            let raw = read_blob_bounded_in(repo.cmd(), &blob_oid.to_hex())?
                .ok_or_else(|| BoltError::policy(format!("missing index shard blob {} in {INDEX_REF}", blob_oid.to_hex())))?;
            lookup = lookup_shard(&raw, repo.object_format, query)?;
        }
    }
    if matches!(lookup, ShardLookup::NotFound) && query.kind == IndexKind::H1 {
        let nb_path = Notebook::default_path().map_err(BoltError::policy)?;
        let matches = Notebook::find_commits_by_blake3_prefix(&nb_path, repo.object_format, &query.prefix_hex)?;
        let nb_res = group_notebook_matches(matches);
        if !matches!(nb_res, ShardLookup::NotFound) {
            lookup = nb_res;
            source = LookupSource::Notebook(nb_path);
        }
    }

    let (mut digest, oids) = match lookup {
        ShardLookup::NotFound => {
            let where_msg = if query.kind == IndexKind::H1 { format!("{INDEX_REF} or local notebook") } else { INDEX_REF.to_owned() };
            return Err(BoltError::policy(format!("no commit matching {} found in {where_msg}", query.display_id())));
        }
        ShardLookup::Ambiguous(digs) => {
            let formatted: Vec<String> = digs.iter().map(|d| query.kind.format_digest(d)).collect();
            return Err(BoltError::policy(format!(
                "ambiguous BLAKE3 prefix {} in {}; matches include: {}",
                query.display_id(),
                source.describe(),
                formatted.join(", ")
            )));
        }
        ShardLookup::Found { digest, oids } => (digest, oids),
    };

    let git_oid = if opts.hint_only {
        oids[0]
    } else {
        match verify_candidates_locally(repo, query.kind, &digest, &oids, !opts.allow_shallow, opts.strict, true) {
            Ok(oid) => oid,
            Err(e) if e.kind() != FailureKind::PolicyOrInvalid => return Err(e),
            Err(index_err) => {
                if query.kind == IndexKind::H1 && matches!(source, LookupSource::Index) {
                    let nb_path = Notebook::default_path().map_err(BoltError::policy)?;
                    let matches = Notebook::find_commits_by_blake3_prefix(&nb_path, repo.object_format, &query.prefix_hex)?;
                    if let ShardLookup::Found { digest: nb_dig, oids: nb_oids } = group_notebook_matches(matches) {
                        match verify_candidates_locally(repo, query.kind, &nb_dig, &nb_oids, !opts.allow_shallow, opts.strict, true) {
                            Ok(oid) => {
                                digest = nb_dig;
                                source = LookupSource::Notebook(nb_path);
                                oid
                            }
                            Err(e) if e.kind() != FailureKind::PolicyOrInvalid => return Err(e),
                            Err(_) => return Err(index_err),
                        }
                    } else {
                        return Err(index_err);
                    }
                } else {
                    return Err(index_err);
                }
            }
        }
    };
    Ok(LookupResult { kind: query.kind, digest, git_oid, source, verified: !opts.hint_only, exact: query.is_exact() })
}

fn isolated_scratch_git(real_git: &Path, scratch_dir: &Path, allow_promisor_blob: bool) -> Command {
    let mut cmd = scrubbed_git_cmd(real_git, Some(scratch_dir));
    cmd.env("GIT_TERMINAL_PROMPT", "0").args([
        "-c",
        &format!("core.hooksPath={NULL_GIT_CONFIG}"),
        "-c",
        "protocol.ext.allow=never",
        "-c",
        "fetch.recurseSubmodules=false",
    ]);
    if allow_promisor_blob {
        cmd.env("GIT_NO_LAZY_FETCH", "0");
    }
    cmd
}

fn strip_windows_verbatim_prefix(s: String) -> String {
    if let Some(unc) = s.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{unc}")
    } else if let Some(rest) = s.strip_prefix(r"\\?\") {
        rest.to_owned()
    } else {
        s
    }
}

fn resolve_fetch_location(repo: &GitRepo, remote_or_url: &str) -> Result<String, BoltError> {
    let raw = match repo.run_output(["remote", "get-url", "--", remote_or_url]) {
        Ok(out) if out.status.success() => String::from_utf8_lossy(&out.stdout).trim().to_owned(),
        _ => remote_or_url.to_owned(),
    };
    let looks_like_url = raw.contains("://");
    let looks_like_scp = !looks_like_url
        && !raw.starts_with('/')
        && !raw.starts_with("./")
        && !raw.starts_with("../")
        && raw.find(':').is_some_and(|colon| {
            let before = &raw[..colon];
            !before.is_empty() && !before.contains('/') && !before.contains('\\') && !(cfg!(windows) && before.len() == 1)
        });
    if looks_like_url || looks_like_scp {
        return Ok(raw);
    }
    let p = Path::new(&raw);
    let abs = if p.is_absolute() {
        p.to_path_buf()
    } else {
        let cwd = std::env::current_dir().map_err(|e| BoltError::policy(format!("current_dir: {e}")))?;
        let candidate = cwd.join(p);
        if candidate.exists() { candidate } else { repo.work_tree().unwrap_or_else(|| repo.git_dir.clone()).join(p) }
    };
    let resolved = fs::canonicalize(&abs).unwrap_or(abs).to_string_lossy().into_owned();
    Ok(strip_windows_verbatim_prefix(resolved))
}

/// Fetch an untagged reachable commit from `remote_or_url` by its exact 64-hex BLAKE3 ID.
pub fn fetch_index(repo: &mut GitRepo, remote_or_url: &str, query: &IndexQuery, opts: &FetchOptions) -> Result<FetchResult, BoltError> {
    if !query.is_exact() {
        return Err(BoltError::policy(format!("`git bolt index fetch` requires a full 64-hex BLAKE3 digest (got {} hex chars)", query.prefix_hex.len())));
    }
    if remote_or_url.is_empty() || remote_or_url.starts_with('-') || remote_or_url.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(BoltError::policy(format!("invalid remote or URL {:?}", sanitize_for_tty(remote_or_url))));
    }
    let exact_digest = crate::hex::decode_lower_hex::<32>(&query.prefix_hex).map_err(BoltError::policy)?;
    let mut expected_into_old: Option<Option<GitOid>> = None;
    if let Some(into) = &opts.into_ref {
        validate_target_ref(repo, into)?;
        let existing_oid = resolve_exact_ref_opt(repo, into)?;
        expected_into_old = Some(existing_oid);
        if let Some(oid) = existing_oid
            && existing_commit_mask(repo, &[oid])?.first().copied().unwrap_or(false)
        {
            match verify_candidate_commit(repo, query.kind, &exact_digest, &oid, true, opts.strict) {
                Ok(()) => {
                    return Ok(FetchResult {
                        kind: query.kind,
                        digest: exact_digest,
                        git_oid: oid,
                        into_ref: opts.into_ref.clone(),
                        shard_bytes: 0,
                        partial_clone: false,
                    });
                }
                Err(e) if matches!(e.kind(), FailureKind::PolicyOrInvalid | FailureKind::StatedDigest) => {}
                Err(e) => return Err(e),
            }
        }
        if let Some(why) = branch_in_use_by_worktree(repo, into)? {
            return Err(BoltError::policy(format!("refusing to fetch into branch {:?} {why}", sanitize_for_tty(into))));
        }
    }

    let fetch_url = resolve_fetch_location(repo, remote_or_url)?;
    let scratch = TempDirGuard::create("gbix-fetch").map_err(BoltError::policy)?;
    let sdir = scratch.path();
    let run_scratch = |args: &[&str], label: &str| -> Result<Vec<u8>, BoltError> {
        run_bounded_stdout(isolated_scratch_git(&repo.real_git, sdir, false), args, MAX_TREE_LIST_BYTES, label)
    };
    run_scratch(&["init", "--bare", "-q", &format!("--object-format={}", repo.object_format.as_str())], "init scratch repo")?;
    run_scratch(&["remote", "add", "origin", "--", &fetch_url], "add scratch remote")?;
    run_scratch(&["config", "remote.origin.promisor", "true"], "configure scratch promisor")?;
    run_scratch(&["config", "remote.origin.partialclonefilter", "blob:none"], "configure scratch filter")?;

    let refspec = format!("+{INDEX_REF}:refs/bolt-fetch/index");
    let (partial_ok, _) = run_bounded_status_stderr(
        isolated_scratch_git(&repo.real_git, sdir, false),
        &["fetch", "--quiet", "--depth=1", "--no-tags", "--no-recurse-submodules", "--filter=blob:none", "origin", &refspec],
        "partial fetch index",
    )?;
    let partial_clone = if partial_ok {
        let miss_raw = run_scratch(&["rev-list", "--objects", "--missing=print", "refs/bolt-fetch/index"], "check partial-clone omission")?;
        std::str::from_utf8(&miss_raw).unwrap_or("").lines().any(|l| l.starts_with('?'))
    } else {
        run_scratch(&["config", "--unset", "remote.origin.promisor"], "unset scratch promisor")?;
        run_scratch(&["config", "--unset", "remote.origin.partialclonefilter"], "unset scratch filter")?;
        let (full_ok, err_excerpt) = run_bounded_status_stderr(
            isolated_scratch_git(&repo.real_git, sdir, false),
            &["fetch", "--quiet", "--depth=1", "--no-tags", "--no-recurse-submodules", "origin", &refspec],
            "fetch index",
        )?;
        if !full_ok {
            return Err(BoltError::policy(format!("failed to fetch index ref {INDEX_REF} from {:?}: {err_excerpt}", sanitize_for_tty(remote_or_url))));
        }
        false
    };

    let shard_name = query.shard_name();
    let ls_raw = run_scratch(&["ls-tree", "--full-tree", "-z", "refs/bolt-fetch/index"], "ls-tree index root")?;
    let mut remote_shards = parse_index_tree(&ls_raw, repo.object_format)?;
    let shard_blob_oid = remote_shards
        .remove(&query.shard_byte())
        .ok_or_else(|| BoltError::policy(format!("no commit matching {} in remote {INDEX_REF}", query.display_id())))?;

    let raw_shard = read_blob_bounded_in(isolated_scratch_git(&repo.real_git, sdir, partial_clone), &shard_blob_oid.to_hex())?
        .ok_or_else(|| BoltError::policy(format!("failed to read remote index shard {shard_name}")))?;
    let shard_bytes = raw_shard.len();
    let (digest, candidates) = match lookup_shard(&raw_shard, repo.object_format, query)? {
        ShardLookup::Found { digest, oids } => (digest, oids),
        ShardLookup::NotFound => return Err(BoltError::policy(format!("no commit matching {} in remote {INDEX_REF}", query.display_id()))),
        ShardLookup::Ambiguous(_) => unreachable!("exact 64-hex query cannot be ambiguous"),
    };
    drop(scratch);

    let mut fetch_err: Option<BoltError> = None;
    let hooks_cfg = format!("core.hooksPath={NULL_GIT_CONFIG}");
    for candidate in &candidates {
        let oid_hex = candidate.to_hex();
        let mut fetch_cmd = repo.cmd();
        fetch_cmd.env("GIT_BOLT_SUPPRESS_REF_TX_HOOK", "1").env("GIT_TERMINAL_PROMPT", "0");
        let fargs = [
            "-c",
            &hooks_cfg,
            "-c",
            "protocol.ext.allow=never",
            "-c",
            "fetch.recurseSubmodules=false",
            "fetch",
            "--quiet",
            "--no-tags",
            "--no-recurse-submodules",
            "--no-write-fetch-head",
            "--",
            &fetch_url,
            &oid_hex,
        ];
        let (ok, err_excerpt) = run_bounded_status_stderr(fetch_cmd, &fargs, "git fetch candidate")?;
        if !ok && fetch_err.is_none() {
            fetch_err = Some(BoltError::policy(format!("failed to fetch candidate commit {oid_hex}: {err_excerpt}")));
        }
    }
    repo.refresh_state().map_err(BoltError::policy)?;

    let verified_oid = match verify_candidates_locally(repo, query.kind, &digest, &candidates, true, opts.strict, false) {
        Ok(oid) => oid,
        Err(e) if e.kind() != FailureKind::PolicyOrInvalid => return Err(e),
        Err(e) => return Err(fetch_err.unwrap_or(e)),
    };

    if let Some(into) = &opts.into_ref {
        let new_hex = verified_oid.to_hex();
        let old_hex = expected_into_old.flatten().map_or_else(|| "0".repeat(repo.object_format.hex_len()), |o| o.to_hex());
        run_git_checked(repo, &["update-ref", "--no-deref", into, &new_hex, &old_hex], None, &format!("git update-ref {into}"))?;
    }

    Ok(FetchResult { kind: query.kind, digest, git_oid: verified_oid, into_ref: opts.into_ref.clone(), shard_bytes, partial_clone })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_oid(fmt: ObjectFormat, byte: u8) -> GitOid {
        let raw = vec![byte; fmt.oid_len()];
        GitOid::from_bytes(&raw, fmt).unwrap()
    }

    fn mk_dig(shard: u8, b1: u8, b2: u8) -> [u8; 32] {
        let mut d = [0u8; 32];
        d[0] = shard;
        d[1] = b1;
        d[2] = b2;
        d[31] = b2 ^ 0x55;
        d
    }

    #[test]
    fn gbix_unified_roundtrip_merging_forward_compat_and_golden_bytes() {
        let g_dig = mk_dig(0xab, 0x10, 0x22);
        let g_oid = mk_oid(ObjectFormat::Sha1, 0x11);
        let golden = encode_shard(
            ObjectFormat::Sha1,
            0xab,
            &[IndexRow { digest: g_dig, oid: g_oid, kinds: KIND_H1 }, IndexRow { digest: g_dig, oid: g_oid, kinds: KIND_H3 }],
        )
        .unwrap();
        assert_eq!(golden.len(), 8 + 52);
        assert_eq!(&golden[0..8], &[b'G', b'B', b'I', b'X', 1, 20, 0xab, 0x00]);
        assert_eq!(&golden[8..39], &g_dig[1..32]);
        assert_eq!(&golden[39..59], g_oid.as_bytes());
        assert_eq!(golden[59], KIND_H1 | KIND_H3);

        // Writer rejects reserved higher kinds bits; readers tolerate them for forward compatibility.
        assert!(encode_shard(ObjectFormat::Sha1, 0xab, &[IndexRow { digest: g_dig, oid: g_oid, kinds: 0x04 }]).is_err());

        for fmt in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
            let d1 = mk_dig(0xab, 0x10, 0x22);
            let d2 = mk_dig(0xab, 0x10, 0x99);
            let d3 = mk_dig(0xab, 0xcd, 0x01);
            let o1 = mk_oid(fmt, 0x11);
            let o2 = mk_oid(fmt, 0x22);
            let o3 = mk_oid(fmt, 0x33);
            let raw = encode_shard(
                fmt,
                0xab,
                &[
                    IndexRow { digest: d3, oid: o3, kinds: KIND_H1 | KIND_H3 },
                    IndexRow { digest: d1, oid: o1, kinds: KIND_H1 },
                    IndexRow { digest: d1, oid: o1, kinds: KIND_H3 },
                    IndexRow { digest: d2, oid: o2, kinds: KIND_H3 },
                ],
            )
            .unwrap();
            assert_eq!(raw.len(), HEADER_LEN + 3 * (32 + fmt.oid_len()));
            let decoded = decode_shard(&raw, fmt, 0xab).unwrap();
            assert_eq!(
                decoded,
                vec![
                    IndexRow { digest: d1, oid: o1, kinds: KIND_H1 | KIND_H3 },
                    IndexRow { digest: d2, oid: o2, kinds: KIND_H3 },
                    IndexRow { digest: d3, oid: o3, kinds: KIND_H1 | KIND_H3 },
                ]
            );

            let q_h1_d2 = IndexQuery::parse(&to_hex(&d2)).unwrap();
            assert_eq!(lookup_shard(&raw, fmt, &q_h1_d2).unwrap(), ShardLookup::NotFound);
            let q_h3_d2 = IndexQuery::parse(&format!("blake3-v3:{}", to_hex(&d2))).unwrap();
            assert_eq!(lookup_shard(&raw, fmt, &q_h3_d2).unwrap(), ShardLookup::Found { digest: d2, oids: vec![o2] });

            // Genuine ambiguous H3 prefix (d1 and d1_sib share bytes 0..=4), PLUS kinds-before-ambiguity!
            let mut d1_sib = d1;
            d1_sib[31] ^= 0x01;
            let ambig_raw =
                encode_shard(fmt, 0xab, &[IndexRow { digest: d1, oid: o1, kinds: KIND_H1 | KIND_H3 }, IndexRow { digest: d1_sib, oid: o2, kinds: KIND_H3 }])
                    .unwrap();
            let q_h3_ambig = IndexQuery::parse(&format!("blake3-v3:{}", &to_hex(&d1)[..8])).unwrap();
            let mut exp_ambig = vec![d1, d1_sib];
            exp_ambig.sort_unstable();
            assert_eq!(lookup_shard(&ambig_raw, fmt, &q_h3_ambig).unwrap(), ShardLookup::Ambiguous(exp_ambig));
            let q_h1_unambig = IndexQuery::parse(&to_hex(&d1)[..8]).unwrap();
            assert_eq!(lookup_shard(&ambig_raw, fmt, &q_h1_unambig).unwrap(), ShardLookup::Found { digest: d1, oids: vec![o1] });

            let many_rows: Vec<IndexRow> = (0u8..10)
                .map(|i| {
                    let mut dm = d1;
                    dm[31] = i;
                    IndexRow { digest: dm, oid: mk_oid(fmt, i + 1), kinds: KIND_H3 }
                })
                .collect();
            let many_raw = encode_shard(fmt, 0xab, &many_rows).unwrap();
            match lookup_shard(&many_raw, fmt, &q_h3_ambig).unwrap() {
                ShardLookup::Ambiguous(digs) => assert_eq!(digs.len(), MAX_AMBIGUOUS_REPORTED),
                other => panic!("expected Ambiguous capped at {MAX_AMBIGUOUS_REPORTED}, got {other:?}"),
            }

            let mut tree_raw = Vec::new();
            tree_raw.extend_from_slice(format!("100644 blob {}\tab\0", o1.to_hex()).as_bytes());
            tree_raw.extend_from_slice(format!("100644 blob {}\text-", o2.to_hex()).as_bytes());
            tree_raw.push(0xff);
            tree_raw.extend_from_slice(format!("\n100644 blob {}\t42\0", o3.to_hex()).as_bytes());
            let parsed = parse_index_tree(&tree_raw, fmt).unwrap();
            assert_eq!(parsed.len(), 1);
            assert_eq!(parsed.get(&0xab), Some(&o1));
            let dup_tree = format!("100644 blob {}\tab\0100644 blob {}\tab\0", o1.to_hex(), o2.to_hex());
            assert!(parse_index_tree(dup_tree.as_bytes(), fmt).is_err());
            let bad_mode = format!("100755 blob {}\tab\0", o1.to_hex());
            assert!(parse_index_tree(bad_mode.as_bytes(), fmt).is_err());

            let q_odd = IndexQuery::parse(&to_hex(&d1)[..9]).unwrap();
            assert_eq!(lookup_shard(&raw, fmt, &q_odd).unwrap(), ShardLookup::Found { digest: d1, oids: vec![o1] });

            let mut fwd = raw.clone();
            let stride = row_len(fmt);
            let klen = key_len(fmt);
            fwd[HEADER_LEN + klen] |= 0x04;
            fwd[HEADER_LEN + stride + klen] = 0x80;
            assert_eq!(lookup_shard(&fwd, fmt, &q_odd).unwrap(), ShardLookup::Found { digest: d1, oids: vec![o1] });
            assert_eq!(lookup_shard(&fwd, fmt, &q_h3_d2).unwrap(), ShardLookup::NotFound);
        }
    }

    #[test]
    fn gbix_rejects_corrupt_empty_unsorted_zero_kinds_and_mismatched_headers() {
        let d1 = mk_dig(0x42, 0x01, 0x00);
        let d2 = mk_dig(0x42, 0x02, 0x00);
        let o1 = mk_oid(ObjectFormat::Sha1, 0xaa);
        let o2 = mk_oid(ObjectFormat::Sha1, 0xbb);
        assert!(encode_shard(ObjectFormat::Sha1, 0x42, &[]).is_err());
        let good =
            encode_shard(ObjectFormat::Sha1, 0x42, &[IndexRow { digest: d1, oid: o1, kinds: KIND_H1 }, IndexRow { digest: d2, oid: o2, kinds: KIND_H1 }])
                .unwrap();
        let q = IndexQuery::parse(&to_hex(&d1)).unwrap();

        assert!(lookup_shard(&good[..HEADER_LEN], ObjectFormat::Sha1, &q).is_err());
        for (idx, val) in [(0, b'X'), (4, 2), (6, 0x43), (7, 1)] {
            let mut bad = good.clone();
            bad[idx] = val;
            assert!(lookup_shard(&bad, ObjectFormat::Sha1, &q).is_err());
        }
        assert!(lookup_shard(&good, ObjectFormat::Sha256, &q).is_err());
        assert!(lookup_shard(&good[..good.len() - 1], ObjectFormat::Sha1, &q).is_err());

        let mut zero_k = good.clone();
        zero_k[HEADER_LEN + key_len(ObjectFormat::Sha1)] = 0;
        assert!(lookup_shard(&zero_k, ObjectFormat::Sha1, &q).is_err());

        let mut unsorted = good.clone();
        let stride = row_len(ObjectFormat::Sha1);
        let r0 = unsorted[HEADER_LEN..HEADER_LEN + stride].to_vec();
        let r1 = unsorted[HEADER_LEN + stride..HEADER_LEN + 2 * stride].to_vec();
        unsorted[HEADER_LEN..HEADER_LEN + stride].copy_from_slice(&r1);
        unsorted[HEADER_LEN + stride..HEADER_LEN + 2 * stride].copy_from_slice(&r0);
        assert!(lookup_shard(&unsorted, ObjectFormat::Sha1, &q).is_err());

        let mut dup = good.clone();
        let r0_key = dup[HEADER_LEN..HEADER_LEN + key_len(ObjectFormat::Sha1)].to_vec();
        dup[HEADER_LEN + stride..HEADER_LEN + stride + key_len(ObjectFormat::Sha1)].copy_from_slice(&r0_key);
        dup[HEADER_LEN + stride + key_len(ObjectFormat::Sha1)] = KIND_H3;
        assert!(lookup_shard(&dup, ObjectFormat::Sha1, &q).is_err());
    }

    #[test]
    fn query_parsing_and_candidate_capping() {
        assert!(IndexQuery::parse("0123456").is_err());
        assert!(IndexQuery::parse("01234567").is_ok());
        assert_eq!(IndexQuery::parse("01234567").unwrap().shard_name(), "01");
        assert!(IndexQuery::parse("01234567G").is_err());
        assert!(IndexQuery::parse("01234567ABCD").is_err());
        assert_eq!(IndexQuery::parse("blake3:01234567").unwrap().kind(), IndexKind::H1);
        assert_eq!(IndexQuery::parse("blake3-v3:01234567").unwrap().kind(), IndexKind::H3);
        assert!(is_index_ref("refs/bolt/index"));
        assert!(!is_index_ref("refs/remotes/origin/bolt/index"));
        assert!(!is_index_ref("refs/heads/main"));
        assert!(!is_index_ref("refs/heads/bolt/index"));
        assert_eq!(strip_windows_verbatim_prefix(r"\\?\C:\Users\runner\repo.git".to_owned()), r"C:\Users\runner\repo.git");
        assert_eq!(strip_windows_verbatim_prefix(r"\\?\UNC\srv\share\repo.git".to_owned()), r"\\srv\share\repo.git");
        assert_eq!(strip_windows_verbatim_prefix("/tmp/repo.git".to_owned()), "/tmp/repo.git");

        let dig = mk_dig(0x99, 0x11, 0x22);
        let entries: Vec<_> = (1u8..=10).map(|i| IndexRow { digest: dig, oid: mk_oid(ObjectFormat::Sha1, i), kinds: KIND_H1 }).collect();
        let raw = encode_shard(ObjectFormat::Sha1, 0x99, &entries).unwrap();
        let q = IndexQuery::parse(&to_hex(&dig)).unwrap();
        match lookup_shard(&raw, ObjectFormat::Sha1, &q).unwrap() {
            ShardLookup::Found { digest, oids } => {
                assert_eq!(digest, dig);
                assert_eq!(oids.len(), MAX_CANDIDATES_PER_DIGEST);
            }
            other => panic!("expected capped Found, got {other:?}"),
        }
    }
}
