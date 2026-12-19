//! Compact, unobtrusive `BLAKE3 -> native Git OID` commit lookup index (`refs/bolt/index`).
//!
//! Stores a strictly **untrusted** 256-way sharded binary commit index (`GBIX` v1) under
//! a dedicated non-branch ref (`refs/bolt/index`, invisible to working trees, `git log`,
//! `git status`, and default `git clone`). Remote clients fetch only the index trees plus
//! one single shard blob (`--depth=1 --filter=blob:none`), fetch the candidate Git commit
//! OID directly, and always verify it cryptographically against the requested 256-bit
//! BLAKE3 digest before accepting it.

use crate::cache::Scope;
use crate::canonical::{B3Digest, ContextKeys, H3Digest, sanitize_for_tty};
use crate::chain::{CommitmentStatus, VerifySession, inspect_commit_chain_in_session_oid};
use crate::error::{BoltError, FailureKind};
use crate::fsutil::{atomic_write_new_file, read_bounded_regular_bytes_opt};
use crate::git::{GitOid, GitRepo, ObjectFormat, TempDirGuard, scrubbed_git_cmd};
use crate::hex::{decode_lower_hex, is_lower_hex, to_hex};
use crate::hooks::inspect_revision_links;
use crate::notebook::Notebook;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// Default hidden Git ref storing the 256-way sharded BLAKE3 commit lookup index.
pub const DEFAULT_INDEX_REF: &str = "refs/bolt/index";

/// Namespace every local index ref (the default and any `--ref`) must live under.
const INDEX_REF_NAMESPACE: &str = "refs/bolt/";

const SHARD_MAGIC: &[u8; 4] = b"GBIX";
const SHARD_VERSION: u8 = 1;
const HEADER_LEN: usize = 16;
const MAX_SHARD_BYTES: usize = 16 * 1024 * 1024;
const MAX_TREE_LIST_BYTES: usize = 256 * 1024;
const MAX_CHECKPOINT_BYTES: u64 = 16 * 1024 * 1024;
const MAX_CANDIDATES_PER_DIGEST: usize = 8;
const MIN_PREFIX_HEX: usize = 8;
const CHECKPOINT_HEADER: &str = "# git-bolt-index-checkpoint-v1";
const NULL_GIT_CONFIG: &str = if cfg!(windows) { "NUL" } else { "/dev/null" };

/// True for local index refs under `refs/bolt/` (the default `refs/bolt/index` and any
/// `--ref` given to `index update`), and for remote-tracking copies under
/// `refs/remotes/*/bolt/index`. Treated as an untrusted lookup hint ref so hooks,
/// `scan`, `fsck`, and `coverage` never confuse it with user branches or tags.
pub fn is_index_ref(refname: &str) -> bool {
    refname.starts_with(INDEX_REF_NAMESPACE) || (refname.starts_with("refs/remotes/") && refname.ends_with("/bolt/index"))
}

/// Which canonical BLAKE3 commit identity family an index shard maps from.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum IndexKind {
    /// Canonical historical H1 commit digest (`git bolt id <rev>`, `+blake3-<64-hex>`).
    H1,
    /// Canonical v3 `bolt-links` commit digest (`git bolt id --v3 <rev>`, `blake3-v3:<64-hex>`).
    H3,
}

impl IndexKind {
    pub fn dir_name(self) -> &'static str {
        match self {
            Self::H1 => "h1",
            Self::H3 => "h3",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::H1 => "blake3",
            Self::H3 => "blake3-v3",
        }
    }

    pub fn format_digest(self, digest: &[u8; 32]) -> String {
        match self {
            Self::H1 => to_hex(digest),
            Self::H3 => format!("blake3-v3:{}", to_hex(digest)),
        }
    }

    fn wire_byte(self) -> u8 {
        match self {
            Self::H1 => 1,
            Self::H3 => 3,
        }
    }

    fn from_wire_byte(b: u8) -> Option<Self> {
        match b {
            1 => Some(Self::H1),
            3 => Some(Self::H3),
            _ => None,
        }
    }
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

    pub fn shard_path(&self) -> String {
        format!("{}/{:02x}", self.kind.dir_name(), self.shard_byte())
    }

    pub fn is_exact(&self) -> bool {
        self.prefix_hex.len() == 64
    }

    pub fn exact_bytes(&self) -> Option<[u8; 32]> {
        if self.prefix_hex.len() != 64 {
            return None;
        }
        decode_lower_hex::<32>(&self.prefix_hex).ok()
    }

    pub fn display_id(&self) -> String {
        match self.kind {
            IndexKind::H1 => self.prefix_hex.clone(),
            IndexKind::H3 => format!("blake3-v3:{}", self.prefix_hex),
        }
    }
}

/// Result of searching a single validated `GBIX` v1 shard blob.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ShardLookup {
    NotFound,
    Ambiguous(Vec<String>),
    Found { digest: [u8; 32], oids: Vec<GitOid> },
}

fn row_len(fmt: ObjectFormat) -> usize {
    31 + fmt.oid_len()
}

/// Encode `(blake3_digest, git_oid)` pairs for one shard into `GBIX` v1 binary format.
///
/// Format: 16-byte header (`"GBIX"`, version `1`, `oid_len`, `kind`, `shard_byte`,
/// big-endian `u32` record count, `0u32` reserved) followed by sorted, deduplicated
/// fixed-width rows `[blake3[1..32] (31 B)][git_oid (oid_len B)]`.
pub fn encode_shard(fmt: ObjectFormat, kind: IndexKind, shard_byte: u8, entries: &[([u8; 32], GitOid)]) -> Result<Vec<u8>, BoltError> {
    let mut rows: Vec<([u8; 31], GitOid)> = Vec::with_capacity(entries.len());
    for &(dig, oid) in entries {
        if dig[0] != shard_byte {
            return Err(BoltError::policy(format!("index entry digest {:02x}.. does not belong in shard {shard_byte:02x}", dig[0])));
        }
        if oid.format() != fmt {
            return Err(BoltError::policy(format!("index entry OID format {} does not match shard format {}", oid.format().as_str(), fmt.as_str())));
        }
        let mut tail = [0u8; 31];
        tail.copy_from_slice(&dig[1..32]);
        rows.push((tail, oid));
    }
    rows.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.as_bytes().cmp(b.1.as_bytes())));
    rows.dedup();
    let count = u32::try_from(rows.len()).map_err(|_| BoltError::policy("index shard exceeds u32::MAX entries"))?;
    let total = HEADER_LEN
        .checked_add(rows.len().checked_mul(row_len(fmt)).ok_or_else(|| BoltError::policy("index shard size overflow"))?)
        .ok_or_else(|| BoltError::policy("index shard size overflow"))?;
    if total > MAX_SHARD_BYTES {
        return Err(BoltError::policy(format!("index shard {shard_byte:02x} ({total} bytes) exceeds {MAX_SHARD_BYTES}-byte limit")));
    }
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(SHARD_MAGIC);
    out.push(SHARD_VERSION);
    out.push(fmt.oid_len() as u8);
    out.push(kind.wire_byte());
    out.push(shard_byte);
    out.extend_from_slice(&count.to_be_bytes());
    out.extend_from_slice(&0u32.to_be_bytes());
    for (tail, oid) in rows {
        out.extend_from_slice(&tail);
        out.extend_from_slice(oid.as_bytes());
    }
    debug_assert_eq!(out.len(), total);
    Ok(out)
}

fn validate_shard_header(raw: &[u8], fmt: ObjectFormat, kind: IndexKind, shard_byte: u8) -> Result<usize, BoltError> {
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
    let oid_len = usize::from(raw[5]);
    if oid_len != fmt.oid_len() {
        return Err(BoltError::policy(format!("GBIX shard OID length {oid_len} does not match repository format {} ({} bytes)", fmt.as_str(), fmt.oid_len())));
    }
    if IndexKind::from_wire_byte(raw[6]) != Some(kind) {
        return Err(BoltError::policy(format!("GBIX shard kind {} does not match expected {}", raw[6], kind.label())));
    }
    if raw[7] != shard_byte {
        return Err(BoltError::policy(format!("GBIX shard byte {:02x} does not match path shard {shard_byte:02x}", raw[7])));
    }
    let count = u32::from_be_bytes([raw[8], raw[9], raw[10], raw[11]]) as usize;
    let reserved = u32::from_be_bytes([raw[12], raw[13], raw[14], raw[15]]);
    if reserved != 0 {
        return Err(BoltError::policy(format!("GBIX shard has non-zero reserved field ({reserved})")));
    }
    let expected = HEADER_LEN
        .checked_add(count.checked_mul(row_len(fmt)).ok_or_else(|| BoltError::policy("GBIX shard record count overflow"))?)
        .ok_or_else(|| BoltError::policy("GBIX shard length overflow"))?;
    if raw.len() != expected {
        return Err(BoltError::policy(format!("GBIX shard length {} does not match header count {count} (expected {expected})", raw.len())));
    }
    let stride = row_len(fmt);
    let body = &raw[HEADER_LEN..];
    for i in 1..count {
        let prev = &body[(i - 1) * stride..i * stride];
        let cur = &body[i * stride..(i + 1) * stride];
        if prev >= cur {
            return Err(BoltError::policy(format!("GBIX shard {shard_byte:02x} is unsorted or contains duplicate entries at row {i}")));
        }
    }
    Ok(count)
}

/// Decode and strictly validate every entry in a `GBIX` v1 shard blob.
pub fn decode_shard(raw: &[u8], fmt: ObjectFormat, kind: IndexKind, shard_byte: u8) -> Result<Vec<([u8; 32], GitOid)>, BoltError> {
    let count = validate_shard_header(raw, fmt, kind, shard_byte)?;
    let stride = row_len(fmt);
    let body = &raw[HEADER_LEN..];
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let row = &body[i * stride..(i + 1) * stride];
        let mut dig = [0u8; 32];
        dig[0] = shard_byte;
        dig[1..32].copy_from_slice(&row[..31]);
        let oid = GitOid::from_bytes(&row[31..], fmt).map_err(BoltError::policy)?;
        out.push((dig, oid));
    }
    Ok(out)
}

/// Zero-allocation binary search of a validated `GBIX` v1 shard blob for an exact or
/// prefix BLAKE3 commit query (`8..=64` lowercase hex chars).
pub fn lookup_shard(raw: &[u8], fmt: ObjectFormat, query: &IndexQuery) -> Result<ShardLookup, BoltError> {
    let shard_byte = query.shard_byte();
    let count = validate_shard_header(raw, fmt, query.kind, shard_byte)?;
    if count == 0 {
        return Ok(ShardLookup::NotFound);
    }
    let stride = row_len(fmt);
    let body = &raw[HEADER_LEN..];
    let suffix = &query.prefix_hex[2..];
    let full_bytes = suffix.len() / 2;
    let has_odd_nibble = suffix.len() % 2 == 1;
    let mut lo_tail = [0x00u8; 31];
    let mut hi_tail = [0xffu8; 31];
    for i in 0..full_bytes {
        let b = u8::from_str_radix(&suffix[2 * i..2 * i + 2], 16).expect("validated hex");
        lo_tail[i] = b;
        hi_tail[i] = b;
    }
    if has_odd_nibble {
        let hi_nib = u8::from_str_radix(&suffix[2 * full_bytes..2 * full_bytes + 1], 16).expect("validated hex") << 4;
        lo_tail[full_bytes] = hi_nib;
        hi_tail[full_bytes] = hi_nib | 0x0f;
    }

    let row_tail = |idx: usize| -> &[u8] { &body[idx * stride..idx * stride + 31] };
    let mut lo = 0usize;
    let mut hi = count;
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        if row_tail(mid) < &lo_tail[..] {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }

    let mut matched_digest: Option<[u8; 32]> = None;
    let mut oids: Vec<GitOid> = Vec::new();
    let mut distinct_ambiguous: Vec<String> = Vec::new();
    let mut idx = lo;
    while idx < count {
        let tail = row_tail(idx);
        if tail > &hi_tail[..] {
            break;
        }
        let mut full_dig = [0u8; 32];
        full_dig[0] = shard_byte;
        full_dig[1..32].copy_from_slice(tail);
        match matched_digest {
            None => {
                matched_digest = Some(full_dig);
                let oid = GitOid::from_bytes(&body[idx * stride + 31..(idx + 1) * stride], fmt).map_err(BoltError::policy)?;
                oids.push(oid);
            }
            Some(first) if first == full_dig => {
                if oids.len() >= MAX_CANDIDATES_PER_DIGEST {
                    return Err(BoltError::policy(format!(
                        "index shard {shard_byte:02x} lists more than {MAX_CANDIDATES_PER_DIGEST} candidate Git OIDs for {}",
                        to_hex(&full_dig)
                    )));
                }
                let oid = GitOid::from_bytes(&body[idx * stride + 31..(idx + 1) * stride], fmt).map_err(BoltError::policy)?;
                oids.push(oid);
            }
            Some(first) => {
                if distinct_ambiguous.is_empty() {
                    distinct_ambiguous.push(to_hex(&first));
                }
                let hex = to_hex(&full_dig);
                if distinct_ambiguous.last().map(String::as_str) != Some(hex.as_str()) {
                    distinct_ambiguous.push(hex);
                    if distinct_ambiguous.len() >= 8 {
                        break;
                    }
                }
            }
        }
        idx += 1;
    }

    if !distinct_ambiguous.is_empty() {
        return Ok(ShardLookup::Ambiguous(distinct_ambiguous));
    }
    match matched_digest {
        None => Ok(ShardLookup::NotFound),
        Some(digest) => Ok(ShardLookup::Found { digest, oids }),
    }
}

/// Options for `git bolt index update`.
#[derive(Clone, Debug)]
pub struct UpdateOptions {
    pub index_ref: String,
    pub rebuild: bool,
    pub append: bool,
}

impl Default for UpdateOptions {
    fn default() -> Self {
        Self { index_ref: DEFAULT_INDEX_REF.to_owned(), rebuild: false, append: false }
    }
}

/// Summary returned by `update_index`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UpdateSummary {
    pub index_ref: String,
    pub index_commit: GitOid,
    pub updated: bool,
    pub incremental: bool,
    pub total_h1: u64,
    pub total_h3: u64,
    pub new_commits: usize,
    pub shards_written: usize,
    pub total_shards: usize,
    pub total_bytes: u64,
}

/// Options for `git bolt index lookup`.
#[derive(Clone, Debug)]
pub struct LookupOptions {
    pub index_ref: String,
    pub explicit_ref: bool,
    pub hint_only: bool,
    pub allow_shallow: bool,
}

impl Default for LookupOptions {
    fn default() -> Self {
        Self { index_ref: DEFAULT_INDEX_REF.to_owned(), explicit_ref: false, hint_only: false, allow_shallow: false }
    }
}

/// Verified or hint-only local resolution result.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LookupResult {
    pub kind: IndexKind,
    pub digest: [u8; 32],
    pub git_oid: GitOid,
    pub source: String,
    pub verified: bool,
}

/// Options for `git bolt index fetch`.
#[derive(Clone, Debug)]
pub struct FetchOptions {
    pub index_ref: String,
    pub into_ref: Option<String>,
    pub depth: Option<u32>,
    pub strict: bool,
}

impl Default for FetchOptions {
    fn default() -> Self {
        Self { index_ref: DEFAULT_INDEX_REF.to_owned(), into_ref: None, depth: None, strict: false }
    }
}

/// Verified remote fetch result.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FetchResult {
    pub kind: IndexKind,
    pub digest: [u8; 32],
    pub git_oid: GitOid,
    pub into_ref: Option<String>,
    pub shard_bytes: usize,
    pub used_partial_clone: bool,
}

fn validate_refname(repo: &GitRepo, refname: &str, label: &str) -> Result<(), BoltError> {
    if !refname.starts_with("refs/") || refname.starts_with('-') || refname.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(BoltError::policy(format!("invalid {label} {:?}: must be a full ref under refs/", sanitize_for_tty(refname))));
    }
    if crate::hex::extract_blake3_pin_from_refname(refname).map_err(BoltError::policy)?.is_some() {
        return Err(BoltError::policy(format!("{label} {:?} must not carry a +blake3- suffix", sanitize_for_tty(refname))));
    }
    let out = repo.run_output(["check-ref-format", refname]).map_err(BoltError::policy)?;
    if !out.status.success() {
        return Err(BoltError::policy(format!("invalid Git refname for {label}: {:?}", sanitize_for_tty(refname))));
    }
    Ok(())
}

/// A local `--ref` must be an index ref to `is_index_ref`: a ref under `refs/bolt/`, or a
/// remote-tracking copy `refs/remotes/<remote>/bolt/index`. Hooks then treat it as an index,
/// and `index update` never replaces a branch, tag, or other user ref.
fn validate_local_index_ref(repo: &GitRepo, refname: &str) -> Result<(), BoltError> {
    validate_refname(repo, refname, "index ref")?;
    if !is_index_ref(refname) {
        return Err(BoltError::policy(format!(
            "index ref {:?} must be under {INDEX_REF_NAMESPACE} (or be a remote-tracking refs/remotes/<remote>/bolt/index)",
            sanitize_for_tty(refname)
        )));
    }
    Ok(())
}

/// Bounded capture of a subprocess's stdout (kills and reaps child immediately on overflow).
fn run_bounded_stdout(mut cmd: Command, args: &[&str], limit: usize, label: &str) -> Result<Vec<u8>, BoltError> {
    cmd.args(args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = cmd.spawn().map_err(|e| BoltError::policy(format!("spawn {label}: {e}")))?;
    let stdout = child.stdout.take().ok_or_else(|| BoltError::policy(format!("missing stdout pipe for {label}")))?;
    let stderr = child.stderr.take();
    let err_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(s) = stderr {
            let _ = s.take(8192).read_to_end(&mut buf);
        }
        buf
    });
    let mut buf = Vec::new();
    let read_res = stdout.take(limit.saturating_add(1) as u64).read_to_end(&mut buf);
    if let Err(e) = read_res {
        let _ = child.kill();
        let _ = child.wait();
        let _ = err_handle.join();
        return Err(BoltError::policy(format!("read {label}: {e}")));
    }
    if buf.len() > limit {
        let _ = child.kill();
        let _ = child.wait();
        let _ = err_handle.join();
        return Err(BoltError::policy(format!("{label} output exceeded {limit}-byte limit")));
    }
    let status = child.wait().map_err(|e| BoltError::policy(format!("wait {label}: {e}")))?;
    let err_bytes = err_handle.join().unwrap_or_default();
    if !status.success() {
        return Err(BoltError::policy(format!("{label} failed: {}", String::from_utf8_lossy(&err_bytes).trim())));
    }
    Ok(buf)
}

/// Strictly bounded single-command `git cat-file --batch` blob reader:
/// verifies `type == "blob"` and `size <= MAX_SHARD_BYTES` BEFORE allocating the body,
/// and kills/reaps the child immediately on any protocol or size violation.
fn read_blob_bounded_in(cmd_builder: impl Fn() -> Command, spec: &str) -> Result<Option<Vec<u8>>, BoltError> {
    if spec.contains('\n') || spec.contains('\r') || spec.contains('\0') {
        return Err(BoltError::policy("invalid object spec containing control bytes"));
    }
    let mut cmd = cmd_builder();
    cmd.args(["cat-file", "--batch"]).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = cmd.spawn().map_err(|e| BoltError::policy(format!("spawn git cat-file --batch: {e}")))?;
    let mut stdin = child.stdin.take().ok_or_else(|| BoltError::policy("missing stdin for git cat-file --batch"))?;
    let stdout = child.stdout.take().ok_or_else(|| BoltError::policy("missing stdout for git cat-file --batch"))?;
    let stderr = child.stderr.take();
    let err_handle = std::thread::spawn(move || {
        let mut b = Vec::new();
        if let Some(s) = stderr {
            let _ = s.take(4096).read_to_end(&mut b);
        }
        b
    });
    let write_ok = stdin.write_all(spec.as_bytes()).and_then(|()| stdin.write_all(b"\n"));
    drop(stdin);
    if let Err(e) = write_ok {
        let _ = child.kill();
        let _ = child.wait();
        let _ = err_handle.join();
        return Err(BoltError::policy(format!("write git cat-file --batch: {e}")));
    }

    let mut reader = BufReader::new(stdout);
    let mut header = String::new();
    let hdr_bytes = (&mut reader).take(512).read_line(&mut header);
    let fail = |mut ch: std::process::Child, eh: std::thread::JoinHandle<Vec<u8>>, msg: String| -> BoltError {
        let _ = ch.kill();
        let _ = ch.wait();
        let _ = eh.join();
        BoltError::policy(msg)
    };
    if let Err(e) = hdr_bytes {
        return Err(fail(child, err_handle, format!("read git cat-file header: {e}")));
    }
    if !header.ends_with('\n') {
        return Err(fail(child, err_handle, "truncated or oversized git cat-file --batch header".to_owned()));
    }
    let trimmed = header.trim_end_matches(['\r', '\n']);
    if trimmed.ends_with(" missing") {
        let _ = child.wait();
        let _ = err_handle.join();
        return Ok(None);
    }
    let parts: Vec<&str> = trimmed.split(' ').collect();
    if parts.len() != 3 {
        return Err(fail(child, err_handle, format!("unexpected git cat-file header {trimmed:?}")));
    }
    if parts[1] != "blob" {
        return Err(fail(child, err_handle, format!("expected blob for index shard {spec:?}, got {}", parts[1])));
    }
    let size: usize = match parts[2].parse() {
        Ok(n) => n,
        Err(_) => return Err(fail(child, err_handle, format!("invalid blob size {:?}", parts[2]))),
    };
    if size > MAX_SHARD_BYTES {
        return Err(fail(child, err_handle, format!("index shard {spec:?} ({size} bytes) exceeds {MAX_SHARD_BYTES}-byte limit")));
    }
    let mut body = vec![0u8; size];
    if let Err(e) = reader.read_exact(&mut body) {
        return Err(fail(child, err_handle, format!("read index shard body ({size} bytes): {e}")));
    }
    let mut lf = [0u8; 1];
    if let Err(e) = reader.read_exact(&mut lf) {
        return Err(fail(child, err_handle, format!("read index shard trailer: {e}")));
    }
    if lf[0] != b'\n' {
        return Err(fail(child, err_handle, "malformed git cat-file --batch trailer".to_owned()));
    }
    let status = child.wait().map_err(|e| BoltError::policy(format!("wait git cat-file --batch: {e}")))?;
    let err_bytes = err_handle.join().unwrap_or_default();
    if !status.success() {
        return Err(BoltError::policy(format!("git cat-file --batch failed: {}", String::from_utf8_lossy(&err_bytes).trim())));
    }
    Ok(Some(body))
}

/// Non-recursive, strictly bounded enumeration of the fixed 2-level index tree:
/// root (`h1` and/or `h3`, at most 2 trees) -> family tree (at most 256 `100644 blob` entries `00..ff`).
fn read_index_tree_shards(repo: &GitRepo, index_commit: &GitOid) -> Result<(BTreeMap<u8, GitOid>, BTreeMap<u8, GitOid>), BoltError> {
    let root_raw = run_bounded_stdout(repo.cmd(), &["ls-tree", &index_commit.to_hex()], MAX_TREE_LIST_BYTES, "git ls-tree (index root)")?;
    let root_text = std::str::from_utf8(&root_raw).map_err(|_| BoltError::policy("non-UTF-8 index root tree listing"))?;
    let mut family_trees: Vec<(IndexKind, GitOid)> = Vec::new();
    let mut seen_dirs = BTreeSet::new();
    for line in root_text.lines() {
        let Some((meta, name)) = line.split_once('\t') else {
            return Err(BoltError::policy("malformed index root ls-tree line"));
        };
        let parts: Vec<&str> = meta.split_whitespace().collect();
        if parts.len() != 3 || parts[0] != "040000" || parts[1] != "tree" {
            return Err(BoltError::policy(format!("unexpected non-tree entry in index root: {line}")));
        }
        let kind = match name {
            "h1" => IndexKind::H1,
            "h3" => IndexKind::H3,
            other => return Err(BoltError::policy(format!("unexpected entry in index root: {other}"))),
        };
        if !seen_dirs.insert(kind) {
            return Err(BoltError::policy(format!("duplicate family directory {name} in index root")));
        }
        family_trees.push((kind, GitOid::from_hex(parts[2], repo.object_format).map_err(BoltError::policy)?));
    }
    if family_trees.len() > 2 {
        return Err(BoltError::policy("index root has more than 2 family trees"));
    }

    let mut h1 = BTreeMap::new();
    let mut h3 = BTreeMap::new();
    for (kind, tree_oid) in family_trees {
        let raw = run_bounded_stdout(repo.cmd(), &["ls-tree", &tree_oid.to_hex()], MAX_TREE_LIST_BYTES, "git ls-tree (index family)")?;
        let text = std::str::from_utf8(&raw).map_err(|_| BoltError::policy("non-UTF-8 index family tree listing"))?;
        let target = match kind {
            IndexKind::H1 => &mut h1,
            IndexKind::H3 => &mut h3,
        };
        for line in text.lines() {
            let Some((meta, name)) = line.split_once('\t') else {
                return Err(BoltError::policy("malformed index family ls-tree line"));
            };
            let parts: Vec<&str> = meta.split_whitespace().collect();
            if parts.len() != 3 || parts[0] != "100644" || parts[1] != "blob" {
                return Err(BoltError::policy(format!("unexpected non-blob entry in index family tree: {line}")));
            }
            if name.len() != 2 || !is_lower_hex(name) {
                return Err(BoltError::policy(format!("invalid shard filename in index family tree: {name}")));
            }
            let shard = u8::from_str_radix(name, 16).expect("validated hex");
            let oid = GitOid::from_hex(parts[2], repo.object_format).map_err(BoltError::policy)?;
            if target.insert(shard, oid).is_some() {
                return Err(BoltError::policy(format!("duplicate shard {name} in index family tree")));
            }
        }
        if target.len() > 256 {
            return Err(BoltError::policy("index family tree exceeds 256 shards"));
        }
    }
    Ok((h1, h3))
}

#[derive(Clone, Debug)]
struct IndexCheckpoint {
    index_ref: String,
    index_commit: GitOid,
    total_h1: u64,
    total_h3: u64,
    total_bytes: u64,
    tips: Vec<GitOid>,
}

fn checkpoint_path(repo: &GitRepo, index_ref: &str) -> PathBuf {
    blake3_servil_core::initialize();
    let mut input = Vec::with_capacity(32 + index_ref.len());
    input.extend_from_slice(b"git-bolt-index-checkpoint-v1\0");
    input.extend_from_slice(index_ref.as_bytes());
    let dig = blake3_servil_core::convenience::hash(&input);
    let key = to_hex(&dig.as_bytes()[..16]);
    repo.common_dir.join(format!("bolt-index-{key}.state"))
}

fn load_checkpoint(repo: &GitRepo, index_ref: &str) -> Option<IndexCheckpoint> {
    let path = checkpoint_path(repo, index_ref);
    let raw = read_bounded_regular_bytes_opt(&path, MAX_CHECKPOINT_BYTES, "index checkpoint").ok()??;
    let text = std::str::from_utf8(&raw).ok()?;
    let mut lines = text.lines();
    if lines.next()? != CHECKPOINT_HEADER {
        return None;
    }
    let mut fmt_str = None;
    let mut saved_ref = None;
    let mut index_commit = None;
    let mut total_h1 = None;
    let mut total_h3 = None;
    let mut total_bytes = None;
    let mut tips = Vec::new();
    for line in lines {
        if let Some(v) = line.strip_prefix("format=") {
            fmt_str = Some(v);
        } else if let Some(v) = line.strip_prefix("ref=") {
            saved_ref = Some(v.to_owned());
        } else if let Some(v) = line.strip_prefix("commit=") {
            index_commit = GitOid::from_hex(v, repo.object_format).ok();
        } else if let Some(v) = line.strip_prefix("h1=") {
            total_h1 = v.parse().ok();
        } else if let Some(v) = line.strip_prefix("h3=") {
            total_h3 = v.parse().ok();
        } else if let Some(v) = line.strip_prefix("bytes=") {
            total_bytes = v.parse().ok();
        } else if let Some(v) = line.strip_prefix("tip=") {
            tips.push(GitOid::from_hex(v, repo.object_format).ok()?);
        } else {
            return None;
        }
    }
    if fmt_str? != repo.object_format.as_str() || saved_ref.as_deref()? != index_ref {
        return None;
    }
    Some(IndexCheckpoint { index_ref: saved_ref?, index_commit: index_commit?, total_h1: total_h1?, total_h3: total_h3?, total_bytes: total_bytes?, tips })
}

fn save_checkpoint(repo: &GitRepo, cp: &IndexCheckpoint) {
    let path = checkpoint_path(repo, &cp.index_ref);
    let mut buf = format!(
        "{CHECKPOINT_HEADER}\nformat={}\nref={}\ncommit={}\nh1={}\nh3={}\nbytes={}\n",
        repo.object_format.as_str(),
        cp.index_ref,
        cp.index_commit.to_hex(),
        cp.total_h1,
        cp.total_h3,
        cp.total_bytes
    );
    for tip in &cp.tips {
        buf.push_str("tip=");
        buf.push_str(&tip.to_hex());
        buf.push('\n');
    }
    let _ = atomic_write_new_file(&path, true, |w| w.write_all(buf.as_bytes()).map_err(|e| format!("write index checkpoint: {e}")));
}

/// Resolve an exact ref strictly via `git for-each-ref`, distinguishing an absent ref
/// (`Ok(None)`) from a real Git error (`Err`) with zero exit-code ambiguity.
fn resolve_exact_ref_opt(repo: &GitRepo, refname: &str) -> Result<Option<GitOid>, BoltError> {
    let out = repo.run_output(["for-each-ref", "--format=%(refname) %(objectname)", "--", refname]).map_err(BoltError::policy)?;
    if !out.status.success() {
        return Err(BoltError::policy(format!("git for-each-ref {refname} failed: {}", String::from_utf8_lossy(&out.stderr).trim())));
    }
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        if let Some((name, hex)) = line.split_once(' ')
            && name == refname
        {
            return GitOid::from_hex(hex.trim(), repo.object_format).map(Some).map_err(BoltError::policy);
        }
    }
    Ok(None)
}

/// Verify in ONE batched `git cat-file --batch-check` subprocess that every OID exists and is a commit.
fn all_exist_as_commits(repo: &GitRepo, oids: &[GitOid]) -> Result<bool, BoltError> {
    if oids.is_empty() {
        return Ok(false);
    }
    let mut stdin = String::with_capacity(oids.len() * (repo.object_format.hex_len() + 1));
    for oid in oids {
        stdin.push_str(&oid.to_hex());
        stdin.push('\n');
    }
    let out = repo.run_output_with_input(["cat-file", "--batch-check=%(objecttype)"], stdin.as_bytes()).map_err(BoltError::policy)?;
    if !out.status.success() {
        return Ok(false);
    }
    let lines: Vec<&str> = std::str::from_utf8(&out.stdout).map_err(|_| BoltError::policy("non-UTF-8 batch-check output"))?.lines().collect();
    Ok(lines.len() == oids.len() && lines.iter().all(|&t| t.trim() == "commit"))
}

fn collect_user_commit_tips(repo: &mut GitRepo) -> Result<Vec<GitOid>, BoltError> {
    let mut tips = BTreeSet::new();
    for pattern in [Some("refs/heads"), Some("refs/tags")] {
        for (_, oid) in repo.for_each_ref_oid(pattern).map_err(BoltError::policy)? {
            if let Ok(commit) = crate::chain::peel_to_commit_oid(repo, &oid) {
                tips.insert(commit);
            }
        }
    }
    if let Ok(head) = repo.rev_parse_oid("HEAD")
        && let Ok(commit) = crate::chain::peel_to_commit_oid(repo, &head)
    {
        tips.insert(commit);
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
    let mut args = vec!["rev-list".to_owned(), "--stdin".to_owned()];
    if let Some(n) = max_count {
        args.push(format!("--max-count={n}"));
    }
    let out = repo.run_output_with_input(&args, stdin_buf.as_bytes()).map_err(BoltError::policy)?;
    if !out.status.success() {
        return Err(BoltError::policy(format!("git rev-list failed: {}", String::from_utf8_lossy(&out.stderr).trim())));
    }
    let mut commits = Vec::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let trimmed = line.trim();
        if !trimmed.is_empty() {
            commits.push(GitOid::from_hex(trimmed, repo.object_format).map_err(BoltError::policy)?);
        }
    }
    Ok(commits)
}

fn hash_shard_files_batched(repo: &GitRepo, paths: &[PathBuf]) -> Result<Vec<GitOid>, BoltError> {
    if paths.is_empty() {
        return Ok(Vec::new());
    }
    let mut paths_input = Vec::new();
    for p in paths {
        paths_input.extend_from_slice(p.to_string_lossy().as_bytes());
        paths_input.push(b'\n');
    }
    let out = repo.run_output_with_input(["hash-object", "-w", "--stdin-paths"], &paths_input).map_err(BoltError::policy)?;
    if !out.status.success() {
        return Err(BoltError::policy(format!("git hash-object failed: {}", String::from_utf8_lossy(&out.stderr).trim())));
    }
    let mut oids = Vec::with_capacity(paths.len());
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let s = line.trim();
        if !s.is_empty() {
            oids.push(GitOid::from_hex(s, repo.object_format).map_err(BoltError::policy)?);
        }
    }
    if oids.len() != paths.len() {
        return Err(BoltError::policy(format!("git hash-object returned {} OIDs for {} shards", oids.len(), paths.len())));
    }
    Ok(oids)
}

fn write_tree(repo: &GitRepo, entries: &[(&str, &str, &str, &GitOid)]) -> Result<GitOid, BoltError> {
    let mut buf = String::new();
    for (mode, kind, name, oid) in entries {
        buf.push_str(mode);
        buf.push(' ');
        buf.push_str(kind);
        buf.push(' ');
        buf.push_str(&oid.to_hex());
        buf.push('\t');
        buf.push_str(name);
        buf.push('\n');
    }
    let out = repo.run_output_with_input(["mktree"], buf.as_bytes()).map_err(BoltError::policy)?;
    if !out.status.success() {
        return Err(BoltError::policy(format!("git mktree failed: {}", String::from_utf8_lossy(&out.stderr).trim())));
    }
    let hex = String::from_utf8_lossy(&out.stdout);
    GitOid::from_hex(hex.trim(), repo.object_format).map_err(BoltError::policy)
}

fn write_index_commit(
    repo: &GitRepo,
    root_tree: &GitOid,
    parent: Option<&GitOid>,
    total_h1: u64,
    total_h3: u64,
    total_bytes: u64,
) -> Result<GitOid, BoltError> {
    let msg =
        format!("git-bolt index v1\n\nBolt-Index-Format: gbix-v1\nBolt-Index-H1: {total_h1}\nBolt-Index-H3: {total_h3}\nBolt-Index-Bytes: {total_bytes}\n");
    let mut cmd = repo.cmd();
    cmd.env("GIT_AUTHOR_NAME", "git-bolt")
        .env("GIT_AUTHOR_EMAIL", "git-bolt@localhost")
        .env("GIT_COMMITTER_NAME", "git-bolt")
        .env("GIT_COMMITTER_EMAIL", "git-bolt@localhost");
    let mut args = vec!["commit-tree".to_owned(), root_tree.to_hex()];
    if let Some(p) = parent {
        args.push("-p".to_owned());
        args.push(p.to_hex());
    }
    cmd.args(&args).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = cmd.spawn().map_err(|e| BoltError::policy(format!("spawn git commit-tree: {e}")))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(msg.as_bytes()).map_err(|e| BoltError::policy(format!("write commit-tree msg: {e}")))?;
    }
    let out = child.wait_with_output().map_err(|e| BoltError::policy(format!("wait git commit-tree: {e}")))?;
    if !out.status.success() {
        return Err(BoltError::policy(format!("git commit-tree failed: {}", String::from_utf8_lossy(&out.stderr).trim())));
    }
    GitOid::from_hex(String::from_utf8_lossy(&out.stdout).trim(), repo.object_format).map_err(BoltError::policy)
}

/// Build or incrementally update the 256-way sharded `GBIX` v1 commit lookup index at
/// `opts.index_ref` (default `refs/bolt/index`).
///
/// Refuses shallow repositories so published digests are complete, separates trusted local
/// incremental checkpoints from untrusted published refs, automatically rebuilds if reachable
/// history shrank (branch/tag deletion or rewind), streams dirty shards directly to disk to
/// keep memory bounded, and publishes atomically via compare-and-swap `git update-ref`.
pub fn update_index(repo: &mut GitRepo, opts: &UpdateOptions) -> Result<UpdateSummary, BoltError> {
    validate_local_index_ref(repo, &opts.index_ref)?;
    if repo.has_shallow_grafts() {
        return Err(BoltError::policy("cannot build BLAKE3 index in a shallow clone (unshallow first)"));
    }
    let tips = collect_user_commit_tips(repo)?;
    let existing_commit = resolve_exact_ref_opt(repo, &opts.index_ref)?;

    let (incremental, mut h1_blobs, mut h3_blobs, mut total_h1, mut total_h3, mut total_bytes, target_commits) = if !opts.rebuild
        && let Some(idx_oid) = existing_commit
        && let Some(cp) = load_checkpoint(repo, &opts.index_ref)
        && cp.index_commit == idx_oid
        && all_exist_as_commits(repo, &cp.tips)?
        && rev_list_commits(repo, &cp.tips, &tips, Some(1))?.is_empty()
        && let Ok((h1_map, h3_map)) = read_index_tree_shards(repo, &idx_oid)
    {
        let delta = rev_list_commits(repo, &tips, &cp.tips, None)?;
        (true, h1_map, h3_map, cp.total_h1, cp.total_h3, cp.total_bytes, delta)
    } else {
        let all = rev_list_commits(repo, &tips, &[], None)?;
        (false, BTreeMap::new(), BTreeMap::new(), 0u64, 0u64, 0u64, all)
    };

    if incremental && target_commits.is_empty() {
        let idx_oid = existing_commit.expect("checked Some");
        return Ok(UpdateSummary {
            index_ref: opts.index_ref.clone(),
            index_commit: idx_oid,
            updated: false,
            incremental: true,
            total_h1,
            total_h3,
            new_commits: 0,
            shards_written: 0,
            total_shards: h1_blobs.len() + h3_blobs.len(),
            total_bytes,
        });
    }

    let ctx = ContextKeys::new();
    let mut session = VerifySession::hook(repo, Scope::Storage, true);
    let mut dirty_h1: BTreeMap<u8, Vec<([u8; 32], GitOid)>> = BTreeMap::new();
    let mut dirty_h3: BTreeMap<u8, Vec<([u8; 32], GitOid)>> = BTreeMap::new();
    for oid in &target_commits {
        let (h1, h3) = if let Some(pair) = session.cached_commit_ids(oid) {
            pair
        } else {
            let rep = inspect_commit_chain_in_session_oid(repo, &ctx, oid, None, true, &mut session).map_err(BoltError::from)?;
            let h3 = session.links(oid).and_then(|l| l.digest);
            (rep.digest, h3)
        };
        if let Some(d1) = h1 {
            dirty_h1.entry(d1[0]).or_default().push((d1, *oid));
        }
        if let Some(d3) = h3 {
            let bytes = *d3.as_bytes();
            dirty_h3.entry(bytes[0]).or_default().push((bytes, *oid));
        }
    }
    session.into_cache().persist_stamp();

    let fmt = repo.object_format;
    let stride = row_len(fmt) as u64;
    let tmp = TempDirGuard::create("gbix-write").map_err(BoltError::policy)?;
    let mut pending_keys: Vec<(IndexKind, u8)> = Vec::new();
    let mut pending_paths: Vec<PathBuf> = Vec::new();

    for (kind, dirty_map, existing_map) in [(IndexKind::H1, dirty_h1, &h1_blobs), (IndexKind::H3, dirty_h3, &h3_blobs)] {
        for (shard, mut added) in dirty_map {
            let (old_count, old_bytes) = match existing_map.get(&shard) {
                None => (0u64, 0u64),
                Some(prev_oid) => {
                    let raw = read_blob_bounded_in(|| repo.cmd(), &prev_oid.to_hex())?.ok_or_else(|| {
                        BoltError::policy(format!("existing index shard {shard:02x} ({}) is missing; rerun with --rebuild", prev_oid.to_hex()))
                    })?;
                    let old_b = raw.len() as u64;
                    let mut prev_entries = decode_shard(&raw, fmt, kind, shard)?;
                    let old_c = prev_entries.len() as u64;
                    prev_entries.append(&mut added);
                    added = prev_entries;
                    (old_c, old_b)
                }
            };
            let encoded = encode_shard(fmt, kind, shard, &added)?;
            let new_bytes = encoded.len() as u64;
            let new_count = (new_bytes - HEADER_LEN as u64) / stride;
            total_bytes =
                total_bytes.checked_sub(old_bytes).and_then(|v| v.checked_add(new_bytes)).ok_or_else(|| BoltError::policy("index byte count overflow"))?;
            match kind {
                IndexKind::H1 => {
                    total_h1 = total_h1
                        .checked_sub(old_count)
                        .and_then(|v| v.checked_add(new_count))
                        .ok_or_else(|| BoltError::policy("index H1 record count overflow"))?;
                }
                IndexKind::H3 => {
                    total_h3 = total_h3
                        .checked_sub(old_count)
                        .and_then(|v| v.checked_add(new_count))
                        .ok_or_else(|| BoltError::policy("index H3 record count overflow"))?;
                }
            }
            let idx = pending_paths.len();
            let p = tmp.path().join(format!("s{idx:04}"));
            let mut f = fs::File::create(&p).map_err(|e| BoltError::policy(format!("write temp shard: {e}")))?;
            f.write_all(&encoded).map_err(|e| BoltError::policy(format!("write temp shard: {e}")))?;
            drop(f);
            drop(encoded);
            pending_keys.push((kind, shard));
            pending_paths.push(p);
        }
    }

    let shards_written = pending_paths.len();
    let written_oids = hash_shard_files_batched(repo, &pending_paths)?;
    drop(tmp);
    for ((kind, shard), oid) in pending_keys.into_iter().zip(written_oids) {
        match kind {
            IndexKind::H1 => {
                h1_blobs.insert(shard, oid);
            }
            IndexKind::H3 => {
                h3_blobs.insert(shard, oid);
            }
        }
    }

    let mut root_entries: Vec<(&str, &str, String, GitOid)> = Vec::new();
    if !h1_blobs.is_empty() {
        let names: Vec<(String, GitOid)> = h1_blobs.iter().map(|(&s, &o)| (format!("{s:02x}"), o)).collect();
        let refs: Vec<(&str, &str, &str, &GitOid)> = names.iter().map(|(n, o)| ("100644", "blob", n.as_str(), o)).collect();
        let t = write_tree(repo, &refs)?;
        root_entries.push(("040000", "tree", "h1".to_owned(), t));
    }
    if !h3_blobs.is_empty() {
        let names: Vec<(String, GitOid)> = h3_blobs.iter().map(|(&s, &o)| (format!("{s:02x}"), o)).collect();
        let refs: Vec<(&str, &str, &str, &GitOid)> = names.iter().map(|(n, o)| ("100644", "blob", n.as_str(), o)).collect();
        let t = write_tree(repo, &refs)?;
        root_entries.push(("040000", "tree", "h3".to_owned(), t));
    }
    let root_refs: Vec<(&str, &str, &str, &GitOid)> = root_entries.iter().map(|(m, k, n, o)| (*m, *k, n.as_str(), o)).collect();
    let root_tree = write_tree(repo, &root_refs)?;

    let parent = if opts.append { existing_commit.as_ref() } else { None };
    let index_commit = write_index_commit(repo, &root_tree, parent, total_h1, total_h3, total_bytes)?;

    let expected_old = existing_commit.map_or_else(|| "0".repeat(fmt.hex_len()), |o| o.to_hex());
    let upd = repo.run_output(["update-ref", "--no-deref", &opts.index_ref, &index_commit.to_hex(), &expected_old]).map_err(BoltError::policy)?;
    if !upd.status.success() {
        return Err(BoltError::policy(format!(
            "concurrent update or failed publication for {}: {}",
            opts.index_ref,
            String::from_utf8_lossy(&upd.stderr).trim()
        )));
    }

    save_checkpoint(repo, &IndexCheckpoint { index_ref: opts.index_ref.clone(), index_commit, total_h1, total_h3, total_bytes, tips });

    Ok(UpdateSummary {
        index_ref: opts.index_ref.clone(),
        index_commit,
        updated: true,
        incremental,
        total_h1,
        total_h3,
        new_commits: target_commits.len(),
        shards_written,
        total_shards: h1_blobs.len() + h3_blobs.len(),
        total_bytes,
    })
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
    let (report, _) = inspect_revision_links(repo, &oid_hex, exp_h1.as_ref(), exp_h3.as_ref(), no_shallow, false)?;
    if let Some(msg) = report.status.failure_message() {
        return Err(BoltError::stated_digest(format!("untrusted index hint {} disagrees with {}: {msg}", oid_hex, kind.format_digest(expected_digest))));
    }
    if strict && report.status != CommitmentStatus::Verified {
        return Err(BoltError::policy(format!("commit {oid_hex} lacks strict BLAKE3 headers (status: {})", report.status.kind_name())));
    }
    Ok(())
}

/// Shared fail-closed candidate verification policy:
/// - Rejects immediately on any cryptographic digest disagreement (`StatedDigest`, exit 2),
///   never allowing a later operational error or another candidate to mask a disagreement.
/// - Never returns success unless at least one candidate was actually verified locally.
fn verify_candidates_locally(
    repo: &mut GitRepo,
    kind: IndexKind,
    digest: &[u8; 32],
    oids: &[GitOid],
    no_shallow: bool,
    strict: bool,
) -> Result<GitOid, BoltError> {
    let mut verified: Option<GitOid> = None;
    let mut first_policy_err: Option<BoltError> = None;
    for oid in oids {
        if !all_exist_as_commits(repo, &[*oid])? {
            continue;
        }
        match verify_candidate_commit(repo, kind, digest, oid, no_shallow, strict) {
            Ok(()) => {
                if verified.is_none() {
                    verified = Some(*oid);
                }
            }
            Err(e) if e.kind() == FailureKind::StatedDigest => return Err(e),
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
        BoltError::policy(format!(
            "no locally available commit could be verified for {} (pass `--hint-only` to inspect unverified hints)",
            kind.format_digest(digest)
        ))
    }))
}

/// Resolve a BLAKE3 commit ID (or unambiguous `8..=64`-hex prefix) to a native Git OID
/// using `refs/bolt/index` (with local Notebook fallback for H1 when no index ref exists).
///
/// By default, verifies every locally available candidate commit against the exact 256-bit
/// BLAKE3 digest and never returns an unverified success (reserve `verified: false` strictly
/// for `opts.hint_only`).
pub fn lookup_index(repo: &mut GitRepo, query: &IndexQuery, opts: &LookupOptions) -> Result<LookupResult, BoltError> {
    validate_local_index_ref(repo, &opts.index_ref)?;
    let (lookup, source) = if let Some(idx_oid) = resolve_exact_ref_opt(repo, &opts.index_ref)? {
        let spec = format!("{}:{}", idx_oid.to_hex(), query.shard_path());
        match read_blob_bounded_in(|| repo.cmd(), &spec)? {
            Some(raw) => (lookup_shard(&raw, repo.object_format, query)?, opts.index_ref.clone()),
            None => (ShardLookup::NotFound, opts.index_ref.clone()),
        }
    } else if !opts.explicit_ref && query.kind == IndexKind::H1 {
        let nb_path = Notebook::default_path().map_err(BoltError::policy)?;
        let matches = Notebook::find_commits_by_blake3_prefix(&nb_path, repo.object_format, &query.prefix_hex)?;
        let res = group_notebook_matches(matches)?;
        (res, format!("notebook {}", nb_path.display()))
    } else {
        return Err(BoltError::policy(format!("index ref {} not found (run `git bolt index update` first)", opts.index_ref)));
    };

    let (digest, oids) = match lookup {
        ShardLookup::NotFound => {
            return Err(BoltError::policy(format!("no commit matching {} found in {source}", query.display_id())));
        }
        ShardLookup::Ambiguous(digs) => {
            return Err(BoltError::policy(format!("ambiguous BLAKE3 prefix {} in {source}; matches include: {}", query.display_id(), digs.join(", "))));
        }
        ShardLookup::Found { digest, oids } => (digest, oids),
    };

    if opts.hint_only {
        return Ok(LookupResult { kind: query.kind, digest, git_oid: oids[0], source, verified: false });
    }

    let verified_oid = verify_candidates_locally(repo, query.kind, &digest, &oids, !opts.allow_shallow, false)?;
    Ok(LookupResult { kind: query.kind, digest, git_oid: verified_oid, source, verified: true })
}

fn group_notebook_matches(matches: Vec<(B3Digest, GitOid)>) -> Result<ShardLookup, BoltError> {
    if matches.is_empty() {
        return Ok(ShardLookup::NotFound);
    }
    let mut by_dig: BTreeMap<[u8; 32], Vec<GitOid>> = BTreeMap::new();
    for (d, oid) in matches {
        by_dig.entry(d).or_default().push(oid);
    }
    if by_dig.len() > 1 {
        let digs = by_dig.keys().take(8).map(|d| to_hex(d)).collect();
        return Ok(ShardLookup::Ambiguous(digs));
    }
    let (digest, mut oids) = by_dig.into_iter().next().expect("non-empty");
    oids.sort_unstable_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
    oids.dedup();
    if oids.len() > MAX_CANDIDATES_PER_DIGEST {
        return Err(BoltError::policy(format!("notebook lists more than {MAX_CANDIDATES_PER_DIGEST} Git OIDs for {}", to_hex(&digest))));
    }
    Ok(ShardLookup::Found { digest, oids })
}

fn isolated_scratch_git(real_git: &Path, scratch_dir: &Path, allow_promisor_blob: bool) -> Command {
    let mut cmd = scrubbed_git_cmd(real_git, Some(scratch_dir));
    cmd.env("GIT_CONFIG_GLOBAL", NULL_GIT_CONFIG)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .args(["-c", &format!("core.hooksPath={NULL_GIT_CONFIG}")]);
    if allow_promisor_blob {
        cmd.env("GIT_NO_LAZY_FETCH", "0");
    }
    cmd
}

/// Strip Windows extended-length verbatim prefixes (`\\?\` / `\\?\UNC\`) produced by
/// `fs::canonicalize`, which Git for Windows otherwise misparses as an SSH hostname.
fn strip_windows_verbatim_prefix(s: String) -> String {
    if let Some(unc) = s.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{unc}")
    } else if let Some(rest) = s.strip_prefix(r"\\?\") {
        rest.to_owned()
    } else {
        s
    }
}

/// Resolve a remote name or URL once in the caller's repository context, converting relative
/// local filesystem paths to absolute paths so both the isolated scratch repo and the target
/// repo always talk to the exact same repository.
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

/// Fetch an untagged reachable commit from `remote_or_url` by its exact 64-hex BLAKE3 ID:
///
/// 1. In an isolated hook-disabled scratch bare repo, shallow partial-fetches `refs/bolt/index`
///    (`--depth=1 --filter=blob:none`, falling back to `--depth=1` if the remote does not
///    support partial clones) and reads ONLY the single matching `<h1|h3>/<xx>` shard blob.
/// 2. Fetches candidate native Git OIDs into `repo` and verifies them under the shared
///    fail-closed verification policy (`StatedDigest` exit 2 preserved on any mismatch).
/// 3. Updates `opts.into_ref` (if requested) strictly AFTER verification completes.
pub fn fetch_by_blake3(repo: &mut GitRepo, remote_or_url: &str, query: &IndexQuery, opts: &FetchOptions) -> Result<FetchResult, BoltError> {
    if !query.is_exact() {
        return Err(BoltError::policy(format!("`git bolt index fetch` requires a full 64-hex BLAKE3 digest (got {} hex chars)", query.prefix_hex.len())));
    }
    if remote_or_url.is_empty() || remote_or_url.starts_with('-') || remote_or_url.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(BoltError::policy(format!("invalid remote or URL {:?}", sanitize_for_tty(remote_or_url))));
    }
    validate_refname(repo, &opts.index_ref, "index ref")?;
    if let Some(into) = &opts.into_ref {
        validate_refname(repo, into, "--into ref")?;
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

    let refspec = format!("+{}:refs/bolt-fetch/index", opts.index_ref);
    let partial_out = isolated_scratch_git(&repo.real_git, sdir, false)
        .args(["fetch", "--quiet", "--depth=1", "--no-tags", "--filter=blob:none", "origin", &refspec])
        .output()
        .map_err(|e| BoltError::policy(format!("partial fetch index: {e}")))?;
    let mut used_partial_clone = if partial_out.status.success() {
        let miss_raw = run_scratch(&["rev-list", "--objects", "--missing=print", "refs/bolt-fetch/index"], "check partial-clone omission")?;
        let text = std::str::from_utf8(&miss_raw).unwrap_or("");
        text.lines().any(|l| l.starts_with('?'))
    } else {
        run_scratch(&["config", "--unset", "remote.origin.promisor"], "unset scratch promisor")?;
        run_scratch(&["config", "--unset", "remote.origin.partialclonefilter"], "unset scratch filter")?;
        let full_out = isolated_scratch_git(&repo.real_git, sdir, false)
            .args(["fetch", "--quiet", "--depth=1", "--no-tags", "origin", &refspec])
            .output()
            .map_err(|e| BoltError::policy(format!("fetch index: {e}")))?;
        if !full_out.status.success() {
            return Err(BoltError::policy(format!(
                "failed to fetch index ref {} from {:?}: {}",
                opts.index_ref,
                sanitize_for_tty(remote_or_url),
                String::from_utf8_lossy(&full_out.stderr).trim()
            )));
        }
        false
    };

    let shard_rel = query.shard_path();
    let ls_raw = run_scratch(&["ls-tree", "refs/bolt-fetch/index", "--", &shard_rel], "ls-tree index shard")?;
    let ls_str = std::str::from_utf8(&ls_raw).map_err(|_| BoltError::policy("non-UTF-8 remote ls-tree output"))?;
    let Some(line) = ls_str.lines().next() else {
        return Err(BoltError::policy(format!("no commit matching {} in remote {}", query.display_id(), opts.index_ref)));
    };
    let Some((meta, path)) = line.split_once('\t') else {
        return Err(BoltError::policy("malformed ls-tree line in remote index"));
    };
    let parts: Vec<&str> = meta.split_whitespace().collect();
    if parts.len() != 3 || parts[0] != "100644" || parts[1] != "blob" || path != shard_rel {
        return Err(BoltError::policy(format!("refusing non-blob index entry at {shard_rel:?}: {line}")));
    }
    let shard_blob_oid = GitOid::from_hex(parts[2], repo.object_format).map_err(BoltError::policy)?;

    let raw_shard = read_blob_bounded_in(|| isolated_scratch_git(&repo.real_git, sdir, used_partial_clone), &shard_blob_oid.to_hex())?
        .ok_or_else(|| BoltError::policy(format!("failed to read remote index shard {shard_rel}")))?;
    if used_partial_clone {
        let still_missing = run_scratch(&["rev-list", "--objects", "--missing=print", "refs/bolt-fetch/index"], "verify omitted shards")?;
        used_partial_clone = std::str::from_utf8(&still_missing).unwrap_or("").lines().any(|l| l.starts_with('?')) || !raw_shard.is_empty();
    }
    let shard_bytes = raw_shard.len();
    let (digest, candidates) = match lookup_shard(&raw_shard, repo.object_format, query)? {
        ShardLookup::Found { digest, oids } => (digest, oids),
        ShardLookup::NotFound => {
            return Err(BoltError::policy(format!("no commit matching {} in remote {}", query.display_id(), opts.index_ref)));
        }
        ShardLookup::Ambiguous(_) => unreachable!("exact 64-hex query cannot be ambiguous"),
    };
    drop(scratch);

    // Phase 1: fetch candidate commit object(s) into `repo` (without updating any user ref).
    let mut fetch_err: Option<BoltError> = None;
    for candidate in &candidates {
        let oid_hex = candidate.to_hex();
        let mut fetch_cmd = repo.cmd();
        fetch_cmd.env("GIT_BOLT_SUPPRESS_REF_TX_HOOK", "1").env("GIT_TERMINAL_PROMPT", "0");
        let mut fargs = vec!["fetch".to_owned(), "--quiet".to_owned(), "--no-tags".to_owned()];
        if let Some(d) = opts.depth {
            fargs.push(format!("--depth={d}"));
        }
        fargs.push("--".to_owned());
        fargs.push(fetch_url.clone());
        fargs.push(oid_hex.clone());
        let fout = fetch_cmd.args(&fargs).output().map_err(|e| BoltError::policy(format!("git fetch {oid_hex}: {e}")))?;
        if !fout.status.success() && fetch_err.is_none() {
            fetch_err = Some(BoltError::policy(format!("failed to fetch candidate commit {oid_hex}: {}", String::from_utf8_lossy(&fout.stderr).trim())));
        }
    }
    repo.refresh_state().map_err(BoltError::policy)?;

    // Phase 2: mandatory fail-closed cryptographic verification across candidates.
    let verified_oid = match verify_candidates_locally(repo, query.kind, &digest, &candidates, opts.depth.is_none(), opts.strict) {
        Ok(oid) => oid,
        Err(e) if e.kind() == FailureKind::StatedDigest => return Err(e),
        Err(e) => return Err(fetch_err.unwrap_or(e)),
    };

    // Phase 3: publish `--into` ref strictly AFTER cryptographic verification succeeds.
    if let Some(into) = &opts.into_ref {
        let upd = repo.run_output(["update-ref", "--no-deref", into, &verified_oid.to_hex()]).map_err(BoltError::policy)?;
        if !upd.status.success() {
            return Err(BoltError::policy(format!("git update-ref {into} failed: {}", String::from_utf8_lossy(&upd.stderr).trim())));
        }
    }

    Ok(FetchResult { kind: query.kind, digest, git_oid: verified_oid, into_ref: opts.into_ref.clone(), shard_bytes, used_partial_clone })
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
    fn gbix_roundtrip_sha1_and_sha256_exact_and_prefix() {
        for fmt in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
            let d1 = mk_dig(0xab, 0x10, 0x22);
            let d2 = mk_dig(0xab, 0x10, 0x99);
            let d3 = mk_dig(0xab, 0xcd, 0x01);
            let o1 = mk_oid(fmt, 0x11);
            let o2 = mk_oid(fmt, 0x22);
            let o3 = mk_oid(fmt, 0x33);
            let raw = encode_shard(fmt, IndexKind::H1, 0xab, &[(d3, o3), (d1, o1), (d2, o2), (d1, o1)]).unwrap();
            assert_eq!(raw.len(), HEADER_LEN + 3 * (31 + fmt.oid_len()));
            let decoded = decode_shard(&raw, fmt, IndexKind::H1, 0xab).unwrap();
            assert_eq!(decoded, vec![(d1, o1), (d2, o2), (d3, o3)]);

            let q = IndexQuery::parse(&to_hex(&d2)).unwrap();
            assert_eq!(lookup_shard(&raw, fmt, &q).unwrap(), ShardLookup::Found { digest: d2, oids: vec![o2] });

            let q_odd = IndexQuery::parse(&to_hex(&d1)[..9]).unwrap();
            assert_eq!(lookup_shard(&raw, fmt, &q_odd).unwrap(), ShardLookup::Found { digest: d1, oids: vec![o1] });

            let d4 = mk_dig(0xab, 0x10, 0x22);
            let mut d5 = d4;
            d5[20] = 0xfe;
            let raw2 = encode_shard(fmt, IndexKind::H3, 0xab, &[(d4, o1), (d5, o2)]).unwrap();
            let q_amb = IndexQuery::parse(&format!("blake3-v3:{}", &to_hex(&d4)[..12])).unwrap();
            match lookup_shard(&raw2, fmt, &q_amb).unwrap() {
                ShardLookup::Ambiguous(v) => assert_eq!(v.len(), 2),
                other => panic!("expected Ambiguous, got {other:?}"),
            }

            let missing = mk_dig(0xab, 0xee, 0xff);
            let q_miss = IndexQuery::parse(&to_hex(&missing)).unwrap();
            assert_eq!(lookup_shard(&raw, fmt, &q_miss).unwrap(), ShardLookup::NotFound);
        }
    }

    #[test]
    fn gbix_rejects_corrupt_unsorted_and_mismatched_headers() {
        let d1 = mk_dig(0x42, 0x01, 0x00);
        let d2 = mk_dig(0x42, 0x02, 0x00);
        let o1 = mk_oid(ObjectFormat::Sha1, 0xaa);
        let o2 = mk_oid(ObjectFormat::Sha1, 0xbb);
        let good = encode_shard(ObjectFormat::Sha1, IndexKind::H1, 0x42, &[(d1, o1), (d2, o2)]).unwrap();
        let q = IndexQuery::parse(&to_hex(&d1)).unwrap();

        let mut bad = good.clone();
        bad[0] = b'X';
        assert!(lookup_shard(&bad, ObjectFormat::Sha1, &q).is_err());

        let mut bad = good.clone();
        bad[4] = 2;
        assert!(lookup_shard(&bad, ObjectFormat::Sha1, &q).is_err());

        assert!(lookup_shard(&good, ObjectFormat::Sha256, &q).is_err());

        let q_h3 = IndexQuery::parse(&format!("blake3-v3:{}", to_hex(&d1))).unwrap();
        assert!(lookup_shard(&good, ObjectFormat::Sha1, &q_h3).is_err());

        let mut bad = good.clone();
        bad[15] = 1;
        assert!(lookup_shard(&bad, ObjectFormat::Sha1, &q).is_err());

        assert!(lookup_shard(&good[..good.len() - 1], ObjectFormat::Sha1, &q).is_err());

        let mut unsorted = good.clone();
        let stride = 31 + 20;
        let r0 = unsorted[HEADER_LEN..HEADER_LEN + stride].to_vec();
        let r1 = unsorted[HEADER_LEN + stride..HEADER_LEN + 2 * stride].to_vec();
        unsorted[HEADER_LEN..HEADER_LEN + stride].copy_from_slice(&r1);
        unsorted[HEADER_LEN + stride..HEADER_LEN + 2 * stride].copy_from_slice(&r0);
        assert!(lookup_shard(&unsorted, ObjectFormat::Sha1, &q).is_err());
    }

    #[test]
    fn query_parsing_enforces_bounds_and_prefixes() {
        assert!(IndexQuery::parse("0123456").is_err());
        assert!(IndexQuery::parse("01234567").is_ok());
        assert!(IndexQuery::parse("01234567G").is_err());
        assert!(IndexQuery::parse("01234567ABCD").is_err());
        assert_eq!(IndexQuery::parse("blake3:01234567").unwrap().kind(), IndexKind::H1);
        assert_eq!(IndexQuery::parse("blake3-v3:01234567").unwrap().kind(), IndexKind::H3);
        assert!(is_index_ref("refs/bolt/index"));
        assert!(is_index_ref("refs/remotes/origin/bolt/index"));
        assert!(!is_index_ref("refs/heads/main"));
        assert!(!is_index_ref("refs/heads/bolt/index"));
        assert_eq!(strip_windows_verbatim_prefix(r"\\?\C:\Users\runner\repo.git".to_owned()), r"C:\Users\runner\repo.git");
        assert_eq!(strip_windows_verbatim_prefix(r"\\?\UNC\srv\share\repo.git".to_owned()), r"\\srv\share\repo.git");
        assert_eq!(strip_windows_verbatim_prefix("/tmp/repo.git".to_owned()), "/tmp/repo.git");
    }
}
