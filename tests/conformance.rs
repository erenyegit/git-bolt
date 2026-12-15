//! Standalone conformance verification against `vectors/v1.json` (`SPEC.md §0.1`).
//!
//! Uses a tiny zero-dependency JSON parser so `git-bolt` adds zero third-party crates.

include!("../tools/require_nextest.rs");

use git_bolt::canonical::{
    CANONICAL_PROFILE_ID, CTX_COMMIT, CTX_DIR, CTX_FILE, CanonicalTreeEntry, CanonicalTreeTarget, ContextKeys, GitlinkTarget, HEADER_ALGO_TOKEN,
    build_canonical_commit, encode_canonical_tree,
};
use git_bolt::canonical::{CanonicalTreeEntryOid, CanonicalTreeTargetOid, GitlinkTargetOid, encode_canonical_tree_oid};
use git_bolt::chain::{
    CommitClass, CommitClassOid, DigestCache, GitlinkMap, GitlinkOidMap, compute_commit_digest, compute_commit_digest_oid, compute_tree_digest,
    compute_tree_digest_oid, hash_blob_streaming, hash_blob_streaming_oid, parse_commit, parse_commit_oid, verify_commit_chain, verify_commit_chain_oid,
};
use git_bolt::git::{GitOid, GitRepo, ObjKind, ObjectFormat, parse_git_tree, parse_git_tree_oid, resolve_real_git};
use git_bolt::hex::{decode_lower_hex, to_hex};
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone)]
enum Json {
    Str(String),
    Num(i64),
    Arr(Vec<Json>),
    Obj(BTreeMap<String, Json>),
}

impl Json {
    fn as_obj(&self) -> &BTreeMap<String, Json> {
        match self {
            Json::Obj(m) => m,
            other => panic!("expected JSON object, got {other:?}"),
        }
    }
    fn as_arr(&self) -> &[Json] {
        match self {
            Json::Arr(v) => v,
            other => panic!("expected JSON array, got {other:?}"),
        }
    }
    fn as_str(&self) -> &str {
        match self {
            Json::Str(s) => s,
            other => panic!("expected JSON string, got {other:?}"),
        }
    }
    fn as_i64(&self) -> i64 {
        match self {
            Json::Num(n) => *n,
            other => panic!("expected JSON integer, got {other:?}"),
        }
    }
    fn get(&self, key: &str) -> &Json {
        self.as_obj().get(key).unwrap_or_else(|| panic!("missing JSON key {key:?}"))
    }
    fn get_opt(&self, key: &str) -> Option<&Json> {
        self.as_obj().get(key)
    }
}

struct Parser<'a> {
    b: &'a [u8],
    i: usize,
}

impl<'a> Parser<'a> {
    fn ws(&mut self) {
        while self.i < self.b.len() && self.b[self.i].is_ascii_whitespace() {
            self.i += 1;
        }
    }
    fn peek(&mut self) -> u8 {
        self.ws();
        self.b[self.i]
    }
    fn parse_val(&mut self) -> Json {
        match self.peek() {
            b'{' => self.parse_obj(),
            b'[' => self.parse_arr(),
            b'"' => Json::Str(self.parse_str()),
            b'0'..=b'9' | b'-' => Json::Num(self.parse_num()),
            c => panic!("unexpected JSON byte {c:?} at offset {}", self.i),
        }
    }
    fn parse_str(&mut self) -> String {
        assert_eq!(self.peek(), b'"');
        self.i += 1;
        let mut out = String::new();
        while self.i < self.b.len() {
            let c = self.b[self.i];
            self.i += 1;
            if c == b'"' {
                return out;
            }
            if c == b'\\' {
                let esc = self.b[self.i];
                self.i += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    other => panic!("unsupported JSON escape \\{}", other as char),
                }
            } else {
                out.push(c as char);
            }
        }
        panic!("unterminated JSON string")
    }
    fn parse_num(&mut self) -> i64 {
        self.ws();
        let start = self.i;
        if self.b[self.i] == b'-' {
            self.i += 1;
        }
        while self.i < self.b.len() && self.b[self.i].is_ascii_digit() {
            self.i += 1;
        }
        std::str::from_utf8(&self.b[start..self.i]).unwrap().parse().unwrap()
    }
    fn parse_arr(&mut self) -> Json {
        assert_eq!(self.peek(), b'[');
        self.i += 1;
        let mut out = Vec::new();
        if self.peek() == b']' {
            self.i += 1;
            return Json::Arr(out);
        }
        loop {
            out.push(self.parse_val());
            match self.peek() {
                b',' => self.i += 1,
                b']' => {
                    self.i += 1;
                    return Json::Arr(out);
                }
                c => panic!("expected ',' or ']' in array, got {}", c as char),
            }
        }
    }
    fn parse_obj(&mut self) -> Json {
        assert_eq!(self.peek(), b'{');
        self.i += 1;
        let mut out = BTreeMap::new();
        if self.peek() == b'}' {
            self.i += 1;
            return Json::Obj(out);
        }
        loop {
            let k = self.parse_str();
            assert_eq!(self.peek(), b':');
            self.i += 1;
            let v = self.parse_val();
            out.insert(k, v);
            match self.peek() {
                b',' => self.i += 1,
                b'}' => {
                    self.i += 1;
                    return Json::Obj(out);
                }
                c => panic!("expected ',' or '}}' in object, got {}", c as char),
            }
        }
    }
}

fn decode_hex_bytes(hex: &str) -> Vec<u8> {
    let (chunks, rem) = hex.as_bytes().as_chunks::<2>();
    assert!(rem.is_empty(), "odd hex length");
    let mut out = Vec::with_capacity(chunks.len());
    for chunk in chunks {
        let s = std::str::from_utf8(chunk).unwrap();
        out.push(u8::from_str_radix(s, 16).unwrap());
    }
    out
}

fn temp_bare_repo(label: &str) -> PathBuf {
    temp_bare_repo_format(label, "sha1")
}

fn temp_bare_repo_format(label: &str, object_format: &str) -> PathBuf {
    let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!("git-bolt-conformance-{}-{}-{n}.git", label, std::process::id()));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    let git = resolve_real_git().unwrap();
    let out = Command::new(git).current_dir(&p).args(["init", "--bare", "-q", &format!("--object-format={object_format}")]).output().unwrap();
    assert!(out.status.success(), "git init --bare failed: {}", String::from_utf8_lossy(&out.stderr));
    p
}

fn write_object_literally(repo: &GitRepo, kind: ObjKind, raw: &[u8]) -> [u8; 20] {
    decode_lower_hex::<20>(&write_object_literally_hex(repo, kind, raw)).unwrap()
}

/// Write `raw` with `git hash-object --literally` and return Git's own object ID in the repository's format.
fn write_object_literally_hex(repo: &GitRepo, kind: ObjKind, raw: &[u8]) -> String {
    use std::io::Write;
    use std::process::Stdio;
    let mut child = repo
        .cmd()
        .args(["hash-object", "--literally", "-w", "-t", kind.as_str(), "--stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(raw).unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "git hash-object --literally failed: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

fn read_vector_file(name: &str) -> Json {
    let raw = fs::read_to_string(format!("{}/vectors/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap();
    Parser { b: raw.as_bytes(), i: 0 }.parse_val()
}

/// `vectors/v1-sha256.json` (`SPEC.md §0.1`, generated by `tools/gen_sha256_vectors.py`): the same
/// profile in a native SHA-256 repository.
/// Every object ID is recomputed by Git; canonical bytes and digests go through the format-aware API.
/// Where a vector names its SHA-1 counterpart, the digest relation required by `SPEC.md §5.1` is checked
/// against `vectors/v1.json`: equal unless kept bytes name native object IDs (for example `mergetag`)
/// or an unasserted gitlink changes from `0x01 || sha1[20]` to `0x03 || sha256[32]`.
#[test]
fn conformance_vectors_v1_sha256_match_profile_and_reject_invalid() {
    let doc = read_vector_file("v1-sha256.json");
    let v1 = read_vector_file("v1.json");
    assert_eq!(doc.get("schema_version").as_i64(), 1);
    assert_eq!(doc.get("profile").as_str(), CANONICAL_PROFILE_ID);
    assert_eq!(doc.get("object_format").as_str(), "sha256");
    assert_eq!(doc.get("header_algorithm_token").as_str(), HEADER_ALGO_TOKEN);
    let ctx_obj = doc.get("context_strings");
    assert_eq!(ctx_obj.get("file").as_str(), CTX_FILE);
    assert_eq!(ctx_obj.get("directory").as_str(), CTX_DIR);
    assert_eq!(ctx_obj.get("commit").as_str(), CTX_COMMIT);

    let fmt = ObjectFormat::Sha256;
    let ctx = ContextKeys::new();
    let sha1_digests: BTreeMap<&str, &str> = v1.get("vectors").as_arr().iter().map(|v| (v.get("id").as_str(), v.get("expected_digest").as_str())).collect();
    let vectors = doc.get("vectors").as_arr();
    assert_eq!(vectors.len(), 6, "vectors/v1-sha256.json: expected blob, tree, root, merge, mergetag and legacy gitlink vectors");

    for v in vectors {
        let id = v.get("id").as_str();
        assert_eq!(v.get("profile").as_str(), CANONICAL_PROFILE_ID, "vector {id}: wrong profile");
        let target = GitOid::from_hex(v.get("target_oid").as_str(), fmt).unwrap();
        let expected_canon = decode_hex_bytes(v.get("expected_canonical_hex").as_str());
        let expected_digest = decode_lower_hex::<32>(v.get("expected_digest").as_str()).unwrap();

        let repo_path = temp_bare_repo_format(id, "sha256");
        let mut repo = GitRepo::open(Some(&repo_path)).unwrap();
        assert_eq!(repo.object_format, fmt, "vector {id}: repository is not SHA-256");
        for obj in v.get("objects").as_arr() {
            let kind = match obj.get("kind").as_str() {
                "blob" => ObjKind::Blob,
                "tree" => ObjKind::Tree,
                "commit" => ObjKind::Commit,
                other => panic!("unexpected kind {other:?}"),
            };
            let raw = decode_hex_bytes(obj.get("raw_hex").as_str());
            assert_eq!(write_object_literally_hex(&repo, kind, &raw), obj.get("oid").as_str(), "vector {id}: object SHA-256 mismatch");
        }

        let mut cache = DigestCache::memory_only();
        let empty_gl = GitlinkOidMap::new();
        match v.get("target_kind").as_str() {
            "blob" => {
                let (k, raw) = repo.read_object_oid(&target).unwrap();
                assert_eq!(k, ObjKind::Blob);
                assert_eq!(raw, expected_canon, "vector {id}: canonical blob bytes mismatch");
                let actual = hash_blob_streaming_oid(&mut repo, &ctx, &target, &mut cache).unwrap();
                assert_eq!(actual, expected_digest, "vector {id}: blob digest mismatch");
            }
            "tree" => {
                let (k, raw) = repo.read_object_oid(&target).unwrap();
                assert_eq!(k, ObjKind::Tree);
                let mut canon_entries = Vec::new();
                for e in parse_git_tree_oid(&raw, fmt).unwrap() {
                    let target = if e.mode_val == 0o040000 {
                        CanonicalTreeTargetOid::Tree(compute_tree_digest_oid(&mut repo, &ctx, &e.oid, &empty_gl, &mut cache).unwrap())
                    } else if e.mode_val == 0o160000 {
                        match e.oid {
                            GitOid::Sha256(b) => CanonicalTreeTargetOid::Gitlink(GitlinkTargetOid::LegacySha256(b)),
                            GitOid::Sha1(_) => panic!("vector {id}: SHA-1 gitlink in a SHA-256 tree"),
                        }
                    } else {
                        CanonicalTreeTargetOid::Blob(hash_blob_streaming_oid(&mut repo, &ctx, &e.oid, &mut cache).unwrap())
                    };
                    canon_entries.push(CanonicalTreeEntryOid { mode: e.mode, mode_val: e.mode_val, name: e.name, target });
                }
                assert_eq!(encode_canonical_tree_oid(&canon_entries).unwrap(), expected_canon, "vector {id}: canonical tree bytes mismatch");
                let actual = compute_tree_digest_oid(&mut repo, &ctx, &target, &empty_gl, &mut cache).unwrap();
                assert_eq!(actual, expected_digest, "vector {id}: tree digest mismatch");
            }
            "commit" => {
                let (k, raw) = repo.read_object_oid(&target).unwrap();
                assert_eq!(k, ObjKind::Commit);
                let parsed = parse_commit_oid(raw.clone(), fmt).unwrap();
                let gl = match &parsed.class {
                    CommitClassOid::Carrying { gitlinks, .. } => gitlinks,
                    CommitClassOid::Plain | CommitClassOid::Stale | CommitClassOid::Unsupported => &empty_gl,
                };
                let tree_dig = compute_tree_digest_oid(&mut repo, &ctx, &parsed.tree, gl, &mut cache).unwrap();
                if let Some(exp_tree) = v.get_opt("expected_tree_digest") {
                    assert_eq!(to_hex(&tree_dig), exp_tree.as_str(), "vector {id}: tree digest mismatch");
                }
                let mut parent_digs = Vec::with_capacity(parsed.parents.len());
                for p in &parsed.parents {
                    parent_digs.push(compute_commit_digest_oid(&mut repo, &ctx, p, &mut cache).unwrap());
                }
                assert_eq!(build_canonical_commit(&tree_dig, &parent_digs, &raw), expected_canon, "vector {id}: canonical commit bytes mismatch");
                let rep = verify_commit_chain_oid(&mut repo, &ctx, &target, Some(&expected_digest), false, true).unwrap();
                assert_eq!(rep.digest.unwrap(), expected_digest, "vector {id}: commit digest mismatch");
            }
            other => panic!("unsupported target_kind {other:?}"),
        }

        if let Some(sha1_id) = v.get_opt("sha1_vector") {
            let sha1_digest = sha1_digests[sha1_id.as_str()];
            match v.get("sha1_digest_relation").as_str() {
                "equal" => assert_eq!(to_hex(&expected_digest), sha1_digest, "vector {id}: SPEC §5.1 requires the SHA-1 digest"),
                "differs" => assert_ne!(to_hex(&expected_digest), sha1_digest, "vector {id}: digest must differ from its SHA-1 counterpart"),
                other => panic!("vector {id}: unknown sha1_digest_relation {other:?}"),
            }
        }
        let _ = fs::remove_dir_all(&repo_path);
    }

    let rejects = doc.get("reject_vectors").as_arr();
    assert_eq!(rejects.len(), 2, "vectors/v1-sha256.json: expected 2 reject vectors");
    for rv in rejects {
        let id = rv.get("id").as_str();
        let raw = decode_hex_bytes(rv.get("raw_hex").as_str());
        match rv.get("kind").as_str() {
            "tree" => {
                let parsed_ok = parse_git_tree_oid(&raw, fmt).and_then(|entries| {
                    let canon: Vec<CanonicalTreeEntryOid> = entries
                        .into_iter()
                        .map(|e| CanonicalTreeEntryOid {
                            mode: e.mode,
                            mode_val: e.mode_val,
                            name: e.name,
                            target: if e.mode_val == 0o040000 { CanonicalTreeTargetOid::Tree([0; 32]) } else { CanonicalTreeTargetOid::Blob([0; 32]) },
                        })
                        .collect();
                    encode_canonical_tree_oid(&canon)
                });
                assert!(parsed_ok.is_err(), "reject vector {id} unexpectedly succeeded");
            }
            "commit" => assert!(parse_commit_oid(raw, fmt).is_err(), "reject vector {id} unexpectedly succeeded"),
            other => panic!("unexpected reject kind {other:?}"),
        }
    }
}

#[test]
fn conformance_vectors_v1_match_profile_and_reject_invalid() {
    let raw_json = fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/vectors/v1.json")).unwrap();
    let mut parser = Parser { b: raw_json.as_bytes(), i: 0 };
    let doc = parser.parse_val();

    assert_eq!(doc.get("schema_version").as_i64(), 1);
    assert_eq!(doc.get("profile").as_str(), CANONICAL_PROFILE_ID);
    assert_eq!(doc.get("header_algorithm_token").as_str(), HEADER_ALGO_TOKEN);
    let ctx_obj = doc.get("context_strings");
    assert_eq!(ctx_obj.get("file").as_str(), CTX_FILE);
    assert_eq!(ctx_obj.get("directory").as_str(), CTX_DIR);
    assert_eq!(ctx_obj.get("commit").as_str(), CTX_COMMIT);

    let ctx = ContextKeys::new();
    let vectors = doc.get("vectors").as_arr();
    assert!(vectors.len() >= 14, "expected full v1 conformance vector suite (incl. C9 edge cases)");

    let mut digests_by_id: BTreeMap<String, String> = BTreeMap::new();

    for v in vectors {
        let id = v.get("id").as_str();
        assert_eq!(v.get("profile").as_str(), CANONICAL_PROFILE_ID, "vector {id}: wrong profile");
        let target_kind = v.get("target_kind").as_str();
        let target_sha1_str = v.get("target_sha1").as_str();
        let target_oid = decode_lower_hex::<20>(target_sha1_str).unwrap();
        let expected_canon = decode_hex_bytes(v.get("expected_canonical_hex").as_str());
        let expected_digest = decode_lower_hex::<32>(v.get("expected_digest").as_str()).unwrap();

        let repo_path = temp_bare_repo(id);
        let mut repo = GitRepo::open(Some(&repo_path)).unwrap();

        // Populate every object in the fixture and verify its exact Git SHA-1 matches!
        for obj in v.get("objects").as_arr() {
            let kind = match obj.get("kind").as_str() {
                "blob" => ObjKind::Blob,
                "tree" => ObjKind::Tree,
                "commit" => ObjKind::Commit,
                other => panic!("unexpected kind {other:?}"),
            };
            let raw = decode_hex_bytes(obj.get("raw_hex").as_str());
            let written = write_object_literally(&repo, kind, &raw);
            assert_eq!(to_hex(&written), obj.get("sha1").as_str(), "vector {id}: object SHA-1 mismatch");
        }

        let mut cache = DigestCache::memory_only();
        match target_kind {
            "blob" => {
                let (k, raw) = repo.read_object(&target_oid).unwrap();
                assert_eq!(k, ObjKind::Blob);
                assert_eq!(raw, expected_canon, "vector {id}: canonical blob bytes mismatch");
                let actual = hash_blob_streaming(&mut repo, &ctx, &target_oid, &mut cache).unwrap();
                assert_eq!(actual, expected_digest, "vector {id}: blob digest mismatch");
            }
            "tree" => {
                let (k, raw) = repo.read_object(&target_oid).unwrap();
                assert_eq!(k, ObjKind::Tree);
                let parsed = parse_git_tree(&raw).unwrap();
                let mut canon_entries = Vec::with_capacity(parsed.len());
                let empty_gl = GitlinkMap::new();
                for e in parsed {
                    let target = if e.mode_val == 0o040000 {
                        CanonicalTreeTarget::Tree(compute_tree_digest(&mut repo, &ctx, &e.oid, &empty_gl, &mut cache).unwrap())
                    } else if e.mode_val == 0o160000 {
                        CanonicalTreeTarget::Gitlink(GitlinkTarget::LegacySha1(e.oid))
                    } else {
                        CanonicalTreeTarget::Blob(hash_blob_streaming(&mut repo, &ctx, &e.oid, &mut cache).unwrap())
                    };
                    canon_entries.push(CanonicalTreeEntry { mode: e.mode, mode_val: e.mode_val, name: e.name, target });
                }
                let actual_canon = encode_canonical_tree(&canon_entries).unwrap();
                assert_eq!(actual_canon, expected_canon, "vector {id}: canonical tree bytes mismatch");
                let actual = compute_tree_digest(&mut repo, &ctx, &target_oid, &empty_gl, &mut cache).unwrap();
                assert_eq!(actual, expected_digest, "vector {id}: tree digest mismatch");
            }
            "commit" => {
                let (k, raw) = repo.read_object(&target_oid).unwrap();
                assert_eq!(k, ObjKind::Commit);
                let parsed = parse_commit(raw.clone()).unwrap();
                let empty_gl = GitlinkMap::new();
                let gl = match &parsed.class {
                    CommitClass::Carrying { gitlinks, .. } => gitlinks,
                    CommitClass::Plain | CommitClass::Stale | CommitClass::Unsupported => &empty_gl,
                };
                let tree_dig = compute_tree_digest(&mut repo, &ctx, &parsed.tree, gl, &mut cache).unwrap();
                if let Some(exp_tree) = v.get_opt("expected_tree_digest") {
                    assert_eq!(to_hex(&tree_dig), exp_tree.as_str(), "vector {id}: tree digest mismatch");
                }
                let mut parent_digs = Vec::with_capacity(parsed.parents.len());
                for p in &parsed.parents {
                    parent_digs.push(compute_commit_digest(&mut repo, &ctx, p, &mut cache).unwrap());
                }
                let actual_canon = build_canonical_commit(&tree_dig, &parent_digs, &raw);
                assert_eq!(actual_canon, expected_canon, "vector {id}: canonical commit bytes mismatch");

                let rep = verify_commit_chain(&mut repo, &ctx, &target_oid, Some(&expected_digest), false, true).unwrap();
                assert_eq!(rep.digest.unwrap(), expected_digest, "vector {id}: commit digest mismatch");
            }
            other => panic!("unsupported target_kind {other:?}"),
        }

        digests_by_id.insert(id.to_owned(), to_hex(&expected_digest));
        let _ = fs::remove_dir_all(&repo_path);
    }

    // Cross-vector invariants explicitly required by #11:
    assert_eq!(
        digests_by_id["commit_merge_with_mergetag"], digests_by_id["commit_omitted_headers_equivalence"],
        "omitted overlay & signature headers must not change commit digest"
    );
    assert_ne!(
        digests_by_id["commit_gitlink_legacy_sha1"], digests_by_id["commit_gitlink_resolved_blake3"],
        "0x01 legacy vs 0x02 resolved gitlink must produce distinct digests"
    );

    // Negative / reject vectors MUST fail closed!
    let rejects = doc.get("reject_vectors").as_arr();
    assert!(rejects.len() >= 11, "expected reject vectors incl. C9 and commit header validation cases");
    for rv in rejects {
        let id = rv.get("id").as_str();
        let raw = decode_hex_bytes(rv.get("raw_hex").as_str());
        match rv.get("kind").as_str() {
            "tree" => {
                let parsed_ok = parse_git_tree(&raw).and_then(|entries| {
                    let canon: Vec<CanonicalTreeEntry> = entries
                        .into_iter()
                        .map(|e| CanonicalTreeEntry {
                            mode: e.mode,
                            mode_val: e.mode_val,
                            name: e.name,
                            target: if e.mode_val == 0o040000 { CanonicalTreeTarget::Tree([0; 32]) } else { CanonicalTreeTarget::Blob([0; 32]) },
                        })
                        .collect();
                    encode_canonical_tree(&canon)
                });
                assert!(parsed_ok.is_err(), "reject vector {id} unexpectedly succeeded");
            }
            "commit" => {
                assert!(parse_commit(raw).is_err(), "reject vector {id} unexpectedly succeeded");
            }
            other => panic!("unexpected reject kind {other:?}"),
        }
    }
}

/// Audit C10 (#22): validate `blake3-servil-core` in `derive_key` mode across official BLAKE3
/// test vectors and confirm all 3 hashing paths (`on_this_core`, incremental `Hasher`, and
/// `TreeHasher`) agree bit-for-bit across block and chunk boundaries.
#[test]
fn audit_c10_blake3_servil_core_three_path_differential_and_official_derive_key() {
    use blake3_servil_core::throughput::{TreeHasher, context_key};
    use blake3_servil_core::{Mode, convenience};

    blake3_servil_core::initialize();
    let ctx_str = "BLAKE3 2019-12-27 16:29:52 test vectors context";
    let key = context_key(ctx_str);
    let mode = Mode::DeriveKeyWith(&key);

    let official: &[(usize, &str)] = &[
        (0, "2cc39783c223154fea8dfb7c1b1660f2ac2dcbd1c1de8277b0b0dd39b7e50d7d"),
        (64, "a5c4a7053fa86b64746d4bb688d06ad1f02a18fce9afd3e818fefaa7126bf73e"),
        (1024, "7356cd7720d5b66b6d0697eb3177d9f8d73a4a5c5e968896eb6a689684302706"),
        (1025, "effaa245f065fbf82ac186839a249707c3bddf6d3fdda22d1b95a3c970379bcb"),
        (4097, "aca51029626b55fda7117b42a7c211f8c6e9ba4fe5b7a8ca922f34299500ead8"),
        (16384, "160e18b5878cd0df1c3af85eb25a0db5344d43a6fbd7a8ef4ed98d0714c3f7e1"),
    ];

    for &(len, expected_hex) in official {
        let input: Vec<u8> = (0..len).map(|i| u8::try_from(i % 251).unwrap()).collect();
        let d_oneshot = *convenience::hash_with(mode, &input).as_bytes();
        assert_eq!(to_hex(&d_oneshot), expected_hex, "official derive_key mismatch at len={len}");

        let mut inc = convenience::Hasher::new(mode, None);
        for chunk in input.chunks(37) {
            inc.update(chunk);
        }
        let d_inc = *inc.finalize().as_bytes();
        assert_eq!(d_inc, d_oneshot, "incremental Hasher mismatch at len={len}");

        let d_tree_core = *TreeHasher::new(mode).on_this_core().hash(&input).as_bytes();
        let d_tree = *TreeHasher::new(mode).hash(&input).as_bytes();
        assert_eq!(d_tree_core, d_oneshot, "TreeHasher::on_this_core mismatch at len={len}");
        assert_eq!(d_tree, d_oneshot, "TreeHasher mismatch at len={len}");
    }

    for len in [1usize, 63, 65, 127, 128, 1023, 2048, 2049, 8193] {
        let input: Vec<u8> = (0..len).map(|i| u8::try_from(i % 251).unwrap()).collect();
        let d_oneshot = *convenience::hash_with(mode, &input).as_bytes();
        let mut inc = convenience::Hasher::new(mode, None);
        for chunk in input.chunks(113) {
            inc.update(chunk);
        }
        assert_eq!(*inc.finalize().as_bytes(), d_oneshot, "incremental mismatch at len={len}");
        assert_eq!(*TreeHasher::new(mode).on_this_core().hash(&input).as_bytes(), d_oneshot, "TreeHasher::on_this_core mismatch at len={len}");
        assert_eq!(*TreeHasher::new(mode).hash(&input).as_bytes(), d_oneshot, "TreeHasher mismatch at len={len}");
    }
}

/// Audit C4 (#22): a carrying commit with an unmatched `bolt-gitlink` header (referencing no
/// gitlink in its tree) MUST be rejected as `CommitmentStatus::Malformed`.
#[test]
fn audit_c4_unmatched_bolt_gitlink_is_rejected_as_malformed() {
    use git_bolt::chain::{CommitmentStatus, GitlinkMap, add_blake3_headers_to_commit, insert_bolt_headers, inspect_commit_chain};
    use git_bolt::git::{GitRepo, ObjKind};
    use std::process::Command;

    let root = std::env::temp_dir().join(format!("git-bolt-c4-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();

    let run = |args: &[&str]| {
        let out = Command::new("git")
            .arg("-C")
            .arg(&root)
            .args(args)
            .env("GIT_AUTHOR_NAME", "T")
            .env("GIT_AUTHOR_EMAIL", "t@e")
            .env("GIT_COMMITTER_NAME", "T")
            .env("GIT_COMMITTER_EMAIL", "t@e")
            .output()
            .unwrap();
        assert!(out.status.success(), "git {:?} failed", args);
    };
    run(&["init", "-q", "-b", "main"]);
    std::fs::write(root.join("f.txt"), "hello\n").unwrap();
    run(&["add", "f.txt"]);
    run(&["commit", "-q", "-m", "c1"]);

    let mut repo = GitRepo::open(Some(&root)).unwrap();
    let head = repo.rev_parse("HEAD").unwrap();
    let carrying = add_blake3_headers_to_commit(&mut repo, &head).unwrap();
    let (_, raw) = repo.read_object(&carrying).unwrap();
    let parsed = parse_commit(raw.clone()).unwrap();
    let git_bolt::chain::CommitClass::Carrying { expected_tree, expected_parents, .. } = parsed.class else {
        panic!("expected carrying commit");
    };
    let mut bogus_gl = GitlinkMap::new();
    bogus_gl.insert([0xab; 20], [0xcd; 32]);
    let forged_bytes = insert_bolt_headers(&raw, &parsed.tree, &expected_tree, &expected_parents, &bogus_gl);
    let forged_oid = repo.hash_object_write(ObjKind::Commit, &forged_bytes).unwrap();

    let ctx = ContextKeys::new();
    let rep = inspect_commit_chain(&mut repo, &ctx, &forged_oid, None, false, true).unwrap();
    assert!(matches!(rep.status, CommitmentStatus::Malformed { .. }), "C4: unmatched bolt-gitlink must fail as Malformed, got {:?}", rep.status);

    // Positive control: a valid `bolt-gitlink` nested inside a later sibling subtree (`z-dir/sub`)
    // after an earlier sibling (`a-dir/file.txt`) completes MUST verify cleanly (proving the C4
    // unmatched-gitlink check runs only after the root tree finishes, not on intermediate subtrees).
    let sub_oid: [u8; 20] = [0x42; 20];
    let sub_b3: [u8; 32] = [0x99; 32];
    let blob_oid = repo.hash_object_write(ObjKind::Blob, b"sibling\n").unwrap();
    let mut a_tree = Vec::new();
    a_tree.extend_from_slice(b"100644 file.txt\0");
    a_tree.extend_from_slice(&blob_oid);
    let a_tree_oid = repo.hash_object_write(ObjKind::Tree, &a_tree).unwrap();
    let mut z_tree = Vec::new();
    z_tree.extend_from_slice(b"160000 sub\0");
    z_tree.extend_from_slice(&sub_oid);
    let z_tree_oid = repo.hash_object_write(ObjKind::Tree, &z_tree).unwrap();
    let mut root_tree = Vec::new();
    root_tree.extend_from_slice(b"40000 a-dir\0");
    root_tree.extend_from_slice(&a_tree_oid);
    root_tree.extend_from_slice(b"40000 z-dir\0");
    root_tree.extend_from_slice(&z_tree_oid);
    let root_tree_oid = repo.hash_object_write(ObjKind::Tree, &root_tree).unwrap();
    let mut valid_gl = GitlinkMap::new();
    valid_gl.insert(sub_oid, sub_b3);
    let mut cache = git_bolt::chain::DigestCache::memory_only();
    let valid_tree_dig = git_bolt::chain::compute_tree_digest(&mut repo, &ctx, &root_tree_oid, &valid_gl, &mut cache).unwrap();
    let plain_nested = format!("tree {}\nauthor T <t@e> 1700000000 +0000\ncommitter T <t@e> 1700000000 +0000\n\nnested gitlink\n", to_hex(&root_tree_oid));
    let carrying_nested = insert_bolt_headers(plain_nested.as_bytes(), &root_tree_oid, &valid_tree_dig, &[], &valid_gl);
    let nested_oid = repo.hash_object_write(ObjKind::Commit, &carrying_nested).unwrap();
    let nested_rep = inspect_commit_chain(&mut repo, &ctx, &nested_oid, None, false, true).unwrap();
    assert_eq!(nested_rep.status, CommitmentStatus::Verified, "C4: nested gitlink in later sibling must verify cleanly");
    assert_eq!(nested_rep.submodules.asserted_blake3_gitlinks, 1);

    let _ = std::fs::remove_dir_all(&root);
}
