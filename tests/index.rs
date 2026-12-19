//! Integration and adversarial security tests for `git bolt index` (`refs/bolt/index`, GBIX v1).

include!("../tools/require_nextest.rs");

use git_bolt::git::{GitOid, GitRepo, ObjectFormat, resolve_real_git};
use git_bolt::index::{INDEX_REF, IndexRow, KIND_H1, encode_shard};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

const NULL_CFG: &str = if cfg!(windows) { "NUL" } else { "/dev/null" };
static SEQ: AtomicU64 = AtomicU64::new(0);

struct TestDir(PathBuf);
impl TestDir {
    fn create(label: &str) -> Self {
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!("git-bolt-index-{label}-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(p.join(".bolt-test-home")).unwrap();
        Self(p)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}
impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

const GIT_LOCAL_ENV_VARS: &[&str] = &[
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_COMMON_DIR",
    "GIT_CONFIG",
    "GIT_CONFIG_COUNT",
    "GIT_CONFIG_PARAMETERS",
    "GIT_NAMESPACE",
    "GIT_CEILING_DIRECTORIES",
    "GIT_SHALLOW_FILE",
    "GIT_GRAFT_FILE",
    "GIT_NO_REPLACE_OBJECTS",
    "GIT_REPLACE_REF_BASE",
    "GIT_PREFIX",
    "GIT_IMPLICIT_WORK_TREE",
    "GIT_ALLOW_PROTOCOL",
    "GIT_TEMPLATE_DIR",
];

/// Confine simulated `HOME` / XDG / Notebook strictly inside the test's own `TestDir`,
/// never escaping into `std::env::temp_dir()`.
fn test_home_for(dir: &Path) -> PathBuf {
    let mut cur = dir;
    loop {
        if cur.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with("git-bolt-index-")) {
            return cur.join(".bolt-test-home");
        }
        match cur.parent() {
            Some(p) => cur = p,
            None => return dir.join(".bolt-test-home"),
        }
    }
}

fn scrub_git_env(cmd: &mut Command, dir: &Path) {
    for k in GIT_LOCAL_ENV_VARS {
        cmd.env_remove(k);
    }
    let home = test_home_for(dir);
    fs::create_dir_all(&home).unwrap();
    cmd.env("HOME", &home)
        .env("XDG_DATA_HOME", home.join("data"))
        .env("XDG_CONFIG_HOME", home.join("config"))
        .env("XDG_CACHE_HOME", home.join("cache"))
        .env("GIT_BOLT_NOTEBOOK", home.join("notebook"))
        .env("GIT_CONFIG_GLOBAL", NULL_CFG)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_TERMINAL_PROMPT", "0");
}

fn git_raw(dir: &Path, args: &[&str], extra_env: &[(&str, &str)]) -> Output {
    let mut cmd = Command::new(resolve_real_git().unwrap());
    cmd.current_dir(dir).args(args);
    scrub_git_env(&mut cmd, dir);
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    cmd.output().unwrap()
}

fn git(dir: &Path, args: &[&str]) -> String {
    let out = git_raw(dir, args, &[]);
    assert!(out.status.success(), "git {args:?} failed: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn git_env(dir: &Path, args: &[&str], extra_env: &[(&str, &str)]) -> String {
    let out = git_raw(dir, args, extra_env);
    assert!(out.status.success(), "git {args:?} failed: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn git_with_stdin(dir: &Path, args: &[&str], input: &[u8]) -> String {
    let mut cmd = Command::new(resolve_real_git().unwrap());
    cmd.current_dir(dir).args(args).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    scrub_git_env(&mut cmd, dir);
    let mut child = cmd.spawn().unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "git {args:?} failed: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn init_repo(dir: &Path, fmt: &str) {
    git(dir, &["init", "-q", "-b", "main", &format!("--object-format={fmt}")]);
    git(dir, &["config", "user.name", "Test User"]);
    git(dir, &["config", "user.email", "test@example.com"]);
}

fn make_commit(dir: &Path, file: &str, contents: &str, msg: &str) -> String {
    let path = dir.join(file);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, contents).unwrap();
    git(dir, &["add", file]);
    git(dir, &["commit", "-q", "-m", msg]);
    git(dir, &["rev-parse", "HEAD"]).trim().to_owned()
}

fn run_bolt_env(dir: &Path, args: &[&str], extra_env: &[(&str, &str)]) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_git-bolt"));
    cmd.current_dir(dir).args(args);
    scrub_git_env(&mut cmd, dir);
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    cmd.output().unwrap()
}

fn run_bolt(dir: &Path, args: &[&str]) -> Output {
    run_bolt_env(dir, args, &[])
}

/// Strictly inspect the immediate root tree (`ls-tree -z --full-tree`) asserting canonical v1
/// writer layout: every entry is `100644 blob`, named `[0-9a-f]{2}`, with zero duplicates.
fn ls_tree_canonical_shards(repo: &Path, rev: &str) -> BTreeMap<String, String> {
    let out = git_raw(repo, &["ls-tree", "-z", "--full-tree", rev], &[]);
    assert!(out.status.success(), "ls-tree failed: {}", String::from_utf8_lossy(&out.stderr));
    let mut map = BTreeMap::new();
    for rec in out.stdout.split(|&b| b == 0) {
        if rec.is_empty() {
            continue;
        }
        let s = std::str::from_utf8(rec).expect("canonical shard tree must be ASCII");
        let (meta, name) = s.split_once('\t').expect("malformed ls-tree record");
        let parts: Vec<&str> = meta.split(' ').collect();
        assert_eq!(parts.len(), 3, "unexpected meta {meta:?}");
        assert_eq!(parts[0], "100644", "shard {name} must have mode 100644");
        assert_eq!(parts[1], "blob", "shard {name} must be a blob");
        assert_eq!(name.len(), 2, "shard name {name:?} must be 2 chars");
        assert!(name.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')), "non-canonical shard name {name:?}");
        assert!(map.insert(name.to_owned(), parts[2].to_owned()).is_none(), "duplicate shard {name}");
    }
    map
}

fn assert_json_field_eq(json: &str, key: &str, val: &str) {
    let needle = format!("\"{key}\":{val}");
    let after = json.split_once(&needle).unwrap_or_else(|| panic!("expected {needle} in {json}")).1;
    assert!(after.starts_with(',') || after.starts_with('}'), "field {key} matched prefix only (not full token) in {json}");
}

fn bolt_id(repo: &Path, rev: &str, v3: bool) -> String {
    let args: Vec<&str> = if v3 { vec!["id", "--v3", rev] } else { vec!["id", rev] };
    let out = run_bolt(repo, &args);
    assert!(out.status.success(), "git bolt id failed: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

fn write_poisoned_index(bare: &Path, dir: &Path, fmt: ObjectFormat, claimed_digest: [u8; 32], fake_oid: &str) {
    let bad_shard =
        encode_shard(fmt, claimed_digest[0], &[IndexRow { digest: claimed_digest, oid: GitOid::from_hex_auto(fake_oid).unwrap(), kinds: KIND_H1 }]).unwrap();
    let sf = dir.join(format!("poisoned-{:02x}", claimed_digest[0]));
    fs::write(&sf, &bad_shard).unwrap();
    let b_oid = git(bare, &["hash-object", "-w", "--no-filters", sf.to_str().unwrap()]).trim().to_owned();
    let root_tree = git_with_stdin(bare, &["mktree"], format!("100644 blob {b_oid}\t{:02x}\n", claimed_digest[0]).as_bytes()).trim().to_owned();
    let bad_commit = git_env(
        bare,
        &["commit-tree", &root_tree, "-m", "poisoned index"],
        &[("GIT_AUTHOR_NAME", "attacker"), ("GIT_AUTHOR_EMAIL", "a@example.com"), ("GIT_COMMITTER_NAME", "attacker"), ("GIT_COMMITTER_EMAIL", "a@example.com")],
    )
    .trim()
    .to_owned();
    git(bare, &["update-ref", INDEX_REF, &bad_commit]);
}

#[test]
fn index_update_incremental_noop_determinism_and_lookup_in_sha1_and_sha256() {
    for fmt in ["sha1", "sha256"] {
        let dir = TestDir::create(&format!("idx-{fmt}"));
        let repo = dir.path().join("repo");
        fs::create_dir_all(&repo).unwrap();
        init_repo(&repo, fmt);

        let mut oids = Vec::new();
        for i in 1..=4 {
            let oid = make_commit(&repo, "sub/f.txt", &format!("v{i}\n"), &format!("commit {i}"));
            if i >= 3 {
                let mut r = GitRepo::open(Some(&repo)).unwrap();
                let cur = GitOid::from_hex_auto(&oid).unwrap();
                let stamped = git_bolt::chain::add_blake3_headers_to_commit(&mut r, &cur).unwrap();
                git(&repo, &["update-ref", "HEAD", &stamped.to_hex()]);
                oids.push(stamped.to_hex());
            } else {
                oids.push(oid);
            }
        }

        // 1. Full build (flat 1-level <00..ff>, zero working-tree clutter, exact canonical 0 +0000 commit).
        let out1 = run_bolt(&repo, &["index", "update", "--json"]);
        assert!(out1.status.success(), "index update failed: {}", String::from_utf8_lossy(&out1.stderr));
        let j1 = String::from_utf8_lossy(&out1.stdout);
        assert_json_field_eq(&j1, "updated", "true");
        assert_json_field_eq(&j1, "incremental", "false");
        assert_json_field_eq(&j1, "new_commits", "4");
        assert!(git(&repo, &["status", "--porcelain"]).trim().is_empty(), "working tree must stay untouched");

        let blobs_before = ls_tree_canonical_shards(&repo, INDEX_REF);
        assert!(!blobs_before.is_empty());

        let root_tree = git(&repo, &["rev-parse", &format!("{INDEX_REF}^{{tree}}")]).trim().to_owned();
        let raw_idx_commit = git(&repo, &["cat-file", "commit", INDEX_REF]);
        let expected_commit =
            format!("tree {root_tree}\nauthor git-bolt <git-bolt@localhost> 0 +0000\ncommitter git-bolt <git-bolt@localhost> 0 +0000\n\ngit-bolt index v1\n");
        assert_eq!(raw_idx_commit, expected_commit, "index commit bytes must be exact canonical form");

        // 2. Immediate re-run (even from a subdirectory!) is an instant no-op, and --rebuild yields exact same commit OID.
        let idx_commit_1 = git(&repo, &["rev-parse", INDEX_REF]).trim().to_owned();
        let out2 = run_bolt(&repo.join("sub"), &["index", "update", "--json"]);
        assert!(out2.status.success(), "{}", String::from_utf8_lossy(&out2.stderr));
        let j2 = String::from_utf8_lossy(&out2.stdout);
        assert_json_field_eq(&j2, "updated", "false");
        assert_json_field_eq(&j2, "shards_written", "0");

        let out_reb = run_bolt(&repo, &["index", "update", "--rebuild", "--json"]);
        assert!(out_reb.status.success(), "{}", String::from_utf8_lossy(&out_reb.stderr));
        let j_reb = String::from_utf8_lossy(&out_reb.stdout);
        assert_json_field_eq(&j_reb, "updated", "false");
        assert_eq!(git(&repo, &["rev-parse", INDEX_REF]).trim(), idx_commit_1);

        // 3. Add 1 plain commit on a plain branch off c2 (no bolt-links anywhere in ancestry -> H1 == H3 -> ONE shard with kinds = 0x03!).
        git(&repo, &["checkout", "-q", "-b", "plain", &oids[1]]);
        let c5 = make_commit(&repo, "sub/f.txt", "v5\n", "commit 5");
        let h1_c5 = bolt_id(&repo, &c5, false);
        let h3_c5 = bolt_id(&repo, &c5, true);
        assert_eq!(h1_c5, &h3_c5["blake3-v3:".len()..]);
        let shard_c5 = h1_c5[..2].to_owned();

        // Run incremental update FROM A SUBDIRECTORY (`sub/`) to prove `--full-tree` works regardless of cwd!
        let out3 = run_bolt(&repo.join("sub"), &["index", "update", "--json"]);
        assert!(out3.status.success(), "{}", String::from_utf8_lossy(&out3.stderr));
        let j3 = String::from_utf8_lossy(&out3.stdout);
        assert_json_field_eq(&j3, "updated", "true");
        assert_json_field_eq(&j3, "incremental", "true");
        assert_json_field_eq(&j3, "new_commits", "1");
        assert_json_field_eq(&j3, "shards_written", "1");

        let blobs_after = ls_tree_canonical_shards(&repo, INDEX_REF);
        for (path, old_blob) in &blobs_before {
            if path != &shard_c5 {
                assert_eq!(blobs_after.get(path), Some(old_blob), "untouched shard {path} must keep identical Git blob OID");
            }
        }
        let parents = git(&repo, &["rev-list", "--parents", "-n", "1", INDEX_REF]);
        assert_eq!(parents.split_whitespace().count(), 1, "index commit must always be an orphan");

        // True incremental-growth vs clean --rebuild determinism oracle!
        let inc_commit = git(&repo, &["rev-parse", INDEX_REF]).trim().to_owned();
        let reb_after_inc = run_bolt(&repo, &["index", "update", "--rebuild", "--json"]);
        assert!(reb_after_inc.status.success(), "{}", String::from_utf8_lossy(&reb_after_inc.stderr));
        assert_json_field_eq(&String::from_utf8_lossy(&reb_after_inc.stdout), "updated", "false");
        assert_eq!(git(&repo, &["rev-parse", INDEX_REF]).trim(), inc_commit, "incremental growth and clean rebuild must produce bit-for-bit identical commits");

        // 4. Lookup from subdirectory: exact H1, blake3: prefix, exact blake3-v3 H3 (bare 64-hex in JSON!), odd prefix, --strict, conflicting flags, and help!
        let look_h1 = run_bolt(&repo.join("sub"), &["index", "lookup", &h1_c5, "--json"]);
        assert!(look_h1.status.success(), "{}", String::from_utf8_lossy(&look_h1.stderr));
        let lj1 = String::from_utf8_lossy(&look_h1.stdout);
        assert_json_field_eq(&lj1, "git_oid", &format!("\"{c5}\""));
        assert_json_field_eq(&lj1, "blake3", &format!("\"{h1_c5}\""));
        assert_json_field_eq(&lj1, "source", "\"index\"");
        assert_json_field_eq(&lj1, "verified", "true");
        assert_json_field_eq(&lj1, "exact", "true");

        let look_h3 = run_bolt(&repo, &["index", "lookup", &h3_c5, "--json"]);
        assert!(look_h3.status.success(), "{}", String::from_utf8_lossy(&look_h3.stderr));
        let lj3 = String::from_utf8_lossy(&look_h3.stdout);
        assert_json_field_eq(&lj3, "kind", "\"blake3-v3\"");
        assert_json_field_eq(&lj3, "blake3", &format!("\"{}\"", h3_c5.strip_prefix("blake3-v3:").unwrap()));

        let look_prefixed = run_bolt(&repo, &["index", "lookup", &format!("blake3:{}", &h1_c5[..9])]);
        assert!(look_prefixed.status.success(), "{}", String::from_utf8_lossy(&look_prefixed.stderr));
        assert_eq!(String::from_utf8_lossy(&look_prefixed.stdout).trim(), c5);

        assert_eq!(run_bolt(&repo, &["index", "lookup", &h1_c5, "--hint-only", "--strict"]).status.code(), Some(1));
        assert_eq!(run_bolt(&repo, &["index", "lookup", &h1_c5, "--hint-only", "--allow-shallow"]).status.code(), Some(1));
        assert!(run_bolt(&repo, &["help", "index", "lookup"]).status.success());

        let strict_plain = run_bolt(&repo, &["index", "lookup", &h1_c5, "--strict"]);
        assert_eq!(strict_plain.status.code(), Some(1), "plain commit must fail --strict lookup");
        let h3_c4 = bolt_id(&repo, &oids[3], true);
        let strict_stamped = run_bolt(&repo, &["index", "lookup", &h3_c4, "--strict"]);
        assert!(strict_stamped.status.success(), "stamped commit must pass --strict lookup");

        let look_miss = run_bolt(&repo, &["index", "lookup", &"0".repeat(64)]);
        assert_eq!(look_miss.status.code(), Some(1));
    }
}

fn assert_no_partial_clone_config(repo: &Path) {
    let out = git_raw(repo, &["config", "--local", "--get-regexp", "(promisor|partialclonefilter|partialclone)"], &[]);
    assert!(
        !out.status.success() || out.stdout.is_empty(),
        "target repo config must not gain promisor/partialclone keys: {}",
        String::from_utf8_lossy(&out.stdout)
    );
}

#[test]
fn index_fetch_untagged_commit_from_remote_offline_idempotency_and_rejects_poisoned_index() {
    let dir = TestDir::create("idx-fetch");
    let src = dir.path().join("src");
    let bare = dir.path().join("remote.git");
    let client = dir.path().join("client");
    fs::create_dir_all(&src).unwrap();
    fs::create_dir_all(&client).unwrap();

    init_repo(&src, "sha1");
    let c1 = make_commit(&src, "a.txt", "one\n", "first commit");
    let c2 = make_commit(&src, "a.txt", "two\n", "second commit");
    let c3 = make_commit(&src, "a.txt", "three\n", "third commit");

    let h1_c1 = bolt_id(&src, &c1, false);
    let h3_c2 = bolt_id(&src, &c2, true);

    assert!(run_bolt(&src, &["index", "update"]).status.success());
    let init_bare = git_raw(dir.path(), &["init", "--bare", "-q", "--object-format=sha1", bare.to_str().unwrap()], &[]);
    assert!(init_bare.status.success());
    git(&bare, &["config", "uploadpack.allowFilter", "true"]);
    git(&bare, &["config", "uploadpack.allowAnySHA1InWant", "true"]);
    git(&src, &["remote", "add", "origin", bare.to_str().unwrap()]);
    git(&src, &["push", "-q", "origin", "HEAD:refs/heads/main", "refs/bolt/index:refs/bolt/index"]);

    init_repo(&client, "sha1");
    // Reserved `--into refs/bolt/index`, duplicate `--into`, `--into -h`, and short prefixes must fail closed!
    assert_eq!(run_bolt(&client, &["index", "fetch", bare.to_str().unwrap(), &h1_c1, "--into", INDEX_REF]).status.code(), Some(1));
    assert_eq!(run_bolt(&client, &["index", "fetch", bare.to_str().unwrap(), &h1_c1, "--into", "refs/Bolt/Index"]).status.code(), Some(1));
    assert_eq!(
        run_bolt(&client, &["index", "fetch", bare.to_str().unwrap(), &h1_c1, "--into", "refs/heads/a", "--into", "refs/heads/b"]).status.code(),
        Some(1)
    );
    assert_eq!(run_bolt(&client, &["index", "fetch", bare.to_str().unwrap(), &h1_c1, "--into", "-h"]).status.code(), Some(1));
    assert_eq!(run_bolt(&client, &["index", "fetch", bare.to_str().unwrap(), &h1_c1[..12]]).status.code(), Some(1));

    let f1 = run_bolt(&client, &["index", "fetch", bare.to_str().unwrap(), &h1_c1, "--into", "refs/heads/got-h1", "--json"]);
    assert!(f1.status.success(), "index fetch H1 failed: {}", String::from_utf8_lossy(&f1.stderr));
    let fj1 = String::from_utf8_lossy(&f1.stdout);
    assert_json_field_eq(&fj1, "git_oid", &format!("\"{c1}\""));
    assert_json_field_eq(&fj1, "partial_clone", "true");
    assert_eq!(git(&client, &["rev-parse", "refs/heads/got-h1"]).trim(), c1);
    assert_no_partial_clone_config(&client);
    assert!(!client.join(".git/FETCH_HEAD").exists(), "index fetch must not write .git/FETCH_HEAD");

    // Offline idempotent fast-path: repeating fetch into an already-verified --into succeeds with 0 shard bytes.
    let f1_again = run_bolt(&client, &["index", "fetch", "/nonexistent-offline-remote.git", &h1_c1, "--into", "refs/heads/got-h1", "--json"]);
    assert!(f1_again.status.success(), "offline idempotent fast-path failed: {}", String::from_utf8_lossy(&f1_again.stderr));
    assert_json_field_eq(&String::from_utf8_lossy(&f1_again.stdout), "shard_bytes", "0");

    // Annotated tag pointing to c1 MUST NOT short-circuit and return the tag OID!
    git(&client, &["tag", "-a", "ann-c1", "-m", "annotated tag", &c1]);
    let f_tag = run_bolt(&client, &["index", "fetch", bare.to_str().unwrap(), &h1_c1, "--into", "refs/tags/ann-c1", "--json"]);
    assert!(f_tag.status.success(), "{}", String::from_utf8_lossy(&f_tag.stderr));
    assert_json_field_eq(&String::from_utf8_lossy(&f_tag.stdout), "git_oid", &format!("\"{c1}\""));

    let f2 = run_bolt(&client, &["index", "fetch", bare.to_str().unwrap(), &h3_c2, "--into", "refs/heads/got-h3"]);
    assert!(f2.status.success(), "index fetch H3 failed: {}", String::from_utf8_lossy(&f2.stderr));
    assert_eq!(git(&client, &["rev-parse", "refs/heads/got-h3"]).trim(), c2);

    // Adversarial test: poison remote refs/bolt/index so h1_c1 points to c3 instead of c1!
    let dig_c1: [u8; 32] = git_bolt::hex::decode_lower_hex::<32>(&h1_c1).unwrap();
    write_poisoned_index(&bare, dir.path(), ObjectFormat::Sha1, dig_c1, &c3);

    let client2 = dir.path().join("client2");
    fs::create_dir_all(&client2).unwrap();
    init_repo(&client2, "sha1");
    let f_bad = run_bolt(&client2, &["index", "fetch", bare.to_str().unwrap(), &h1_c1, "--into", "refs/heads/must-not-exist"]);
    assert_eq!(f_bad.status.code(), Some(2), "poisoned remote index must fail closed with exit 2");
    assert!(!git_raw(&client2, &["rev-parse", "--verify", "refs/heads/must-not-exist"], &[]).status.success());
    assert!(!client2.join(".git/FETCH_HEAD").exists(), "failed fetch must not write .git/FETCH_HEAD");
    assert_no_partial_clone_config(&client2);

    git(&src, &["fetch", "-q", "origin", "+refs/bolt/index:refs/bolt/index"]);
    assert_eq!(run_bolt(&src, &["index", "lookup", &h1_c1]).status.code(), Some(2));
    let look_hint = run_bolt(&src, &["index", "lookup", &h1_c1, "--hint-only"]);
    assert!(look_hint.status.success());
    assert_eq!(String::from_utf8_lossy(&look_hint.stdout).trim(), c3);
}

#[test]
fn index_unobtrusive_with_hooks_fsck_coverage_scan_and_notebook_fallback_on_not_found() {
    let dir = TestDir::create("idx-hooks");
    let repo = dir.path().join("repo");
    let nb = dir.path().join("notebook");
    fs::create_dir_all(&repo).unwrap();
    init_repo(&repo, "sha1");

    let c1 = make_commit(&repo, "x.txt", "hello\n", "first");
    let mut r = GitRepo::open(Some(&repo)).unwrap();
    let stamped = git_bolt::chain::add_blake3_headers_to_commit(&mut r, &GitOid::from_hex_auto(&c1).unwrap()).unwrap();
    git(&repo, &["update-ref", "HEAD", &stamped.to_hex()]);
    let h1 = bolt_id(&repo, "HEAD", false);

    let env = [("GIT_BOLT_NOTEBOOK", nb.to_str().unwrap())];
    assert!(run_bolt_env(&repo, &["enable", "--local", "--missing", "error"], &env).status.success());
    let upd = run_bolt_env(&repo, &["index", "update"], &env);
    assert!(upd.status.success(), "index update under bolt.missing=error failed: {}", String::from_utf8_lossy(&upd.stderr));
    let idx_oid = git(&repo, &["rev-parse", INDEX_REF]).trim().to_owned();
    let fsck = run_bolt_env(&repo, &["fsck"], &env);
    assert!(fsck.status.success(), "fsck with refs/bolt/index failed: {}", String::from_utf8_lossy(&fsck.stderr));
    let cov = run_bolt_env(&repo, &["coverage"], &env);
    assert!(cov.status.success(), "coverage with refs/bolt/index failed: {}", String::from_utf8_lossy(&cov.stderr));
    assert!(!String::from_utf8_lossy(&cov.stdout).contains("refs/bolt/index"), "coverage must exclude refs/bolt/index");
    let scan = run_bolt_env(&repo, &["scan"], &env);
    assert!(scan.status.success(), "scan with refs/bolt/index failed: {}", String::from_utf8_lossy(&scan.stderr));

    // Verify `scan` did NOT record the index commit into the Notebook!
    let idx_shard_file = nb.join(format!("sha1/{}", &idx_oid[..2]));
    if idx_shard_file.exists() {
        let content = fs::read_to_string(&idx_shard_file).unwrap();
        assert!(!content.contains(&idx_oid), "scan must not record refs/bolt/index commit in Notebook");
    }

    // Add a fresh local commit WITHOUT refreshing refs/bolt/index: Notebook fallback resolves it on NotFound!
    let c2 = make_commit(&repo, "x.txt", "fresh\n", "second");
    let mut r2 = GitRepo::open(Some(&repo)).unwrap();
    let stamped2 = git_bolt::chain::add_blake3_headers_to_commit(&mut r2, &GitOid::from_hex_auto(&c2).unwrap()).unwrap();
    git(&repo, &["update-ref", "HEAD", &stamped2.to_hex()]);
    let h1_c2 = bolt_id(&repo, "HEAD", false);
    assert!(run_bolt_env(&repo, &["scan"], &env).status.success());

    let look_fresh = run_bolt_env(&repo, &["index", "lookup", &h1_c2[..12], "--json"], &env);
    assert!(look_fresh.status.success(), "notebook fallback on NotFound failed: {}", String::from_utf8_lossy(&look_fresh.stderr));
    let out_fresh = String::from_utf8_lossy(&look_fresh.stdout);
    assert_json_field_eq(&out_fresh, "git_oid", &format!("\"{}\"", stamped2.to_hex()));
    assert_json_field_eq(&out_fresh, "source", "\"notebook\"");

    // Also works when refs/bolt/index is absent completely.
    git(&repo, &["update-ref", "-d", INDEX_REF]);
    let look_nb = run_bolt_env(&repo, &["index", "lookup", &h1[..12], "--json"], &env);
    assert!(look_nb.status.success(), "notebook fallback failed: {}", String::from_utf8_lossy(&look_nb.stderr));
    let out = String::from_utf8_lossy(&look_nb.stdout);
    assert_json_field_eq(&out, "git_oid", &format!("\"{}\"", stamped.to_hex()));
    assert_json_field_eq(&out, "verified", "true");
    assert_json_field_eq(&out, "source", "\"notebook\"");
}

#[test]
fn index_rule2_regressions_rewind_oracle_sha256_fetch_relative_remote_shallow_and_missing_local() {
    let dir = TestDir::create("idx-rule2");
    let repo = dir.path().join("repo");
    fs::create_dir_all(&repo).unwrap();
    init_repo(&repo, "sha1");
    let c1 = make_commit(&repo, "f.txt", "1\n", "c1");
    let c2 = make_commit(&repo, "f.txt", "2\n", "c2");
    git(&repo, &["checkout", "-q", "-b", "side"]);
    let c_side = make_commit(&repo, "side.txt", "side\n", "c_side");
    let h1_side = bolt_id(&repo, &c_side, false);
    git(&repo, &["checkout", "-q", "main"]);

    // 1. Shallow clone from a 2-commit history MUST be refused by `index update`.
    let shallow_clone = dir.path().join("shallow");
    let repo_str = repo.to_str().unwrap();
    let file_url = if cfg!(windows) { format!("file:///{}", repo_str.replace('\\', "/")) } else { format!("file://{repo_str}") };
    git(dir.path(), &["clone", "-q", "--depth=1", &file_url, shallow_clone.to_str().unwrap()]);
    assert_eq!(run_bolt(&shallow_clone, &["index", "update"]).status.code(), Some(1), "shallow repo must refuse index update");

    assert!(run_bolt(&repo, &["index", "update"]).status.success());
    assert!(run_bolt(&repo, &["index", "lookup", &h1_side]).status.success());

    // 2. Delete side branch and rewind main back to c1 (shrinking reachable history -> automatic rebuild).
    git(&repo, &["branch", "-D", "side"]);
    git(&repo, &["reset", "--hard", "-q", &c1]);
    let upd_after_shrink = run_bolt(&repo, &["index", "update", "--json"]);
    assert!(upd_after_shrink.status.success(), "{}", String::from_utf8_lossy(&upd_after_shrink.stderr));
    let j_shrink = String::from_utf8_lossy(&upd_after_shrink.stdout);
    assert_json_field_eq(&j_shrink, "incremental", "false");
    assert_json_field_eq(&j_shrink, "new_commits", "1");
    let commit_after_shrink = git(&repo, &["rev-parse", INDEX_REF]).trim().to_owned();
    assert!(!run_bolt(&repo, &["index", "lookup", &h1_side]).status.success(), "deleted branch commit must be absent");

    assert!(run_bolt(&repo, &["index", "update", "--rebuild"]).status.success());
    assert_eq!(git(&repo, &["rev-parse", INDEX_REF]).trim(), commit_after_shrink);
    let _ = c2;

    // 3. Default lookup MUST NOT return unverified success when the commit is missing locally.
    let only_idx = dir.path().join("only-idx");
    fs::create_dir_all(&only_idx).unwrap();
    init_repo(&only_idx, "sha1");
    git(&only_idx, &["fetch", "-q", repo.to_str().unwrap(), "+refs/bolt/index:refs/bolt/index"]);
    let h1_c1 = bolt_id(&repo, &c1, false);
    assert_eq!(run_bolt(&only_idx, &["index", "lookup", &h1_c1]).status.code(), Some(1));
    let hint_look = run_bolt(&only_idx, &["index", "lookup", &h1_c1, "--hint-only"]);
    assert!(hint_look.status.success());
    assert_eq!(String::from_utf8_lossy(&hint_look.stdout).trim(), c1);

    // 4. SHA-256 remote fetch + relative remote path + NON-VACUOUS preservation of existing `--into` ref (s3 != poisoned s2)!
    let src256 = dir.path().join("src256");
    let bare256 = dir.path().join("remote256.git");
    let cli256 = dir.path().join("cli256");
    fs::create_dir_all(&src256).unwrap();
    fs::create_dir_all(&cli256).unwrap();
    init_repo(&src256, "sha256");
    let s1 = make_commit(&src256, "s.txt", "one\n", "s1");
    let s2 = make_commit(&src256, "s.txt", "two\n", "s2");
    let s3 = make_commit(&src256, "s.txt", "three\n", "s3");
    let h1_s1 = bolt_id(&src256, &s1, false);
    let h3_s3 = bolt_id(&src256, &s3, true);
    assert!(run_bolt(&src256, &["index", "update"]).status.success());
    let init_b = git_raw(dir.path(), &["init", "--bare", "-q", "--object-format=sha256", bare256.to_str().unwrap()], &[]);
    assert!(init_b.status.success());
    git(&bare256, &["config", "uploadpack.allowFilter", "true"]);
    git(&bare256, &["config", "uploadpack.allowAnySHA1InWant", "true"]);
    git(&src256, &["push", "-q", bare256.to_str().unwrap(), "HEAD:refs/heads/main", "refs/bolt/index:refs/bolt/index"]);

    init_repo(&cli256, "sha256");
    let f_rel = run_bolt(&cli256, &["index", "fetch", "../remote256.git", &h1_s1, "--into", "refs/heads/pinned", "--json"]);
    assert!(f_rel.status.success(), "SHA-256 relative remote fetch failed: {}", String::from_utf8_lossy(&f_rel.stderr));
    assert_eq!(git(&cli256, &["rev-parse", "refs/heads/pinned"]).trim(), s1);

    let f_h3 = run_bolt(&cli256, &["index", "fetch", "../remote256.git", &h3_s3, "--into", "refs/heads/pinned-s3"]);
    assert!(f_h3.status.success(), "SHA-256 H3 fetch failed: {}", String::from_utf8_lossy(&f_h3.stderr));
    assert_eq!(git(&cli256, &["rev-parse", "refs/heads/pinned-s3"]).trim(), s3);

    // Poison remote256 so h1_s1 -> s2 (DISTINCT from s3 in refs/heads/pinned-s3!):
    // must fail closed with exit 2 and leave refs/heads/pinned-s3 strictly at s3!
    let dig_s1: [u8; 32] = git_bolt::hex::decode_lower_hex::<32>(&h1_s1).unwrap();
    write_poisoned_index(&bare256, dir.path(), ObjectFormat::Sha256, dig_s1, &s2);

    let f_poison = run_bolt(&cli256, &["index", "fetch", "../remote256.git", &h1_s1, "--into", "refs/heads/pinned-s3"]);
    assert_eq!(f_poison.status.code(), Some(2), "poisoned SHA-256 fetch must fail closed with exit 2");
    assert_eq!(git(&cli256, &["rev-parse", "refs/heads/pinned-s3"]).trim(), s3, "existing --into ref (s3) must stay untouched on failed fetch");
    assert!(!cli256.join(".git/FETCH_HEAD").exists(), "failed index fetch must not write .git/FETCH_HEAD");
    assert_no_partial_clone_config(&cli256);
}

#[test]
fn index_v41_audit_regressions_remote_branch_filters_empty_repo_and_ref_confinement() {
    let dir = TestDir::create("idx-v41-audit");

    // 1. Empty repository creates canonical empty tree and second update is an instant no-op.
    let empty = dir.path().join("empty");
    fs::create_dir_all(&empty).unwrap();
    init_repo(&empty, "sha1");
    assert_eq!(run_bolt(&empty, &["index", "update", "--ref", "refs/heads/main"]).status.code(), Some(1));
    let e1 = run_bolt(&empty, &["index", "update", "--json"]);
    assert!(e1.status.success(), "{}", String::from_utf8_lossy(&e1.stderr));
    assert_eq!(git(&empty, &["rev-parse", &format!("{INDEX_REF}^{{tree}}")]).trim(), "4b825dc642cb6eb9a060e54bf8d69288fbee4904");
    let e2 = run_bolt(&empty, &["index", "update", "--json"]);
    assert!(e2.status.success(), "{}", String::from_utf8_lossy(&e2.stderr));
    let ej2 = String::from_utf8_lossy(&e2.stdout);
    assert_json_field_eq(&ej2, "updated", "false");
    assert_json_field_eq(&ej2, "shards_written", "0");

    // 2. Deterministic `.gitattributes` clean filter MUST NOT corrupt binary GBIX shards (`--no-filters`).
    let filt = dir.path().join("filt");
    fs::create_dir_all(&filt).unwrap();
    init_repo(&filt, "sha1");
    for i in 1..=3 {
        make_commit(&filt, "data.txt", &format!("commit {i}\n"), &format!("c{i}"));
    }
    let h1_tip = bolt_id(&filt, "HEAD", false);
    git(&filt, &["config", "filter.boltcorrupt.clean", "printf CORRUPT"]);
    fs::create_dir_all(filt.join(".git/info")).unwrap();
    fs::write(filt.join(".git/info/attributes"), "* text eol=lf filter=boltcorrupt\n").unwrap();
    let fu = run_bolt(&filt, &["index", "update"]);
    assert!(fu.status.success(), "index update under clean filter failed: {}", String::from_utf8_lossy(&fu.stderr));
    let fl = run_bolt(&filt, &["index", "lookup", &h1_tip, "--json"]);
    assert!(fl.status.success(), "lookup after clean-filter index build failed: {}", String::from_utf8_lossy(&fl.stderr));
    assert_json_field_eq(&String::from_utf8_lossy(&fl.stdout), "exact", "true");

    // 3. Real `git fetch` of remote branch `bolt/index` (`refs/remotes/origin/bolt/index`) MUST NOT bypass `bolt.missing=error`,
    //    AND symbolic refs naming or targeting `refs/bolt/index` (including `HEAD -> refs/bolt/index`) MUST fail closed!
    let remote = dir.path().join("remote.git");
    let up_src = dir.path().join("up-src");
    let watcher = dir.path().join("watcher");
    fs::create_dir_all(&up_src).unwrap();
    fs::create_dir_all(&watcher).unwrap();
    init_repo(&up_src, "sha1");
    let plain_oid = make_commit(&up_src, "a.txt", "plain\n", "plain remote commit");
    git(&up_src, &["branch", "bolt/index", &plain_oid]);
    let init_r = git_raw(dir.path(), &["init", "--bare", "-q", "--object-format=sha1", remote.to_str().unwrap()], &[]);
    assert!(init_r.status.success());
    git(&up_src, &["push", "-q", remote.to_str().unwrap(), "refs/heads/bolt/index:refs/heads/bolt/index"]);

    init_repo(&watcher, "sha1");
    git(&watcher, &["remote", "add", "origin", remote.to_str().unwrap()]);
    assert!(run_bolt(&watcher, &["enable", "--local", "--missing", "error"]).status.success());
    let mut r = GitRepo::open(Some(&watcher)).unwrap();
    git(&watcher, &["fetch", "-q", "--no-tags", remote.to_str().unwrap(), &format!("{plain_oid}:refs/heads/local-seed")]);
    let upd_remote_branch = git_bolt::hooks::RefUpdate {
        refname: "refs/remotes/origin/bolt/index".to_owned(),
        old_target: git_bolt::hooks::RefTarget::Delete,
        target: git_bolt::hooks::RefTarget::Object(GitOid::from_hex_auto(&plain_oid).unwrap()),
    };
    let res = git_bolt::hooks::verify_ref_batch(&mut r, &[upd_remote_branch]);
    assert!(res.is_err(), "remote branch `refs/remotes/origin/bolt/index` must NOT bypass bolt.missing=error");
    assert!(res.unwrap_err().to_string().contains("bolt.missing"), "expected bolt.missing rejection");

    // Symbolic ref FROM `refs/bolt/index` and symbolic ref TO `refs/bolt/index` MUST BOTH be rejected!
    let sym_from_idx = git_bolt::hooks::RefUpdate {
        refname: INDEX_REF.to_owned(),
        old_target: git_bolt::hooks::RefTarget::Delete,
        target: git_bolt::hooks::RefTarget::Symbolic(b"refs/heads/local-seed".to_vec()),
    };
    assert!(git_bolt::hooks::verify_ref_batch(&mut r, &[sym_from_idx]).is_err(), "refs/bolt/index as a symbolic ref must fail closed");

    let sym_to_idx = git_bolt::hooks::RefUpdate {
        refname: "refs/heads/sneaky".to_owned(),
        old_target: git_bolt::hooks::RefTarget::Delete,
        target: git_bolt::hooks::RefTarget::Symbolic(INDEX_REF.as_bytes().to_vec()),
    };
    assert!(git_bolt::hooks::verify_ref_batch(&mut r, &[sym_to_idx]).is_err(), "symbolic ref targeting refs/bolt/index must fail closed");

    // Direct `refs/bolt/index`-only transaction succeeds cleanly even without touching a broken Notebook!
    let bad_nb = dir.path().join("unreadable-nb-file");
    fs::write(&bad_nb, b"not a directory").unwrap();
    let idx_only = git_bolt::hooks::RefUpdate {
        refname: INDEX_REF.to_owned(),
        old_target: git_bolt::hooks::RefTarget::Delete,
        target: git_bolt::hooks::RefTarget::Object(GitOid::from_hex_auto(&plain_oid).unwrap()),
    };
    assert!(git_bolt::hooks::verify_ref_batch(&mut r, &[idx_only]).is_ok(), "direct refs/bolt/index-only update must skip verification cleanly");

    // `fsck` and `coverage` must reject `HEAD` symbolically pointing to `refs/bolt/index`.
    git(&watcher, &["update-ref", "--no-deref", INDEX_REF, &plain_oid]);
    fs::write(watcher.join(".git/HEAD"), format!("ref: {INDEX_REF}\n")).unwrap();
    assert_eq!(run_bolt(&watcher, &["fsck"]).status.code(), Some(1), "fsck must reject HEAD -> refs/bolt/index");
    assert_eq!(run_bolt(&watcher, &["coverage"]).status.code(), Some(1), "coverage must reject HEAD -> refs/bolt/index");
}

#[test]
fn index_fetch_refuses_a_branch_in_use_by_a_worktree() {
    let dir = TestDir::create("into-checked-out");
    let src = dir.path().join("src");
    let bare = dir.path().join("remote.git");
    let client = dir.path().join("client");
    fs::create_dir_all(&src).unwrap();
    fs::create_dir_all(&client).unwrap();

    init_repo(&src, "sha1");
    let c1 = make_commit(&src, "a.txt", "one\n", "remote commit");
    let h1_c1 = bolt_id(&src, &c1, false);
    assert!(run_bolt(&src, &["index", "update"]).status.success());
    assert!(git_raw(dir.path(), &["init", "--bare", "-q", "--object-format=sha1", bare.to_str().unwrap()], &[]).status.success());
    git(&bare, &["config", "uploadpack.allowFilter", "true"]);
    git(&bare, &["config", "uploadpack.allowAnySHA1InWant", "true"]);
    git(&src, &["push", "-q", bare.to_str().unwrap(), "HEAD:refs/heads/main", "refs/bolt/index:refs/bolt/index"]);
    let remote = bare.to_str().unwrap();

    init_repo(&client, "sha1");
    let older = make_commit(&client, "mine.txt", "mine\n", "local work");
    make_commit(&client, "mine.txt", "more\n", "more local work");
    let local = make_commit(&client, "mine.txt", "most\n", "most local work");
    git(&client, &["branch", "side", &older]);
    let side_wt = dir.path().join("side-wt");
    git(&client, &["worktree", "add", "-q", side_wt.to_str().unwrap(), "side"]);

    let refused = |into: &str, why: &str| {
        let out = run_bolt(&client, &["index", "fetch", remote, &h1_c1, "--into", into]);
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "--into {into} ({why}) must be refused: {err}");
        assert!(err.contains("refusing to fetch into branch") && err.contains(why), "--into {into}: {err}");
    };
    // The branch checked out here, and the one checked out in a linked worktree.
    refused("refs/heads/main", "checked out at");
    refused("refs/heads/side", "checked out at");
    assert_eq!(git(&client, &["rev-parse", "main"]).trim(), local);
    assert_eq!(git(&client, &["rev-parse", "side"]).trim(), older);
    assert_eq!(git(&client, &["status", "--porcelain"]).trim(), "", "the worktree must stay clean");

    // A branch being rebased, then one being bisected: the worktree shows a detached HEAD meanwhile.
    assert!(!git_raw(&client, &["rebase", "-q", "--force-rebase", "--exec", "false", &older], &[]).status.success());
    assert!(!git_raw(&client, &["symbolic-ref", "-q", "HEAD"], &[]).status.success(), "rebase must stop on a detached HEAD");
    refused("refs/heads/main", "being rebased");
    git(&client, &["rebase", "--abort"]);
    git(&client, &["bisect", "start", "main", &older]);
    assert!(!git_raw(&client, &["symbolic-ref", "-q", "HEAD"], &[]).status.success(), "bisect must check out a detached commit");
    refused("refs/heads/main", "being bisected");
    git(&client, &["bisect", "reset"]);
    assert_eq!(git(&client, &["rev-parse", "main"]).trim(), local);

    // Other branches still work, and a branch already at the requested commit stays a no-op.
    let ok = run_bolt(&client, &["index", "fetch", remote, &h1_c1, "--into", "refs/heads/got"]);
    assert!(ok.status.success(), "{}", String::from_utf8_lossy(&ok.stderr));
    assert_eq!(git(&client, &["rev-parse", "got"]).trim(), c1);
    git(&client, &["checkout", "-q", "got"]);
    let noop = run_bolt(&client, &["index", "fetch", "/nonexistent-offline-remote.git", &h1_c1, "--into", "refs/heads/got"]);
    assert!(noop.status.success(), "already-verified checked-out --into must stay a no-op: {}", String::from_utf8_lossy(&noop.stderr));

    // A bare repository's HEAD is not a checkout.
    let bare_client = dir.path().join("bare-client.git");
    assert!(git_raw(dir.path(), &["init", "--bare", "-q", "-b", "main", "--object-format=sha1", bare_client.to_str().unwrap()], &[]).status.success());
    let in_bare = run_bolt(&bare_client, &["index", "fetch", remote, &h1_c1, "--into", "refs/heads/main"]);
    assert!(in_bare.status.success(), "{}", String::from_utf8_lossy(&in_bare.stderr));
    assert_eq!(git(&bare_client, &["rev-parse", "refs/heads/main"]).trim(), c1);
}
