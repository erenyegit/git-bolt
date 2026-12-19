//! Integration and adversarial security tests for `git bolt index` (`refs/bolt/index`, GBIX v1).

include!("../tools/require_nextest.rs");

use git_bolt::git::{GitOid, GitRepo, ObjectFormat, resolve_real_git};
use git_bolt::index::{DEFAULT_INDEX_REF, IndexKind, encode_shard};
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
        fs::create_dir_all(&p).unwrap();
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

fn git_raw(dir: &Path, args: &[&str], extra_env: &[(&str, &str)]) -> Output {
    let mut cmd = Command::new(resolve_real_git().unwrap());
    cmd.current_dir(dir).args(args).env("GIT_CONFIG_GLOBAL", NULL_CFG).env("GIT_CONFIG_NOSYSTEM", "1").env("GIT_TERMINAL_PROMPT", "0");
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

fn init_repo(dir: &Path, fmt: &str) {
    git(dir, &["init", "-q", "-b", "main", &format!("--object-format={fmt}")]);
    git(dir, &["config", "user.name", "Test User"]);
    git(dir, &["config", "user.email", "test@example.com"]);
}

fn make_commit(dir: &Path, file: &str, contents: &str, msg: &str) -> String {
    fs::write(dir.join(file), contents).unwrap();
    git(dir, &["add", file]);
    git(dir, &["commit", "-q", "-m", msg]);
    git(dir, &["rev-parse", "HEAD"]).trim().to_owned()
}

fn run_bolt_env(dir: &Path, args: &[&str], extra_env: &[(&str, &str)]) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_git-bolt"));
    cmd.current_dir(dir).args(args).env("GIT_CONFIG_GLOBAL", NULL_CFG).env("GIT_CONFIG_NOSYSTEM", "1").env("GIT_TERMINAL_PROMPT", "0");
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    cmd.output().unwrap()
}

fn run_bolt(dir: &Path, args: &[&str]) -> Output {
    run_bolt_env(dir, args, &[])
}

fn ls_tree_blobs(repo: &Path, rev: &str) -> BTreeMap<String, String> {
    let out = git(repo, &["ls-tree", "-r", "--full-tree", rev]);
    let mut map = BTreeMap::new();
    for line in out.lines() {
        if let Some((meta, path)) = line.split_once('\t') {
            let parts: Vec<&str> = meta.split_whitespace().collect();
            if parts.len() == 3 {
                map.insert(path.to_owned(), parts[2].to_owned());
            }
        }
    }
    map
}

fn bolt_id(repo: &Path, rev: &str, v3: bool) -> String {
    let args: Vec<&str> = if v3 { vec!["id", "--v3", rev] } else { vec!["id", rev] };
    let out = run_bolt(repo, &args);
    assert!(out.status.success(), "git bolt id failed: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

#[test]
fn index_update_incremental_noop_and_lookup_in_sha1_and_sha256() {
    for fmt in ["sha1", "sha256"] {
        let dir = TestDir::create(&format!("idx-{fmt}"));
        let repo = dir.path();
        init_repo(repo, fmt);

        let mut oids = Vec::new();
        for i in 1..=4 {
            let oid = make_commit(repo, "f.txt", &format!("v{i}\n"), &format!("commit {i}"));
            if i >= 3 {
                let mut r = GitRepo::open(Some(repo)).unwrap();
                let cur = GitOid::from_hex_auto(&oid).unwrap();
                let stamped = git_bolt::chain::add_blake3_headers_to_commit(&mut r, &cur).unwrap();
                git(repo, &["update-ref", "HEAD", &stamped.to_hex()]);
                oids.push(stamped.to_hex());
            } else {
                oids.push(oid);
            }
        }

        // 1. Full build (zero working-tree clutter).
        let out1 = run_bolt(repo, &["index", "update", "--json"]);
        assert!(out1.status.success(), "index update failed: {}", String::from_utf8_lossy(&out1.stderr));
        let j1 = String::from_utf8_lossy(&out1.stdout);
        assert!(j1.contains("\"updated\":true"), "{j1}");
        assert!(j1.contains("\"incremental\":false"), "{j1}");
        assert!(j1.contains("\"total_h1\":4"), "{j1}");
        assert!(j1.contains("\"total_h3\":4"), "{j1}");
        assert!(git(repo, &["status", "--porcelain"]).trim().is_empty(), "working tree must stay untouched");

        let blobs_before = ls_tree_blobs(repo, DEFAULT_INDEX_REF);
        assert!(!blobs_before.is_empty());

        // 2. Immediate re-run is an instant no-op.
        let out2 = run_bolt(repo, &["index", "update", "--json"]);
        assert!(out2.status.success(), "{}", String::from_utf8_lossy(&out2.stderr));
        let j2 = String::from_utf8_lossy(&out2.stdout);
        assert!(j2.contains("\"updated\":false"), "{j2}");
        assert!(j2.contains("\"shards_written\":0"), "{j2}");

        // 3. Add 1 new commit -> incremental update touches ONLY the 1 dirty h1 shard + 1 dirty h3 shard.
        let c5 = make_commit(repo, "f.txt", "v5\n", "commit 5");
        let h1_c5 = bolt_id(repo, &c5, false);
        let h3_c5 = bolt_id(repo, &c5, true);
        let h1_shard_c5 = format!("h1/{}", &h1_c5[..2]);
        let h3_shard_c5 = format!("h3/{}", &h3_c5["blake3-v3:".len()..][..2]);

        let out3 = run_bolt(repo, &["index", "update", "--json"]);
        assert!(out3.status.success(), "{}", String::from_utf8_lossy(&out3.stderr));
        let j3 = String::from_utf8_lossy(&out3.stdout);
        assert!(j3.contains("\"updated\":true"), "{j3}");
        assert!(j3.contains("\"incremental\":true"), "{j3}");
        assert!(j3.contains("\"new_commits\":1"), "{j3}");
        assert!(j3.contains("\"shards_written\":2"), "{j3}");
        assert!(j3.contains("\"total_h1\":5"), "{j3}");

        let blobs_after = ls_tree_blobs(repo, DEFAULT_INDEX_REF);
        for (path, old_blob) in &blobs_before {
            if path != &h1_shard_c5 && path != &h3_shard_c5 {
                assert_eq!(blobs_after.get(path), Some(old_blob), "untouched shard {path} must keep identical Git blob OID");
            }
        }
        let parents = git(repo, &["rev-list", "--parents", "-n", "1", DEFAULT_INDEX_REF]);
        assert_eq!(parents.split_whitespace().count(), 1, "default index commit must be orphan");

        // 4. --append creates a linear parent link to the previous index commit.
        let prev_idx = git(repo, &["rev-parse", DEFAULT_INDEX_REF]).trim().to_owned();
        let _c6 = make_commit(repo, "f.txt", "v6\n", "commit 6");
        let out_app = run_bolt(repo, &["index", "update", "--append"]);
        assert!(out_app.status.success(), "{}", String::from_utf8_lossy(&out_app.stderr));
        let parents_app = git(repo, &["rev-list", "--parents", "-n", "1", DEFAULT_INDEX_REF]);
        let parts: Vec<&str> = parents_app.split_whitespace().collect();
        assert_eq!(parts.len(), 2, "--append index commit must have 1 parent");
        assert_eq!(parts[1], prev_idx);

        // 5. Lookup exact H1, exact blake3-v3 H3, and unambiguous 10-hex prefix.
        let look_h1 = run_bolt(repo, &["index", "lookup", &h1_c5, "--json"]);
        assert!(look_h1.status.success(), "{}", String::from_utf8_lossy(&look_h1.stderr));
        let lj1 = String::from_utf8_lossy(&look_h1.stdout);
        assert!(lj1.contains(&format!("\"git_oid\":\"{c5}\"")), "{lj1}");
        assert!(lj1.contains("\"verified\":true"), "{lj1}");

        let look_h3 = run_bolt(repo, &["index", "lookup", &h3_c5]);
        assert!(look_h3.status.success(), "{}", String::from_utf8_lossy(&look_h3.stderr));
        assert_eq!(String::from_utf8_lossy(&look_h3.stdout).trim(), c5);

        let look_prefix = run_bolt(repo, &["index", "lookup", &h1_c5[..10]]);
        assert!(look_prefix.status.success(), "{}", String::from_utf8_lossy(&look_prefix.stderr));
        assert_eq!(String::from_utf8_lossy(&look_prefix.stdout).trim(), c5);

        let look_miss = run_bolt(repo, &["index", "lookup", &"0".repeat(64)]);
        assert_eq!(look_miss.status.code(), Some(1));
    }
}

#[test]
fn index_fetch_untagged_commit_from_remote_and_rejects_poisoned_index() {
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
    let init_bare = git_raw(dir.path(), &["init", "--bare", "-q", bare.to_str().unwrap()], &[]);
    assert!(init_bare.status.success());
    git(&bare, &["config", "uploadpack.allowFilter", "true"]);
    git(&bare, &["config", "uploadpack.allowAnySHA1InWant", "true"]);
    git(&src, &["remote", "add", "origin", bare.to_str().unwrap()]);
    git(&src, &["push", "-q", "origin", "HEAD:refs/heads/main", "refs/bolt/index:refs/bolt/index"]);

    init_repo(&client, "sha1");
    let f1 = run_bolt(&client, &["index", "fetch", bare.to_str().unwrap(), &h1_c1, "--into", "refs/heads/got-h1", "--json"]);
    assert!(f1.status.success(), "index fetch H1 failed: {}", String::from_utf8_lossy(&f1.stderr));
    let fj1 = String::from_utf8_lossy(&f1.stdout);
    assert!(fj1.contains(&format!("\"git_oid\":\"{c1}\"")), "{fj1}");
    assert!(fj1.contains("\"partial_clone\":true"), "expected partial-clone single-shard fetch: {fj1}");
    assert_eq!(git(&client, &["rev-parse", "refs/heads/got-h1"]).trim(), c1);

    let f2 = run_bolt(&client, &["index", "fetch", bare.to_str().unwrap(), &h3_c2, "--into", "refs/heads/got-h3"]);
    assert!(f2.status.success(), "index fetch H3 failed: {}", String::from_utf8_lossy(&f2.stderr));
    assert_eq!(git(&client, &["rev-parse", "refs/heads/got-h3"]).trim(), c2);

    // Adversarial test: poison remote refs/bolt/index so h1_c1 points to c3 instead of c1!
    let dig_c1: [u8; 32] = git_bolt::hex::decode_lower_hex::<32>(&h1_c1).unwrap();
    let poisoned_shard = encode_shard(ObjectFormat::Sha1, IndexKind::H1, dig_c1[0], &[(dig_c1, GitOid::from_hex_auto(&c3).unwrap())]).unwrap();
    let shard_file = dir.path().join("poisoned-shard");
    fs::write(&shard_file, &poisoned_shard).unwrap();
    let blob_oid = git(&bare, &["hash-object", "-w", shard_file.to_str().unwrap()]).trim().to_owned();
    let h1_tree_in = format!("100644 blob {blob_oid}\t{:02x}\n", dig_c1[0]);
    let mut mkt = Command::new(resolve_real_git().unwrap()).current_dir(&bare).args(["mktree"]).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
    mkt.stdin.take().unwrap().write_all(h1_tree_in.as_bytes()).unwrap();
    let h1_tree = String::from_utf8(mkt.wait_with_output().unwrap().stdout).unwrap().trim().to_owned();
    let root_in = format!("040000 tree {h1_tree}\th1\n");
    let mut mkt2 = Command::new(resolve_real_git().unwrap()).current_dir(&bare).args(["mktree"]).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
    mkt2.stdin.take().unwrap().write_all(root_in.as_bytes()).unwrap();
    let root_tree = String::from_utf8(mkt2.wait_with_output().unwrap().stdout).unwrap().trim().to_owned();
    let bad_commit = git_env(
        &bare,
        &["commit-tree", &root_tree, "-m", "poisoned index"],
        &[("GIT_AUTHOR_NAME", "attacker"), ("GIT_AUTHOR_EMAIL", "a@example.com"), ("GIT_COMMITTER_NAME", "attacker"), ("GIT_COMMITTER_EMAIL", "a@example.com")],
    )
    .trim()
    .to_owned();
    git(&bare, &["update-ref", DEFAULT_INDEX_REF, &bad_commit]);

    let client2 = dir.path().join("client2");
    fs::create_dir_all(&client2).unwrap();
    init_repo(&client2, "sha1");
    let f_bad = run_bolt(&client2, &["index", "fetch", bare.to_str().unwrap(), &h1_c1, "--into", "refs/heads/must-not-exist"]);
    assert_eq!(
        f_bad.status.code(),
        Some(2),
        "poisoned remote index must fail closed with exit 2 (StatedDigest), got {:?}: {}",
        f_bad.status.code(),
        String::from_utf8_lossy(&f_bad.stderr)
    );
    let check_ref = git_raw(&client2, &["rev-parse", "--verify", "refs/heads/must-not-exist"], &[]);
    assert!(!check_ref.status.success(), "--into ref must NOT be created when verification fails");

    git(&src, &["fetch", "-q", "origin", "+refs/bolt/index:refs/bolt/index"]);
    let look_bad = run_bolt(&src, &["index", "lookup", &h1_c1]);
    assert_eq!(look_bad.status.code(), Some(2), "poisoned local index must fail closed with exit 2");
    let look_hint = run_bolt(&src, &["index", "lookup", &h1_c1, "--hint-only"]);
    assert!(look_hint.status.success());
    assert_eq!(String::from_utf8_lossy(&look_hint.stdout).trim(), c3);
}

#[test]
fn index_unobtrusive_with_hooks_fsck_coverage_scan_and_notebook_fallback() {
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
    let fsck = run_bolt_env(&repo, &["fsck"], &env);
    assert!(fsck.status.success(), "fsck with refs/bolt/index failed: {}", String::from_utf8_lossy(&fsck.stderr));
    let cov = run_bolt_env(&repo, &["coverage"], &env);
    assert!(cov.status.success(), "coverage with refs/bolt/index failed: {}", String::from_utf8_lossy(&cov.stderr));
    assert!(!String::from_utf8_lossy(&cov.stdout).contains("refs/bolt/index"), "coverage must exclude refs/bolt/index");
    let scan = run_bolt_env(&repo, &["scan"], &env);
    assert!(scan.status.success(), "scan with refs/bolt/index failed: {}", String::from_utf8_lossy(&scan.stderr));

    git(&repo, &["update-ref", "-d", DEFAULT_INDEX_REF]);
    let look_nb = run_bolt_env(&repo, &["index", "lookup", &h1[..12], "--json"], &env);
    assert!(look_nb.status.success(), "notebook fallback failed: {}", String::from_utf8_lossy(&look_nb.stderr));
    let out = String::from_utf8_lossy(&look_nb.stdout);
    assert!(out.contains(&stamped.to_hex()), "{out}");
    assert!(out.contains("\"verified\":true"), "{out}");
    assert!(out.contains("notebook "), "{out}");
}

#[test]
fn index_ref_option_stays_under_refs_bolt() {
    let dir = TestDir::create("idx-ref-ns");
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

    // A branch is not an index ref: `update` must not replace it, and `lookup` refuses it too.
    let main_before = git(&repo, &["rev-parse", "refs/heads/main"]);
    for args in [&["index", "update", "--ref", "refs/heads/main"][..], &["index", "lookup", &h1, "--ref", "refs/heads/main"][..]] {
        let out = run_bolt_env(&repo, args, &env);
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{args:?} must be refused: {err}");
        assert!(err.contains("must be under refs/bolt/"), "{args:?}: {err}");
    }
    assert_eq!(git(&repo, &["rev-parse", "refs/heads/main"]), main_before, "index update must leave refs/heads/main alone");

    // A custom index ref under refs/bolt/ is an index ref for the hooks and for coverage.
    assert!(run_bolt_env(&repo, &["enable", "--local", "--missing", "error"], &env).status.success());
    let upd = run_bolt_env(&repo, &["index", "update", "--ref", "refs/bolt/custom"], &env);
    assert!(upd.status.success(), "custom index ref under bolt.missing=error failed: {}", String::from_utf8_lossy(&upd.stderr));
    let look = run_bolt_env(&repo, &["index", "lookup", &h1, "--ref", "refs/bolt/custom", "--json"], &env);
    assert!(look.status.success(), "lookup in custom index ref failed: {}", String::from_utf8_lossy(&look.stderr));
    let out = String::from_utf8_lossy(&look.stdout);
    assert!(out.contains(&stamped.to_hex()) && out.contains("\"verified\":true"), "{out}");
    // A remote-tracking copy of an index stays usable with `lookup --ref`.
    git(&repo, &["update-ref", "refs/remotes/origin/bolt/index", "refs/bolt/custom"]);
    let look_rt = run_bolt_env(&repo, &["index", "lookup", &h1, "--ref", "refs/remotes/origin/bolt/index", "--json"], &env);
    assert!(look_rt.status.success(), "lookup in remote-tracking index copy failed: {}", String::from_utf8_lossy(&look_rt.stderr));
    assert!(String::from_utf8_lossy(&look_rt.stdout).contains(&stamped.to_hex()), "{}", String::from_utf8_lossy(&look_rt.stdout));
    let cov = run_bolt_env(&repo, &["coverage"], &env);
    assert!(cov.status.success(), "coverage with refs/bolt/custom failed: {}", String::from_utf8_lossy(&cov.stderr));
    assert!(!String::from_utf8_lossy(&cov.stdout).contains("refs/bolt/custom"), "coverage must exclude refs/bolt/custom");
}

#[test]
fn index_rule2_regressions_rewind_oracle_sha256_fetch_relative_remote_shallow_and_missing_local() {
    // 1. Branch deletion / history rewind oracle: incremental update MUST produce the exact same
    //    root tree as a clean --rebuild (no stale entries left behind).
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

    assert!(run_bolt(&repo, &["index", "update"]).status.success());
    assert!(run_bolt(&repo, &["index", "lookup", &h1_side]).status.success());

    // Delete side branch and rewind main back to c1 (shrinking reachable history).
    git(&repo, &["branch", "-D", "side"]);
    git(&repo, &["reset", "--hard", "-q", &c1]);
    let upd_after_shrink = run_bolt(&repo, &["index", "update", "--json"]);
    assert!(upd_after_shrink.status.success(), "{}", String::from_utf8_lossy(&upd_after_shrink.stderr));
    let j_shrink = String::from_utf8_lossy(&upd_after_shrink.stdout);
    assert!(j_shrink.contains("\"incremental\":false"), "shrunk reachability must trigger rebuild: {j_shrink}");
    assert!(j_shrink.contains("\"total_h1\":1"), "stale commits must be pruned: {j_shrink}");
    let tree_after_shrink = git(&repo, &["rev-parse", "refs/bolt/index^{tree}"]).trim().to_owned();
    assert!(!run_bolt(&repo, &["index", "lookup", &h1_side]).status.success(), "deleted branch commit must be absent");

    // Oracle check: clean --rebuild produces bit-for-bit identical root tree!
    assert!(run_bolt(&repo, &["index", "update", "--rebuild"]).status.success());
    let tree_after_rebuild = git(&repo, &["rev-parse", "refs/bolt/index^{tree}"]).trim().to_owned();
    assert_eq!(tree_after_shrink, tree_after_rebuild, "incremental and clean rebuild root trees must match bit-for-bit");
    let _ = c2;

    // 2. Default lookup MUST NOT return unverified success when the commit is missing locally.
    let only_idx = dir.path().join("only-idx");
    fs::create_dir_all(&only_idx).unwrap();
    init_repo(&only_idx, "sha1");
    git(&only_idx, &["fetch", "-q", repo.to_str().unwrap(), "+refs/bolt/index:refs/bolt/index"]);
    let h1_c1 = bolt_id(&repo, &c1, false);
    let def_look = run_bolt(&only_idx, &["index", "lookup", &h1_c1]);
    assert!(!def_look.status.success(), "default lookup must fail when hinted commit is not locally verifiable");
    let hint_look = run_bolt(&only_idx, &["index", "lookup", &h1_c1, "--hint-only"]);
    assert!(hint_look.status.success(), "--hint-only should still inspect unverified hint");
    assert_eq!(String::from_utf8_lossy(&hint_look.stdout).trim(), c1);

    // 3. Shallow repo refuses `index update` cleanly.
    let shallow_clone = dir.path().join("shallow");
    let repo_str = repo.to_str().unwrap();
    let file_url = if cfg!(windows) { format!("file:///{}", repo_str.replace('\\', "/")) } else { format!("file://{repo_str}") };
    git(dir.path(), &["clone", "-q", "--depth=1", &file_url, shallow_clone.to_str().unwrap()]);
    let sh_upd = run_bolt(&shallow_clone, &["index", "update"]);
    assert!(!sh_upd.status.success(), "shallow repo must refuse index update");

    // 4. SHA-256 remote fetch + relative remote path + preserving existing --into on poisoned fetch.
    let src256 = dir.path().join("src256");
    let bare256 = dir.path().join("remote256.git");
    let cli256 = dir.path().join("cli256");
    fs::create_dir_all(&src256).unwrap();
    fs::create_dir_all(&cli256).unwrap();
    init_repo(&src256, "sha256");
    let s1 = make_commit(&src256, "s.txt", "one\n", "s1");
    let s2 = make_commit(&src256, "s.txt", "two\n", "s2");
    let h1_s1 = bolt_id(&src256, &s1, false);
    let h3_s2 = bolt_id(&src256, &s2, true);
    assert!(run_bolt(&src256, &["index", "update"]).status.success());
    let init_b = git_raw(dir.path(), &["init", "--bare", "-q", "--object-format=sha256", bare256.to_str().unwrap()], &[]);
    assert!(init_b.status.success());
    git(&bare256, &["config", "uploadpack.allowFilter", "true"]);
    git(&bare256, &["config", "uploadpack.allowAnySHA1InWant", "true"]);
    git(&src256, &["push", "-q", bare256.to_str().unwrap(), "HEAD:refs/heads/main", "refs/bolt/index:refs/bolt/index"]);

    init_repo(&cli256, "sha256");
    // Use a RELATIVE path `../remote256.git` from inside `cli256`!
    let f_rel = run_bolt(&cli256, &["index", "fetch", "../remote256.git", &h1_s1, "--into", "refs/heads/pinned", "--json"]);
    assert!(f_rel.status.success(), "SHA-256 relative remote fetch failed: {}", String::from_utf8_lossy(&f_rel.stderr));
    assert_eq!(git(&cli256, &["rev-parse", "refs/heads/pinned"]).trim(), s1);

    let f_h3 = run_bolt(&cli256, &["index", "fetch", "../remote256.git", &h3_s2, "--into", "refs/heads/pinned-h3"]);
    assert!(f_h3.status.success(), "SHA-256 H3 fetch failed: {}", String::from_utf8_lossy(&f_h3.stderr));
    assert_eq!(git(&cli256, &["rev-parse", "refs/heads/pinned-h3"]).trim(), s2);

    // Poison remote256 refs/bolt/index so h1_s1 -> s2, and verify existing `refs/heads/pinned` stays at s1!
    let dig_s1: [u8; 32] = git_bolt::hex::decode_lower_hex::<32>(&h1_s1).unwrap();
    let bad_shard = encode_shard(ObjectFormat::Sha256, IndexKind::H1, dig_s1[0], &[(dig_s1, GitOid::from_hex_auto(&s2).unwrap())]).unwrap();
    let sf = dir.path().join("bad256-shard");
    fs::write(&sf, &bad_shard).unwrap();
    let b_oid = git(&bare256, &["hash-object", "-w", sf.to_str().unwrap()]).trim().to_owned();
    let mut m1 = Command::new(resolve_real_git().unwrap()).current_dir(&bare256).args(["mktree"]).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
    m1.stdin.take().unwrap().write_all(format!("100644 blob {b_oid}\t{:02x}\n", dig_s1[0]).as_bytes()).unwrap();
    let t_h1 = String::from_utf8(m1.wait_with_output().unwrap().stdout).unwrap().trim().to_owned();
    let mut m2 = Command::new(resolve_real_git().unwrap()).current_dir(&bare256).args(["mktree"]).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
    m2.stdin.take().unwrap().write_all(format!("040000 tree {t_h1}\th1\n").as_bytes()).unwrap();
    let t_root = String::from_utf8(m2.wait_with_output().unwrap().stdout).unwrap().trim().to_owned();
    let bad_c = git_env(
        &bare256,
        &["commit-tree", &t_root, "-m", "poisoned"],
        &[("GIT_AUTHOR_NAME", "a"), ("GIT_AUTHOR_EMAIL", "a@e"), ("GIT_COMMITTER_NAME", "a"), ("GIT_COMMITTER_EMAIL", "a@e")],
    )
    .trim()
    .to_owned();
    git(&bare256, &["update-ref", DEFAULT_INDEX_REF, &bad_c]);

    let f_poison = run_bolt(&cli256, &["index", "fetch", "../remote256.git", &h1_s1, "--into", "refs/heads/pinned"]);
    assert_eq!(f_poison.status.code(), Some(2), "poisoned SHA-256 fetch must fail closed with exit 2");
    assert_eq!(git(&cli256, &["rev-parse", "refs/heads/pinned"]).trim(), s1, "existing --into ref must stay untouched on failed fetch");
}
