use git_bolt::anchor::{
    AnchorTagOptions, TagFilter, VerifyTagMode, VerifyTagOpts, create_anchor_tag, create_lightweight_digest_tag, format_digest_bound_tag,
    verify_all_anchor_tags_in_session, verify_anchor_tag,
};
use git_bolt::canonical::{ContextKeys, H3Digest};
use git_bolt::chain::{
    CommitmentStatus, LinkStatus, VerifySession, compute_commit_tree_digest_oid, compute_commit_tree_v3_oid, peel_to_commit_oid, verify_commit_chain_oid,
};
use git_bolt::error::BoltError;
use git_bolt::evidence::{self, EvidenceSink};
use git_bolt::git::{GitOid, GitRepo, resolve_real_git, scrubbed_git_cmd};
use git_bolt::hex::{decode_lower_hex, to_hex};
use git_bolt::hooks::{
    MissingPolicy, coverage_report, disable_bolt, doctor_repair, doctor_report, doctor_report_json, enable_bolt, enable_bolt_read_only,
    format_inspection_human, format_inspection_json, format_links_human, fsck_repo, inspect_revision_links, run_post_commit_hook, run_post_merge_hook,
    run_post_rewrite_hook, run_reference_transaction_hook, set_missing_policy, status_report, status_report_json,
};
use git_bolt::index::{DEFAULT_INDEX_REF, FetchOptions, IndexQuery, LookupOptions, UpdateOptions, fetch_by_blake3, lookup_index, update_index};
use git_bolt::notebook::{Notebook, RepairMode, parse_fetch_head_oids, scan_repo_to_path, scan_repo_to_path_in_session};
use git_bolt::pins::{
    DEFAULT_LOCKFILE_REL, DEFAULT_POLICY_REL, LockEntry, PinOptions, PinVerifyReport, PolicyLayer, UnlistedPolicy, collect_workflow_files,
    default_user_policy_path, lock_pins, parse_lockfile, parse_policy_file, verify_pins,
};
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const USAGE: &str = "\
git-bolt — zero-mutation BLAKE3 integrity for Git

Commands:
  git bolt enable [options]             install read-only fetch verification + local notebook
  git bolt disable [--global|--local]   remove git-bolt hooks (default: --global)
  git bolt verify [pins|tag|history]    verify notebook, tags, workflow pins, or commit history
  git bolt tag <name> [<rev>] [opts]    create a signed BLAKE3 anchor tag (`Bolt-Tree` + `Bolt-Commit`)
  git bolt lock [options]               update `.bolt/pins.lock` for workflow SHA pins (Dependabot-safe)
  git bolt scan [options]               read-only scan & verify against your local BLAKE3 notebook
  git bolt fetch [options] [-- ...]     zero-hook `git fetch` + immediate notebook & tag verification
  git bolt id [<rev>] [--v3]            print the historical ID or a labeled blake3-v3 ID
  git bolt check [<rev>] [--strict-v3]  inspect named tree and parent observations
  git bolt status [--json]              show active hooks, notebook, policy, and lockfile summary
  git bolt doctor [--json | --repair [--set-aside-conflicts]]
                                        diagnose Git version, hooks, policy, and repo compatibility
  git bolt evidence [list|find <repo>…] list saved evidence or search repositories for a watched ID
  git bolt index <update|lookup|fetch>  unobtrusive BLAKE3 -> Git commit lookup index (`refs/bolt/index`)

Exit codes: 0 = verified, 1 = missing pin / policy / usage error, 2 = a record or a stated digest disagrees with the bytes,
            3 = one of git-bolt's own files is damaged or cannot be read,
";

const USAGE_TAIL: &str = "Run `git bolt help <command>` (or `git bolt <command> --help`) for options.\n";

fn print_usage() {
    print!("{USAGE}{}{USAGE_TAIL}", evidence::EXIT_4_USAGE_LINE);
}

type CliResult = Result<(), BoltError>;

fn subcommand_help(cmd: &str) -> Option<&'static str> {
    Some(match cmd {
        "enable" => {
            "usage: git bolt enable [--global | --local] [--missing ignore|warn|error] [--stamp-commits]\n\nInstall Git 2.54+ read-only `reference-transaction` verification + sharded local notebook (commits are never rewritten). Pass `--stamp-commits` for optional per-commit `bolt-*` headers.\n"
        }
        "disable" => "usage: git bolt disable [--global | --local]\n\nRemove `hook.bolt-*` and `bolt.notebook` config entries (default: --global).\n",
        "verify" => {
            "usage:\n  git bolt verify [--personal] [--full-history] [--notebook <path>] [--read-only] [--no-shallow] [--skip-pins] [--verify-sig]\n  git bolt verify pins [<path>...] [--policy <path>] [--lockfile <path>] [--personal] [--full-history] [--unlisted error|ignore] [--github-base <url>] [--map <slug>=<url>] [--allow-custom-remotes]\n  git bolt verify tag <name> [--allow-unsigned] [--tree-only|--strict] [--no-shallow]\n  git bolt verify history [<rev>] [--expect <64-hex|blake3-v3:64-hex>] [--strict|--strict-v3] [--no-shallow] [--verify-submodules] [--json]\n  git bolt verify history --all-refs [--no-shallow]\n"
        }
        "tag" => {
            "usage:\n  git bolt tag <name> [<rev>] [-m <msg>] [--unsigned] [--digest-name]\n  git bolt tag <prefix> [<rev>] --lightweight [--digest-name]\n  git bolt tag <prefix> [<rev>] --format [--strict]\n  git bolt tag --verify <tag> [--verify-sig] [--strict]\n  git bolt tag --verify-all [--only-digest-bound] [--verify-sig] [--strict]\n\nCreate a signed (`-s`, default) or annotated (`--unsigned`) BLAKE3 anchor tag embedding both `Bolt-Tree:` and `Bolt-Commit:` (pass `--digest-name` to append `+blake3-<64-hex>`), or a lightweight digest-bound tag (`--lightweight`, which always appends `+blake3-<64-hex>`).\n"
        }
        "lock" => {
            "usage: git bolt lock [<path>...] [--policy <path>] [--lockfile <path>] [--check] [--full-history] [--github-base <url>] [--map <slug>=<url>] [--allow-custom-remotes]\n\nCompute and atomically update `.bolt/pins.lock` for workflow SHA pins without modifying workflow YAML files.\n"
        }
        "scan" => {
            "usage: git bolt scan [--notebook <path>] [--no-shallow] [--read-only]\n\nRead-only scan of reachable commits, trees, and blobs against your local BLAKE3 notebook.\n"
        }
        "fetch" => {
            "usage: git bolt fetch [--notebook <path>] [--read-only] [--verify-sig] [--] [<git-fetch-args>...]\n\nRun stock `git fetch` (works on any Git version) and immediately verify fetched refs against your notebook and anchored tags.\n"
        }
        "id" => {
            "usage: git bolt id [<rev>] [--commit | --tree] [--v3]\n\nPrint a historical 64-hex BLAKE3 commit digest (default) or tree digest (--tree). Use --v3 for a separately labeled v3 measurement.\n"
        }
        "status" => "usage: git bolt status [--json]\n\nPrint a concise summary of active hooks, local notebook, policy, lockfile, and current repository.\n",
        "doctor" => {
            "usage: git bolt doctor [--json | --repair [--set-aside-conflicts]]\n\nRead-only check of Git 2.54+ availability, hook setup, policy, and repository compatibility.\n\n--repair               Repair each Notebook file that does not load: copy it unchanged to `<file>.damaged-N`\n                       beside it, then rewrite it with every record that still parses. A file that cannot be\n                       read, or that holds a Git ID under two records, is reported and left as it is.\n--set-aside-conflicts  Requires --repair. For each Notebook file holding a Git ID under two records, copy\n                       the file unchanged into evidence/ and record watch notes for every conflicting Git ID,\n                       then rewrite the active file with all non-conflicting records so work can resume.\n                       Unreadable files are still refused unchanged.\n"
        }
        "evidence" => evidence::EVIDENCE_HELP,
        "index" => {
            "usage:\n  git bolt index update [--ref <ref>] [--rebuild] [--append] [--json]\n  git bolt index lookup <8..64-hex|blake3-v3:hex> [--ref <ref>] [--hint-only] [--allow-shallow] [--json]\n  git bolt index fetch <remote-or-url> <64-hex|blake3-v3:64-hex> [--ref <ref>] [--into <ref>] [--depth <n>] [--strict] [--json]\n\nBuild, query, and fetch via an unobtrusive 256-way sharded BLAKE3 -> Git commit index (`refs/bolt/index`, GBIX v1).\nA local `--ref` for `update` and `lookup` must be under `refs/bolt/` (or be a remote-tracking `refs/remotes/<remote>/bolt/index`).\nThe index is strictly an untrusted lookup hint; `lookup` and `fetch` verify candidates against the requested 256-bit BLAKE3 digest.\n"
        }
        "check" => "usage: git bolt check [<rev>] [--expect <64-hex|blake3-v3:64-hex>] [--no-shallow] [--strict|--strict-v3] [--verify-submodules] [--json]\n",
        "verify history" => {
            "usage:\n  git bolt verify history [<rev>] [--expect <64-hex|blake3-v3:64-hex>] [--no-shallow] [--strict|--strict-v3] [--verify-submodules] [--json]\n  git bolt verify history --all-refs [--no-shallow]\n"
        }
        "verify pins" => {
            "usage:\n  git bolt verify pins [<path>...] [--policy <path>] [--lockfile <path>] [--personal] [--full-history] [--unlisted error|ignore] [--github-base <url>] [--map <slug>=<url>] [--allow-custom-remotes]\n"
        }
        "verify tag" => "usage:\n  git bolt verify tag <name> [--allow-unsigned] [--tree-only|--strict] [--no-shallow]\n",
        "fsck" => "usage: git bolt fsck [--no-shallow]\n",
        "policy" => {
            "usage: git bolt policy --missing ignore|warn|error [--global | --local]\n\nSet the missing-header policy in Git config (default: --local).\n"
        }
        "coverage" => "usage: git bolt coverage [-v | --verbose]\n",
        "version" => "usage: git bolt version\n",
        _ => return None,
    })
}

fn main() -> ExitCode {
    let mut args: Vec<String> = Vec::new();
    for raw in env::args_os().skip(1) {
        match raw.into_string() {
            Ok(s) => args.push(s),
            Err(_) => {
                eprintln!("git-bolt: error: non-UTF-8 command-line argument");
                return ExitCode::from(1);
            }
        }
    }
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help") {
        print_usage();
        return ExitCode::SUCCESS;
    }
    if args[0] == "help" {
        if args.len() == 1 {
            print_usage();
            return ExitCode::SUCCESS;
        }
        let target = args[1..].join(" ");
        if let Some(help) = subcommand_help(&target) {
            print!("{help}");
            return ExitCode::SUCCESS;
        }
        eprintln!("git-bolt: error: unknown subcommand {target:?}\n\n{USAGE}{}{USAGE_TAIL}", evidence::EXIT_4_USAGE_LINE);
        return ExitCode::from(1);
    }

    let res: CliResult = match args[0].as_str() {
        "__hook-post-commit" => run_post_commit_hook(),
        "__hook-post-merge" => run_post_merge_hook(),
        "__hook-post-rewrite" => run_post_rewrite_hook(),
        "__hook-reference-transaction" => run_reference_transaction_hook(args.get(1).map_or("", String::as_str)),
        "enable" => cmd_enable_disable(&args[1..], true),
        "disable" => cmd_enable_disable(&args[1..], false),
        "verify" => cmd_verify(&args[1..]),
        "tag" => cmd_tag(&args[1..]),
        "lock" => cmd_lock(&args[1..]),
        "scan" => cmd_scan(&args[1..]),
        "fetch" => cmd_fetch(&args[1..]),
        "id" => cmd_id(&args[1..]),
        "status" => cmd_status(&args[1..]),
        "doctor" => cmd_doctor(&args[1..]),
        "evidence" => cmd_evidence(&args[1..]),
        "index" => cmd_index(&args[1..]),
        "check" => cmd_verify_history(&args[1..], "check"),
        "fsck" => cmd_fsck(&args[1..]),
        "policy" => cmd_policy(&args[1..]),
        "coverage" => cmd_coverage(&args[1..]),
        "-V" | "--version" | "version" => no_args(&args[1..], "version", || {
            println!("git-bolt {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }),
        other => Err(BoltError::policy(format!("unknown subcommand {other:?}\n\n{USAGE}{}{USAGE_TAIL}", evidence::EXIT_4_USAGE_LINE))),
    };

    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("git-bolt: error: {}", err.report());
            ExitCode::from(err.exit_code())
        }
    }
}

#[derive(Default)]
struct ScopeFlags {
    global: bool,
    local: bool,
}

impl ScopeFlags {
    fn take(&mut self, arg: &str) -> bool {
        match arg {
            "--global" => {
                self.global = true;
                true
            }
            "--local" => {
                self.local = true;
                true
            }
            _ => false,
        }
    }

    fn resolve(self, default_global: bool) -> Result<bool, String> {
        if self.global && self.local {
            return Err("cannot pass both --global and --local".into());
        }
        Ok(if default_global { !self.local } else { self.global })
    }
}

fn print_help(cmd: &str) -> CliResult {
    print!("{}", subcommand_help(cmd).expect("known subcommand help key"));
    Ok(())
}

fn set_exclusive<T: Copy + Eq>(slot: &mut Option<T>, val: T, err: &str) -> CliResult {
    if slot.is_some_and(|prev| prev != val) {
        return Err(BoltError::policy(err));
    }
    *slot = Some(val);
    Ok(())
}

fn verify_tags_then_scan(
    repo: &mut GitRepo,
    notebook_path: &Path,
    verify_sig: bool,
    allow_shallow: bool,
    read_only: bool,
) -> Result<(git_bolt::notebook::ScanReport, usize), BoltError> {
    // Always verify anchor tags BEFORE recording new observations in the notebook so objects
    // rejected by a signed anchor tag never poison the local notebook, sharing one VerifySession
    // so multi-tag repos run in O(tags + commits) instead of O(tags * commits).
    let mut session = VerifySession::new(allow_shallow);
    let sink = EvidenceSink::from_notebook(notebook_path, read_only);
    let opts = VerifyTagOpts { verify_sig, mode: VerifyTagMode::Commit { require_carrying: false }, allow_shallow };
    let tags = verify_all_anchor_tags_in_session(repo, TagFilter::Anchored, opts, &mut session, Some(&sink))?;
    let scan = scan_repo_to_path_in_session(repo, notebook_path, allow_shallow, read_only, session)?;
    Ok((scan, tags))
}

fn format_scan_tag_summary(scan: &git_bolt::notebook::ScanReport, tags: usize) -> String {
    format!(
        "{} commit(s), {} tree(s), {} blob(s) [+{} new, {} matched]; {tags} anchored tag(s)",
        scan.commits_checked, scan.trees_checked, scan.blobs_checked, scan.added, scan.matched
    )
}

/// Consume the value following a `--<flag>` option, refusing option-looking values
/// starting with `-` so missing values fail closed instead of silently consuming flags
/// like `--read-only`, `--check`, or `--verify-sig`.
fn next_value_arg<'a>(it: &mut std::slice::Iter<'a, String>, flag: &str, what: &str) -> Result<&'a str, String> {
    let val = it.next().ok_or_else(|| format!("{flag} requires {what}"))?;
    if val.starts_with('-') {
        return Err(format!("{flag} requires {what}, got option `{val}` (pass `./{val}` for a literal path)"));
    }
    Ok(val.as_str())
}

fn next_path_arg<'a>(it: &mut std::slice::Iter<'a, String>, flag: &str) -> Result<PathBuf, BoltError> {
    next_value_arg(it, flag, "a path").map(PathBuf::from).map_err(BoltError::policy)
}

fn resolve_notebook_path(explicit: Option<PathBuf>) -> Result<PathBuf, BoltError> {
    explicit.map_or_else(|| Notebook::default_path().map_err(BoltError::policy), Ok)
}

fn capture_with_default_sink(err: BoltError, f: impl FnOnce(&EvidenceSink, BoltError) -> BoltError) -> BoltError {
    match EvidenceSink::default_for_cli(false) {
        Some(sink) => f(&sink, err),
        None => err,
    }
}

fn parse_remote_map_arg(raw: &str) -> Result<(String, String), String> {
    let Some((k, v)) = raw.split_once('=') else {
        return Err(format!("--map requires `<slug>=<url>`, got {raw:?}"));
    };
    if k.is_empty() || v.is_empty() {
        return Err(format!("--map requires non-empty `<slug>=<url>`, got {raw:?}"));
    }
    Ok((k.to_owned(), v.to_owned()))
}

fn no_args(args: &[String], cmd: &str, run: impl FnOnce() -> CliResult) -> CliResult {
    match args {
        [] => run(),
        [a] if matches!(a.as_str(), "-h" | "--help") => print_help(cmd),
        [other, ..] => Err(BoltError::policy(format!("unknown option for {cmd}: {other}"))),
    }
}

fn check_commitment_status(status: &CommitmentStatus) -> CliResult {
    match status {
        CommitmentStatus::DigestMismatch { message } => Err(BoltError::stated_digest(message.clone())),
        other => match other.failure_message() {
            Some(msg) => Err(BoltError::policy(msg.to_owned())),
            None => Ok(()),
        },
    }
}

#[derive(Default)]
struct PinCliArgs {
    policy: Option<PathBuf>,
    lockfile: Option<PathBuf>,
    personal: bool,
    opts: PinOptions,
}

impl PinCliArgs {
    fn take(&mut self, arg: &str, it: &mut std::slice::Iter<'_, String>, allow_personal: bool) -> Result<bool, String> {
        match arg {
            "--policy" => self.policy = Some(PathBuf::from(next_value_arg(it, "--policy", "a path")?)),
            "--lockfile" => self.lockfile = Some(PathBuf::from(next_value_arg(it, "--lockfile", "a path")?)),
            "--personal" if allow_personal => self.personal = true,
            "--full-history" => self.opts.full_history = true,
            "--allow-custom-remotes" => self.opts.allow_custom_remotes = true,
            "--github-base" => self.opts.github_base = next_value_arg(it, "--github-base", "a URL")?.to_owned(),
            "--map" => {
                let (k, v) = parse_remote_map_arg(next_value_arg(it, "--map", "`<slug>=<url>`")?)?;
                self.opts.remote_map.insert(k, v);
            }
            "--unlisted" => {
                let raw = next_value_arg(it, "--unlisted", "`error` or `ignore`")?;
                self.opts.unlisted_override = Some(UnlistedPolicy::parse(raw)?);
            }
            _ => return Ok(false),
        }
        Ok(true)
    }

    fn load_policy(&self, root: &Path) -> Result<Vec<PolicyLayer>, String> {
        let mut layers = Vec::new();
        if let Some(p) = self.policy.as_deref() {
            layers.push(parse_policy_file(p, "policy")?);
        }
        let mut push_if_present = |p: &Path, label: &str| -> Result<(), String> {
            if default_path_present(p)? {
                layers.push(parse_policy_file(p, label)?);
            }
            Ok(())
        };
        if self.policy.is_none() {
            push_if_present(&root.join(DEFAULT_POLICY_REL), "repo")?;
        }
        if self.personal {
            if let Ok(repo) = GitRepo::open(None) {
                push_if_present(&repo.git_dir.join("bolt").join("policy"), "local-personal")?;
            }
            if let Some(user_pol) = default_user_policy_path() {
                push_if_present(&user_pol, "user-personal")?;
            }
        }
        Ok(layers)
    }

    /// Return `Ok(None)` when no lockfile exists (and none was explicitly passed), or
    /// `Ok(Some(entries))` when a lockfile was present (even if empty).
    fn load_lockfile(&self, root: &Path) -> Result<Option<BTreeMap<(String, GitOid), LockEntry>>, String> {
        match &self.lockfile {
            Some(p) => parse_lockfile(p).map(Some),
            None => {
                let def = root.join(DEFAULT_LOCKFILE_REL);
                if default_path_present(&def)? { parse_lockfile(&def).map(Some) } else { Ok(None) }
            }
        }
    }

    fn verify_and_print(
        &self,
        wf: &[PathBuf],
        layers: &[PolicyLayer],
        locks: &BTreeMap<(String, GitOid), LockEntry>,
        sink: Option<&EvidenceSink>,
    ) -> Result<PinVerifyReport, BoltError> {
        let report = verify_pins(wf, layers, locks, &self.opts, sink)?;
        for line in &report.verified_lines {
            println!("{line}");
        }
        Ok(report)
    }
}

/// Resolve the repository worktree root (when inside a non-bare Git repo), else `.`.
fn repo_worktree_root() -> PathBuf {
    GitRepo::open(None).ok().and_then(|r| r.work_tree()).unwrap_or_else(|| PathBuf::from("."))
}

/// Distinguish genuinely absent (`NotFound` -> `Ok(false)`) from symlinks, directories,
/// permission errors, or regular files (`Ok(true)` so strict parsers fail closed on bad types).
fn default_path_present(path: &Path) -> Result<bool, String> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("stat {}: {e}", path.display())),
    }
}

fn repo_rel_path(root: &Path, rel: &Path) -> PathBuf {
    let at_root = fs::canonicalize(".").ok().zip(fs::canonicalize(root).ok()).is_some_and(|(a, b)| a == b);
    if at_root { rel.to_path_buf() } else { root.join(rel) }
}

fn discover_workflows(root: &Path, explicit_paths: &[PathBuf]) -> Result<Vec<PathBuf>, String> {
    let mut paths = explicit_paths.to_vec();
    if paths.is_empty() {
        let def_wf = repo_rel_path(root, &Path::new(".github").join("workflows"));
        if default_path_present(&def_wf)? {
            paths.push(def_wf);
        }
    }
    collect_workflow_files(&paths)
}

fn cmd_enable_disable(args: &[String], enable: bool) -> CliResult {
    let cmd = if enable { "enable" } else { "disable" };
    let mut scope = ScopeFlags::default();
    let mut stamp_commits = false;
    let mut missing: Option<MissingPolicy> = None;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if matches!(a.as_str(), "-h" | "--help") {
            return print_help(cmd);
        }
        if enable && a == "--stamp-commits" {
            stamp_commits = true;
            continue;
        }
        if enable && a == "--missing" {
            let raw = it.next().ok_or_else(|| BoltError::policy("--missing requires ignore, warn, or error"))?;
            missing = Some(MissingPolicy::parse(raw).map_err(BoltError::policy)?);
            continue;
        }
        if !scope.take(a) {
            return Err(BoltError::policy(format!("unknown option: {a}")));
        }
    }
    let global = scope.resolve(true).map_err(BoltError::policy)?;
    let label = if global { "global" } else { "local" };
    if enable {
        if stamp_commits {
            enable_bolt(global).map_err(BoltError::policy)?;
            println!("Enabled git-bolt ({label} per-commit stamping `hook.bolt-*` + local notebook; `core.hooksPath` untouched).");
        } else {
            enable_bolt_read_only(global).map_err(BoltError::policy)?;
            println!("Enabled git-bolt ({label} read-only verification + local notebook; commits are never rewritten).");
        }
        if let Some(pol) = missing {
            set_missing_policy(global, pol.as_str()).map_err(BoltError::policy)?;
            println!("Set bolt.missing = {} ({label}).", pol.as_str());
        }
    } else {
        disable_bolt(global).map_err(BoltError::policy)?;
        println!("Disabled git-bolt ({label}).");
    }
    Ok(())
}

fn cmd_policy(args: &[String]) -> CliResult {
    let mut missing: Option<&str> = None;
    let mut scope = ScopeFlags::default();
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        if matches!(arg.as_str(), "-h" | "--help") {
            return print_help("policy");
        }
        if scope.take(arg) {
            continue;
        }
        match arg.as_str() {
            "--missing" => missing = Some(it.next().ok_or_else(|| BoltError::policy("--missing requires ignore, warn, or error"))?.as_str()),
            other => return Err(BoltError::policy(format!("unknown option for policy: {other}"))),
        }
    }
    let global = scope.resolve(false).map_err(BoltError::policy)?;
    let pol = missing.ok_or_else(|| BoltError::policy("usage: git bolt policy --missing ignore|warn|error [--global | --local]"))?;
    set_missing_policy(global, pol).map_err(BoltError::policy)?;
    println!("Set bolt.missing = {pol} ({}).", if global { "global" } else { "local" });
    Ok(())
}

fn cmd_coverage(args: &[String]) -> CliResult {
    let mut verbose = false;
    for a in args {
        match a.as_str() {
            "-h" | "--help" => return print_help("coverage"),
            "-v" | "--verbose" => verbose = true,
            other => return Err(BoltError::policy(format!("unknown option for coverage: {other}"))),
        }
    }
    let mut repo = GitRepo::open(None).map_err(BoltError::policy)?;
    let sink = EvidenceSink::default_for_cli(false);
    println!("{}", coverage_report(&mut repo, verbose, sink.as_ref())?);
    Ok(())
}

fn cmd_id(args: &[String]) -> CliResult {
    let mut rev: Option<&str> = None;
    let mut tree_mode: Option<bool> = None;
    let mut v3 = false;
    for a in args {
        match a.as_str() {
            "-h" | "--help" => return print_help("id"),
            "--v3" => v3 = true,
            "--tree" => set_exclusive(&mut tree_mode, true, "cannot pass both --tree and --commit")?,
            "--commit" => set_exclusive(&mut tree_mode, false, "cannot pass both --tree and --commit")?,
            other if other.starts_with('-') => return Err(BoltError::policy(format!("unknown option for id: {other}"))),
            other => {
                if rev.is_some() {
                    return Err(BoltError::policy("usage: git bolt id [<rev>] [--commit | --tree] [--v3]"));
                }
                rev = Some(other);
            }
        }
    }
    let target = rev.unwrap_or("HEAD");
    let mut repo = GitRepo::open(None).map_err(BoltError::policy)?;
    let ctx = ContextKeys::new();
    if v3 {
        if tree_mode == Some(true) {
            let oid = repo.rev_parse_oid(target).map_err(BoltError::policy)?;
            let commit_oid = peel_to_commit_oid(&mut repo, &oid)?;
            let dig = compute_commit_tree_v3_oid(&mut repo, &ctx, &commit_oid)
                .map_err(|e| capture_with_default_sink(BoltError::from(e), |s, err| s.capture_stated_oid(&mut repo, commit_oid, err)))?;
            println!("tree:blake3-v3:{}", dig.to_hex());
            return Ok(());
        }
        let (report, links) = inspect_revision_links(&mut repo, target, None, None, false, false)
            .map_err(|e| capture_with_default_sink(e, |s, err| s.capture_stated_rev(&mut repo, target, err)))?;
        check_commitment_status(&report.status).map_err(|e| capture_with_default_sink(e, |s, err| s.capture_stated_oid(&mut repo, report.commit_oid, err)))?;
        let links = links.ok_or_else(|| BoltError::policy("missing v3 measurements"))?;
        println!("blake3-v3:{}", links.digest.ok_or_else(|| BoltError::policy("v3 measurement unavailable: incomplete or ambiguous history"))?.to_hex());
        return Ok(());
    }
    let oid = repo.rev_parse_oid(target).map_err(BoltError::policy)?;
    let commit_oid = peel_to_commit_oid(&mut repo, &oid)?;
    if tree_mode == Some(true) {
        let dig = compute_commit_tree_digest_oid(&mut repo, &ctx, &commit_oid)
            .map_err(|e| capture_with_default_sink(BoltError::from(e), |s, err| s.capture_stated_oid(&mut repo, commit_oid, err)))?;
        println!("{}", to_hex(&dig));
    } else {
        let report = verify_commit_chain_oid(&mut repo, &ctx, &commit_oid, None, true, true)
            .map_err(|e| capture_with_default_sink(BoltError::from(e), |s, err| s.capture_stated_oid(&mut repo, commit_oid, err)))?;
        let dig = report.digest.ok_or_else(|| BoltError::policy("missing computed tip digest"))?;
        println!("{}", to_hex(&dig));
    }
    Ok(())
}

fn cmd_verify(args: &[String]) -> CliResult {
    if let Some(first) = args.first().map(String::as_str) {
        match first {
            "-h" | "--help" => return print_help("verify"),
            "pins" => return cmd_verify_pins(&args[1..]),
            "tag" => return cmd_verify_tag(&args[1..]),
            "history" => return cmd_verify_history(&args[1..], "verify history"),
            _ => {}
        }
    }
    cmd_verify_all(args)
}

fn cmd_verify_all(args: &[String]) -> CliResult {
    let mut nb_path: Option<PathBuf> = None;
    let mut no_shallow = false;
    let mut read_only = false;
    let mut verify_sig = false;
    let mut skip_pins = false;
    let mut seen_all_only_flag = false;
    let mut pin_args = PinCliArgs::default();
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "-h" | "--help" => return print_help("verify"),
            "--expect" | "--strict" | "--strict-v3" | "--verify-submodules" | "--json" | "--all-refs" => {
                if seen_all_only_flag {
                    return Err(BoltError::policy(format!(
                        "cannot combine `verify` option with history option `{arg}` (use `git bolt verify history ...` or `git bolt verify ...`)"
                    )));
                }
                return cmd_verify_history(args, "verify history");
            }
            "--notebook" => {
                seen_all_only_flag = true;
                nb_path = Some(next_path_arg(&mut it, "--notebook")?);
            }
            "--no-shallow" => no_shallow = true,
            "--read-only" => {
                seen_all_only_flag = true;
                read_only = true;
            }
            "--verify-sig" => {
                seen_all_only_flag = true;
                verify_sig = true;
            }
            "--skip-pins" => {
                seen_all_only_flag = true;
                skip_pins = true;
            }
            other if pin_args.take(other, &mut it, true).map_err(BoltError::policy)? => seen_all_only_flag = true,
            other if !other.starts_with('-') => {
                if seen_all_only_flag {
                    return Err(BoltError::policy(format!("cannot combine `verify` options with revision `{other}` (use `git bolt verify history {other}`)")));
                }
                return cmd_verify_history(args, "verify history");
            }
            other => return Err(BoltError::policy(format!("unknown option for verify: {other}"))),
        }
    }

    let path = resolve_notebook_path(nb_path)?;
    let mut repo = GitRepo::open(None).map_err(BoltError::policy)?;
    let root = repo.work_tree().unwrap_or_else(|| PathBuf::from("."));
    // Validate policy/lockfile/workflow arguments BEFORE running the Notebook scan so bad
    // CLI inputs fail closed before any Notebook writes occur.
    let preloaded_pins = if skip_pins {
        None
    } else {
        let wf_files = discover_workflows(&root, &[]).map_err(BoltError::policy)?;
        let layers = pin_args.load_policy(&root).map_err(BoltError::policy)?;
        let locks = pin_args.load_lockfile(&root).map_err(BoltError::policy)?;
        Some((wf_files, layers, locks))
    };
    let (scan, tags) = verify_tags_then_scan(&mut repo, &path, verify_sig, !no_shallow, read_only)?;

    let pin_summary = if let Some((wf_files, layers, locks)) = preloaded_pins {
        let configured = !layers.is_empty()
            || locks.is_some()
            || pin_args.opts.unlisted_override.is_some()
            || pin_args.opts.full_history
            || !pin_args.opts.remote_map.is_empty()
            || pin_args.opts.allow_custom_remotes
            || pin_args.opts.github_base != git_bolt::pins::DEFAULT_GITHUB_BASE
            || pin_args.personal;
        if !configured {
            if wf_files.is_empty() { "0 pin files".to_owned() } else { "pins not configured (no .bolt/policy or .bolt/pins.lock)".to_owned() }
        } else {
            let sink = EvidenceSink::from_notebook(&path, read_only);
            let pr = pin_args.verify_and_print(&wf_files, &layers, &locks.unwrap_or_default(), Some(&sink))?;
            format!("{} pin(s) verified", pr.pins_verified)
        }
    } else {
        "pins skipped".to_owned()
    };

    println!("git-bolt verify: OK ({}; {pin_summary})", format_scan_tag_summary(&scan, tags));
    Ok(())
}

fn cmd_verify_pins(args: &[String]) -> CliResult {
    let mut paths: Vec<PathBuf> = Vec::new();
    let mut pin_args = PinCliArgs::default();
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "-h" | "--help" => return print_help("verify pins"),
            other if pin_args.take(other, &mut it, true).map_err(BoltError::policy)? => {}
            other if other.starts_with('-') => return Err(BoltError::policy(format!("unknown option for verify pins: {other}"))),
            other => paths.push(PathBuf::from(other)),
        }
    }
    let sink = EvidenceSink::default_for_cli(false);
    let root = repo_worktree_root();
    let wf_files = discover_workflows(&root, &paths).map_err(BoltError::policy)?;
    let layers = pin_args.load_policy(&root).map_err(BoltError::policy)?;
    let locks = pin_args.load_lockfile(&root).map_err(BoltError::policy)?.unwrap_or_default();
    if wf_files.is_empty() && locks.is_empty() {
        return Err(BoltError::policy("no workflow files or `.bolt/pins.lock` found"));
    }
    let report = pin_args.verify_and_print(&wf_files, &layers, &locks, sink.as_ref())?;
    println!(
        "git-bolt verify pins: {} file(s) scanned, {} pin(s) verified ({} skipped unlisted, {} unique remote commit(s) checked)",
        report.files_scanned, report.pins_verified, report.pins_skipped_unlisted, report.unique_commits_checked
    );
    Ok(())
}

fn cmd_verify_tag(args: &[String]) -> CliResult {
    let mut tag: Option<String> = None;
    let mut allow_unsigned = false;
    let mut tree_only = false;
    let mut strict = false;
    let mut no_shallow = false;
    for arg in args {
        match arg.as_str() {
            "-h" | "--help" => return print_help("verify tag"),
            "--allow-unsigned" => allow_unsigned = true,
            "--tree-only" => tree_only = true,
            "--strict" => strict = true,
            "--no-shallow" => no_shallow = true,
            other if other.starts_with('-') => return Err(BoltError::policy(format!("unknown option for verify tag: {other}"))),
            other => {
                if tag.is_some() {
                    return Err(BoltError::policy("usage: git bolt verify tag <name> [--allow-unsigned] [--tree-only|--strict] [--no-shallow]"));
                }
                tag = Some(other.to_owned());
            }
        }
    }
    if tree_only && strict {
        return Err(BoltError::policy("cannot combine `--tree-only` with `--strict` (strict carrying verification requires full history)"));
    }
    let name = tag.ok_or_else(|| BoltError::policy("usage: git bolt verify tag <name> [--allow-unsigned] [--tree-only|--strict] [--no-shallow]"))?;
    let mut repo = GitRepo::open(None).map_err(BoltError::policy)?;
    let opts = VerifyTagOpts {
        verify_sig: !allow_unsigned,
        mode: if tree_only { VerifyTagMode::TreeOnly } else { VerifyTagMode::Commit { require_carrying: strict } },
        allow_shallow: !no_shallow,
    };
    let v = verify_anchor_tag(&mut repo, &name, opts).map_err(|e| capture_with_default_sink(e, |s, err| s.capture_stated_tag(&mut repo, &name, err)))?;
    println!("{}", v.format_ok_line(true));
    Ok(())
}

fn cmd_verify_history(args: &[String], help_key: &str) -> CliResult {
    let mut rev: Option<&str> = None;
    let mut expected: Option<[u8; 32]> = None;
    let mut expected_v3: Option<H3Digest> = None;
    let mut strict_v3 = false;
    let (mut no_shallow, mut strict, mut verify_submodules, mut all_refs, mut json) = (false, false, false, false, false);
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "-h" | "--help" => return print_help(help_key),
            "--expect" => {
                let h = it.next().ok_or_else(|| BoltError::policy("--expect requires 64-hex BLAKE3 digest"))?;
                if let Some(hex) = h.strip_prefix("blake3-v3:") {
                    let dig = H3Digest::from_hex(hex).map_err(BoltError::policy)?;
                    expected_v3 =
                        git_bolt::hex::agree(expected_v3, Some(dig), |a, b| format!("conflicting --expect digests: {} vs {}", a.to_hex(), b.to_hex()))
                            .map_err(BoltError::policy)?;
                } else {
                    let dig = decode_lower_hex::<32>(h).map_err(BoltError::policy)?;
                    expected = git_bolt::hex::agree(expected, Some(dig), |a, b| format!("conflicting --expect digests: {} vs {}", to_hex(a), to_hex(b)))
                        .map_err(BoltError::policy)?;
                }
            }
            "--no-shallow" => no_shallow = true,
            "--strict" => strict = true,
            "--strict-v3" => {
                strict_v3 = true;
                strict = true;
            }
            "--verify-submodules" => verify_submodules = true,
            "--all-refs" => all_refs = true,
            "--json" => json = true,
            other if other.starts_with('-') => return Err(BoltError::policy(format!("unknown option for {help_key}: {other}"))),
            other => {
                if rev.is_some() {
                    return Err(BoltError::policy(
                        "usage: git bolt verify history [<rev>] [--expect <64-hex|blake3-v3:64-hex>] [--no-shallow] [--strict|--strict-v3] [--verify-submodules] [--all-refs] [--json]",
                    ));
                }
                rev = Some(other);
            }
        }
    }
    if all_refs {
        if rev.is_some() || expected.is_some() || expected_v3.is_some() || strict || verify_submodules || json {
            return Err(BoltError::policy("--all-refs cannot be combined with <rev>, --expect, --strict, --strict-v3, --verify-submodules, or --json"));
        }
        let mut repo = GitRepo::open(None).map_err(BoltError::policy)?;
        let sink = EvidenceSink::default_for_cli(false);
        println!("{}", fsck_repo(&mut repo, !no_shallow, sink.as_ref())?);
        return Ok(());
    }
    let mut repo = GitRepo::open(None).map_err(BoltError::policy)?;
    let target = rev.unwrap_or("HEAD");
    let (report, links) = inspect_revision_links(&mut repo, target, expected.as_ref(), expected_v3.as_ref(), no_shallow, verify_submodules)
        .map_err(|e| capture_with_default_sink(e, |s, err| s.capture_stated_rev(&mut repo, target, err)))?;
    let status_res =
        check_commitment_status(&report.status).map_err(|e| capture_with_default_sink(e, |s, err| s.capture_stated_oid(&mut repo, report.commit_oid, err)));
    if json {
        use std::io::Write;
        let _ = writeln!(std::io::stdout(), "{}", format_inspection_json(&report, links.as_ref()));
    }
    status_res?;
    if strict && links.as_ref().is_some_and(|l| l.status() == LinkStatus::Partial) {
        return Err(BoltError::policy("current v3 record has incomplete coverage (shallow ancestry or ambiguous context)"));
    }
    if strict_v3 && !links.as_ref().is_some_and(|l| l.verified()) {
        return Err(BoltError::policy("target lacks one complete, verified v3 stamp"));
    }
    if strict {
        let _ = report.require_verified().map_err(BoltError::policy)?;
        if verify_submodules {
            for (profile, coverage) in [("blake3", Some(report.submodules)), ("blake3-v3", links.as_ref().and_then(|l| l.submodules()))] {
                if let Some(c) = coverage
                    && c.asserted_blake3_gitlinks > 0
                {
                    return Err(BoltError::policy(format!(
                        "{profile}: {} asserted BLAKE3 submodule gitlink(s) could not be independently verified (check out submodules locally)",
                        c.asserted_blake3_gitlinks
                    )));
                }
            }
        }
    }
    if !json {
        println!("{}", format_inspection_human(target, &report, links.as_ref()));
        if let Some(links) = links {
            println!("{}", format_links_human(&links));
        }
    }
    Ok(())
}

fn cmd_fsck(args: &[String]) -> CliResult {
    let mut no_shallow = false;
    for a in args {
        match a.as_str() {
            "-h" | "--help" => return print_help("fsck"),
            "--no-shallow" => no_shallow = true,
            other => return Err(BoltError::policy(format!("unknown option for fsck: {other}"))),
        }
    }
    let mut repo = GitRepo::open(None).map_err(BoltError::policy)?;
    let sink = EvidenceSink::default_for_cli(false);
    println!("{}", fsck_repo(&mut repo, !no_shallow, sink.as_ref())?);
    Ok(())
}

fn cmd_lock(args: &[String]) -> CliResult {
    let mut paths: Vec<PathBuf> = Vec::new();
    let mut check_only = false;
    let mut pin_args = PinCliArgs::default();
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "-h" | "--help" => return print_help("lock"),
            "--check" => check_only = true,
            other if pin_args.take(other, &mut it, false).map_err(BoltError::policy)? => {}
            other if other.starts_with('-') => return Err(BoltError::policy(format!("unknown option for lock: {other}"))),
            other => paths.push(PathBuf::from(other)),
        }
    }
    let root = repo_worktree_root();
    let wf_files = discover_workflows(&root, &paths).map_err(BoltError::policy)?;
    if wf_files.is_empty() {
        return Err(BoltError::policy("no workflow files found (pass path(s) or run inside a repo with `.github/workflows`)"));
    }
    let layers = pin_args.load_policy(&root).map_err(BoltError::policy)?;
    let lf = pin_args.lockfile.unwrap_or_else(|| repo_rel_path(&root, Path::new(DEFAULT_LOCKFILE_REL)));
    let sink = EvidenceSink::default_for_cli(false);
    let (checked, added, pruned) = lock_pins(&wf_files, &layers, &lf, check_only, &pin_args.opts, sink.as_ref())?;
    if check_only {
        if added > 0 || pruned > 0 {
            return Err(BoltError::policy(format!("{} is out of date (+{added} new, -{pruned} stale; run `git bolt lock`)", lf.display())));
        }
        println!("git-bolt lock --check: {} is up to date ({checked} pin(s) checked)", lf.display());
    } else {
        println!("git-bolt lock: updated {} ({checked} pin(s) checked, +{added} added/updated, -{pruned} pruned)", lf.display());
    }
    Ok(())
}

fn cmd_scan(args: &[String]) -> CliResult {
    let mut notebook_path: Option<PathBuf> = None;
    let mut no_shallow = false;
    let mut read_only = false;
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "-h" | "--help" => return print_help("scan"),
            "--notebook" => notebook_path = Some(next_path_arg(&mut it, "--notebook")?),
            "--no-shallow" => no_shallow = true,
            "--read-only" => read_only = true,
            other => return Err(BoltError::policy(format!("unknown option for scan: {other}"))),
        }
    }
    let path = resolve_notebook_path(notebook_path)?;
    let mut repo = GitRepo::open(None).map_err(BoltError::policy)?;
    let report = scan_repo_to_path(&mut repo, &path, !no_shallow, read_only)?;
    let mode = if read_only { " (read-only)" } else { "" };
    println!(
        "git-bolt scan{mode}: {} ref(s), {} commit(s), {} tree(s), {} blob(s) checked (+{} new, {} matched; {} total in {})",
        report.refs_checked,
        report.commits_checked,
        report.trees_checked,
        report.blobs_checked,
        report.added,
        report.matched,
        report.total_entries,
        path.display()
    );
    Ok(())
}

fn is_forbidden_fetch_arg(arg: &str) -> bool {
    if arg.starts_with("-C") || arg.starts_with("-c") {
        return true;
    }
    let flag = arg.split_once('=').map_or(arg, |(f, _)| f);
    if !flag.starts_with("--") || flag.len() <= 2 {
        return false;
    }
    // Reject exact flags AND any unambiguous Git parse-options abbreviation (e.g. `--upload=<cmd>`).
    const FORBIDDEN_LONG: [&str; 12] = [
        "--git-dir",
        "--work-tree",
        "--config-env",
        "--upload-pack",
        "--exec-path",
        "--filter",
        "--recurse-submodules",
        "--recurse-submodules-default",
        "--no-write-fetch-head",
        "--write-fetch-head",
        "--dry-run",
        "--set-upstream",
    ];
    FORBIDDEN_LONG.iter().any(|&full| full.starts_with(flag))
}

fn is_local_work_ref(name: &str) -> bool {
    name.starts_with("refs/heads/") || name == "refs/stash" || name.starts_with("refs/bisect/")
}

fn checked_git_file(path: &Path, label: &str) -> Result<bool, String> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("stat {label}: {e}")),
        Ok(meta) if meta.file_type().is_symlink() => Err(format!("refusing symlinked {label} {}", path.display())),
        Ok(_) => Ok(true),
    }
}

fn read_optional_git_file(path: &Path, label: &str) -> Result<Option<Vec<u8>>, String> {
    if checked_git_file(path, label)? { fs::read(path).map(Some).map_err(|e| format!("read {label}: {e}")) } else { Ok(None) }
}

fn restore_optional_git_file(path: &Path, label: &str, saved: Option<&[u8]>) -> Result<(), String> {
    let exists = checked_git_file(path, label)?;
    match saved {
        Some(bytes) => {
            use std::io::Write;
            let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
            let stem = path.file_name().and_then(|n| n.to_str()).unwrap_or(label);
            let tmp = parent.join(format!(".{stem}.bolt.restore.{}", std::process::id()));
            let _ = fs::remove_file(&tmp);
            let mut f = fs::OpenOptions::new().write(true).create_new(true).open(&tmp).map_err(|e| format!("create temp {label}: {e}"))?;
            if let Err(e) = f.write_all(bytes).and_then(|()| f.sync_all()) {
                drop(f);
                let _ = fs::remove_file(&tmp);
                return Err(format!("write temp {label}: {e}"));
            }
            drop(f);
            fs::rename(&tmp, path).map_err(|e| {
                let _ = fs::remove_file(&tmp);
                format!("restore {label}: {e}")
            })
        }
        None if exists => fs::remove_file(path).map_err(|e| format!("remove {label}: {e}")),
        None => Ok(()),
    }
}

struct FetchSnapshot {
    refs: BTreeMap<String, GitOid>,
    fetch_head: Option<Vec<u8>>,
    shallow: Option<Vec<u8>>,
}

impl FetchSnapshot {
    fn capture(repo: &GitRepo) -> Result<Self, String> {
        let refs = repo.for_each_direct_ref_oid(None)?.into_iter().collect();
        let fetch_head = read_optional_git_file(&repo.git_dir.join("FETCH_HEAD"), "FETCH_HEAD")?;
        let shallow = read_optional_git_file(&repo.common_dir.join("shallow"), "shallow")?;
        Ok(Self { refs, fetch_head, shallow })
    }

    fn restore(&self, repo: &GitRepo) -> Result<(), String> {
        let after: BTreeMap<String, GitOid> = repo.for_each_direct_ref_oid(None)?.into_iter().collect();
        let post_fetch_oids: BTreeSet<GitOid> = read_optional_git_file(&repo.git_dir.join("FETCH_HEAD"), "FETCH_HEAD")?
            .map(|raw| parse_fetch_head_oids(&raw, repo.object_format).into_iter().collect())
            .unwrap_or_default();
        // Run deletions before creates/updates so D/F ref transitions (e.g. pruned `rel` +
        // created `rel/x` under `fetch.prune=true`) never conflict inside one transaction.
        let mut delete_script: Vec<u8> = Vec::new();
        let mut upsert_script: Vec<u8> = Vec::new();
        let mut unrestored_work_refs: Vec<String> = Vec::new();
        for name in self.refs.keys().chain(after.keys()).collect::<BTreeSet<_>>() {
            let old = self.refs.get(name);
            let cur = after.get(name);
            if old == cur {
                continue;
            }
            // In bare/mirror clones restore all refs. In non-bare worktrees restore local work
            // refs whose post-fetch target came from this fetch (`FETCH_HEAD`); if a local work
            // ref changed for another reason, never claim all refs were restored.
            if is_local_work_ref(name) && !repo.is_bare && !cur.is_some_and(|oid| post_fetch_oids.contains(oid)) {
                unrestored_work_refs.push(name.clone());
                continue;
            }
            match (old, cur) {
                (Some(old_oid), Some(cur_oid)) => {
                    upsert_script.extend_from_slice(format!("update {name}\0{}\0{}\0", old_oid.to_hex(), cur_oid.to_hex()).as_bytes());
                }
                (Some(old_oid), None) => {
                    upsert_script.extend_from_slice(format!("create {name}\0{}\0", old_oid.to_hex()).as_bytes());
                }
                (None, Some(cur_oid)) => {
                    delete_script.extend_from_slice(format!("delete {name}\0{}\0", cur_oid.to_hex()).as_bytes());
                }
                (None, None) => {}
            }
        }
        let run_update_ref = |script: &[u8]| -> Result<(), String> {
            if script.is_empty() {
                return Ok(());
            }
            let mut child = repo
                .cmd()
                .env("GIT_BOLT_SKIP_HOOK", "1")
                .args(["update-ref", "--stdin", "-z", "--no-deref"])
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .map_err(|e| format!("spawn git update-ref: {e}"))?;
            let write_res = if let Some(mut stdin) = child.stdin.take() {
                use std::io::Write;
                stdin.write_all(script)
            } else {
                Ok(())
            };
            let out = child.wait_with_output().map_err(|e| format!("wait git update-ref: {e}"))?;
            if !out.status.success() {
                return Err(format!("restore pre-fetch refs failed: {}", String::from_utf8_lossy(&out.stderr).trim()));
            }
            write_res.map_err(|e| format!("write git update-ref stdin: {e}"))?;
            Ok(())
        };
        let refs_res = run_update_ref(&delete_script).and_then(|()| run_update_ref(&upsert_script));
        let fh_res = restore_optional_git_file(&repo.git_dir.join("FETCH_HEAD"), "FETCH_HEAD", self.fetch_head.as_deref());
        // Only restore `shallow` when every ref rolled back cleanly so remaining refs never
        // dangle past removed shallow grafts.
        let sh_res = if refs_res.is_ok() && unrestored_work_refs.is_empty() {
            restore_optional_git_file(&repo.common_dir.join("shallow"), "shallow", self.shallow.as_deref())
        } else {
            Ok(())
        };
        refs_res.and(fh_res).and(sh_res)?;
        if !unrestored_work_refs.is_empty() {
            return Err(format!("local work ref(s) changed and were not overwritten: {}", unrestored_work_refs.join(", ")));
        }
        Ok(())
    }
}

fn cmd_fetch(args: &[String]) -> CliResult {
    let mut nb_path: Option<PathBuf> = None;
    let mut read_only = false;
    let mut verify_sig = false;
    let mut git_args: Vec<String> = Vec::new();
    let mut passthrough = false;
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        if !passthrough {
            match arg.as_str() {
                "-h" | "--help" => return print_help("fetch"),
                "--notebook" => {
                    nb_path = Some(next_path_arg(&mut it, "--notebook")?);
                    continue;
                }
                "--read-only" => {
                    read_only = true;
                    continue;
                }
                "--verify-sig" => {
                    verify_sig = true;
                    continue;
                }
                "--" => {
                    passthrough = true;
                    continue;
                }
                _ => {}
            }
        }
        if is_forbidden_fetch_arg(arg) {
            return Err(BoltError::policy(format!("refusing repo-redirecting or unsafe fetch flag {arg:?}; cd into the target repository first")));
        }
        git_args.push(arg.clone());
    }
    let cwd = env::current_dir().map_err(|e| BoltError::policy(format!("current_dir: {e}")))?;
    let mut repo = GitRepo::open(Some(&cwd)).map_err(BoltError::policy)?;
    // Resolve notebook path and snapshot direct refs + FETCH_HEAD BEFORE fetching so no
    // post-fetch error can bypass verification or rollback.
    let path = resolve_notebook_path(nb_path)?;
    let snapshot = FetchSnapshot::capture(&repo).map_err(BoltError::policy)?;
    let real_git = resolve_real_git().map_err(BoltError::policy)?;
    // Suppress git-bolt's own reference-transaction hook during stock `git fetch` so
    // `verify_tags_then_scan` below is the single authority enforcing `--verify-sig`,
    // `--read-only`, and `--notebook` (preventing notebook poisoning before tag verification).
    let status = scrubbed_git_cmd(&real_git, None)
        .current_dir(&cwd)
        .env("GIT_BOLT_SKIP_HOOK", "1")
        .args(["fetch", "--no-recurse-submodules"])
        .args(&git_args)
        .status()
        .map_err(|e| BoltError::policy(format!("run git fetch: {e}")))?;

    // Refresh `.git/shallow`, batch reader, and partial-clone state after `git fetch`
    // (e.g. `--unshallow` / `--depth`) before verifying fetched objects/refs.
    repo.refresh_state().map_err(BoltError::policy)?;
    // Always verify fetched objects/refs even when `git fetch` exited non-zero (partial update).
    match verify_tags_then_scan(&mut repo, &path, verify_sig, true, read_only) {
        Err(err) => {
            let rollback_note = match snapshot.restore(&repo) {
                Ok(()) => "Pre-fetch refs were restored; fetched objects remain unreachable until normal Git maintenance reclaims them.".to_owned(),
                Err(rb) => format!("WARNING: failed to restore pre-fetch refs ({rb}); inspect refs before running Git maintenance."),
            };
            Err(err.with_note(rollback_note))
        }
        Ok((scan, tags)) => {
            if !status.success() {
                return Err(BoltError::policy(format!("git fetch failed with exit status {:?}", status.code())));
            }
            println!("git-bolt fetch: OK ({})", format_scan_tag_summary(&scan, tags));
            Ok(())
        }
    }
}

fn cmd_status(args: &[String]) -> CliResult {
    if args == ["--json"] {
        println!("{}", status_report_json().map_err(BoltError::policy)?);
        return Ok(());
    }
    no_args(args, "status", || {
        println!("{}", status_report().map_err(BoltError::policy)?);
        Ok(())
    })
}

fn cmd_doctor(args: &[String]) -> CliResult {
    if args.iter().any(|a| a == "-h" || a == "--help") {
        return print_help("doctor");
    }
    let (mut json, mut repair, mut set_aside) = (false, false, false);
    for arg in args {
        match arg.as_str() {
            "--json" if !json => json = true,
            "--repair" if !repair => repair = true,
            "--set-aside-conflicts" if !set_aside => set_aside = true,
            other => return Err(BoltError::policy(format!("unexpected argument `{other}` for `doctor`; see `git bolt doctor --help`"))),
        }
    }
    if set_aside && !repair {
        return Err(BoltError::policy("`--set-aside-conflicts` requires `--repair`; see `git bolt doctor --help`"));
    }
    if json && repair {
        return Err(BoltError::policy("`--json` cannot be combined with `--repair`; see `git bolt doctor --help`"));
    }
    if json {
        let (ok, out) = doctor_report_json();
        println!("{out}");
        return if ok { Ok(()) } else { Err(BoltError::policy("doctor found one or more problems")) };
    }
    if repair {
        let mode = if set_aside { RepairMode::SetAsideConflicts } else { RepairMode::Strict };
        let report = doctor_repair(mode);
        for line in &report.lines {
            println!("{line}");
        }
        return if report.ok { Ok(()) } else { Err(BoltError::policy("doctor --repair left one or more Notebook files as they were (see above)")) };
    }
    let report = doctor_report();
    for line in &report.lines {
        println!("{line}");
    }
    if report.ok { Ok(()) } else { Err(BoltError::policy("doctor found one or more problems above")) }
}

fn cmd_evidence(args: &[String]) -> CliResult {
    let mut sub = "list";
    let mut rest = args;
    if let Some(first) = args.first().map(String::as_str) {
        match first {
            "-h" | "--help" => return print_help("evidence"),
            "list" | "find" => {
                sub = first;
                rest = &args[1..];
            }
            _ => {}
        }
    }

    let mut nb_path: Option<PathBuf> = None;
    let mut repos: Vec<PathBuf> = Vec::new();
    let mut it = rest.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "-h" | "--help" => return print_help("evidence"),
            "--notebook" => nb_path = Some(next_path_arg(&mut it, "--notebook")?),
            other if other.starts_with('-') => return Err(BoltError::policy(format!("unknown option for evidence {sub}: {other}"))),
            other if sub == "find" => repos.push(PathBuf::from(other)),
            other => return Err(BoltError::policy(format!("unknown argument for evidence {sub}: {other} (try `git bolt evidence find <repo>...`)"))),
        }
    }

    let path = resolve_notebook_path(nb_path)?;
    match sub {
        "list" => {
            println!("{}", evidence::format_evidence_list(&path)?);
            Ok(())
        }
        "find" => {
            if repos.is_empty() {
                return Err(BoltError::policy("usage: git bolt evidence find [--notebook <path>] <repo>..."));
            }
            let report = evidence::find_in_repos(&path, &repos)?;
            println!("{}", evidence::format_find_summary(&report));
            Ok(())
        }
        _ => unreachable!(),
    }
}

fn cmd_tag(args: &[String]) -> CliResult {
    enum TagMode {
        Create,
        Format,
        VerifyOne(String),
        VerifyAll,
    }
    #[derive(Default, PartialEq, Eq)]
    struct TagCreateOpts {
        sign: Option<bool>,
        digest_name: bool,
        lightweight: bool,
        message: Option<String>,
    }
    let mut mode = TagMode::Create;
    let set_mode = |slot: &mut TagMode, next: TagMode| -> CliResult {
        if !matches!(slot, TagMode::Create) {
            return Err(BoltError::policy("cannot combine --verify, --verify-all, and --format"));
        }
        *slot = next;
        Ok(())
    };
    let mut create = TagCreateOpts::default();
    let mut only_digest_bound = false;
    let mut verify_sig = false;
    let mut strict = false;
    let mut positionals: Vec<String> = Vec::new();
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "-h" | "--help" => return print_help("tag"),
            "-s" | "--sign" | "--anchor" => set_exclusive(&mut create.sign, true, "cannot combine -s/--sign/--anchor with --unsigned")?,
            "--unsigned" => set_exclusive(&mut create.sign, false, "cannot combine -s/--sign/--anchor with --unsigned")?,
            "--digest-name" => create.digest_name = true,
            "--format" => set_mode(&mut mode, TagMode::Format)?,
            "--lightweight" => create.lightweight = true,
            "--verify" => {
                let tag_name = next_value_arg(&mut it, "--verify", "a tag name").map_err(BoltError::policy)?.to_owned();
                set_mode(&mut mode, TagMode::VerifyOne(tag_name))?;
            }
            "--verify-all" => set_mode(&mut mode, TagMode::VerifyAll)?,
            "--only-digest-bound" => only_digest_bound = true,
            "--verify-sig" => verify_sig = true,
            "--strict" => strict = true,
            "-m" | "--message" => {
                if create.message.is_some() {
                    return Err(BoltError::policy("-m/--message specified more than once"));
                }
                create.message = Some(it.next().ok_or_else(|| BoltError::policy("-m/--message requires a tag message"))?.clone());
            }
            other if other.starts_with('-') => return Err(BoltError::policy(format!("unknown option for tag: {other}"))),
            other => positionals.push(other.to_owned()),
        }
    }

    let has_create_flags = create != TagCreateOpts::default();
    if only_digest_bound && !matches!(mode, TagMode::VerifyAll) {
        return Err(BoltError::policy("--only-digest-bound is only valid with --verify-all"));
    }
    if verify_sig && !matches!(mode, TagMode::VerifyOne(_) | TagMode::VerifyAll) {
        return Err(BoltError::policy("--verify-sig is only valid with --verify or --verify-all"));
    }
    if strict && !matches!(mode, TagMode::VerifyOne(_) | TagMode::VerifyAll | TagMode::Format) {
        return Err(BoltError::policy("--strict is only valid with --verify, --verify-all, or --format"));
    }
    if matches!(mode, TagMode::VerifyOne(_) | TagMode::VerifyAll) && (!positionals.is_empty() || has_create_flags) {
        return Err(BoltError::policy("unexpected extra arguments or creation flags with --verify / --verify-all"));
    }

    let mut repo = GitRepo::open(None).map_err(BoltError::policy)?;
    match mode {
        TagMode::VerifyOne(t) => {
            let opts = VerifyTagOpts { verify_sig, mode: VerifyTagMode::Commit { require_carrying: strict }, allow_shallow: false };
            let v = verify_anchor_tag(&mut repo, &t, opts).map_err(|e| capture_with_default_sink(e, |s, err| s.capture_stated_tag(&mut repo, &t, err)))?;
            println!("{}", v.format_ok_line(false));
        }
        TagMode::VerifyAll => {
            let filter = if only_digest_bound { TagFilter::DigestBoundOnly } else { TagFilter::All };
            let opts = VerifyTagOpts { verify_sig, mode: VerifyTagMode::Commit { require_carrying: strict }, allow_shallow: false };
            let mut session = VerifySession::new(false);
            let sink = EvidenceSink::default_for_cli(false);
            let count = verify_all_anchor_tags_in_session(&mut repo, filter, opts, &mut session, sink.as_ref())?;
            println!("OK: verified {count} anchored tag(s).");
        }
        TagMode::Format => {
            if has_create_flags {
                return Err(BoltError::policy("cannot combine --format with -m/--message, --lightweight, --unsigned, or --digest-name"));
            }
            if positionals.is_empty() || positionals.len() > 2 {
                return Err(BoltError::policy("usage: git bolt tag <prefix> [<rev>] --format [--strict]"));
            }
            let prefix = &positionals[0];
            let rev = positionals.get(1).map_or("HEAD", String::as_str);
            let (tag, _, _) = format_digest_bound_tag(&mut repo, prefix, rev, strict)
                .map_err(|e| capture_with_default_sink(e, |s, err| s.capture_stated_rev(&mut repo, rev, err)))?;
            println!("{tag}");
        }
        TagMode::Create => {
            if create.lightweight && (create.message.is_some() || create.sign.is_some()) {
                return Err(BoltError::policy("cannot combine --lightweight with -m/--message, -s/--sign, or --unsigned"));
            }
            if positionals.is_empty() || positionals.len() > 2 {
                return Err(BoltError::policy(
                    "usage: git bolt tag <name> [<rev>] [-m <msg>] [--unsigned] [--digest-name]\n  git bolt tag <prefix> [<rev>] --lightweight [--digest-name]",
                ));
            }
            let name = &positionals[0];
            let rev = positionals.get(1).map_or("HEAD", String::as_str);
            let tag = if create.lightweight {
                create_lightweight_digest_tag(&mut repo, name, rev)
            } else {
                let opts =
                    AnchorTagOptions { sign: create.sign.unwrap_or(true), digest_name: create.digest_name, message: create.message, allow_shallow: false };
                create_anchor_tag(&mut repo, name, rev, &opts)
            }
            .map_err(|e| capture_with_default_sink(e, |s, err| s.capture_stated_rev(&mut repo, rev, err)))?;
            println!("{tag}");
        }
    }
    Ok(())
}

fn index_json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn cmd_index(args: &[String]) -> CliResult {
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help") {
        print!("{}", subcommand_help("index").unwrap());
        return Ok(());
    }
    match args[0].as_str() {
        "update" => cmd_index_update(&args[1..]),
        "lookup" => cmd_index_lookup(&args[1..]),
        "fetch" => cmd_index_fetch(&args[1..]),
        other => Err(BoltError::policy(format!("unknown index subcommand {other:?} (expected update, lookup, or fetch)"))),
    }
}

fn cmd_index_update(args: &[String]) -> CliResult {
    if args.iter().any(|a| matches!(a.as_str(), "-h" | "--help")) {
        print!("{}", subcommand_help("index").unwrap());
        return Ok(());
    }
    let mut opts = UpdateOptions::default();
    let mut json = false;
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--ref" => opts.index_ref = next_value_arg(&mut it, "--ref", "refname").map_err(BoltError::policy)?.to_owned(),
            "--rebuild" => opts.rebuild = true,
            "--append" => opts.append = true,
            "--json" => json = true,
            other => return Err(BoltError::policy(format!("unknown option for `index update`: {other}"))),
        }
    }
    let mut repo = GitRepo::open(None).map_err(BoltError::policy)?;
    let sum = update_index(&mut repo, &opts)?;
    if json {
        println!(
            "{{\"index_ref\":{},\"index_commit\":{},\"updated\":{},\"incremental\":{},\"total_h1\":{},\"total_h3\":{},\"new_commits\":{},\"shards_written\":{},\"total_shards\":{},\"total_bytes\":{}}}",
            index_json_str(&sum.index_ref),
            index_json_str(&sum.index_commit.to_hex()),
            sum.updated,
            sum.incremental,
            sum.total_h1,
            sum.total_h3,
            sum.new_commits,
            sum.shards_written,
            sum.total_shards,
            sum.total_bytes,
        );
    } else if !sum.updated {
        println!(
            "OK {} up to date ({} H1, {} H3 commit(s) across {} shard(s), {} bytes)",
            sum.index_ref, sum.total_h1, sum.total_h3, sum.total_shards, sum.total_bytes
        );
    } else {
        let mode = if sum.incremental { "incremental" } else { "full" };
        println!(
            "OK {} ({mode}): {} H1, {} H3 commit(s) (+{} new, {} shard(s) written / {} total, {} bytes)",
            sum.index_ref, sum.total_h1, sum.total_h3, sum.new_commits, sum.shards_written, sum.total_shards, sum.total_bytes
        );
    }
    Ok(())
}

fn cmd_index_lookup(args: &[String]) -> CliResult {
    if args.iter().any(|a| matches!(a.as_str(), "-h" | "--help")) {
        print!("{}", subcommand_help("index").unwrap());
        return Ok(());
    }
    let mut opts = LookupOptions::default();
    let mut json = false;
    let mut query_raw: Option<String> = None;
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--ref" => {
                opts.index_ref = next_value_arg(&mut it, "--ref", "refname").map_err(BoltError::policy)?.to_owned();
                opts.explicit_ref = true;
            }
            "--hint-only" => opts.hint_only = true,
            "--allow-shallow" => opts.allow_shallow = true,
            "--json" => json = true,
            other if other.starts_with('-') => return Err(BoltError::policy(format!("unknown option for `index lookup`: {other}"))),
            other => {
                if query_raw.is_some() {
                    return Err(BoltError::policy(format!("unexpected extra argument for `index lookup`: {other}")));
                }
                query_raw = Some(other.to_owned());
            }
        }
    }
    let raw = query_raw.ok_or_else(|| BoltError::policy("usage: git bolt index lookup <8..64-hex|blake3-v3:hex> [--ref <ref>] [--hint-only] [--json]"))?;
    let query = IndexQuery::parse(&raw)?;
    let mut repo = GitRepo::open(None).map_err(BoltError::policy)?;
    let res = lookup_index(&mut repo, &query, &opts)?;
    let b3_str = res.kind.format_digest(&res.digest);
    if json {
        println!(
            "{{\"git_oid\":{},\"kind\":{},\"blake3\":{},\"source\":{},\"verified\":{}}}",
            index_json_str(&res.git_oid.to_hex()),
            index_json_str(res.kind.label()),
            index_json_str(&b3_str),
            index_json_str(&res.source),
            res.verified,
        );
    } else {
        println!("{}", res.git_oid.to_hex());
    }
    Ok(())
}

fn cmd_index_fetch(args: &[String]) -> CliResult {
    if args.iter().any(|a| matches!(a.as_str(), "-h" | "--help")) {
        print!("{}", subcommand_help("index").unwrap());
        return Ok(());
    }
    let mut opts = FetchOptions::default();
    let mut json = false;
    let mut positionals: Vec<String> = Vec::new();
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--ref" => opts.index_ref = next_value_arg(&mut it, "--ref", "refname").map_err(BoltError::policy)?.to_owned(),
            "--into" => opts.into_ref = Some(next_value_arg(&mut it, "--into", "target refname").map_err(BoltError::policy)?.to_owned()),
            "--depth" => {
                let raw = next_value_arg(&mut it, "--depth", "positive integer").map_err(BoltError::policy)?;
                let d: u32 = raw.parse().map_err(|_| BoltError::policy(format!("invalid --depth {raw:?}: expected positive integer")))?;
                if d == 0 {
                    return Err(BoltError::policy("--depth must be at least 1"));
                }
                opts.depth = Some(d);
            }
            "--strict" => opts.strict = true,
            "--json" => json = true,
            other if other.starts_with('-') => return Err(BoltError::policy(format!("unknown option for `index fetch`: {other}"))),
            other => positionals.push(other.to_owned()),
        }
    }
    if positionals.len() != 2 {
        return Err(BoltError::policy(format!(
            "usage: git bolt index fetch <remote-or-url> <64-hex|blake3-v3:64-hex> [--ref {DEFAULT_INDEX_REF}] [--into <ref>] [--depth <n>] [--strict] [--json]"
        )));
    }
    let query = IndexQuery::parse(&positionals[1])?;
    let mut repo = GitRepo::open(None).map_err(BoltError::policy)?;
    let res = fetch_by_blake3(&mut repo, &positionals[0], &query, &opts)?;
    let b3_str = res.kind.format_digest(&res.digest);
    if json {
        let into_json = res.into_ref.as_deref().map_or_else(|| "null".to_owned(), index_json_str);
        println!(
            "{{\"git_oid\":{},\"kind\":{},\"blake3\":{},\"into_ref\":{},\"shard_bytes\":{},\"partial_clone\":{}}}",
            index_json_str(&res.git_oid.to_hex()),
            index_json_str(res.kind.label()),
            index_json_str(&b3_str),
            into_json,
            res.shard_bytes,
            res.used_partial_clone,
        );
    } else if let Some(into) = &res.into_ref {
        println!("OK {} -> {} ({b3_str}, shard {} bytes)", into, res.git_oid.to_hex(), res.shard_bytes);
    } else {
        println!("OK {} ({b3_str}, shard {} bytes)", res.git_oid.to_hex(), res.shard_bytes);
    }
    Ok(())
}
