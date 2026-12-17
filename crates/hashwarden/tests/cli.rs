//! End-to-end tests: run Hashwarden commands against generated folder trees.

use std::path::{Path, PathBuf};

use assert_cmd::Command;
use predicates::prelude::*;

struct Env {
    _dir: tempfile::TempDir,
    root: PathBuf,
    config: PathBuf,
}

fn env(extra: &str) -> Env {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("scan");
    let w = |p: &str, c: &[u8]| {
        let f = root.join(p);
        std::fs::create_dir_all(f.parent().unwrap()).unwrap();
        std::fs::write(f, c).unwrap();
    };
    w("docs/report.txt", b"quarterly numbers");
    w("photos/2024/img1.jpg", &vec![1u8; 4096]);
    w("photos/backup/img1.jpg", &vec![1u8; 4096]);
    w("photos/img2.jpg", &vec![2u8; 4096]);
    w("logs/app.log", b"start\n");
    w("cache/junk.tmp", b"junk");
    w("empty.dat", b"");
    let config = dir.path().join("hashwarden.toml");
    let text = format!(
        r#"
data_dir = '{data}'
priority = "normal"
threads = 2
{extra}

[lists]
strong = ["sha256", "blake3", "streebog256"]
basic = ["crc32", "sha256"]

[[rule]]
path = '{root}'
list = "basic"

[[rule]]
path = '{docs}'
list = "strong"

[ignore]
globs = ["*.tmp"]

[metadata_only]
globs = ["*.log"]
"#,
        data = dir.path().join("data").display(),
        root = root.display(),
        docs = root.join("docs").display(),
    );
    std::fs::write(&config, text).unwrap();
    Env {
        _dir: dir,
        root,
        config,
    }
}

/// Run in-process (counts towards coverage) and return (exit code, stdout, stderr).
fn run(e: &Env, args: &[&str]) -> (i32, String, String) {
    let mut argv: Vec<std::ffi::OsString> = vec![
        "hashwarden".into(),
        "--config".into(),
        e.config.clone().into(),
    ];
    argv.extend(args.iter().map(|a| a.into()));
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = hashwarden::cli::main_with_args(argv, &mut out, &mut err);
    (
        code,
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
    )
}

/// Native path string (`\\` separators on Windows), as the walker records it.
fn p(root: &Path, rel: &str) -> String {
    rel.split('/')
        .fold(root.to_path_buf(), |acc, part| acc.join(part))
        .display()
        .to_string()
}

#[test]
fn full_lifecycle() {
    lifecycle("");
}

#[test]
fn full_lifecycle_parquet() {
    lifecycle(r#"backend = "parquet""#);
}

fn lifecycle(extra: &str) {
    let e = env(extra);
    let (code, out, err) = run(&e, &["init"]);
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("baseline created: run 1"));
    assert!(err.contains("priority: normal"));

    // Init twice is refused.
    let (code, _, err) = run(&e, &["init"]);
    assert_eq!(code, 2);
    assert!(err.contains("already exists"));

    // No changes.
    let (code, out, _) = run(&e, &["check"]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("No changes."));
    assert!(out.contains("ignore_glob"), "skip ledger shown: {out}");

    // Modify, add, remove, grow the log.
    std::fs::write(e.root.join("docs/report.txt"), b"quarterly numbers v2").unwrap();
    std::fs::write(e.root.join("docs/new.txt"), b"new").unwrap();
    std::fs::remove_file(e.root.join("photos/img2.jpg")).unwrap();
    std::fs::write(e.root.join("logs/app.log"), b"start\nmore\n").unwrap();
    let (code, out, _) = run(&e, &["check", "--format", "json"]);
    assert_eq!(code, 1);
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    let changes = v["changes"].as_array().unwrap();
    let find = |rel: &str| {
        changes
            .iter()
            .find(|c| c["path"] == p(&e.root, rel))
            .map(|c| c["type"].as_str().unwrap().to_string())
    };
    assert_eq!(find("docs/report.txt").as_deref(), Some("content_changed"));
    assert_eq!(find("docs/new.txt").as_deref(), Some("new"));
    assert_eq!(find("photos/img2.jpg").as_deref(), Some("removed"));
    assert_eq!(find("logs/app.log"), None, "growing log must not alarm");

    // Quick check carries unchanged files and still sees the changes.
    let (code, out, err) = run(&e, &["check", "--quick"]);
    assert_eq!(code, 1);
    assert!(out.contains("quick check"));
    assert!(err.contains("carried"), "{err}");

    // Accept the newest run, then check is clean again.
    let (code, out, _) = run(&e, &["accept"]);
    assert_eq!(code, 0);
    assert!(out.contains("is now the baseline"));
    let (code, _, _) = run(&e, &["check", "--quick"]);
    assert_eq!(code, 0);

    // Runs, skips, compare, export.
    let (_, out, _) = run(&e, &["runs"]);
    assert!(out.contains("quick") && out.contains("yes"));
    let (_, out, _) = run(&e, &["skips"]);
    assert!(out.contains("ignore_glob"));
    let (code, out, _) = run(&e, &["compare", "1", "3", "--format", "md"]);
    assert_eq!(code, 1);
    assert!(out.contains("# Hashwarden report"));
    let (_, out, _) = run(&e, &["export", "--format", "sha256sum"]);
    assert!(out.contains(&p(&e.root, "docs/new.txt")));
    let (_, out, _) = run(&e, &["export", "1", "--format", "jsonl"]);
    assert!(
        out.lines()
            .all(|l| serde_json::from_str::<serde_json::Value>(l).is_ok())
    );
    let (_, out, _) = run(&e, &["export", "--format", "csv"]);
    assert!(out.starts_with("path,kind"));
    let (code, _, err) = run(&e, &["export", "--format", "xml"]);
    assert_eq!(code, 2);
    assert!(err.contains("unknown export format"));

    // Report to file.
    let report = e.root.parent().unwrap().join("report.md");
    let (code, out, _) = run(
        &e,
        &[
            "check",
            "--quick",
            "--format",
            "md",
            "--output",
            report.to_str().unwrap(),
        ],
    );
    assert_eq!(code, 0);
    assert!(out.is_empty());
    assert!(
        std::fs::read_to_string(&report)
            .unwrap()
            .contains("No changes.")
    );

    // Prune keeps the baseline.
    let (code, out, _) = run(&e, &["prune"]);
    assert_eq!(code, 0);
    assert!(out.contains("deleted runs"));
    let (_, out, _) = run(&e, &["runs"]);
    assert!(out.contains("yes"));
}

#[test]
fn duplicates_report() {
    duplicates("");
}

#[test]
fn duplicates_report_parquet() {
    duplicates(
        r#"backend = "parquet"
query_memory_mb = 64"#,
    );
}

fn duplicates(extra: &str) {
    let e = env(extra);
    assert_eq!(run(&e, &["init"]).0, 0);
    let (code, out, _) = run(&e, &["dupes"]);
    assert_eq!(code, 0);
    assert!(out.contains("1 duplicate groups"), "{out}");
    assert!(out.contains("img1.jpg"));
    assert!(out.contains("candidate files checked"));
    let (_, out, _) = run(&e, &["dupes", "1", "--min-size", "8K", "--format", "json"]);
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["groups"].as_array().unwrap().len(), 0);
    let (code, _, _) = run(&e, &["dupes", "--min-size", "abc"]);
    assert_eq!(code, 2);
}

#[test]
fn config_commands() {
    let e = env("");
    let (code, out, _) = run(&e, &["config", "check"]);
    assert!(code <= 1, "{out}");
    assert!(out.contains("Effective rules"));
    let (code, out, _) = run(
        &e,
        &[
            "config",
            "explain",
            &p(&e.root, "docs/report.txt"),
            &p(&e.root, "x.tmp"),
            &p(&e.root, "logs/a.log"),
            &p(&e.root, "photos/a.jpg"),
        ],
    );
    assert_eq!(code, 0);
    assert!(out.contains("list 'strong' [sha256, blake3, streebog256]"));
    assert!(out.contains("skipped (ignore_glob)"));
    assert!(out.contains("metadata only"));
    assert!(out.contains("list 'basic'"));
    let (code, out, _) = run(&e, &["config", "dryrun"]);
    assert_eq!(code, 0);
    assert!(out.contains("nothing was read"));
    assert!(out.contains("files to hash"));
}

#[test]
fn errors_and_edge_cases() {
    let e = env("");
    // No baseline yet.
    let (code, _, err) = run(&e, &["check"]);
    assert_eq!(code, 2);
    assert!(err.contains("no baseline"));
    let (code, _, err) = run(&e, &["accept"]);
    assert_eq!(code, 2);
    assert!(err.contains("no finished run"));
    // Bad config.
    std::fs::write(
        &e.config,
        "[lists]\na = [\"nope\"]\n[[rule]]\npath = \"/\"\nlist = \"a\"\n",
    )
    .unwrap();
    let (code, out, _) = run(&e, &["config", "check"]);
    assert_eq!(code, 2);
    assert!(out.contains("unknown algorithm"));
    let (code, _, err) = run(&e, &["runs"]);
    assert_eq!(code, 2);
    assert!(err.contains("config errors"));
    // Missing config file.
    let (code, _, err) = run(
        &Env {
            config: e.root.join("missing.toml"),
            ..env("")
        },
        &["runs"],
    );
    assert_eq!(code, 2);
    assert!(err.contains("cannot read config"));
}

#[test]
fn quick_check_respects_keep_runs_and_algos_bench() {
    let e = env("keep_runs = 1");
    assert_eq!(run(&e, &["init"]).0, 0);
    for _ in 0..3 {
        assert_eq!(run(&e, &["check", "--quick"]).0, 0);
    }
    let (_, out, _) = run(&e, &["runs"]);
    assert_eq!(out.lines().count(), 3, "header + baseline + newest: {out}");
    let (code, out, _) = run(&e, &["algos"]);
    assert_eq!(code, 0);
    assert!(out.contains("streebog512") && out.contains("Ukraine"));
    let (code, out, _) = run(&e, &["bench", "--size-mb", "1", "--algos", "sha256,BLAKE3"]);
    assert_eq!(code, 0);
    assert_eq!(out.lines().count(), 3);
}

#[test]
fn binary_smoke_test() {
    Command::cargo_bin("hashwarden")
        .unwrap()
        .arg("--version")
        .assert()
        .success()
        .stdout(predicate::str::contains("hashwarden"));
    Command::cargo_bin("hashwarden")
        .unwrap()
        .arg("bogus")
        .assert()
        .code(2);
    let e = env("");
    Command::cargo_bin("hashwarden")
        .unwrap()
        .env("HASHWARDEN_CONFIG", &e.config)
        .args(["config", "explain"])
        .arg(e.root.join("docs/x"))
        .assert()
        .success()
        .stdout(predicate::str::contains("strong"));
    // Help goes to stdout with exit code 0.
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = hashwarden::cli::main_with_args(
        ["hashwarden", "--help"].map(Into::into),
        &mut out,
        &mut err,
    );
    assert_eq!(code, 0);
    assert!(String::from_utf8(out).unwrap().contains("Usage"));
    assert!(err.is_empty());
}

/// The real binary with a forced privilege split: a reader process plus a
/// worker process talking over the broker channel. Same results as in-process.
#[test]
fn privilege_split_binary() {
    let e = env("");
    let bin = || {
        let mut c = Command::cargo_bin("hashwarden").unwrap();
        // A missing worker user keeps a root test run on its own uid.
        c.env("HASHWARDEN_SPLIT", "force")
            .env("HASHWARDEN_WORKER_USER", "hw-test-no-such-user")
            .env_remove("HASHWARDEN_BROKER")
            .arg("--config")
            .arg(&e.config);
        c
    };
    let check = bin().args(["config", "check"]).assert();
    let out = String::from_utf8_lossy(&check.get_output().stdout).to_string();
    let err = String::from_utf8_lossy(&check.get_output().stderr).to_string();
    assert!(out.contains("privilege split active"), "{out}");
    assert!(
        !err.contains("restricted token"),
        "restricted start failed: {err}"
    );
    if cfg!(windows) {
        // The worker really runs restricted.
        assert!(out.contains("Administrators group is deny-only"), "{out}");
        assert!(out.contains("integrity level medium"), "{out}");
    } else {
        assert!(out.contains("worker: uid"), "{out}");
    }
    bin()
        .arg("init")
        .assert()
        .success()
        .stdout(predicate::str::contains("baseline created: run 1"));
    std::fs::write(e.root.join("docs/report.txt"), b"changed numbers").unwrap();
    bin()
        .arg("check")
        .assert()
        .code(1)
        .stdout(predicate::str::contains(p(&e.root, "docs/report.txt")))
        .stderr(predicate::str::contains("privileged reader"));
    // Opt-out: one process, no reader lines.
    bin()
        .args(["--no-split", "config", "check"])
        .assert()
        .stdout(predicate::str::contains("privilege split active").not());
}

#[test]
fn sql_command() {
    let e = env(r#"backend = "parquet""#);
    assert_eq!(run(&e, &["init"]).0, 0);
    let (code, out, err) = run(
        &e,
        &["sql", "SELECT count(*) AS n FROM files WHERE kind = 'file'"],
    );
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("| 6 "), "{out}");
    let (code, out, _) = run(
        &e,
        &[
            "sql",
            "SELECT algo, count(*) FROM hashes GROUP BY algo ORDER BY algo",
        ],
    );
    assert_eq!(code, 0);
    assert!(
        out.contains("streebog256") && out.contains("crc32"),
        "{out}"
    );
    let (code, _, err) = run(&e, &["sql", "SELECT * FROM nope"]);
    assert_eq!(code, 2);
    assert!(err.contains("duckdb"), "{err}");
    let s = env("");
    let (code, _, err) = run(&s, &["sql", "SELECT 1"]);
    assert_eq!(code, 2);
    assert!(err.contains("backend"), "{err}");
}
