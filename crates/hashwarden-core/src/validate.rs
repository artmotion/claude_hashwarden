//! `config check`: validate a configuration without hashing anything.

use std::fmt;
use std::path::Path;

use crate::algo::{Kind, Status};
use crate::config::Config;
use crate::rules::{RuleSet, is_under, path_key};

/// Severity of a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    /// Informational.
    Info,
    /// Works, but probably not what you want.
    Warning,
    /// Config cannot be used.
    Error,
}

impl fmt::Display for Level {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Level::Info => "info",
            Level::Warning => "warning",
            Level::Error => "error",
        })
    }
}

/// One finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diagnostic {
    /// Severity.
    pub level: Level,
    /// Message.
    pub message: String,
}

impl Diagnostic {
    fn new(level: Level, message: impl Into<String>) -> Self {
        Diagnostic {
            level,
            message: message.into(),
        }
    }
}

/// Result of a check.
#[derive(Debug, Clone, Default)]
pub struct Report {
    /// All findings in order.
    pub diagnostics: Vec<Diagnostic>,
}

impl Report {
    /// Highest level found, `None` if empty.
    pub fn worst(&self) -> Option<Level> {
        self.diagnostics.iter().map(|d| d.level).max()
    }

    /// Exit code: 0 ok/info, 1 warnings, 2 errors.
    pub fn exit_code(&self) -> i32 {
        match self.worst() {
            Some(Level::Error) => 2,
            Some(Level::Warning) => 1,
            _ => 0,
        }
    }

    /// Add a finding.
    pub fn push(&mut self, level: Level, message: impl Into<String>) {
        self.diagnostics.push(Diagnostic::new(level, message));
    }
}

/// Validate a parsed config. File system checks use the real file system.
pub fn check(cfg: &Config) -> Report {
    let mut rep = Report::default();
    if cfg.rules.is_empty() {
        rep.push(
            Level::Error,
            "no [[rule]] entries: nothing would be scanned",
        );
    }
    let rules = match RuleSet::compile(cfg) {
        Ok(r) => Some(r),
        Err(errs) => {
            for e in errs {
                rep.push(Level::Error, e);
            }
            None
        }
    };

    // Data directory.
    let dd = cfg.data_dir();
    if dd.exists() {
        if !dd.is_dir() {
            rep.push(
                Level::Error,
                format!("data_dir {} exists but is not a directory", dd.display()),
            );
        }
    } else if dd.parent().is_some_and(|p| p.exists()) {
        rep.push(
            Level::Info,
            format!("data_dir {} will be created on first run", dd.display()),
        );
    } else {
        rep.push(
            Level::Warning,
            format!("data_dir {} and its parent do not exist", dd.display()),
        );
    }
    let dd_key = path_key(&dd);
    if cfg
        .rules
        .iter()
        .any(|r| is_under(&dd_key, &path_key(&r.path)))
    {
        rep.push(
            Level::Info,
            format!(
                "data_dir {} lies inside a scanned path and is excluded automatically",
                dd.display()
            ),
        );
    }

    // Rules.
    let mut seen = std::collections::HashMap::new();
    for r in &cfg.rules {
        let key = path_key(&r.path);
        if let Some(prev) = seen.insert(key.clone(), r.list.clone()) {
            rep.push(
                Level::Warning,
                format!(
                    "rule path {} appears twice (lists '{prev}' and '{}'); the later one wins",
                    r.path.display(),
                    r.list
                ),
            );
        }
        if !r.path.exists() {
            rep.push(
                Level::Warning,
                format!("rule path {} does not exist", r.path.display()),
            );
        }
        if let Some(rs) = &rules {
            if let crate::rules::Decision::Skip { reason, by } = rs.classify(&r.path) {
                rep.push(
                    Level::Warning,
                    format!(
                        "rule path {} is never scanned: covered by {} '{}'",
                        r.path.display(),
                        reason.as_str(),
                        by
                    ),
                );
            }
        }
    }
    for p in &cfg.ignore.paths {
        let k = path_key(p);
        if !cfg.rules.iter().any(|r| is_under(&k, &path_key(&r.path))) {
            rep.push(
                Level::Info,
                format!(
                    "ignore path {} is outside all rules (has no effect)",
                    p.display()
                ),
            );
        }
    }

    // Lists.
    for (name, ids) in &cfg.lists {
        let algos: Vec<_> = ids.iter().filter_map(|i| crate::algo::lookup(i)).collect();
        if algos.is_empty() {
            continue;
        }
        if !cfg.rules.iter().any(|r| &r.list == name) {
            rep.push(
                Level::Info,
                format!("list '{name}' is not used by any rule"),
            );
        }
        let crypto_ok = algos
            .iter()
            .any(|a| a.kind == Kind::Cryptographic && a.status != Status::Broken);
        if !crypto_ok {
            rep.push(
                Level::Warning,
                format!("list '{name}' has no unbroken cryptographic hash: detects accidental change, not tampering"),
            );
        }
        let mut families: Vec<_> = algos
            .iter()
            .filter(|a| a.kind == Kind::Cryptographic && a.status != Status::Broken)
            .map(|a| a.family)
            .collect();
        families.sort();
        families.dedup();
        if crypto_ok && families.len() == 1 {
            rep.push(
                Level::Info,
                format!("list '{name}' uses one design family ({}); consider adding a second for diversity", families[0]),
            );
        }
        let mut dup = ids
            .iter()
            .map(|i| crate::algo::normalize_id(i))
            .collect::<Vec<_>>();
        dup.sort();
        let before = dup.len();
        dup.dedup();
        if dup.len() != before {
            rep.push(
                Level::Info,
                format!("list '{name}' names an algorithm twice"),
            );
        }
    }

    if cfg.max_read_mb_s > 0 {
        rep.push(
            Level::Info,
            format!("read speed limited to {} MB/s", cfg.max_read_mb_s),
        );
    }
    rep
}

/// Render the effective rule table (for `config check` output).
pub fn rule_table(rules: &RuleSet) -> String {
    let mut out = String::from("Effective rules (most specific path wins):\n");
    let mut rows: Vec<_> = rules.rules().iter().collect();
    rows.sort_by(|a, b| a.key.cmp(&b.key));
    for r in rows {
        let ids: Vec<_> = r.algos.iter().map(|a| a.id).collect();
        out.push_str(&format!(
            "  {}  ->  {} [{}]\n",
            r.path.display(),
            r.list,
            ids.join(", ")
        ));
    }
    out
}

/// Convenience: load and check a config file.
pub fn check_file(path: &Path) -> Report {
    match Config::load(path) {
        Ok(cfg) => check(&cfg),
        Err(e) => {
            let mut r = Report::default();
            r.push(Level::Error, e.to_string());
            r
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(text: &str) -> Report {
        check(&Config::from_toml(text).unwrap())
    }

    fn has(rep: &Report, level: Level, needle: &str) -> bool {
        rep.diagnostics
            .iter()
            .any(|d| d.level == level && d.message.contains(needle))
    }

    #[test]
    fn empty_config_is_an_error() {
        let rep = run("");
        assert_eq!(rep.exit_code(), 2);
        assert!(has(&rep, Level::Error, "no [[rule]]"));
    }

    #[test]
    fn good_config_has_no_warnings() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data");
        let scan = dir.path().join("scan");
        std::fs::create_dir(&scan).unwrap();
        let text = format!(
            "data_dir = '{}'\n[lists]\ns = [\"sha256\", \"blake3\"]\n[[rule]]\npath = '{}'\nlist = \"s\"\n",
            data.display(),
            scan.display()
        );
        let rep = run(&text);
        assert_eq!(rep.exit_code(), 0, "{:?}", rep.diagnostics);
        assert!(has(&rep, Level::Info, "will be created"));
    }

    #[test]
    fn finds_common_mistakes() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("afile");
        std::fs::write(&file, b"x").unwrap();
        let text = format!(
            r#"
            data_dir = '{file}'
            max_read_mb_s = 50
            [lists]
            weak = ["md5", "crc32"]
            mono = ["sha256", "sha512", "sha256"]
            unused = ["blake3"]
            [[rule]]
            path = "/does/not/exist/hw"
            list = "weak"
            [[rule]]
            path = "/does/not/exist/hw"
            list = "mono"
            [[rule]]
            path = "/does/not/exist/hw/tmp"
            list = "mono"
            [ignore]
            paths = ["/does/not/exist/hw/tmp", "/elsewhere"]
            "#,
            file = file.display()
        );
        let rep = run(&text);
        assert_eq!(rep.exit_code(), 2);
        assert!(has(&rep, Level::Error, "not a directory"));
        assert!(has(&rep, Level::Warning, "appears twice"));
        assert!(has(&rep, Level::Warning, "does not exist"));
        assert!(has(&rep, Level::Warning, "never scanned"));
        assert!(has(&rep, Level::Warning, "no unbroken cryptographic hash"));
        assert!(has(&rep, Level::Info, "one design family"));
        assert!(has(&rep, Level::Info, "names an algorithm twice"));
        assert!(has(&rep, Level::Info, "not used by any rule"));
        assert!(has(&rep, Level::Info, "outside all rules"));
        assert!(has(&rep, Level::Info, "50 MB/s"));
    }

    #[test]
    fn data_dir_inside_scan_and_missing_parent() {
        let text = r#"
            data_dir = "/nonexistent-root-xyz/a/b"
            [lists]
            s = ["sha256", "blake3"]
            [[rule]]
            path = "/nonexistent-root-xyz"
            list = "s"
        "#;
        let rep = run(text);
        assert!(has(&rep, Level::Warning, "its parent do not exist"));
        assert!(has(&rep, Level::Info, "excluded automatically"));
    }

    #[test]
    fn compile_errors_become_diagnostics() {
        let rep = run("[lists]\na = [\"nope\"]\n[[rule]]\npath = \"/\"\nlist = \"a\"\n");
        assert!(has(&rep, Level::Error, "unknown algorithm 'nope'"));
    }

    #[test]
    fn check_file_and_table() {
        let rep = check_file(Path::new("/no/such/config.toml"));
        assert_eq!(rep.exit_code(), 2);
        let cfg = Config::from_toml("[lists]\ns = [\"sha256\"]\n[[rule]]\npath = \"/b\"\nlist = \"s\"\n[[rule]]\npath = \"/a\"\nlist = \"s\"\n").unwrap();
        let table = rule_table(&RuleSet::compile(&cfg).unwrap());
        assert!(table.find("/a").unwrap() < table.find("/b").unwrap());
        assert!(table.contains("[sha256]"));
        assert_eq!(Level::Warning.to_string(), "warning");
        assert_eq!(Level::Info.to_string(), "info");
        assert_eq!(Level::Error.to_string(), "error");
        assert_eq!(Report::default().exit_code(), 0);
    }
}
