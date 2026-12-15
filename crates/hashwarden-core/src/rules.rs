//! Rule engine: decides for every path, before it is read, whether it is
//! ignored, recorded with metadata only, or hashed with which algorithm list.
//!
//! Precedence: the data directory and `ignore` always win, then the most
//! specific (longest) matching rule path, then `metadata_only`.

use std::path::{Path, PathBuf};

use globset::{GlobBuilder, GlobSet, GlobSetBuilder};

use crate::algo::{self, AlgoInfo};
use crate::config::{Check, Config};

/// Why a path was not scanned.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SkipReason {
    /// Matched an `ignore.paths` entry.
    IgnorePath,
    /// Matched an `ignore.globs` pattern.
    IgnoreGlob,
    /// The Hashwarden data directory itself.
    DataDir,
    /// Not covered by any rule (only shown by `config explain`).
    NotCovered,
    /// Access denied by the OS.
    PermissionDenied,
    /// Locked by another process (Windows).
    Locked,
    /// Socket, FIFO, device node.
    SpecialFile,
    /// Different file system / volume while `one_filesystem` is set.
    OtherFilesystem,
    /// Any other read error.
    Unreadable,
}

impl SkipReason {
    /// Stable text form used in the database and reports.
    pub fn as_str(&self) -> &'static str {
        match self {
            SkipReason::IgnorePath => "ignore_path",
            SkipReason::IgnoreGlob => "ignore_glob",
            SkipReason::DataDir => "data_dir",
            SkipReason::NotCovered => "not_covered",
            SkipReason::PermissionDenied => "permission_denied",
            SkipReason::Locked => "locked",
            SkipReason::SpecialFile => "special_file",
            SkipReason::OtherFilesystem => "other_filesystem",
            SkipReason::Unreadable => "unreadable",
        }
    }

    /// Parse the text form.
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "ignore_path" => SkipReason::IgnorePath,
            "ignore_glob" => SkipReason::IgnoreGlob,
            "data_dir" => SkipReason::DataDir,
            "not_covered" => SkipReason::NotCovered,
            "permission_denied" => SkipReason::PermissionDenied,
            "locked" => SkipReason::Locked,
            "special_file" => SkipReason::SpecialFile,
            "other_filesystem" => SkipReason::OtherFilesystem,
            "unreadable" => SkipReason::Unreadable,
            _ => return None,
        })
    }
}

/// Outcome of classifying one path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    /// Do not visit. `by` names the matching rule text.
    Skip {
        /// Why.
        reason: SkipReason,
        /// Rule text that matched.
        by: String,
    },
    /// Record metadata only, no content hash.
    MetadataOnly {
        /// Index of the governing rule.
        rule: usize,
        /// Pattern that selected metadata-only.
        by: String,
    },
    /// Hash with the algorithms of the governing rule.
    Hash {
        /// Index of the governing rule.
        rule: usize,
    },
}

/// A rule after compilation.
#[derive(Debug, Clone)]
pub struct CompiledRule {
    /// Rule path as written.
    pub path: PathBuf,
    /// Normalised key.
    pub key: String,
    /// List name.
    pub list: String,
    /// Resolved algorithms.
    pub algos: Vec<&'static AlgoInfo>,
    /// Attributes that raise alarms.
    pub checks: Vec<Check>,
}

#[derive(Debug, Clone)]
struct PathMatcher {
    keys: Vec<(String, String)>,
    globs: GlobSet,
    patterns: Vec<String>,
}

impl PathMatcher {
    fn new(paths: &[PathBuf], globs: &[String], errors: &mut Vec<String>) -> Self {
        let mut b = GlobSetBuilder::new();
        let mut patterns = Vec::new();
        for g in globs {
            match GlobBuilder::new(g).case_insensitive(cfg!(windows)).build() {
                Ok(glob) => {
                    b.add(glob);
                    patterns.push(g.clone());
                }
                Err(e) => errors.push(format!("invalid glob '{g}': {e}")),
            }
        }
        PathMatcher {
            keys: paths
                .iter()
                .map(|p| (path_key(p), p.display().to_string()))
                .collect(),
            globs: b.build().expect("globs were validated one by one"),
            patterns,
        }
    }

    fn match_path(&self, key: &str) -> Option<&str> {
        self.keys
            .iter()
            .filter(|(k, _)| is_under(key, k))
            .max_by_key(|(k, _)| k.len())
            .map(|(_, shown)| shown.as_str())
    }

    fn match_glob(&self, key: &str) -> Option<&str> {
        self.globs
            .matches(key)
            .first()
            .map(|&i| self.patterns[i].as_str())
    }
}

/// Compiled, ready-to-use rule set.
#[derive(Debug, Clone)]
pub struct RuleSet {
    rules: Vec<CompiledRule>,
    ignore: PathMatcher,
    metadata_only: PathMatcher,
    data_dir_key: Option<String>,
}

/// Normalised comparison key of a path: `/` separators, no trailing slash
/// (except for roots), lower case on Windows.
pub fn path_key(path: &Path) -> String {
    let mut s = path.to_string_lossy().replace('\\', "/");
    if cfg!(windows) {
        s = s.to_lowercase();
        if let Some(rest) = s.strip_prefix("//?/") {
            s = rest.to_string();
        }
    }
    while s.len() > 1 && s.ends_with('/') && !s.ends_with(":/") {
        s.pop();
    }
    s
}

/// True if `key` equals `prefix` or lies below it (component-wise).
pub fn is_under(key: &str, prefix: &str) -> bool {
    if key == prefix {
        return true;
    }
    if prefix.ends_with('/') {
        return key.starts_with(prefix);
    }
    key.len() > prefix.len() && key.starts_with(prefix) && key.as_bytes()[prefix.len()] == b'/'
}

impl RuleSet {
    /// Compile a config. Returns all errors found (unknown lists, algorithms, globs).
    pub fn compile(cfg: &Config) -> Result<Self, Vec<String>> {
        let mut errors = Vec::new();
        let mut rules = Vec::new();
        for r in &cfg.rules {
            let Some(ids) = cfg.lists.get(&r.list) else {
                errors.push(format!(
                    "rule '{}' uses undefined list '{}'",
                    r.path.display(),
                    r.list
                ));
                continue;
            };
            let mut algos = Vec::new();
            for id in ids {
                match algo::lookup(id) {
                    Some(a) if !algos.iter().any(|x: &&AlgoInfo| x.id == a.id) => algos.push(a),
                    Some(_) => {}
                    None => errors.push(format!(
                        "list '{}' contains unknown algorithm '{id}'",
                        r.list
                    )),
                }
            }
            if ids.is_empty() {
                errors.push(format!("list '{}' is empty", r.list));
            }
            let mut checks = r.checks.clone().unwrap_or_else(|| Check::ALL.to_vec());
            checks.sort();
            checks.dedup();
            rules.push(CompiledRule {
                key: path_key(&r.path),
                path: r.path.clone(),
                list: r.list.clone(),
                algos,
                checks,
            });
        }
        let ignore = PathMatcher::new(&cfg.ignore.paths, &cfg.ignore.globs, &mut errors);
        let metadata_only = PathMatcher::new(
            &cfg.metadata_only.paths,
            &cfg.metadata_only.globs,
            &mut errors,
        );
        if errors.is_empty() {
            Ok(RuleSet {
                rules,
                ignore,
                metadata_only,
                data_dir_key: Some(path_key(&cfg.data_dir())),
            })
        } else {
            Err(errors)
        }
    }

    /// All compiled rules in config order.
    pub fn rules(&self) -> &[CompiledRule] {
        &self.rules
    }

    /// Rule by index.
    pub fn rule(&self, i: usize) -> &CompiledRule {
        &self.rules[i]
    }

    /// Paths to start walking from: rule paths not nested inside another rule path.
    pub fn roots(&self) -> Vec<PathBuf> {
        let mut roots: Vec<&CompiledRule> = Vec::new();
        let mut sorted: Vec<&CompiledRule> = self.rules.iter().collect();
        sorted.sort_by_key(|r| r.key.len());
        for r in sorted {
            if !roots.iter().any(|x| is_under(&r.key, &x.key)) {
                roots.push(r);
            }
        }
        roots.into_iter().map(|r| r.path.clone()).collect()
    }

    /// Index of the most specific rule covering `key`.
    fn governing(&self, key: &str) -> Option<usize> {
        self.rules
            .iter()
            .enumerate()
            .filter(|(_, r)| is_under(key, &r.key))
            .max_by_key(|(i, r)| (r.key.len(), *i))
            .map(|(i, _)| i)
    }

    /// Classify a path. Directories are only ever skipped or walked; for them
    /// a `Hash`/`MetadataOnly` decision just means "descend".
    pub fn classify(&self, path: &Path) -> Decision {
        let key = path_key(path);
        if let Some(dd) = &self.data_dir_key
            && is_under(&key, dd)
        {
            return Decision::Skip {
                reason: SkipReason::DataDir,
                by: "data_dir".into(),
            };
        }
        if let Some(by) = self.ignore.match_path(&key) {
            return Decision::Skip {
                reason: SkipReason::IgnorePath,
                by: by.to_string(),
            };
        }
        if let Some(by) = self.ignore.match_glob(&key) {
            return Decision::Skip {
                reason: SkipReason::IgnoreGlob,
                by: by.to_string(),
            };
        }
        let Some(rule) = self.governing(&key) else {
            return Decision::Skip {
                reason: SkipReason::NotCovered,
                by: String::new(),
            };
        };
        if let Some(by) = self.metadata_only.match_path(&key) {
            return Decision::MetadataOnly {
                rule,
                by: by.to_string(),
            };
        }
        if let Some(by) = self.metadata_only.match_glob(&key) {
            return Decision::MetadataOnly {
                rule,
                by: by.to_string(),
            };
        }
        Decision::Hash { rule }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(text: &str) -> Config {
        Config::from_toml(text).unwrap()
    }

    const BASE: &str = r#"
        data_dir = "/srv/hw-data"
        [lists]
        basic = ["crc32", "md5"]
        strong = ["sha256", "blake3", "SHA256"]
        [[rule]]
        path = "/srv"
        list = "basic"
        [[rule]]
        path = "/srv/projects"
        list = "strong"
        checks = ["size", "content", "size"]
        [[rule]]
        path = "/opt/app"
        list = "basic"
        [ignore]
        paths = ["/srv/tmp", "/srv/projects/cache/"]
        globs = ["*.tmp", "**/node_modules"]
        [metadata_only]
        globs = ["*.log"]
        paths = ["/srv/spool"]
    "#;

    #[test]
    fn longest_rule_wins_and_lists_are_deduplicated() {
        let rs = RuleSet::compile(&cfg(BASE)).unwrap();
        match rs.classify(Path::new("/srv/projects/a/main.rs")) {
            Decision::Hash { rule } => {
                let r = rs.rule(rule);
                assert_eq!(r.list, "strong");
                assert_eq!(r.algos.len(), 2);
                assert_eq!(r.checks, vec![Check::Content, Check::Size]);
            }
            other => panic!("unexpected {other:?}"),
        }
        match rs.classify(Path::new("/srv/other.txt")) {
            Decision::Hash { rule } => assert_eq!(rs.rule(rule).list, "basic"),
            other => panic!("unexpected {other:?}"),
        }
        assert_eq!(rs.rules().len(), 3);
        assert_eq!(rs.rule(0).checks.len(), Check::ALL.len());
    }

    #[test]
    fn ignore_and_data_dir_win() {
        let rs = RuleSet::compile(&cfg(BASE)).unwrap();
        let skip = |p: &str| match rs.classify(Path::new(p)) {
            Decision::Skip { reason, by } => (reason, by),
            other => panic!("unexpected {other:?} for {p}"),
        };
        assert_eq!(skip("/srv/hw-data/runs.db").0, SkipReason::DataDir);
        assert_eq!(skip("/srv/tmp").0, SkipReason::IgnorePath);
        assert_eq!(skip("/srv/tmp/x").0, SkipReason::IgnorePath);
        assert_eq!(skip("/srv/projects/cache/x").0, SkipReason::IgnorePath);
        assert_eq!(
            skip("/srv/a/b.tmp"),
            (SkipReason::IgnoreGlob, "*.tmp".to_string())
        );
        assert_eq!(skip("/srv/web/node_modules").0, SkipReason::IgnoreGlob);
        assert_eq!(skip("/home/x").0, SkipReason::NotCovered);
        // Prefix of a name is not a parent directory.
        assert!(matches!(
            rs.classify(Path::new("/srv/tmpfile")),
            Decision::Hash { .. }
        ));
    }

    #[test]
    fn metadata_only_paths_and_globs() {
        let rs = RuleSet::compile(&cfg(BASE)).unwrap();
        assert!(
            matches!(rs.classify(Path::new("/srv/app.log")), Decision::MetadataOnly { ref by, .. } if by == "*.log")
        );
        assert!(
            matches!(rs.classify(Path::new("/srv/spool/q1")), Decision::MetadataOnly { ref by, .. } if by == "/srv/spool")
        );
    }

    #[test]
    fn roots_are_minimal() {
        let rs = RuleSet::compile(&cfg(BASE)).unwrap();
        let roots = rs.roots();
        assert_eq!(
            roots,
            vec![PathBuf::from("/srv"), PathBuf::from("/opt/app")]
        );
    }

    #[test]
    fn compile_errors_are_collected() {
        let bad = r#"
            [lists]
            a = ["sha256", "md6"]
            e = []
            [[rule]]
            path = "/x"
            list = "a"
            [[rule]]
            path = "/y"
            list = "missing"
            [[rule]]
            path = "/z"
            list = "e"
            [ignore]
            globs = ["[unclosed"]
        "#;
        let errs = RuleSet::compile(&cfg(bad)).unwrap_err();
        assert_eq!(errs.len(), 4, "{errs:?}");
        assert!(errs.iter().any(|e| e.contains("md6")));
        assert!(errs.iter().any(|e| e.contains("undefined list 'missing'")));
        assert!(errs.iter().any(|e| e.contains("is empty")));
        assert!(errs.iter().any(|e| e.contains("invalid glob")));
    }

    #[test]
    fn path_keys() {
        assert_eq!(path_key(Path::new("/a/b/")), "/a/b");
        assert_eq!(path_key(Path::new("/")), "/");
        assert!(is_under("/a/b", "/a"));
        assert!(is_under("/a", "/a"));
        assert!(is_under("/x", "/"));
        assert!(!is_under("/ab", "/a"));
        assert!(!is_under("/a", "/a/b"));
        assert!(is_under("c:/x", "c:/"));
    }

    #[test]
    fn skip_reason_round_trip() {
        let all = [
            SkipReason::IgnorePath,
            SkipReason::IgnoreGlob,
            SkipReason::DataDir,
            SkipReason::NotCovered,
            SkipReason::PermissionDenied,
            SkipReason::Locked,
            SkipReason::SpecialFile,
            SkipReason::OtherFilesystem,
            SkipReason::Unreadable,
        ];
        for r in all {
            assert_eq!(SkipReason::parse(r.as_str()), Some(r));
        }
        assert_eq!(SkipReason::parse("nope"), None);
    }
}
