//! Render reports as plain text, Markdown or JSON.

use hashwarden_core::model::{RunInfo, SkipRecord};
use serde::Serialize;

use crate::compare::{Change, ChangeKind, summary};
use crate::dupes::DupReport;

/// Output format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// Plain text for terminals and logs.
    Text,
    /// Markdown (also fine for e-mail or the 2ndBrain vault).
    Markdown,
    /// JSON for machines.
    Json,
}

impl std::str::FromStr for Format {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "text" | "txt" => Ok(Format::Text),
            "md" | "markdown" => Ok(Format::Markdown),
            "json" => Ok(Format::Json),
            other => Err(format!("unknown format '{other}' (use text, md or json)")),
        }
    }
}

/// Everything a check/compare report shows.
#[derive(Debug, Clone, Serialize)]
pub struct CompareReport<'a> {
    /// Reference run.
    pub old_run: i64,
    /// New run.
    pub new_run: i64,
    /// Mode of the new run (`full` / `quick`).
    pub mode: &'a str,
    /// Changes.
    pub changes: &'a [Change],
    /// Skip ledger of the new run.
    pub skipped: &'a [SkipRecord],
}

fn kind_label(k: &ChangeKind) -> String {
    match k {
        ChangeKind::ContentChanged => "CONTENT".into(),
        ChangeKind::MetadataChanged => "META".into(),
        ChangeKind::New => "NEW".into(),
        ChangeKind::Removed => "REMOVED".into(),
        ChangeKind::Moved { from } => format!("MOVED from {from}"),
        ChangeKind::Unstable => "UNSTABLE".into(),
        ChangeKind::Unverifiable => "UNVERIFIABLE".into(),
    }
}

fn skip_line(s: &SkipRecord) -> String {
    let count = if s.count > 1 {
        format!(" ({} entries)", s.count)
    } else {
        String::new()
    };
    let detail = if s.detail.is_empty() {
        String::new()
    } else {
        format!(" [{}]", s.detail)
    };
    format!("{} {}{}{}", s.reason.as_str(), s.path, detail, count)
}

/// Render a compare report.
pub fn compare_report(r: &CompareReport<'_>, fmt: Format) -> String {
    if fmt == Format::Json {
        return serde_json::to_string_pretty(r).expect("serialisable");
    }
    let md = fmt == Format::Markdown;
    let mut out = String::new();
    let counts = summary(r.changes);
    let total: usize = counts.values().sum();
    if md {
        out.push_str(&format!(
            "# Hashwarden report: run {} vs run {} ({})\n\n",
            r.new_run, r.old_run, r.mode
        ));
    } else {
        out.push_str(&format!(
            "Hashwarden report: run {} vs run {} ({})\n",
            r.new_run, r.old_run, r.mode
        ));
    }
    if total == 0 {
        out.push_str("No changes.\n");
    } else {
        let parts: Vec<String> = counts.iter().map(|(k, v)| format!("{k}: {v}")).collect();
        out.push_str(&format!("{total} changes ({})\n", parts.join(", ")));
    }
    if r.mode == "quick" {
        out.push_str("Note: quick check, unchanged files were not re-read.\n");
    }
    if total > 0 {
        out.push_str(if md {
            "\n## Changes\n\n"
        } else {
            "\nChanges:\n"
        });
        for c in r.changes {
            let details = if c.details.is_empty() {
                String::new()
            } else {
                format!(" ({})", c.details.join("; "))
            };
            if md {
                out.push_str(&format!(
                    "- **{}** `{}`{}\n",
                    kind_label(&c.kind),
                    c.path,
                    details
                ));
            } else {
                out.push_str(&format!(
                    "  {:<12} {}{}\n",
                    kind_label(&c.kind),
                    c.path,
                    details
                ));
            }
        }
    }
    if !r.skipped.is_empty() {
        out.push_str(if md {
            "\n## Skipped\n\n"
        } else {
            "\nSkipped:\n"
        });
        for s in r.skipped {
            out.push_str(&format!(
                "{}{}\n",
                if md { "- " } else { "  " },
                skip_line(s)
            ));
        }
    }
    out
}

fn human(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = bytes as f64;
    let mut u = 0;
    while v >= 1024.0 && u < UNITS.len() - 1 {
        v /= 1024.0;
        u += 1;
    }
    if u == 0 {
        format!("{bytes} B")
    } else {
        format!("{v:.1} {}", UNITS[u])
    }
}

/// Render a duplicate report.
pub fn dup_report(r: &DupReport, fmt: Format) -> String {
    if fmt == Format::Json {
        return serde_json::to_string_pretty(r).expect("serialisable");
    }
    let md = fmt == Format::Markdown;
    let mut out = String::new();
    out.push_str(&format!(
        "{}{} duplicate groups, {} could be freed ({} empty files ignored)\n",
        if md {
            "# Hashwarden duplicates\n\n"
        } else {
            ""
        },
        r.groups.len(),
        human(r.total_wasted),
        r.empty_files
    ));
    for g in &r.groups {
        let safety = if g.safe {
            "safe"
        } else {
            "UNSAFE: verify byte by byte"
        };
        if md {
            out.push_str(&format!(
                "\n## {} x {} ({}, {})\n\n- keep `{}`\n",
                g.copies.len() + 1,
                human(g.size),
                g.algo,
                safety,
                g.keep
            ));
            for c in &g.copies {
                out.push_str(&format!("- copy `{c}`\n"));
            }
        } else {
            out.push_str(&format!(
                "\n{} x {} [{} {}] {}\n  keep {}\n",
                g.copies.len() + 1,
                human(g.size),
                g.algo,
                &g.digest[..g.digest.len().min(16)],
                safety,
                g.keep
            ));
            for c in &g.copies {
                out.push_str(&format!("  copy {c}\n"));
            }
        }
    }
    if !r.hardlinks.is_empty() {
        out.push_str(&format!(
            "\n{} hard link groups (already share data, not duplicates)\n",
            r.hardlinks.len()
        ));
    }
    out
}

/// Render the list of runs.
pub fn runs_table(runs: &[RunInfo]) -> String {
    let mut out = String::from("  id  mode   baseline  files      bytes        host\n");
    for r in runs {
        let state = if r.finished_ns.is_none() {
            " (unfinished)"
        } else {
            ""
        };
        out.push_str(&format!(
            "{:>4}  {:<5}  {:<8}  {:<9}  {:<11}  {}{}\n",
            r.id,
            r.mode.as_str(),
            if r.baseline { "yes" } else { "" },
            r.files,
            human(r.bytes),
            r.host,
            state
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dupes::{DupGroup, HardlinkGroup};
    use hashwarden_core::model::RunMode;
    use hashwarden_core::rules::SkipReason;

    fn changes() -> Vec<Change> {
        vec![
            Change {
                path: "/a".into(),
                kind: ChangeKind::ContentChanged,
                details: vec!["sha256 differs".into()],
            },
            Change {
                path: "/b".into(),
                kind: ChangeKind::Moved { from: "/c".into() },
                details: vec![],
            },
            Change {
                path: "/d".into(),
                kind: ChangeKind::New,
                details: vec![],
            },
            Change {
                path: "/e".into(),
                kind: ChangeKind::Removed,
                details: vec![],
            },
            Change {
                path: "/f".into(),
                kind: ChangeKind::MetadataChanged,
                details: vec!["mode 644 -> 600".into()],
            },
            Change {
                path: "/g".into(),
                kind: ChangeKind::Unstable,
                details: vec![],
            },
            Change {
                path: "/h".into(),
                kind: ChangeKind::Unverifiable,
                details: vec![],
            },
        ]
    }

    fn skips() -> Vec<SkipRecord> {
        vec![
            SkipRecord {
                path: "/tmp".into(),
                reason: SkipReason::IgnorePath,
                detail: "/tmp".into(),
                count: 1,
            },
            SkipRecord {
                path: "/x".into(),
                reason: SkipReason::IgnoreGlob,
                detail: "*.tmp".into(),
                count: 4,
            },
            SkipRecord {
                path: "/y".into(),
                reason: SkipReason::Locked,
                detail: String::new(),
                count: 1,
            },
        ]
    }

    #[test]
    fn text_markdown_json() {
        let ch = changes();
        let sk = skips();
        let r = CompareReport {
            old_run: 1,
            new_run: 2,
            mode: "quick",
            changes: &ch,
            skipped: &sk,
        };
        let t = compare_report(&r, Format::Text);
        assert!(t.contains("7 changes"));
        assert!(t.contains("MOVED from /c"));
        assert!(t.contains("quick check"));
        assert!(t.contains("ignore_glob /x [*.tmp] (4 entries)"));
        assert!(t.contains("locked /y\n"));
        let m = compare_report(&r, Format::Markdown);
        assert!(m.starts_with("# Hashwarden report"));
        assert!(m.contains("- **CONTENT** `/a` (sha256 differs)"));
        let j = compare_report(&r, Format::Json);
        let v: serde_json::Value = serde_json::from_str(&j).unwrap();
        assert_eq!(v["changes"][1]["type"], "moved");
        assert_eq!(v["changes"][1]["from"], "/c");
        for k in ["NEW", "REMOVED", "META", "UNSTABLE", "UNVERIFIABLE"] {
            assert!(t.contains(k), "{k}");
        }
    }

    #[test]
    fn empty_report() {
        let r = CompareReport {
            old_run: 1,
            new_run: 1,
            mode: "full",
            changes: &[],
            skipped: &[],
        };
        assert!(compare_report(&r, Format::Text).contains("No changes."));
    }

    #[test]
    fn dup_rendering() {
        let rep = DupReport {
            groups: vec![DupGroup {
                size: 3 * 1024 * 1024,
                algo: "sha256".into(),
                digest: "ab".repeat(32),
                keep: "/k".into(),
                copies: vec!["/c".into()],
                wasted: 3 * 1024 * 1024,
                safe: false,
            }],
            hardlinks: vec![HardlinkGroup {
                size: 1,
                paths: vec!["/h1".into(), "/h2".into()],
            }],
            empty_files: 2,
            total_wasted: 3 * 1024 * 1024,
        };
        let t = dup_report(&rep, Format::Text);
        assert!(t.contains("3.0 MiB could be freed"));
        assert!(t.contains("UNSAFE"));
        assert!(t.contains("1 hard link groups"));
        let m = dup_report(&rep, Format::Markdown);
        assert!(m.contains("- copy `/c`"));
        assert!(dup_report(&rep, Format::Json).contains("\"total_wasted\""));
        assert_eq!(human(10), "10 B");
        assert_eq!(human(2048), "2.0 KiB");
    }

    #[test]
    fn runs_and_formats() {
        let runs = vec![RunInfo {
            id: 3,
            host: "pc".into(),
            started_ns: 0,
            finished_ns: None,
            config_hash: "c".into(),
            tool_version: "0.1.0".into(),
            mode: RunMode::Full,
            baseline: true,
            files: 10,
            bytes: 5,
        }];
        let t = runs_table(&runs);
        assert!(t.contains("unfinished") && t.contains("yes"));
        assert_eq!("md".parse::<Format>().unwrap(), Format::Markdown);
        assert_eq!("txt".parse::<Format>().unwrap(), Format::Text);
        assert_eq!("json".parse::<Format>().unwrap(), Format::Json);
        assert!("xml".parse::<Format>().is_err());
    }
}
