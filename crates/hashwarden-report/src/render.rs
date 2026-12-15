//! Render reports as plain text, Markdown or JSON, streaming: every change or
//! duplicate group is written as soon as it is found, the summary at the end.

use std::io::{self, Write};

use hashwarden_core::model::{RunInfo, SkipRecord};

use crate::compare::{Change, ChangeKind, ChangeSink, CompareStats};
use crate::dupes::{DupGroup, DupSink, DupStats, HardlinkGroup};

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

fn json<T: serde::Serialize>(v: &T) -> String {
    serde_json::to_string(v).expect("serialisable")
}

/// Streaming writer for compare / check reports.
pub struct CompareWriter<'w> {
    w: &'w mut dyn Write,
    fmt: Format,
    any: bool,
}

impl<'w> CompareWriter<'w> {
    /// Write the header.
    pub fn start(
        w: &'w mut dyn Write,
        fmt: Format,
        old_run: i64,
        new_run: i64,
        mode: &str,
    ) -> io::Result<Self> {
        match fmt {
            Format::Json => write!(
                w,
                "{{\"old_run\":{old_run},\"new_run\":{new_run},\"mode\":{},\"changes\":[",
                json(&mode)
            )?,
            Format::Markdown => writeln!(
                w,
                "# Hashwarden report: run {new_run} vs run {old_run} ({mode})\n"
            )?,
            Format::Text => writeln!(
                w,
                "Hashwarden report: run {new_run} vs run {old_run} ({mode})"
            )?,
        }
        if mode == "quick" && fmt != Format::Json {
            writeln!(w, "Note: quick check, unchanged files were not re-read.")?;
        }
        Ok(CompareWriter { w, fmt, any: false })
    }

    /// Write the summary and the skip ledger.
    pub fn finish(self, stats: &CompareStats, skipped: &[SkipRecord]) -> io::Result<()> {
        let total = stats.total();
        let parts: Vec<String> = stats
            .counts
            .iter()
            .map(|(k, v)| format!("{k}: {v}"))
            .collect();
        match self.fmt {
            Format::Json => {
                let mut summary = serde_json::Map::new();
                summary.insert("total".into(), total.into());
                for (k, v) in &stats.counts {
                    summary.insert((*k).into(), (*v).into());
                }
                write!(
                    self.w,
                    "],\"summary\":{},\"skipped\":{}}}",
                    json(&summary),
                    json(&skipped)
                )?;
                writeln!(self.w)?;
            }
            Format::Markdown | Format::Text => {
                let md = self.fmt == Format::Markdown;
                if md {
                    writeln!(self.w, "\n## Summary\n")?;
                } else {
                    writeln!(self.w)?;
                }
                if total == 0 {
                    writeln!(self.w, "No changes.")?;
                } else {
                    writeln!(self.w, "{total} changes ({})", parts.join(", "))?;
                }
                if !skipped.is_empty() {
                    writeln!(
                        self.w,
                        "{}",
                        if md { "\n## Skipped\n" } else { "\nSkipped:" }
                    )?;
                    for s in skipped {
                        writeln!(self.w, "{}{}", if md { "- " } else { "  " }, skip_line(s))?;
                    }
                }
            }
        }
        self.w.flush()
    }
}

impl ChangeSink for CompareWriter<'_> {
    fn change(&mut self, c: &Change) -> io::Result<()> {
        let first = !self.any;
        self.any = true;
        let details = if c.details.is_empty() {
            String::new()
        } else {
            format!(" ({})", c.details.join("; "))
        };
        match self.fmt {
            Format::Json => write!(self.w, "{}{}", if first { "" } else { "," }, json(c)),
            Format::Markdown => {
                if first {
                    writeln!(self.w, "## Changes\n")?;
                }
                writeln!(
                    self.w,
                    "- **{}** `{}`{}",
                    kind_label(&c.kind),
                    c.path,
                    details
                )
            }
            Format::Text => {
                if first {
                    writeln!(self.w, "\nChanges:")?;
                }
                writeln!(
                    self.w,
                    "  {:<12} {}{}",
                    kind_label(&c.kind),
                    c.path,
                    details
                )
            }
        }
    }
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

/// Hard link groups kept for the JSON report (more are only counted).
const MAX_JSON_HARDLINKS: usize = 100_000;

/// Streaming writer for duplicate reports (largest files first).
pub struct DupWriter<'w> {
    w: &'w mut dyn Write,
    fmt: Format,
    any: bool,
    hardlinks: Vec<HardlinkGroup>,
}

impl<'w> DupWriter<'w> {
    /// Write the header.
    pub fn start(w: &'w mut dyn Write, fmt: Format) -> io::Result<Self> {
        match fmt {
            Format::Json => write!(w, "{{\"groups\":[")?,
            Format::Markdown => writeln!(w, "# Hashwarden duplicates (largest files first)")?,
            Format::Text => writeln!(w, "Hashwarden duplicates (largest files first)")?,
        }
        Ok(DupWriter {
            w,
            fmt,
            any: false,
            hardlinks: Vec::new(),
        })
    }

    /// Write the summary.
    pub fn finish(self, stats: &DupStats) -> io::Result<()> {
        match self.fmt {
            Format::Json => {
                write!(
                    self.w,
                    "],\"hardlinks\":{},\"summary\":{}}}",
                    json(&self.hardlinks),
                    json(stats)
                )?;
                writeln!(self.w)?;
            }
            Format::Markdown | Format::Text => {
                let md = self.fmt == Format::Markdown;
                writeln!(
                    self.w,
                    "{}{} duplicate groups, {} could be freed ({} candidate files checked)",
                    if md { "\n## Summary\n\n" } else { "\n" },
                    stats.groups,
                    human(stats.total_wasted),
                    stats.candidates
                )?;
                if stats.hardlink_groups > 0 {
                    writeln!(
                        self.w,
                        "{} hard link groups (already share data, not duplicates)",
                        stats.hardlink_groups
                    )?;
                }
            }
        }
        self.w.flush()
    }
}

impl DupSink for DupWriter<'_> {
    fn group(&mut self, g: &DupGroup) -> io::Result<()> {
        let first = !self.any;
        self.any = true;
        let safety = if g.safe {
            "safe"
        } else {
            "UNSAFE: verify byte by byte"
        };
        match self.fmt {
            Format::Json => write!(self.w, "{}{}", if first { "" } else { "," }, json(g)),
            Format::Markdown => {
                writeln!(
                    self.w,
                    "\n## {} x {} ({}, {})\n\n- keep `{}`",
                    g.copies.len() + 1,
                    human(g.size),
                    g.algo,
                    safety,
                    g.keep
                )?;
                for c in &g.copies {
                    writeln!(self.w, "- copy `{c}`")?;
                }
                Ok(())
            }
            Format::Text => {
                writeln!(
                    self.w,
                    "\n{} x {} [{} {}] {}\n  keep {}",
                    g.copies.len() + 1,
                    human(g.size),
                    g.algo,
                    &g.digest[..g.digest.len().min(16)],
                    safety,
                    g.keep
                )?;
                for c in &g.copies {
                    writeln!(self.w, "  copy {c}")?;
                }
                Ok(())
            }
        }
    }

    fn hardlinks(&mut self, h: &HardlinkGroup) -> io::Result<()> {
        if self.fmt == Format::Json && self.hardlinks.len() < MAX_JSON_HARDLINKS {
            self.hardlinks.push(h.clone());
        }
        Ok(())
    }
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

    fn render(fmt: Format, mode: &str, ch: &[Change], sk: &[SkipRecord]) -> String {
        let mut out = Vec::new();
        let mut w = CompareWriter::start(&mut out, fmt, 1, 2, mode).unwrap();
        let mut stats = CompareStats::default();
        for c in ch {
            w.change(c).unwrap();
            *stats.counts.entry(c.kind.name()).or_default() += 1;
        }
        w.finish(&stats, sk).unwrap();
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn text_markdown_json() {
        let ch = changes();
        let sk = skips();
        let t = render(Format::Text, "quick", &ch, &sk);
        assert!(t.contains("7 changes"));
        assert!(t.contains("MOVED from /c"));
        assert!(t.contains("quick check"));
        assert!(t.contains("ignore_glob /x [*.tmp] (4 entries)"));
        assert!(t.contains("locked /y\n"));
        for k in ["NEW", "REMOVED", "META", "UNSTABLE", "UNVERIFIABLE"] {
            assert!(t.contains(k), "{k}");
        }
        let m = render(Format::Markdown, "full", &ch, &sk);
        assert!(m.starts_with("# Hashwarden report"));
        assert!(m.contains("- **CONTENT** `/a` (sha256 differs)"));
        assert!(m.contains("## Skipped"));
        let j = render(Format::Json, "quick", &ch, &sk);
        let v: serde_json::Value = serde_json::from_str(&j).unwrap();
        assert_eq!(v["changes"][1]["type"], "moved");
        assert_eq!(v["changes"][1]["from"], "/c");
        assert_eq!(v["summary"]["total"], 7);
        assert_eq!(v["skipped"][1]["reason"], "ignore_glob");
    }

    #[test]
    fn empty_report() {
        assert!(render(Format::Text, "full", &[], &[]).contains("No changes."));
        let v: serde_json::Value =
            serde_json::from_str(&render(Format::Json, "full", &[], &[])).unwrap();
        assert_eq!(v["summary"]["total"], 0);
        assert_eq!(v["changes"].as_array().unwrap().len(), 0);
    }

    #[test]
    fn dup_rendering() {
        let g = DupGroup {
            size: 3 * 1024 * 1024,
            algo: "sha256".into(),
            digest: "ab".repeat(32),
            keep: "/k".into(),
            copies: vec!["/c".into()],
            wasted: 3 * 1024 * 1024,
            safe: false,
        };
        let h = HardlinkGroup {
            size: 1,
            paths: vec!["/h1".into(), "/h2".into()],
        };
        let stats = DupStats {
            groups: 2,
            hardlink_groups: 1,
            total_wasted: 6 * 1024 * 1024,
            candidates: 9,
        };
        for fmt in [Format::Text, Format::Markdown, Format::Json] {
            let mut out = Vec::new();
            let mut w = DupWriter::start(&mut out, fmt).unwrap();
            w.group(&g).unwrap();
            w.hardlinks(&h).unwrap();
            w.group(&g).unwrap();
            w.finish(&stats).unwrap();
            let s = String::from_utf8(out).unwrap();
            match fmt {
                Format::Text => {
                    assert!(s.contains("6.0 MiB could be freed"));
                    assert!(s.contains("UNSAFE"));
                    assert!(s.contains("1 hard link groups"));
                }
                Format::Markdown => assert!(s.contains("- copy `/c`")),
                Format::Json => {
                    let v: serde_json::Value = serde_json::from_str(&s).unwrap();
                    assert_eq!(v["groups"].as_array().unwrap().len(), 2);
                    assert_eq!(v["hardlinks"][0]["paths"][1], "/h2");
                    assert_eq!(v["summary"]["total_wasted"], 6 * 1024 * 1024);
                }
            }
        }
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
