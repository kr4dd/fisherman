// src/report.rs
//! Structured results of the checks, a score and a verdict.

use std::collections::BTreeMap;
use std::fmt::Write;

/// Score at or above which the machine is reported as a VM.
pub const DETECTED_SCORE: u32 = 5;
/// Score at or above which the machine is reported as suspicious.
pub const SUSPICIOUS_SCORE: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Strength {
    Weak,
    Medium,
    Strong,
}

impl Strength {
    pub fn points(self) -> u32 {
        match self {
            Strength::Weak => 1,
            Strength::Medium => 3,
            Strength::Strong => 5,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Strength::Weak => "weak",
            Strength::Medium => "medium",
            Strength::Strong => "strong",
        }
    }
}

/// What a finding says about the machine. Containers are reported but do not
/// count towards the VM verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Vm,
    Container,
}

impl Kind {
    pub fn label(self) -> &'static str {
        match self {
            Kind::Vm => "vm",
            Kind::Container => "container",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub technique: &'static str,
    pub strength: Strength,
    pub kind: Kind,
    pub detail: String,
}

/// Output of one check: informational notes plus the findings it produced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckOutput {
    pub title: &'static str,
    pub notes: Vec<String>,
    pub findings: Vec<Finding>,
}

impl CheckOutput {
    pub fn new(title: &'static str) -> Self {
        Self {
            title,
            notes: Vec::new(),
            findings: Vec::new(),
        }
    }

    pub fn note(&mut self, text: impl Into<String>) {
        self.notes.push(text.into());
    }

    pub fn vm(&mut self, technique: &'static str, strength: Strength, detail: impl Into<String>) {
        self.findings.push(Finding {
            technique,
            strength,
            kind: Kind::Vm,
            detail: detail.into(),
        });
    }

    pub fn container(&mut self, technique: &'static str, detail: impl Into<String>) {
        self.findings.push(Finding {
            technique,
            strength: Strength::Medium,
            kind: Kind::Container,
            detail: detail.into(),
        });
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    NotDetected,
    Suspicious,
    Detected,
}

impl Verdict {
    pub fn from_score(score: u32) -> Self {
        if score >= DETECTED_SCORE {
            Verdict::Detected
        } else if score >= SUSPICIOUS_SCORE {
            Verdict::Suspicious
        } else {
            Verdict::NotDetected
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Verdict::NotDetected => "not_detected",
            Verdict::Suspicious => "suspicious",
            Verdict::Detected => "detected",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Verdict::NotDetected => "Not detected",
            Verdict::Suspicious => "Suspicious",
            Verdict::Detected => "Detected",
        }
    }
}

#[derive(Debug, Default)]
pub struct Report {
    pub checks: Vec<CheckOutput>,
}

impl Report {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(&mut self, check: CheckOutput) {
        self.checks.push(check);
    }

    pub fn findings(&self) -> impl Iterator<Item = &Finding> {
        self.checks.iter().flat_map(|c| c.findings.iter())
    }

    /// Each technique counts once, at its strongest VM finding, so a check that
    /// reports many hits (for example several registry keys) does not inflate the score.
    pub fn score(&self) -> u32 {
        let mut best: BTreeMap<&'static str, u32> = BTreeMap::new();
        for f in self.findings().filter(|f| f.kind == Kind::Vm) {
            let entry = best.entry(f.technique).or_insert(0);
            *entry = (*entry).max(f.strength.points());
        }
        best.values().sum()
    }

    pub fn verdict(&self) -> Verdict {
        Verdict::from_score(self.score())
    }

    pub fn exit_code(&self) -> i32 {
        if self.verdict() == Verdict::Detected {
            1
        } else {
            0
        }
    }

    pub fn container_findings(&self) -> usize {
        self.findings()
            .filter(|f| f.kind == Kind::Container)
            .count()
    }

    /// Human readable output in the style of the old per-check printing.
    pub fn render_text(&self) -> String {
        let mut out = String::new();
        for check in &self.checks {
            let _ = writeln!(out, "[-] {}", check.title);
            for note in &check.notes {
                let _ = writeln!(out, "[*] {}", note);
            }
            for f in &check.findings {
                let _ = writeln!(
                    out,
                    "[*] {} ({}): {}",
                    f.technique,
                    f.strength.label(),
                    f.detail
                );
            }
            out.push('\n');
        }
        let _ = writeln!(
            out,
            "=== Verdict: {} (score {}) ===",
            self.verdict().label(),
            self.score()
        );
        let containers = self.container_findings();
        if containers > 0 {
            let _ = writeln!(
                out,
                "{} container indicator(s) found; they do not count towards the verdict",
                containers
            );
        }
        out
    }

    pub fn to_json(&self) -> String {
        let mut out = String::new();
        let _ = write!(
            out,
            "{{\"verdict\":\"{}\",\"score\":{},\"checks\":[",
            self.verdict().as_str(),
            self.score()
        );
        for (i, check) in self.checks.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            let _ = write!(out, "{{\"title\":{},\"notes\":[", json_string(check.title));
            for (j, note) in check.notes.iter().enumerate() {
                if j > 0 {
                    out.push(',');
                }
                out.push_str(&json_string(note));
            }
            out.push_str("],\"findings\":[");
            for (j, f) in check.findings.iter().enumerate() {
                if j > 0 {
                    out.push(',');
                }
                let _ = write!(
                    out,
                    "{{\"technique\":{},\"strength\":\"{}\",\"kind\":\"{}\",\"detail\":{}}}",
                    json_string(f.technique),
                    f.strength.label(),
                    f.kind.label(),
                    json_string(&f.detail)
                );
            }
            out.push_str("]}");
        }
        out.push_str("]}");
        out
    }
}

/// Quote and escape a string as a JSON string literal.
pub fn json_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report_with(findings: &[(&'static str, Strength)]) -> Report {
        let mut check = CheckOutput::new("test");
        for (technique, strength) in findings {
            check.vm(technique, *strength, "detail");
        }
        let mut report = Report::new();
        report.push(check);
        report
    }

    #[test]
    fn empty_report_is_not_detected() {
        let r = Report::new();
        assert_eq!(r.score(), 0);
        assert_eq!(r.verdict(), Verdict::NotDetected);
        assert_eq!(r.exit_code(), 0);
    }

    #[test]
    fn one_strong_technique_is_detected() {
        let r = report_with(&[("DMI", Strength::Strong)]);
        assert_eq!(r.score(), 5);
        assert_eq!(r.verdict(), Verdict::Detected);
        assert_eq!(r.exit_code(), 1);
    }

    #[test]
    fn one_medium_technique_is_suspicious() {
        let r = report_with(&[("MAC prefix", Strength::Medium)]);
        assert_eq!(r.verdict(), Verdict::Suspicious);
        assert_eq!(r.exit_code(), 0);
    }

    #[test]
    fn two_weak_techniques_are_only_suspicious() {
        let r = report_with(&[
            ("Low resources", Strength::Weak),
            ("Placeholder serial", Strength::Weak),
        ]);
        assert_eq!(r.score(), 2);
        assert_eq!(r.verdict(), Verdict::Suspicious);
    }

    #[test]
    fn two_medium_techniques_are_detected() {
        let r = report_with(&[
            ("MAC prefix", Strength::Medium),
            ("CPUID timing", Strength::Medium),
        ]);
        assert_eq!(r.score(), 6);
        assert_eq!(r.verdict(), Verdict::Detected);
    }

    #[test]
    fn a_technique_counts_once_at_its_strongest_finding() {
        let r = report_with(&[
            ("Registry key", Strength::Medium),
            ("Registry key", Strength::Strong),
            ("Registry key", Strength::Strong),
        ]);
        assert_eq!(r.score(), 5);
    }

    #[test]
    fn container_findings_do_not_count() {
        let mut check = CheckOutput::new("container");
        check.container("Container", "Docker");
        let mut r = Report::new();
        r.push(check);
        assert_eq!(r.score(), 0);
        assert_eq!(r.verdict(), Verdict::NotDetected);
        assert_eq!(r.container_findings(), 1);
        assert!(r.render_text().contains("do not count towards the verdict"));
    }

    #[test]
    fn verdict_thresholds_are_exact() {
        assert_eq!(Verdict::from_score(0), Verdict::NotDetected);
        assert_eq!(Verdict::from_score(SUSPICIOUS_SCORE), Verdict::Suspicious);
        assert_eq!(Verdict::from_score(DETECTED_SCORE - 1), Verdict::Suspicious);
        assert_eq!(Verdict::from_score(DETECTED_SCORE), Verdict::Detected);
    }

    #[test]
    fn strengths_are_ordered_and_scored() {
        assert!(Strength::Weak < Strength::Medium && Strength::Medium < Strength::Strong);
        assert!(Strength::Weak.points() < Strength::Medium.points());
        assert!(Strength::Medium.points() < Strength::Strong.points());
        assert_eq!(Strength::Strong.points(), DETECTED_SCORE);
    }

    #[test]
    fn text_output_keeps_titles_notes_and_verdict() {
        let mut check = CheckOutput::new("Checking DMI");
        check.note("No VM markers found");
        check.vm(
            "DMI",
            Strength::Strong,
            "sys_vendor = \"QEMU\" indicates QEMU",
        );
        let mut r = Report::new();
        r.push(check);
        let text = r.render_text();
        assert!(text.contains("[-] Checking DMI"));
        assert!(text.contains("[*] No VM markers found"));
        assert!(text.contains("DMI (strong): sys_vendor"));
        assert!(text.contains("Verdict: Detected (score 5)"));
    }

    #[test]
    fn json_escapes_special_characters() {
        assert_eq!(json_string("a\"b\\c\nd\te"), "\"a\\\"b\\\\c\\nd\\te\"");
        assert_eq!(json_string("\u{1}"), "\"\\u0001\"");
        assert_eq!(json_string("Ünïcode"), "\"Ünïcode\"");
    }

    #[test]
    fn json_has_verdict_score_and_findings() {
        let mut check = CheckOutput::new("Checking DMI");
        check.note("note");
        check.vm("DMI", Strength::Strong, "QEMU \"x\"");
        let mut r = Report::new();
        r.push(check);
        assert_eq!(
            r.to_json(),
            "{\"verdict\":\"detected\",\"score\":5,\"checks\":[{\"title\":\"Checking DMI\",\"notes\":[\"note\"],\"findings\":[{\"technique\":\"DMI\",\"strength\":\"strong\",\"kind\":\"vm\",\"detail\":\"QEMU \\\"x\\\"\"}]}]}"
        );
    }

    #[test]
    fn empty_report_json_is_valid_shape() {
        assert_eq!(
            Report::new().to_json(),
            "{\"verdict\":\"not_detected\",\"score\":0,\"checks\":[]}"
        );
    }
}
