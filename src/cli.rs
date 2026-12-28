// src/cli.rs
//! Command line parsing and the list of selectable checks.
//!
//! Parsing is pure (it takes an iterator of strings and returns a value), so
//! it is unit tested without touching the process arguments.

/// One selectable check: the name used on the command line and a short
/// description for `--list`.
#[derive(Debug, Clone, Copy)]
pub struct Check {
    pub name: &'static str,
    pub description: &'static str,
}

/// Every check, in the order `OSContext::run` executes them.
pub const CHECKS: [Check; 12] = [
    Check {
        name: "vbox",
        description: "VirtualBox markers specific to the OS",
    },
    Check {
        name: "vmware",
        description: "VMware markers specific to the OS",
    },
    Check {
        name: "hypervisor",
        description: "CPUID hypervisor flag and vendor, plus OS hypervisor signals",
    },
    Check {
        name: "timing",
        description: "CPUID latency (VM exit timing)",
    },
    Check {
        name: "dmi",
        description: "DMI/SMBIOS firmware strings (I/O Kit fields on macOS)",
    },
    Check {
        name: "mac",
        description: "MAC address prefixes of known hypervisors",
    },
    Check {
        name: "guest-tools",
        description: "Guest tool processes, modules, drivers and install paths",
    },
    Check {
        name: "devices",
        description: "Hypervisor device nodes",
    },
    Check {
        name: "registry",
        description: "Guest tool registry keys (Windows)",
    },
    Check {
        name: "windows-hardware",
        description: "Virtual disk and adapter names (Windows)",
    },
    Check {
        name: "container",
        description: "Container indicators (Linux)",
    },
    Check {
        name: "resources",
        description: "Low CPU count, RAM and disk size",
    },
];

pub const USAGE: &str = "Usage: fisherman [--json] [--only CHECKS] [--skip CHECKS] [--list]\n\n  --json         print the report as JSON\n  --only CHECKS  run only these checks (comma separated names)\n  --skip CHECKS  run every check except these\n  --list         list the check names\n  -h, --help     show this help\n\nThe exit code is 1 when a virtual machine is detected, 0 when not and 2 on a usage error. With --only or --skip the verdict covers the selected checks only.";

/// Which checks to run. The default selects every check.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Selection {
    only: Vec<String>,
    skip: Vec<String>,
}

impl Selection {
    pub fn all() -> Self {
        Self::default()
    }

    /// `--skip` is applied after `--only`.
    pub fn includes(&self, name: &str) -> bool {
        (self.only.is_empty() || self.only.iter().any(|n| n == name))
            && !self.skip.iter().any(|n| n == name)
    }

    pub fn is_all(&self) -> bool {
        CHECKS.iter().all(|c| self.includes(c.name))
    }

    pub fn is_empty(&self) -> bool {
        !CHECKS.iter().any(|c| self.includes(c.name))
    }

    /// Names of the selected checks, in run order.
    pub fn names(&self) -> Vec<&'static str> {
        CHECKS
            .iter()
            .filter(|c| self.includes(c.name))
            .map(|c| c.name)
            .collect()
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Command {
    Run { json: bool, selection: Selection },
    List,
    Help,
}

fn parse_names(list: &str) -> Result<Vec<String>, String> {
    let mut names = Vec::new();
    for raw in list.split(',') {
        let name = raw.trim().to_lowercase();
        if name.is_empty() {
            return Err(format!("empty check name in \"{}\"", list));
        }
        if !CHECKS.iter().any(|c| c.name == name) {
            return Err(format!("unknown check \"{}\" (see --list)", name));
        }
        names.push(name);
    }
    Ok(names)
}

/// Parse the arguments after the program name.
pub fn parse_args<I: IntoIterator<Item = String>>(args: I) -> Result<Command, String> {
    let mut json = false;
    let mut selection = Selection::all();
    let mut args = args.into_iter();

    while let Some(arg) = args.next() {
        let (flag, inline) = match arg.split_once('=') {
            Some((f, v)) if f.starts_with("--") => (f.to_string(), Some(v.to_string())),
            _ => (arg.clone(), None),
        };
        match flag.as_str() {
            "--json" if inline.is_none() => json = true,
            "--list" if inline.is_none() => return Ok(Command::List),
            "-h" | "--help" if inline.is_none() => return Ok(Command::Help),
            "--only" | "--skip" => {
                let value = match inline {
                    Some(v) => v,
                    None => args
                        .next()
                        .ok_or_else(|| format!("{} needs a list of check names", flag))?,
                };
                let names = parse_names(&value)?;
                if flag == "--only" {
                    selection.only.extend(names);
                } else {
                    selection.skip.extend(names);
                }
            }
            _ => return Err(format!("unknown argument: {}", arg)),
        }
    }

    if selection.is_empty() {
        return Err("no checks selected".to_string());
    }
    Ok(Command::Run { json, selection })
}

/// Text printed by `--list`.
pub fn list_text() -> String {
    let mut out = String::new();
    for c in CHECKS.iter() {
        out.push_str(&format!("{:<18}{}\n", c.name, c.description));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<Command, String> {
        parse_args(args.iter().map(|s| s.to_string()))
    }

    fn run(args: &[&str]) -> (bool, Selection) {
        match parse(args) {
            Ok(Command::Run { json, selection }) => (json, selection),
            other => panic!("expected Run, got {:?}", other),
        }
    }

    #[test]
    fn check_names_are_unique_lowercase_and_described() {
        for (i, c) in CHECKS.iter().enumerate() {
            assert_eq!(c.name, c.name.to_lowercase());
            assert!(!c.description.is_empty());
            assert!(CHECKS[i + 1..].iter().all(|o| o.name != c.name));
        }
    }

    #[test]
    fn no_arguments_run_every_check() {
        let (json, sel) = run(&[]);
        assert!(!json);
        assert!(sel.is_all());
        assert_eq!(sel.names().len(), CHECKS.len());
    }

    #[test]
    fn json_flag_is_independent_of_selection() {
        let (json, sel) = run(&["--json", "--only", "dmi"]);
        assert!(json);
        assert_eq!(sel.names(), vec!["dmi"]);
    }

    #[test]
    fn only_selects_listed_checks_in_run_order() {
        let (_, sel) = run(&["--only", "timing,vbox"]);
        assert_eq!(sel.names(), vec!["vbox", "timing"]);
        assert!(!sel.is_all());
    }

    #[test]
    fn equals_form_and_repeated_flags_work() {
        let (_, sel) = run(&["--only=vbox", "--only", "mac"]);
        assert_eq!(sel.names(), vec!["vbox", "mac"]);
    }

    #[test]
    fn skip_removes_checks() {
        let (_, sel) = run(&["--skip", "timing, resources"]);
        assert_eq!(sel.names().len(), CHECKS.len() - 2);
        assert!(!sel.includes("timing"));
        assert!(!sel.includes("resources"));
        assert!(sel.includes("dmi"));
    }

    #[test]
    fn skip_is_applied_after_only() {
        let (_, sel) = run(&["--only", "vbox,mac", "--skip", "mac"]);
        assert_eq!(sel.names(), vec!["vbox"]);
    }

    #[test]
    fn names_are_case_insensitive() {
        let (_, sel) = run(&["--only", "Guest-Tools"]);
        assert_eq!(sel.names(), vec!["guest-tools"]);
    }

    #[test]
    fn unknown_check_name_is_an_error() {
        let err = parse(&["--only", "nope"]).unwrap_err();
        assert!(err.contains("unknown check"));
        assert!(err.contains("nope"));
    }

    #[test]
    fn empty_names_are_errors() {
        assert!(parse(&["--only", ""]).is_err());
        assert!(parse(&["--only", "vbox,,mac"]).is_err());
    }

    #[test]
    fn missing_value_is_an_error() {
        assert!(parse(&["--only"]).unwrap_err().contains("needs a list"));
        assert!(parse(&["--skip"]).is_err());
    }

    #[test]
    fn selecting_nothing_is_an_error() {
        let err = parse(&["--only", "vbox", "--skip", "vbox"]).unwrap_err();
        assert_eq!(err, "no checks selected");
    }

    #[test]
    fn unknown_arguments_are_errors() {
        assert!(parse(&["--bogus"]).unwrap_err().contains("--bogus"));
        assert!(parse(&["--json=1"]).is_err());
        assert!(parse(&["extra"]).is_err());
    }

    #[test]
    fn list_and_help_commands() {
        assert_eq!(parse(&["--list"]), Ok(Command::List));
        assert_eq!(parse(&["-h"]), Ok(Command::Help));
        assert_eq!(parse(&["--help"]), Ok(Command::Help));
    }

    #[test]
    fn list_text_has_one_line_per_check() {
        let text = list_text();
        assert_eq!(text.lines().count(), CHECKS.len());
        assert!(text.lines().all(|l| l.len() > 18));
        assert!(text.starts_with("vbox"));
    }
}
