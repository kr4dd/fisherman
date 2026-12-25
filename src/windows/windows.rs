// src/windows/windows.rs
use crate::cpuid_vendor;
use crate::report::{CheckOutput, Strength};
use crate::windows::find_running_processes;

/// Technique name of the guest tool checks. The process checks use the same
/// name as the shared guest tool check, so one process is not counted twice.
const TECHNIQUE: &str = "Guest tools";

const VBOX_PROCESSES: [&str; 2] = ["VBoxService.exe", "VBoxTray.exe"];

const VMWARE_PROCESSES: [&str; 5] = [
    "VMwareService.exe",
    "VMwareTray.exe",
    "TPAutoConnSvc.exe",
    "VMtoolsd.exe",
    "VMwareuser.exe",
];

/// Turn the running guest tool processes into a check output. A guest tool
/// process is strong evidence.
pub fn build_process_output(title: &'static str, label: &str, running: &[String]) -> CheckOutput {
    let mut out = CheckOutput::new(title);
    for process in running {
        out.vm(
            TECHNIQUE,
            Strength::Strong,
            format!("Virtual environment process {} found: {}", label, process),
        );
    }
    out
}

/// Detect VBOX environment processes
pub fn detect_vbox_usage() -> CheckOutput {
    let running = find_running_processes(VBOX_PROCESSES.to_vec());
    build_process_output("Checking VirtualBox processes", "VBOX", &running)
}

/// Detect VMWARE environment processes
pub fn detect_vmware_usage() -> CheckOutput {
    let running = find_running_processes(VMWARE_PROCESSES.to_vec());
    build_process_output("Checking VMware processes", "VMWARE", &running)
}

/// Detect VM based on CPUID (hypervisor bit and vendor ID)
pub fn detect_hypervisor_based_on_cpuid() -> CheckOutput {
    let mut out = CheckOutput::new("Checking hypervisor based on CPUID");
    cpuid_vendor::add_probe_result(&mut out, &cpuid_vendor::probe());
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::Kind;

    #[test]
    fn no_running_processes_gives_an_empty_output() {
        let out = build_process_output("t", "VBOX", &[]);
        assert!(out.findings.is_empty());
        assert!(out.notes.is_empty());
    }

    #[test]
    fn running_processes_are_strong_guest_tool_findings() {
        let running = vec!["VBoxService.exe".to_string(), "VBoxTray.exe".to_string()];
        let out = build_process_output("t", "VBOX", &running);
        assert_eq!(out.findings.len(), 2);
        assert!(out.findings.iter().all(|f| {
            f.technique == "Guest tools" && f.strength == Strength::Strong && f.kind == Kind::Vm
        }));
        assert_eq!(
            out.findings[0].detail,
            "Virtual environment process VBOX found: VBoxService.exe"
        );
    }

    #[test]
    fn process_lists_are_not_empty_and_end_in_exe() {
        for name in VBOX_PROCESSES.iter().chain(VMWARE_PROCESSES.iter()) {
            assert!(name.ends_with(".exe"), "{} must end in .exe", name);
        }
    }
}
