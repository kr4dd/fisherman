// src/guest_tools.rs
//! Guest tool based VM detection: running helper processes, loaded kernel
//! modules (Linux), installed guest drivers (Windows) and guest tool install
//! paths (macOS).

use crate::report::{CheckOutput, Strength};
use std::collections::BTreeSet;
use sysinfo::{ProcessesToUpdate, System};

/// Product label of the virtio kernel modules, which a KVM host loads too.
const VIRTIO_PRODUCT: &str = "QEMU/KVM (virtio)";

/// Lowercase process names (without ".exe") started by guest tools.
const PROCESSES: [(&str, &str); 14] = [
    ("vboxservice", "VirtualBox"),
    ("vboxtray", "VirtualBox"),
    ("vboxcontrol", "VirtualBox"),
    ("vmtoolsd", "VMware"),
    ("vmwaretray", "VMware"),
    ("vmwareuser", "VMware"),
    ("vmacthlp", "VMware"),
    ("vgauthservice", "VMware"),
    ("qemu-ga", "QEMU"),
    ("prl_cc", "Parallels"),
    ("prl_tools", "Parallels"),
    ("vmsrvc", "Microsoft Virtual PC"),
    ("vmusrvc", "Microsoft Virtual PC"),
    ("xenservice", "Xen"),
];

/// Guest tool daemons of macOS guests. Kept apart from `PROCESSES` because
/// macOS reports full process names, so the 15 byte Linux comm limit does not
/// apply. Never add host side processes here (for example Parallels'
/// prl_disp_service), they would flag a Mac host as a VM.
const MACOS_PROCESSES: [(&str, &str); 1] = [("vmware-tools-daemon", "VMware")];

/// Kernel modules loaded by guest additions (names as in /proc/modules).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const LINUX_MODULES: [(&str, &str); 12] = [
    ("vboxguest", "VirtualBox"),
    ("vboxsf", "VirtualBox"),
    ("vmw_balloon", "VMware"),
    ("vmw_vmci", "VMware"),
    ("vmxnet", "VMware"),
    ("virtio_pci", VIRTIO_PRODUCT),
    ("virtio_net", VIRTIO_PRODUCT),
    ("hv_vmbus", "Microsoft Hyper-V"),
    ("hv_utils", "Microsoft Hyper-V"),
    ("hv_netvsc", "Microsoft Hyper-V"),
    ("hv_storvsc", "Microsoft Hyper-V"),
    ("hv_blkvsc", "Microsoft Hyper-V"),
];

/// Driver files under System32\drivers installed by guest tools.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
const WINDOWS_DRIVERS: [(&str, &str); 7] = [
    ("vboxguest.sys", "VirtualBox"),
    ("vboxsf.sys", "VirtualBox"),
    ("vboxmouse.sys", "VirtualBox"),
    ("vboxvideo.sys", "VirtualBox"),
    ("vmmouse.sys", "VMware"),
    ("vmhgfs.sys", "VMware"),
    ("vmmemctl.sys", "VMware"),
];

/// Install paths of guest tools on macOS guests: the VMware Tools directory
/// and the VirtualBox Guest Additions kernel extension, in the standard kext
/// folder and in the staging folder macOS copies it to. Never add host side
/// paths (for example anything inside a VMware Fusion or Parallels Desktop
/// app bundle), they would flag a Mac host as a VM. These paths have not been
/// checked on a real macOS guest yet.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
const MACOS_PATHS: [(&str, &str); 3] = [
    ("/Library/Application Support/VMware Tools", "VMware"),
    (
        "/Library/StagedExtensions/Library/Extensions/VBoxGuest.kext",
        "VirtualBox",
    ),
    ("/Library/Extensions/VBoxGuest.kext", "VirtualBox"),
];

/// A guest tool artifact that matched a known hypervisor.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct GuestToolFinding {
    pub kind: &'static str,
    pub name: String,
    pub product: &'static str,
}

fn lookup(table: &[(&str, &'static str)], name: &str) -> Option<&'static str> {
    table.iter().find(|(n, _)| *n == name).map(|(_, p)| *p)
}

/// Match a process name such as "VBoxService.exe", "vmtoolsd" or
/// "vmware-tools-daemon".
pub fn match_process(name: &str) -> Option<&'static str> {
    let lower = name.to_lowercase();
    let base = lower.strip_suffix(".exe").unwrap_or(&lower);
    lookup(&PROCESSES, base).or_else(|| lookup(&MACOS_PROCESSES, base))
}

/// Match a /proc/modules module name ("-" and "_" are treated alike).
pub fn match_module(name: &str) -> Option<&'static str> {
    lookup(&LINUX_MODULES, &name.to_lowercase().replace('-', "_"))
}

/// Match a driver file name such as "VBoxGuest.sys".
pub fn match_driver(file: &str) -> Option<&'static str> {
    lookup(&WINDOWS_DRIVERS, &file.to_lowercase())
}

fn running_processes() -> Vec<String> {
    let mut sys = System::new();
    sys.refresh_processes(ProcessesToUpdate::All, true);
    sys.processes()
        .values()
        .map(|p| p.name().to_string_lossy().to_string())
        .collect()
}

#[cfg(target_os = "linux")]
fn loaded_modules() -> Vec<String> {
    std::fs::read_to_string("/proc/modules")
        .map(|c| {
            c.lines()
                .filter_map(|l| l.split_whitespace().next())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

#[cfg(target_os = "windows")]
fn installed_drivers() -> Vec<String> {
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
    let dir = std::path::Path::new(&root).join("System32").join("drivers");
    WINDOWS_DRIVERS
        .iter()
        .filter(|(file, _)| dir.join(file).exists())
        .map(|(file, _)| file.to_string())
        .collect()
}

/// Match process, module and driver names and return the unique findings.
pub fn scan(processes: &[String], modules: &[String], drivers: &[String]) -> Vec<GuestToolFinding> {
    let mut found = BTreeSet::new();
    for n in processes {
        if let Some(product) = match_process(n) {
            found.insert(GuestToolFinding {
                kind: "process",
                name: n.clone(),
                product,
            });
        }
    }
    for n in modules {
        if let Some(product) = match_module(n) {
            found.insert(GuestToolFinding {
                kind: "kernel module",
                name: n.clone(),
                product,
            });
        }
    }
    for n in drivers {
        if let Some(product) = match_driver(n) {
            found.insert(GuestToolFinding {
                kind: "driver",
                name: n.clone(),
                product,
            });
        }
    }
    found.into_iter().collect()
}

/// Keep the install paths of the table for which `exists` returns true.
pub fn scan_paths(
    table: &[(&str, &'static str)],
    exists: impl Fn(&str) -> bool,
) -> Vec<GuestToolFinding> {
    let mut found = BTreeSet::new();
    for &(path, product) in table {
        if exists(path) {
            found.insert(GuestToolFinding {
                kind: "install path",
                name: path.to_string(),
                product,
            });
        }
    }
    found.into_iter().collect()
}

/// Guest tool artifacts are strong evidence, except the virtio kernel modules,
/// which a KVM host loads as well.
pub fn strength_of(finding: &GuestToolFinding) -> Strength {
    if finding.kind == "kernel module" && finding.product == VIRTIO_PRODUCT {
        Strength::Weak
    } else {
        Strength::Strong
    }
}

/// Turn the findings into a check output.
pub fn build_output(findings: &[GuestToolFinding]) -> CheckOutput {
    let mut out = CheckOutput::new("Checking guest tool processes and drivers");
    if findings.is_empty() {
        out.note("No guest tool processes, drivers or install paths found");
    }
    for f in findings {
        out.vm(
            "Guest tools",
            strength_of(f),
            format!(
                "Guest tool {} \"{}\" indicates {}",
                f.kind, f.name, f.product
            ),
        );
    }
    out
}

/// Look for guest tool processes, kernel modules, drivers and install paths.
pub fn collect_guest_tools() -> CheckOutput {
    let processes = running_processes();

    #[cfg(target_os = "linux")]
    let modules = loaded_modules();
    #[cfg(not(target_os = "linux"))]
    let modules: Vec<String> = Vec::new();

    #[cfg(target_os = "windows")]
    let drivers = installed_drivers();
    #[cfg(not(target_os = "windows"))]
    let drivers: Vec<String> = Vec::new();

    #[cfg(target_os = "macos")]
    let paths = scan_paths(&MACOS_PATHS, |p| std::path::Path::new(p).exists());
    #[cfg(not(target_os = "macos"))]
    let paths: Vec<GuestToolFinding> = Vec::new();

    let mut findings = scan(&processes, &modules, &drivers);
    findings.extend(paths);
    build_output(&findings)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::Kind;
    use std::collections::HashSet;

    fn s(v: &str) -> String {
        v.to_string()
    }

    #[test]
    fn matches_processes_with_and_without_exe() {
        assert_eq!(match_process("VBoxService.exe"), Some("VirtualBox"));
        assert_eq!(match_process("VBoxService.EXE"), Some("VirtualBox"));
        assert_eq!(match_process("vmtoolsd"), Some("VMware"));
        assert_eq!(match_process("QEMU-GA.EXE"), Some("QEMU"));
        assert_eq!(match_process("prl_tools.exe"), Some("Parallels"));
        assert_eq!(match_process("xenservice.exe"), Some("Xen"));
    }

    #[test]
    fn matches_macos_vmware_tools_daemon() {
        assert_eq!(match_process("vmware-tools-daemon"), Some("VMware"));
        assert_eq!(match_process("VMware-Tools-Daemon"), Some("VMware"));
    }

    #[test]
    fn macos_process_match_is_exact_and_skips_host_processes() {
        assert_eq!(match_process("vmware-tools-daemon-helper"), None);
        assert_eq!(match_process("vmware-tools-cli"), None);
        assert_eq!(match_process("prl_disp_service"), None);
        assert_eq!(match_process("vmware-vmx"), None);
    }

    #[test]
    fn process_match_is_exact_not_substring() {
        assert_eq!(match_process("vmtoolsd-helper"), None);
        assert_eq!(match_process("notvboxservice"), None);
        assert_eq!(match_process("vboxservice.exe.bak"), None);
        assert_eq!(match_process(""), None);
    }

    #[test]
    fn ignores_ordinary_processes() {
        assert_eq!(match_process("explorer.exe"), None);
        assert_eq!(match_process("systemd"), None);
        assert_eq!(match_process("chrome.exe"), None);
    }

    #[test]
    fn module_match_ignores_case_and_dash_vs_underscore() {
        assert_eq!(match_module("vboxguest"), Some("VirtualBox"));
        assert_eq!(match_module("VBOXGUEST"), Some("VirtualBox"));
        assert_eq!(match_module("hv-vmbus"), Some("Microsoft Hyper-V"));
        assert_eq!(match_module("hv_vmbus"), Some("Microsoft Hyper-V"));
        assert_eq!(match_module("vmw_vmci"), Some("VMware"));
    }

    #[test]
    fn ignores_ordinary_modules() {
        assert_eq!(match_module("nvidia"), None);
        assert_eq!(match_module("ext4"), None);
        assert_eq!(match_module("virtio"), None);
    }

    #[test]
    fn driver_match_ignores_case() {
        assert_eq!(match_driver("VBoxGuest.sys"), Some("VirtualBox"));
        assert_eq!(match_driver("VMHGFS.SYS"), Some("VMware"));
        assert_eq!(match_driver("vmmemctl.sys"), Some("VMware"));
        assert_eq!(match_driver("ntfs.sys"), None);
        assert_eq!(match_driver("vboxguest"), None);
    }

    #[test]
    fn scan_with_no_input_finds_nothing() {
        assert!(scan(&[], &[], &[]).is_empty());
    }

    #[test]
    fn scan_ignores_non_matching_input() {
        let procs = vec![s("bash"), s("explorer.exe")];
        let mods = vec![s("ext4")];
        let drivers = vec![s("ntfs.sys")];
        assert!(scan(&procs, &mods, &drivers).is_empty());
    }

    #[test]
    fn scan_deduplicates_repeated_processes() {
        let procs = vec![s("vmtoolsd"), s("vmtoolsd"), s("bash")];
        let findings = scan(&procs, &[s("vboxsf")], &[]);
        assert_eq!(findings.len(), 2);
    }

    #[test]
    fn scan_finds_macos_daemon_among_ordinary_processes() {
        let procs = vec![s("launchd"), s("vmware-tools-daemon"), s("Finder")];
        let findings = scan(&procs, &[], &[]);
        assert_eq!(
            findings,
            vec![GuestToolFinding {
                kind: "process",
                name: s("vmware-tools-daemon"),
                product: "VMware",
            }]
        );
    }

    #[test]
    fn scan_labels_each_kind() {
        let findings = scan(&[s("qemu-ga")], &[s("hv_vmbus")], &[s("VBoxGuest.sys")]);
        let kinds: HashSet<&str> = findings.iter().map(|f| f.kind).collect();
        assert_eq!(findings.len(), 3);
        assert!(kinds.contains("process"));
        assert!(kinds.contains("kernel module"));
        assert!(kinds.contains("driver"));
    }

    #[test]
    fn scan_keeps_original_name_and_product() {
        let findings = scan(&[s("VBoxService.exe")], &[], &[]);
        assert_eq!(
            findings,
            vec![GuestToolFinding {
                kind: "process",
                name: s("VBoxService.exe"),
                product: "VirtualBox",
            }]
        );
    }

    #[test]
    fn scan_paths_returns_only_existing_paths() {
        let found = scan_paths(&MACOS_PATHS, |p| {
            p == "/Library/Application Support/VMware Tools"
        });
        assert_eq!(
            found,
            vec![GuestToolFinding {
                kind: "install path",
                name: s("/Library/Application Support/VMware Tools"),
                product: "VMware",
            }]
        );
    }

    #[test]
    fn scan_paths_with_nothing_present_is_empty() {
        assert!(scan_paths(&MACOS_PATHS, |_| false).is_empty());
    }

    #[test]
    fn scan_paths_with_everything_present_returns_the_whole_table() {
        assert_eq!(scan_paths(&MACOS_PATHS, |_| true).len(), MACOS_PATHS.len());
    }

    #[test]
    fn macos_paths_are_absolute_unique_and_labelled() {
        let mut seen = HashSet::new();
        for (path, product) in MACOS_PATHS.iter() {
            assert!(
                path.starts_with("/Library/"),
                "{} must be under /Library",
                path
            );
            assert!(!product.is_empty(), "{} needs a product", path);
            assert!(seen.insert(*path), "{} is listed twice", path);
        }
    }

    #[test]
    fn macos_paths_skip_host_app_bundles() {
        for (path, _) in MACOS_PATHS.iter() {
            assert!(!path.contains(".app/"), "{} is inside an app bundle", path);
        }
    }

    fn assert_table_is_clean(table: &[(&str, &str)]) {
        let mut seen = HashSet::new();
        for (name, product) in table {
            assert_eq!(*name, name.to_lowercase(), "{} must be lowercase", name);
            assert!(!product.is_empty(), "{} needs a product", name);
            assert!(seen.insert(*name), "{} is listed twice", name);
        }
    }

    #[test]
    fn marker_tables_are_lowercase_unique_and_labelled() {
        assert_table_is_clean(&PROCESSES);
        assert_table_is_clean(&MACOS_PROCESSES);
        assert_table_is_clean(&LINUX_MODULES);
        assert_table_is_clean(&WINDOWS_DRIVERS);
    }

    #[test]
    fn macos_markers_do_not_repeat_shared_markers() {
        for (name, _) in MACOS_PROCESSES.iter() {
            assert!(
                PROCESSES.iter().all(|(n, _)| n != name),
                "{} is already in PROCESSES",
                name
            );
        }
    }

    #[test]
    fn process_markers_have_no_exe_suffix() {
        for (name, _) in PROCESSES.iter().chain(MACOS_PROCESSES.iter()) {
            assert!(!name.ends_with(".exe"), "{} must not end in .exe", name);
        }
    }

    #[test]
    fn process_markers_fit_linux_comm_limit() {
        for (name, _) in PROCESSES.iter() {
            assert!(name.len() <= 15, "{} is truncated by the kernel", name);
        }
    }

    #[test]
    fn driver_markers_are_sys_files() {
        for (name, _) in WINDOWS_DRIVERS.iter() {
            assert!(name.ends_with(".sys"), "{} must end in .sys", name);
        }
    }

    #[test]
    fn module_markers_use_underscores() {
        for (name, _) in LINUX_MODULES.iter() {
            assert!(!name.contains('-'), "{} must use underscores", name);
        }
    }

    #[test]
    fn virtio_modules_are_weak_and_everything_else_is_strong() {
        let findings = scan(
            &[s("vmtoolsd")],
            &[s("virtio_net"), s("vboxguest")],
            &[s("VBoxGuest.sys")],
        );
        let weak: Vec<&str> = findings
            .iter()
            .filter(|f| strength_of(f) == Strength::Weak)
            .map(|f| f.name.as_str())
            .collect();
        assert_eq!(weak, vec!["virtio_net"]);
        assert_eq!(findings.len(), 4);
    }

    #[test]
    fn output_without_findings_has_a_note_and_no_findings() {
        let out = build_output(&[]);
        assert!(out.findings.is_empty());
        assert_eq!(
            out.notes,
            vec!["No guest tool processes, drivers or install paths found".to_string()]
        );
    }

    #[test]
    fn output_marks_findings_as_vm_guest_tool_findings() {
        let out = build_output(&scan(&[s("VBoxService.exe")], &[], &[]));
        assert_eq!(out.findings.len(), 1);
        assert_eq!(out.findings[0].technique, "Guest tools");
        assert_eq!(out.findings[0].strength, Strength::Strong);
        assert_eq!(out.findings[0].kind, Kind::Vm);
        assert_eq!(
            out.findings[0].detail,
            "Guest tool process \"VBoxService.exe\" indicates VirtualBox"
        );
        assert!(out.notes.is_empty());
    }

    #[test]
    fn output_marks_install_paths_as_strong_guest_tool_findings() {
        let found = scan_paths(&MACOS_PATHS, |p| p == "/Library/Extensions/VBoxGuest.kext");
        let out = build_output(&found);
        assert_eq!(out.findings.len(), 1);
        assert_eq!(out.findings[0].technique, "Guest tools");
        assert_eq!(out.findings[0].strength, Strength::Strong);
        assert_eq!(
            out.findings[0].detail,
            "Guest tool install path \"/Library/Extensions/VBoxGuest.kext\" indicates VirtualBox"
        );
    }
}
