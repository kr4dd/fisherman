// src/windows_hardware.rs
//! Virtual disk and network adapter names found in the Windows registry.
//!
//! Disks are read from the device instance names under
//! `Enum\SCSI`, `Enum\IDE` and `Enum\NVME`. Adapters are read from the
//! `DriverDesc` value of the network device class. Host-side adapters such as
//! "VirtualBox Host-Only Ethernet Adapter" or "VMware Virtual Ethernet Adapter"
//! are left out because they exist on hosts too.

use crate::report::{CheckOutput, Strength};

const TITLE: &str = "Checking virtual disk and adapter names";

/// Lowercase patterns matched against normalised disk names: (pattern, product).
pub const DISK_PATTERNS: [(&str, &str); 7] = [
    ("vbox", "VirtualBox"),
    ("vmware", "VMware"),
    ("qemu", "QEMU/KVM"),
    ("virtio", "QEMU/KVM (virtio)"),
    ("prod virtual disk", "Microsoft Hyper-V"),
    ("xen", "Xen"),
    ("parallels", "Parallels"),
];

/// Lowercase patterns matched against adapter descriptions: (pattern, product).
pub const ADAPTER_PATTERNS: [(&str, &str); 4] = [
    ("virtio", "QEMU/KVM (virtio)"),
    ("vmxnet", "VMware"),
    ("xen", "Xen"),
    ("parallels", "Parallels"),
];

#[derive(Debug, PartialEq, Eq)]
pub struct HardwareFinding {
    pub name: String,
    pub product: &'static str,
}

/// Registry names use `_` and `&` as separators; turn them into spaces.
fn normalise(name: &str) -> String {
    name.to_lowercase().replace(['_', '&'], " ")
}

fn scan(names: &[String], patterns: &[(&'static str, &'static str)]) -> Vec<HardwareFinding> {
    names
        .iter()
        .filter_map(|name| {
            let norm = normalise(name);
            patterns
                .iter()
                .find(|(pat, _)| norm.contains(pat))
                .map(|(_, product)| HardwareFinding {
                    name: name.clone(),
                    product,
                })
        })
        .collect()
}

pub fn scan_disks(names: &[String]) -> Vec<HardwareFinding> {
    scan(names, &DISK_PATTERNS)
}

pub fn scan_adapters(descriptions: &[String]) -> Vec<HardwareFinding> {
    scan(descriptions, &ADAPTER_PATTERNS)
}

fn add_findings(out: &mut CheckOutput, kind: &str, findings: &[HardwareFinding]) {
    if findings.is_empty() {
        out.note(format!("No virtual {} names found", kind));
    }
    for f in findings {
        out.vm(
            "Windows hardware",
            Strength::Strong,
            format!("Virtual {} {} indicates {}", kind, f.name, f.product),
        );
    }
}

/// Turn the disk and adapter findings into a check output. A virtual device
/// name is strong evidence.
pub fn build_output(disks: &[HardwareFinding], adapters: &[HardwareFinding]) -> CheckOutput {
    let mut out = CheckOutput::new(TITLE);
    add_findings(&mut out, "disk", disks);
    add_findings(&mut out, "network adapter", adapters);
    out
}

#[cfg(target_os = "windows")]
pub fn collect_windows_hardware() -> CheckOutput {
    use winreg::enums::HKEY_LOCAL_MACHINE;
    use winreg::RegKey;

    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);

    let mut disk_names = Vec::new();
    for bus in ["SCSI", "IDE", "NVME"] {
        let path = format!(r"SYSTEM\CurrentControlSet\Enum\{}", bus);
        if let Ok(key) = hklm.open_subkey(path) {
            disk_names.extend(key.enum_keys().flatten());
        }
    }

    let mut adapter_names = Vec::new();
    let class = r"SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}";
    if let Ok(key) = hklm.open_subkey(class) {
        for sub in key.enum_keys().flatten() {
            if let Ok(entry) = key.open_subkey(&sub) {
                if let Ok(desc) = entry.get_value::<String, _>("DriverDesc") {
                    adapter_names.push(desc);
                }
            }
        }
    }

    build_output(&scan_disks(&disk_names), &scan_adapters(&adapter_names))
}

#[cfg(not(target_os = "windows"))]
pub fn collect_windows_hardware() -> CheckOutput {
    let mut out = CheckOutput::new(TITLE);
    out.note("Windows disk and adapter detection not supported on this OS");
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::Kind;

    fn v(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn clean_hardware_has_no_findings() {
        assert!(scan_disks(&v(&["Disk&Ven_Samsung&Prod_SSD_980_PRO"])).is_empty());
        assert!(scan_adapters(&v(&["Intel(R) Ethernet Connection I219-V"])).is_empty());
    }

    #[test]
    fn finds_virtualbox_and_vmware_disks() {
        let f = scan_disks(&v(&[
            "Disk&Ven_VBOX&Prod_HARDDISK",
            "Disk&Ven_VMware_&Prod_VMware_Virtual_S",
        ]));
        let products: Vec<&str> = f.iter().map(|x| x.product).collect();
        assert_eq!(products, vec!["VirtualBox", "VMware"]);
    }

    #[test]
    fn finds_qemu_virtio_and_hyperv_disks() {
        let f = scan_disks(&v(&[
            "Disk&Ven_QEMU&Prod_HARDDISK",
            "Disk&Ven_Red_Hat&Prod_VirtIO",
            "Disk&Ven_Msft&Prod_Virtual_Disk",
        ]));
        let products: Vec<&str> = f.iter().map(|x| x.product).collect();
        assert_eq!(
            products,
            vec!["QEMU/KVM", "QEMU/KVM (virtio)", "Microsoft Hyper-V"]
        );
    }

    #[test]
    fn finds_guest_adapters() {
        let f = scan_adapters(&v(&[
            "Red Hat VirtIO Ethernet Adapter",
            "vmxnet3 Ethernet Adapter",
        ]));
        assert_eq!(f.len(), 2);
    }

    #[test]
    fn host_side_adapters_are_not_flagged() {
        let f = scan_adapters(&v(&[
            "VirtualBox Host-Only Ethernet Adapter",
            "VMware Virtual Ethernet Adapter for VMnet8",
        ]));
        assert!(f.is_empty());
    }

    #[test]
    fn output_without_findings_has_a_note_for_each_kind() {
        let out = build_output(&[], &[]);
        assert!(out.findings.is_empty());
        assert_eq!(
            out.notes,
            vec![
                "No virtual disk names found".to_string(),
                "No virtual network adapter names found".to_string(),
            ]
        );
    }

    #[test]
    fn output_marks_disks_and_adapters_as_strong_findings() {
        let disks = scan_disks(&v(&["Disk&Ven_VBOX&Prod_HARDDISK"]));
        let adapters = scan_adapters(&v(&["vmxnet3 Ethernet Adapter"]));
        let out = build_output(&disks, &adapters);
        assert_eq!(out.findings.len(), 2);
        assert!(out.notes.is_empty());
        assert!(out.findings.iter().all(|f| {
            f.technique == "Windows hardware"
                && f.strength == Strength::Strong
                && f.kind == Kind::Vm
        }));
        assert_eq!(
            out.findings[0].detail,
            "Virtual disk Disk&Ven_VBOX&Prod_HARDDISK indicates VirtualBox"
        );
        assert_eq!(
            out.findings[1].detail,
            "Virtual network adapter vmxnet3 Ethernet Adapter indicates VMware"
        );
    }

    #[test]
    fn a_clean_disk_list_still_reports_adapter_hits() {
        let adapters = scan_adapters(&v(&["Red Hat VirtIO Ethernet Adapter"]));
        let out = build_output(&[], &adapters);
        assert_eq!(out.findings.len(), 1);
        assert_eq!(out.notes, vec!["No virtual disk names found".to_string()]);
    }
}
