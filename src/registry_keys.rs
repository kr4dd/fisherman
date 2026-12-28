// src/registry_keys.rs
//! Registry keys left behind by hypervisor guest tools and virtual hardware.
//!
//! Guest additions, integration services and virtual ACPI tables create
//! well-known keys under HKEY_LOCAL_MACHINE. Only keys that exist inside a
//! guest are listed: host-side keys such as VirtualBox's `Oracle\VirtualBox`
//! or its `VBoxDrv` service are left out so a host is not flagged.

use crate::report::{CheckOutput, Strength};

const TITLE: &str = "Checking guest tool registry keys";

/// Registry keys under HKEY_LOCAL_MACHINE: (key path, product).
pub const KEYS: [(&str, &str); 14] = [
    (r"SOFTWARE\Oracle\VirtualBox Guest Additions", "VirtualBox"),
    (r"HARDWARE\ACPI\DSDT\VBOX__", "VirtualBox"),
    (r"HARDWARE\ACPI\FADT\VBOX__", "VirtualBox"),
    (r"HARDWARE\ACPI\RSDT\VBOX__", "VirtualBox"),
    (r"SYSTEM\CurrentControlSet\Services\VBoxGuest", "VirtualBox"),
    (r"SYSTEM\CurrentControlSet\Services\VBoxMouse", "VirtualBox"),
    (
        r"SYSTEM\CurrentControlSet\Services\VBoxService",
        "VirtualBox",
    ),
    (r"SYSTEM\CurrentControlSet\Services\VBoxSF", "VirtualBox"),
    (r"SYSTEM\CurrentControlSet\Services\VBoxVideo", "VirtualBox"),
    (r"SOFTWARE\VMware, Inc.\VMware Tools", "VMware"),
    (r"SYSTEM\CurrentControlSet\Services\vmci", "VMware"),
    (r"SYSTEM\CurrentControlSet\Services\vmmouse", "VMware"),
    (r"SYSTEM\CurrentControlSet\Services\vmhgfs", "VMware"),
    (
        r"SOFTWARE\Microsoft\Virtual Machine\Guest\Parameters",
        "Microsoft Hyper-V",
    ),
];

/// A registry key that exists on this machine and belongs to a hypervisor.
#[derive(Debug, PartialEq, Eq)]
pub struct KeyFinding {
    pub key: &'static str,
    pub product: &'static str,
}

/// Return every known key for which `exists` is true.
pub fn scan<F: Fn(&str) -> bool>(exists: F) -> Vec<KeyFinding> {
    KEYS.iter()
        .filter(|(key, _)| exists(key))
        .map(|(key, product)| KeyFinding { key, product })
        .collect()
}

/// Turn the key findings into a check output. A guest tool key is strong evidence.
pub fn build_output(findings: &[KeyFinding]) -> CheckOutput {
    let mut out = CheckOutput::new(TITLE);
    if findings.is_empty() {
        out.note("No hypervisor registry keys found");
    }
    for f in findings {
        out.vm(
            "Registry keys",
            Strength::Strong,
            format!("Registry key HKLM\\{} indicates {}", f.key, f.product),
        );
    }
    out
}

/// Look for guest tool registry keys.
#[cfg(target_os = "windows")]
pub fn collect_registry_keys() -> CheckOutput {
    use winreg::enums::HKEY_LOCAL_MACHINE;
    use winreg::RegKey;

    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    build_output(&scan(|path| hklm.open_subkey(path).is_ok()))
}

/// Registry checks only exist on Windows.
#[cfg(not(target_os = "windows"))]
pub fn collect_registry_keys() -> CheckOutput {
    let mut out = CheckOutput::new(TITLE);
    out.note("Registry key detection not supported on this OS");
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::Kind;
    use std::collections::HashSet;

    #[test]
    fn finds_nothing_on_clean_system() {
        assert!(scan(|_| false).is_empty());
    }

    #[test]
    fn reports_virtualbox_guest_additions() {
        let findings = scan(|p| p == r"SOFTWARE\Oracle\VirtualBox Guest Additions");
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].product, "VirtualBox");
    }

    #[test]
    fn reports_vmware_tools_and_hyperv_guest_keys() {
        let findings = scan(|p| {
            p == r"SOFTWARE\VMware, Inc.\VMware Tools"
                || p == r"SOFTWARE\Microsoft\Virtual Machine\Guest\Parameters"
        });
        let products: Vec<&str> = findings.iter().map(|f| f.product).collect();
        assert_eq!(products, vec!["VMware", "Microsoft Hyper-V"]);
    }

    #[test]
    fn host_side_virtualbox_keys_are_not_listed() {
        for (key, _) in KEYS.iter() {
            assert_ne!(*key, r"SOFTWARE\Oracle\VirtualBox");
            assert!(!key.ends_with(r"Services\VBoxDrv"));
        }
    }

    #[test]
    fn keys_are_unique_and_labelled() {
        let mut seen = HashSet::new();
        for (key, product) in KEYS.iter() {
            assert!(!product.is_empty());
            assert!(seen.insert(*key), "{} listed twice", key);
        }
    }

    #[test]
    fn output_without_findings_has_a_note_and_no_findings() {
        let out = build_output(&[]);
        assert!(out.findings.is_empty());
        assert_eq!(
            out.notes,
            vec!["No hypervisor registry keys found".to_string()]
        );
    }

    #[test]
    fn output_marks_each_key_as_a_strong_vm_finding() {
        let found = scan(|p| p == r"SOFTWARE\VMware, Inc.\VMware Tools");
        let out = build_output(&found);
        assert_eq!(out.findings.len(), 1);
        assert_eq!(out.findings[0].technique, "Registry keys");
        assert_eq!(out.findings[0].strength, Strength::Strong);
        assert_eq!(out.findings[0].kind, Kind::Vm);
        assert!(out.findings[0].detail.contains("VMware"));
    }
}
