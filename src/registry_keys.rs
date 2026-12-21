// src/registry_keys.rs
//! Registry keys left behind by hypervisor guest tools and virtual hardware.
//!
//! Guest additions, integration services and virtual ACPI tables create
//! well-known keys under HKEY_LOCAL_MACHINE. Only keys that exist inside a
//! guest are listed: host-side keys such as VirtualBox's `Oracle\VirtualBox`
//! or its `VBoxDrv` service are left out so a host is not flagged.

/// Registry keys under HKEY_LOCAL_MACHINE: (key path, product).
pub const KEYS: [(&str, &str); 14] = [
    (r"SOFTWARE\Oracle\VirtualBox Guest Additions", "VirtualBox"),
    (r"HARDWARE\ACPI\DSDT\VBOX__", "VirtualBox"),
    (r"HARDWARE\ACPI\FADT\VBOX__", "VirtualBox"),
    (r"HARDWARE\ACPI\RSDT\VBOX__", "VirtualBox"),
    (r"SYSTEM\CurrentControlSet\Services\VBoxGuest", "VirtualBox"),
    (r"SYSTEM\CurrentControlSet\Services\VBoxMouse", "VirtualBox"),
    (r"SYSTEM\CurrentControlSet\Services\VBoxService", "VirtualBox"),
    (r"SYSTEM\CurrentControlSet\Services\VBoxSF", "VirtualBox"),
    (r"SYSTEM\CurrentControlSet\Services\VBoxVideo", "VirtualBox"),
    (r"SOFTWARE\VMware, Inc.\VMware Tools", "VMware"),
    (r"SYSTEM\CurrentControlSet\Services\vmci", "VMware"),
    (r"SYSTEM\CurrentControlSet\Services\vmmouse", "VMware"),
    (r"SYSTEM\CurrentControlSet\Services\vmhgfs", "VMware"),
    (r"SOFTWARE\Microsoft\Virtual Machine\Guest\Parameters", "Microsoft Hyper-V"),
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

/// Look for guest tool registry keys and report the ones found.
#[cfg(target_os = "windows")]
pub fn detect_registry_keys() {
    use winreg::enums::HKEY_LOCAL_MACHINE;
    use winreg::RegKey;

    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let findings = scan(|path| hklm.open_subkey(path).is_ok());

    if findings.is_empty() {
        println!("[*] No hypervisor registry keys found");
    }
    for f in findings {
        println!("[*] Registry key HKLM\\{} indicates {}", f.key, f.product);
    }
}

/// Registry checks only exist on Windows.
#[cfg(not(target_os = "windows"))]
pub fn detect_registry_keys() {
    println!("[*] Registry key detection not supported on this OS");
}

#[cfg(test)]
mod tests {
    use super::*;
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
}
