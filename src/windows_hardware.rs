// src/windows_hardware.rs
//! Virtual disk and network adapter names found in the Windows registry.
//!
//! Disks are read from the device instance names under
//! `Enum\SCSI`, `Enum\IDE` and `Enum\NVME`. Adapters are read from the
//! `DriverDesc` value of the network device class. Host-side adapters such as
//! "VirtualBox Host-Only Ethernet Adapter" or "VMware Virtual Ethernet Adapter"
//! are left out because they exist on hosts too.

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
                .map(|(_, product)| HardwareFinding { name: name.clone(), product })
        })
        .collect()
}

pub fn scan_disks(names: &[String]) -> Vec<HardwareFinding> {
    scan(names, &DISK_PATTERNS)
}

pub fn scan_adapters(descriptions: &[String]) -> Vec<HardwareFinding> {
    scan(descriptions, &ADAPTER_PATTERNS)
}

#[cfg(target_os = "windows")]
pub fn detect_windows_hardware() {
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

    report("disk", scan_disks(&disk_names));
    report("network adapter", scan_adapters(&adapter_names));
}

#[cfg(target_os = "windows")]
fn report(kind: &str, findings: Vec<HardwareFinding>) {
    if findings.is_empty() {
        println!("[*] No virtual {} names found", kind);
    }
    for f in findings {
        println!("[*] Virtual {} {} indicates {}", kind, f.name, f.product);
    }
}

#[cfg(not(target_os = "windows"))]
pub fn detect_windows_hardware() {
    println!("[*] Windows disk and adapter detection not supported on this OS");
}

#[cfg(test)]
mod tests {
    use super::*;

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
        assert_eq!(products, vec!["QEMU/KVM", "QEMU/KVM (virtio)", "Microsoft Hyper-V"]);
    }

    #[test]
    fn finds_guest_adapters() {
        let f = scan_adapters(&v(&["Red Hat VirtIO Ethernet Adapter", "vmxnet3 Ethernet Adapter"]));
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
}
