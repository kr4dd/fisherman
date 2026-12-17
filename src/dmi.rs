// src/dmi.rs
//! Firmware (SMBIOS/DMI) based VM detection.
//!
//! Hypervisors expose emulated firmware tables whose vendor and product
//! strings usually name the hypervisor ("VirtualBox", "VMware, Inc.",
//! "QEMU Standard PC", ...). Unlike process names or the CPUID vendor ID,
//! these strings are often left untouched even when a hypervisor hides
//! its CPUID signature.

/// DMI fields inspected on Linux (files under /sys/class/dmi/id/).
pub const DMI_FIELDS: [&str; 6] = [
    "sys_vendor",
    "product_name",
    "product_version",
    "board_vendor",
    "board_name",
    "bios_vendor",
];

/// Registry values under HKLM\HARDWARE\DESCRIPTION\System\BIOS that mirror SMBIOS strings.
pub const WINDOWS_BIOS_VALUES: [&str; 7] = [
    "SystemManufacturer",
    "SystemProductName",
    "SystemVersion",
    "BaseBoardManufacturer",
    "BaseBoardProduct",
    "BIOSVendor",
    "BIOSVersion",
];

/// Lowercase substrings that indicate a virtual machine, with the product name.
const MARKERS: [(&str, &str); 10] = [
    ("virtualbox", "VirtualBox"),
    ("innotek", "VirtualBox"),
    ("vmware", "VMware"),
    ("qemu", "QEMU"),
    ("seabios", "QEMU (SeaBIOS)"),
    ("kvm", "KVM"),
    ("bochs", "Bochs"),
    ("xen", "Xen"),
    ("parallels", "Parallels"),
    ("virtual machine", "Microsoft Hyper-V"),
];

/// A DMI field whose value matched a known VM marker.
#[derive(Debug, PartialEq, Eq)]
pub struct DmiFinding {
    pub field: String,
    pub value: String,
    pub product: &'static str,
}

/// Return the product name if `value` contains a known VM marker.
pub fn match_marker(value: &str) -> Option<&'static str> {
    let lower = value.to_lowercase();
    MARKERS
        .iter()
        .find(|(marker, _)| lower.contains(marker))
        .map(|(_, product)| *product)
}

/// Scan (field, value) pairs and return every field that matches a marker.
pub fn scan(fields: &[(String, String)]) -> Vec<DmiFinding> {
    fields
        .iter()
        .filter_map(|(field, value)| {
            match_marker(value).map(|product| DmiFinding {
                field: field.clone(),
                value: value.clone(),
                product,
            })
        })
        .collect()
}

/// Print the scan result for the collected fields.
#[cfg_attr(
    not(any(target_os = "linux", target_os = "windows")),
    allow(dead_code)
)]
fn report(fields: &[(String, String)]) {
    if fields.is_empty() {
        println!("[*] DMI information not available");
        return;
    }

    let findings = scan(fields);
    if findings.is_empty() {
        println!("[*] No VM markers found in DMI strings");
    }
    for f in findings {
        println!(
            "[*] DMI {} = \"{}\" indicates {}",
            f.field, f.value, f.product
        );
    }
}

/// Read DMI strings from sysfs and report VM markers.
#[cfg(target_os = "linux")]
pub fn detect_dmi() {
    let mut fields: Vec<(String, String)> = Vec::new();

    for name in DMI_FIELDS {
        let path = format!("/sys/class/dmi/id/{}", name);
        if let Ok(content) = std::fs::read_to_string(&path) {
            fields.push((name.to_string(), content.trim().to_string()));
        }
    }

    report(&fields);
}

/// Read SMBIOS strings from the registry and report VM markers.
#[cfg(target_os = "windows")]
pub fn detect_dmi() {
    use winreg::enums::HKEY_LOCAL_MACHINE;
    use winreg::RegKey;

    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let key = match hklm.open_subkey(r"HARDWARE\DESCRIPTION\System\BIOS") {
        Ok(key) => key,
        Err(_) => {
            println!("[*] DMI information not available");
            return;
        }
    };

    let fields: Vec<(String, String)> = WINDOWS_BIOS_VALUES
        .iter()
        .filter_map(|name| {
            key.get_value::<String, _>(name)
                .ok()
                .map(|value| (name.to_string(), value.trim().to_string()))
        })
        .collect();

    report(&fields);
}

/// DMI detection is only implemented for Linux and Windows for now.
#[cfg(not(any(target_os = "linux", target_os = "windows")))]
pub fn detect_dmi() {
    println!("[*] DMI detection not supported on this OS yet");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_known_hypervisors() {
        assert_eq!(match_marker("innotek GmbH"), Some("VirtualBox"));
        assert_eq!(match_marker("VirtualBox"), Some("VirtualBox"));
        assert_eq!(match_marker("VMware, Inc."), Some("VMware"));
        assert_eq!(
            match_marker("QEMU Standard PC (i440FX + PIIX, 1996)"),
            Some("QEMU")
        );
        assert_eq!(match_marker("Virtual Machine"), Some("Microsoft Hyper-V"));
        assert_eq!(match_marker("Bochs"), Some("Bochs"));
    }

    #[test]
    fn ignores_physical_hardware() {
        assert_eq!(match_marker("Dell Inc."), None);
        assert_eq!(match_marker("LENOVO"), None);
        assert_eq!(match_marker("ASUSTeK COMPUTER INC."), None);
        assert_eq!(match_marker("American Megatrends Inc."), None);
    }

    #[test]
    fn scan_reports_only_matching_fields() {
        let fields = vec![
            ("sys_vendor".to_string(), "QEMU".to_string()),
            ("board_vendor".to_string(), "Dell Inc.".to_string()),
        ];
        let findings = scan(&fields);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].field, "sys_vendor");
        assert_eq!(findings[0].product, "QEMU");
    }

    #[test]
    fn windows_values_cover_vendor_product_and_bios() {
        assert!(WINDOWS_BIOS_VALUES.contains(&"SystemManufacturer"));
        assert!(WINDOWS_BIOS_VALUES.contains(&"SystemProductName"));
        assert!(WINDOWS_BIOS_VALUES.contains(&"BIOSVendor"));
    }
}
