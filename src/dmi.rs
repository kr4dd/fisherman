// src/dmi.rs
//! Firmware (SMBIOS/DMI) based VM detection.
//!
//! Hypervisors expose emulated firmware tables whose vendor and product
//! strings usually name the hypervisor ("VirtualBox", "VMware, Inc.",
//! "QEMU Standard PC", ...). Unlike process names or the CPUID vendor ID,
//! these strings are often left untouched even when a hypervisor hides
//! its CPUID signature.

/// DMI fields inspected on Linux (files under /sys/class/dmi/id/).
/// `product_serial` is only readable as root; unreadable fields are skipped.
pub const DMI_FIELDS: [&str; 11] = [
    "sys_vendor",
    "product_name",
    "product_version",
    "product_family",
    "product_serial",
    "board_vendor",
    "board_name",
    "bios_vendor",
    "bios_version",
    "chassis_vendor",
    "chassis_asset_tag",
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

/// Lowercase markers that indicate a virtual machine: (marker, product, whole_word).
/// Short markers must match a whole word to avoid hits inside unrelated strings.
const MARKERS: [(&str, &str, bool); 15] = [
    ("virtualbox", "VirtualBox", false),
    ("innotek", "VirtualBox", false),
    ("vmware", "VMware", false),
    ("qemu", "QEMU", false),
    ("seabios", "QEMU (SeaBIOS)", false),
    ("kvm", "KVM", true),
    ("bochs", "Bochs", false),
    ("xen", "Xen", true),
    ("parallels", "Parallels", false),
    ("virtual machine", "Microsoft Hyper-V", false),
    ("amazon ec2", "Amazon EC2", false),
    ("google compute engine", "Google Compute Engine", false),
    ("digitalocean", "DigitalOcean", false),
    ("openstack", "OpenStack", false),
    ("7783-7084-3265-9085-8269-3286-77", "Microsoft Azure", false),
];

/// A DMI field whose value matched a known VM marker.
#[derive(Debug, PartialEq, Eq)]
pub struct DmiFinding {
    pub field: String,
    pub value: String,
    pub product: &'static str,
}

/// True if `needle` appears in `haystack` with no letter or digit on either side.
fn contains_word(haystack: &str, needle: &str) -> bool {
    haystack.match_indices(needle).any(|(start, _)| {
        let before = haystack[..start].chars().next_back();
        let after = haystack[start + needle.len()..].chars().next();
        !before.map_or(false, |c| c.is_alphanumeric())
            && !after.map_or(false, |c| c.is_alphanumeric())
    })
}

/// Return the product name if `value` contains a known VM marker.
pub fn match_marker(value: &str) -> Option<&'static str> {
    let lower = value.to_lowercase();
    MARKERS
        .iter()
        .find(|(marker, _, whole_word)| {
            if *whole_word {
                contains_word(&lower, marker)
            } else {
                lower.contains(marker)
            }
        })
        .map(|(_, product, _)| *product)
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
    use std::collections::HashSet;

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
    fn short_markers_match_whole_words() {
        assert_eq!(match_marker("Xen"), Some("Xen"));
        assert_eq!(match_marker("Xen HVM domU"), Some("Xen"));
        assert_eq!(match_marker("4.11.3-xen"), Some("Xen"));
        assert_eq!(match_marker("KVM"), Some("KVM"));
        assert_eq!(match_marker("Standard PC (KVM)"), Some("KVM"));
    }

    #[test]
    fn short_markers_ignore_substrings() {
        assert_eq!(match_marker("Xenon Systems"), None);
        assert_eq!(match_marker("Dexen Corp"), None);
        assert_eq!(match_marker("AKVMA Board"), None);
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

    #[test]
    fn matches_cloud_platform_strings() {
        assert_eq!(match_marker("Amazon EC2"), Some("Amazon EC2"));
        assert_eq!(
            match_marker("Google Compute Engine"),
            Some("Google Compute Engine")
        );
        assert_eq!(match_marker("DigitalOcean"), Some("DigitalOcean"));
        assert_eq!(match_marker("OpenStack Nova"), Some("OpenStack"));
    }

    #[test]
    fn matches_azure_chassis_asset_tag() {
        assert_eq!(
            match_marker("7783-7084-3265-9085-8269-3286-77"),
            Some("Microsoft Azure")
        );
        assert_eq!(match_marker("7783-7084-3265-9085-8269-3286-78"), None);
    }

    #[test]
    fn cloud_markers_ignore_similar_vendors() {
        assert_eq!(match_marker("Google"), None);
        assert_eq!(match_marker("Amazon.com"), None);
        assert_eq!(match_marker("No Asset Tag"), None);
        assert_eq!(match_marker("Ocean Systems"), None);
    }

    #[test]
    fn vmware_serial_and_qemu_bios_version_match() {
        assert_eq!(
            match_marker("VMware-56 4d 2f 7a 11 22 33 44-55 66"),
            Some("VMware")
        );
        assert_eq!(
            match_marker("rel-1.16.2-0-gea1b7a073390-prebuilt.qemu.org"),
            Some("QEMU")
        );
    }

    #[test]
    fn linux_fields_include_chassis_bios_and_family() {
        for name in [
            "chassis_vendor",
            "chassis_asset_tag",
            "bios_version",
            "product_family",
            "product_serial",
        ] {
            assert!(DMI_FIELDS.contains(&name), "{} missing", name);
        }
    }

    #[test]
    fn linux_fields_are_unique() {
        let mut seen = HashSet::new();
        for name in DMI_FIELDS.iter() {
            assert!(seen.insert(*name), "{} listed twice", name);
        }
    }
}
