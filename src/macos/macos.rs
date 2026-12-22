// src/macos/macos.rs
//! macOS VM detection using `sysctl` and `ioreg`. The command output is parsed
//! by small pure functions so they can be unit tested on any OS.

use std::process::Command;

/// Lowercase markers found in the hardware model and I/O Kit platform device
/// of macOS guests: (marker, product, whole_word). Short markers must match a
/// whole word to avoid hits inside unrelated strings.
const MARKERS: [(&str, &str, bool); 9] = [
    ("vmware", "VMware", false),
    ("virtualbox", "VirtualBox", false),
    ("innotek", "VirtualBox", false),
    ("parallels", "Parallels", false),
    ("qemu", "QEMU", false),
    ("virtualmac", "Apple Virtualization", false),
    ("apple virtual machine", "Apple Virtualization", false),
    ("vma2macosap", "Apple Virtualization", false),
    ("xen", "Xen", true),
];

/// `IOPlatformExpertDevice` properties checked for hypervisor markers.
pub const PLATFORM_KEYS: [&str; 4] = ["board-id", "model", "manufacturer", "product-name"];

/// Run a command and return its trimmed stdout, or None if it failed.
fn run(program: &str, args: &[&str]) -> Option<String> {
    let out = Command::new(program).args(args).output().ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// Parse a numeric sysctl flag such as `kern.hv_vmm_present`.
pub fn parse_flag(output: &str) -> Option<bool> {
    match output.trim() {
        "1" => Some(true),
        "0" => Some(false),
        _ => None,
    }
}

/// True if the `machdep.cpu.features` list contains the VMM (hypervisor) flag.
pub fn has_vmm_feature(features: &str) -> bool {
    features.split_whitespace().any(|f| f.eq_ignore_ascii_case("VMM"))
}

/// True if `needle` appears in `haystack` with no letter or digit on either side.
fn contains_word(haystack: &str, needle: &str) -> bool {
    haystack.match_indices(needle).any(|(start, _)| {
        let before = haystack[..start].chars().next_back();
        let after = haystack[start + needle.len()..].chars().next();
        !before.is_some_and(|c| c.is_alphanumeric())
            && !after.is_some_and(|c| c.is_alphanumeric())
    })
}

/// Find a known hypervisor marker in a model string or `ioreg` output.
pub fn match_marker(text: &str) -> Option<&'static str> {
    let lower = text.to_lowercase();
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

/// Strip the `<"...">` or `"..."` wrapper that `ioreg` puts around a value.
fn strip_value(raw: &str) -> String {
    let raw = raw.trim();
    let raw = raw
        .strip_prefix('<')
        .and_then(|v| v.strip_suffix('>'))
        .unwrap_or(raw);
    raw.trim().trim_matches('"').to_string()
}

/// Return every value of the property `key` in `ioreg` output.
pub fn parse_properties(output: &str, key: &str) -> Vec<String> {
    let needle = format!("\"{}\" = ", key);
    output
        .lines()
        .filter_map(|line| {
            line.find(&needle)
                .map(|pos| strip_value(&line[pos + needle.len()..]))
        })
        .collect()
}

/// A property value that names a hypervisor.
#[derive(Debug, PartialEq, Eq)]
pub struct PropertyFinding {
    pub field: String,
    pub value: String,
    pub product: &'static str,
}

/// Check the `IOPlatformExpertDevice` properties in PLATFORM_KEYS for markers.
pub fn scan_platform(output: &str) -> Vec<PropertyFinding> {
    let mut findings = Vec::new();
    for key in PLATFORM_KEYS {
        for value in parse_properties(output, key) {
            if let Some(product) = match_marker(&value) {
                findings.push(PropertyFinding {
                    field: key.to_string(),
                    value,
                    product,
                });
            }
        }
    }
    findings
}

/// Check every `USB Vendor Name` in `IOUSBHostDevice` output for markers.
pub fn scan_usb_vendors(output: &str) -> Vec<PropertyFinding> {
    let mut findings: Vec<PropertyFinding> = Vec::new();
    for value in parse_properties(output, "USB Vendor Name") {
        if let Some(product) = match_marker(&value) {
            if !findings.iter().any(|f| f.value == value) {
                findings.push(PropertyFinding {
                    field: "USB Vendor Name".to_string(),
                    value,
                    product,
                });
            }
        }
    }
    findings
}

/// True if `IOPlatformSerialNumber` is empty or "0", a placeholder some hypervisors use.
pub fn has_placeholder_serial(output: &str) -> bool {
    parse_properties(output, "IOPlatformSerialNumber")
        .iter()
        .any(|serial| serial.is_empty() || serial == "0")
}

/// Product named by `hw.model` or the `IOPlatformExpertDevice` registry entry.
fn product_from_system() -> Option<&'static str> {
    if let Some(product) = run("sysctl", &["-n", "hw.model"]).and_then(|m| match_marker(&m)) {
        return Some(product);
    }
    run("ioreg", &["-rd1", "-c", "IOPlatformExpertDevice"]).and_then(|o| match_marker(&o))
}

fn report_product(wanted: &str) {
    match product_from_system() {
        Some(product) if product == wanted => {
            println!("[*] Hardware model or I/O Kit platform device indicates {}", product)
        }
        _ => println!("[*] No {} marker in the hardware model or I/O Kit platform device", wanted),
    }
}

pub fn detect_vbox_usage() {
    report_product("VirtualBox");
}

pub fn detect_vmware_usage() {
    report_product("VMware");
}

/// Detect a hypervisor through `kern.hv_vmm_present` and the CPU VMM flag.
pub fn detect_hypervisor_based_on_cpuid() {
    let present = run("sysctl", &["-n", "kern.hv_vmm_present"]).and_then(|o| parse_flag(&o));
    let vmm_flag = run("sysctl", &["-n", "machdep.cpu.features"]).map(|f| has_vmm_feature(&f));

    if present == Some(true) {
        println!("[*] kern.hv_vmm_present is 1: running under a hypervisor");
    }
    if vmm_flag == Some(true) {
        println!("[*] CPU features list the VMM flag: running under a hypervisor");
    }
    if present != Some(true) && vmm_flag != Some(true) {
        println!("[*] No hypervisor flag from sysctl");
    }
}

/// Report hypervisor markers in the `IOPlatformExpertDevice` fields and USB vendor names.
pub fn detect_platform_fields() {
    let platform = run("ioreg", &["-rd1", "-c", "IOPlatformExpertDevice"]);
    let usb = run("ioreg", &["-rd1", "-c", "IOUSBHostDevice"]);

    if platform.is_none() && usb.is_none() {
        println!("[*] I/O Kit information not available");
        return;
    }

    let platform = platform.unwrap_or_default();
    let usb = usb.unwrap_or_default();

    let mut findings = scan_platform(&platform);
    findings.extend(scan_usb_vendors(&usb));
    let placeholder = has_placeholder_serial(&platform);

    if findings.is_empty() && !placeholder {
        println!("[*] No VM markers in I/O Kit platform fields or USB vendor names");
    }
    for f in findings {
        println!(
            "[*] I/O Kit {} = \"{}\" indicates {}",
            f.field, f.value, f.product
        );
    }
    if placeholder {
        println!("[*] IOPlatformSerialNumber is empty or \"0\", a placeholder some hypervisors use");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const REAL_MAC: &str = r#"
    "IOPlatformSerialNumber" = "C07T40BYG1J2"
    "board-id" = <"Mac-87C4F04823D6BACF">
    "model" = <"MacBookPro14,3">
    "manufacturer" = <"Apple Inc.">
    "product-name" = <"MacBook Pro">
"#;

    const VBOX_GUEST: &str = r#"
    "IOPlatformSerialNumber" = "0"
    "board-id" = <"VirtualBox">
    "model" = <"iMac11,3">
    "manufacturer" = <"innotek GmbH">
"#;

    const APPLE_VM: &str = r#"
    "IOPlatformSerialNumber" = "ZXV7VJ4F7X"
    "board-id" = <"VMA2MACOSAP">
    "model" = <"VirtualMac2,1">
    "product-name" = <"Apple Virtual Machine 1">
"#;

    #[test]
    fn parses_sysctl_flags() {
        assert_eq!(parse_flag("1\n"), Some(true));
        assert_eq!(parse_flag("0"), Some(false));
        assert_eq!(parse_flag(""), None);
        assert_eq!(parse_flag("yes"), None);
    }

    #[test]
    fn finds_vmm_feature_as_whole_token() {
        assert!(has_vmm_feature("FPU VME DE VMM SSE"));
        assert!(has_vmm_feature("fpu vmm"));
        assert!(!has_vmm_feature("FPU VME DE SSE"));
        assert!(!has_vmm_feature("VMX SMX"));
        assert!(!has_vmm_feature(""));
    }

    #[test]
    fn matches_known_models() {
        assert_eq!(match_marker("VMware7,1"), Some("VMware"));
        assert_eq!(match_marker("Parallels-ARM"), Some("Parallels"));
        assert_eq!(match_marker("VirtualMac2,1"), Some("Apple Virtualization"));
        assert_eq!(match_marker("\"manufacturer\" = <\"innotek GmbH\">"), Some("VirtualBox"));
    }

    #[test]
    fn ignores_real_mac_models() {
        assert_eq!(match_marker("MacBookPro18,3"), None);
        assert_eq!(match_marker("Mac14,2"), None);
        assert_eq!(match_marker("iMac20,1"), None);
        assert_eq!(match_marker(""), None);
    }

    #[test]
    fn xen_matches_whole_words_only() {
        assert_eq!(match_marker("Xen"), Some("Xen"));
        assert_eq!(match_marker("\"model\" = <\"Xen HVM\">"), Some("Xen"));
        assert_eq!(match_marker("Xenon Systems"), None);
        assert_eq!(match_marker("Dexen Corp"), None);
        assert_eq!(match_marker("xen2"), None);
    }

    #[test]
    fn markers_are_lowercase_and_labelled() {
        for (marker, product, _) in MARKERS.iter() {
            assert_eq!(*marker, marker.to_lowercase());
            assert!(!product.is_empty());
        }
    }

    #[test]
    fn parses_quoted_and_angle_bracket_values() {
        assert_eq!(
            parse_properties(REAL_MAC, "IOPlatformSerialNumber"),
            vec!["C07T40BYG1J2"]
        );
        assert_eq!(
            parse_properties(REAL_MAC, "board-id"),
            vec!["Mac-87C4F04823D6BACF"]
        );
        assert!(parse_properties(REAL_MAC, "missing-key").is_empty());
    }

    #[test]
    fn real_mac_platform_has_no_findings() {
        assert!(scan_platform(REAL_MAC).is_empty());
        assert!(!has_placeholder_serial(REAL_MAC));
    }

    #[test]
    fn virtualbox_guest_fields_are_found() {
        let findings = scan_platform(VBOX_GUEST);
        let fields: Vec<&str> = findings.iter().map(|f| f.field.as_str()).collect();
        assert_eq!(fields, vec!["board-id", "manufacturer"]);
        assert!(findings.iter().all(|f| f.product == "VirtualBox"));
        assert!(has_placeholder_serial(VBOX_GUEST));
    }

    #[test]
    fn apple_virtualization_fields_are_found() {
        let findings = scan_platform(APPLE_VM);
        assert_eq!(findings.len(), 3);
        assert!(findings.iter().all(|f| f.product == "Apple Virtualization"));
        assert!(!has_placeholder_serial(APPLE_VM));
    }

    #[test]
    fn empty_serial_counts_as_placeholder() {
        assert!(has_placeholder_serial("\"IOPlatformSerialNumber\" = \"\""));
        assert!(!has_placeholder_serial(""));
    }

    #[test]
    fn usb_vendor_names_are_matched_and_deduplicated() {
        let output = r#"
    "USB Vendor Name" = "Apple Inc."
    "USB Vendor Name" = "VirtualBox"
    "USB Vendor Name" = "VirtualBox"
    "USB Vendor Name" = "VMware, Inc."
"#;
        let findings = scan_usb_vendors(output);
        let products: Vec<&str> = findings.iter().map(|f| f.product).collect();
        assert_eq!(products, vec!["VirtualBox", "VMware"]);
        assert!(scan_usb_vendors("\"USB Vendor Name\" = \"Apple, Inc.\"").is_empty());
    }
}
