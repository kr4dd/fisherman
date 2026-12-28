// src/macos/macos.rs
//! macOS VM detection using `sysctl` and `ioreg`. The command output is parsed
//! by small pure functions so they can be unit tested on any OS.

use crate::report::{CheckOutput, Strength};
use std::process::Command;

/// Technique name of the hardware model and I/O Kit platform checks. It is the
/// same as the firmware check on the other OSes, so one piece of evidence is
/// not counted twice.
const DMI_TECHNIQUE: &str = "DMI";

/// Field name used for USB vendor names in the platform check.
const USB_FIELD: &str = "USB Vendor Name";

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

/// Products with their own check (`detect_vbox` and `detect_vmware`). A hardware
/// model that names any other product is reported by the hypervisor check, so
/// no model is reported twice.
const DEDICATED_PRODUCTS: [&str; 2] = ["VirtualBox", "VMware"];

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
    features
        .split_whitespace()
        .any(|f| f.eq_ignore_ascii_case("VMM"))
}

/// True if `needle` appears in `haystack` with no letter or digit on either side.
fn contains_word(haystack: &str, needle: &str) -> bool {
    haystack.match_indices(needle).any(|(start, _)| {
        let before = haystack[..start].chars().next_back();
        let after = haystack[start + needle.len()..].chars().next();
        !before.is_some_and(|c| c.is_alphanumeric()) && !after.is_some_and(|c| c.is_alphanumeric())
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
    for value in parse_properties(output, USB_FIELD) {
        if let Some(product) = match_marker(&value) {
            if !findings.iter().any(|f| f.value == value) {
                findings.push(PropertyFinding {
                    field: USB_FIELD.to_string(),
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

/// Report the hardware model result for `wanted`. A model or platform device
/// that names a hypervisor is strong evidence.
pub fn build_product_output(
    title: &'static str,
    wanted: &str,
    product: Option<&str>,
) -> CheckOutput {
    let mut out = CheckOutput::new(title);
    match product {
        Some(found) if found == wanted => {
            out.vm(
                DMI_TECHNIQUE,
                Strength::Strong,
                format!(
                    "Hardware model or I/O Kit platform device indicates {}",
                    found
                ),
            );
        }
        _ => {
            out.note(format!(
                "No {} marker in the hardware model or I/O Kit platform device",
                wanted
            ));
        }
    }
    out
}

/// Report `kern.hv_vmm_present`, the CPU VMM flag and a hardware model that
/// names a product without its own check (Parallels, QEMU, Xen or Apple
/// Virtualization). All of them are strong evidence.
pub fn build_hypervisor_output(
    present: Option<bool>,
    vmm_flag: Option<bool>,
    product: Option<&str>,
) -> CheckOutput {
    let mut out = CheckOutput::new("Checking hypervisor based on CPUID");

    if present == Some(true) {
        out.vm(
            crate::cpuid_vendor::TECHNIQUE,
            Strength::Strong,
            "kern.hv_vmm_present is 1: running under a hypervisor",
        );
    }
    if vmm_flag == Some(true) {
        out.vm(
            crate::cpuid_vendor::TECHNIQUE,
            Strength::Strong,
            "CPU features list the VMM flag: running under a hypervisor",
        );
    }
    if present != Some(true) && vmm_flag != Some(true) {
        out.note("No hypervisor flag from sysctl");
    }

    match product {
        Some(found) if !DEDICATED_PRODUCTS.contains(&found) => {
            out.vm(
                DMI_TECHNIQUE,
                Strength::Strong,
                format!(
                    "Hardware model or I/O Kit platform device indicates {}",
                    found
                ),
            );
        }
        _ => {
            out.note("No Parallels, QEMU, Xen or Apple Virtualization marker in the hardware model or I/O Kit platform device");
        }
    }
    out
}

/// Report hypervisor markers in the `IOPlatformExpertDevice` fields and USB
/// vendor names. Platform fields are strong evidence. USB vendor names and a
/// placeholder serial number are weak, since a host with hypervisor software
/// installed can show them too.
pub fn build_platform_output(platform: Option<&str>, usb: Option<&str>) -> CheckOutput {
    let mut out = CheckOutput::new("Checking DMI/SMBIOS firmware strings");

    if platform.is_none() && usb.is_none() {
        out.note("I/O Kit information not available");
        return out;
    }

    let platform = platform.unwrap_or_default();
    let usb = usb.unwrap_or_default();

    let mut findings = scan_platform(platform);
    findings.extend(scan_usb_vendors(usb));
    let placeholder = has_placeholder_serial(platform);

    if findings.is_empty() && !placeholder {
        out.note("No VM markers in I/O Kit platform fields or USB vendor names");
    }
    for f in findings {
        let strength = if f.field == USB_FIELD {
            Strength::Weak
        } else {
            Strength::Strong
        };
        out.vm(
            DMI_TECHNIQUE,
            strength,
            format!(
                "I/O Kit {} = \"{}\" indicates {}",
                f.field, f.value, f.product
            ),
        );
    }
    if placeholder {
        out.vm(
            "Placeholder serial",
            Strength::Weak,
            "IOPlatformSerialNumber is empty or \"0\", a placeholder some hypervisors use",
        );
    }
    out
}

pub fn detect_vbox_usage() -> CheckOutput {
    build_product_output(
        "Checking VirtualBox hardware model",
        "VirtualBox",
        product_from_system(),
    )
}

pub fn detect_vmware_usage() -> CheckOutput {
    build_product_output(
        "Checking VMware hardware model",
        "VMware",
        product_from_system(),
    )
}

/// Detect a hypervisor through `kern.hv_vmm_present` and the CPU VMM flag, and
/// report a hardware model that names Parallels, QEMU, Xen or Apple Virtualization.
pub fn detect_hypervisor_based_on_cpuid() -> CheckOutput {
    let present = run("sysctl", &["-n", "kern.hv_vmm_present"]).and_then(|o| parse_flag(&o));
    let vmm_flag = run("sysctl", &["-n", "machdep.cpu.features"]).map(|f| has_vmm_feature(&f));

    build_hypervisor_output(present, vmm_flag, product_from_system())
}

/// Report hypervisor markers in the `IOPlatformExpertDevice` fields and USB vendor names.
pub fn detect_platform_fields() -> CheckOutput {
    let platform = run("ioreg", &["-rd1", "-c", "IOPlatformExpertDevice"]);
    let usb = run("ioreg", &["-rd1", "-c", "IOUSBHostDevice"]);

    build_platform_output(platform.as_deref(), usb.as_deref())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::Kind;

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
        assert_eq!(
            match_marker("\"manufacturer\" = <\"innotek GmbH\">"),
            Some("VirtualBox")
        );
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
    fn dedicated_products_are_known_marker_products() {
        for product in DEDICATED_PRODUCTS {
            assert!(MARKERS.iter().any(|(_, p, _)| *p == product));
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

    #[test]
    fn product_output_reports_only_the_wanted_product() {
        let hit = build_product_output("t", "VirtualBox", Some("VirtualBox"));
        assert_eq!(hit.findings.len(), 1);
        assert_eq!(hit.findings[0].technique, "DMI");
        assert_eq!(hit.findings[0].strength, Strength::Strong);
        assert_eq!(hit.findings[0].kind, Kind::Vm);
        assert!(hit.notes.is_empty());

        let other = build_product_output("t", "VirtualBox", Some("VMware"));
        assert!(other.findings.is_empty());
        assert_eq!(
            other.notes,
            vec![
                "No VirtualBox marker in the hardware model or I/O Kit platform device".to_string()
            ]
        );

        let none = build_product_output("t", "VMware", None);
        assert!(none.findings.is_empty());
        assert_eq!(none.notes.len(), 1);
    }

    #[test]
    fn hypervisor_output_reports_each_sysctl_signal_as_strong() {
        let both = build_hypervisor_output(Some(true), Some(true), None);
        assert_eq!(both.findings.len(), 2);
        assert!(both
            .findings
            .iter()
            .all(|f| f.technique == "CPUID hypervisor" && f.strength == Strength::Strong));
        assert_eq!(both.notes.len(), 1);

        let only_flag = build_hypervisor_output(Some(false), Some(true), None);
        assert_eq!(only_flag.findings.len(), 1);
        assert_eq!(
            only_flag.findings[0].detail,
            "CPU features list the VMM flag: running under a hypervisor"
        );
    }

    #[test]
    fn hypervisor_output_without_signals_has_notes() {
        let out = build_hypervisor_output(Some(false), None, None);
        assert!(out.findings.is_empty());
        assert_eq!(out.notes.len(), 2);
        assert_eq!(out.notes[0], "No hypervisor flag from sysctl");
    }

    #[test]
    fn hypervisor_output_reports_models_of_products_without_their_own_check() {
        for product in ["Parallels", "QEMU", "Xen", "Apple Virtualization"] {
            let out = build_hypervisor_output(Some(false), Some(false), Some(product));
            assert_eq!(out.findings.len(), 1, "{}", product);
            assert_eq!(out.findings[0].technique, "DMI");
            assert_eq!(out.findings[0].strength, Strength::Strong);
            assert_eq!(
                out.findings[0].detail,
                format!(
                    "Hardware model or I/O Kit platform device indicates {}",
                    product
                )
            );
        }
    }

    #[test]
    fn hypervisor_output_leaves_virtualbox_and_vmware_models_to_their_own_checks() {
        for product in ["VirtualBox", "VMware"] {
            let out = build_hypervisor_output(Some(false), Some(false), Some(product));
            assert!(out.findings.is_empty(), "{}", product);
        }
    }

    #[test]
    fn platform_output_without_ioreg_data_says_not_available() {
        let out = build_platform_output(None, None);
        assert!(out.findings.is_empty());
        assert_eq!(
            out.notes,
            vec!["I/O Kit information not available".to_string()]
        );
    }

    #[test]
    fn platform_output_for_a_real_mac_has_only_a_note() {
        let out = build_platform_output(Some(REAL_MAC), Some(""));
        assert!(out.findings.is_empty());
        assert_eq!(
            out.notes,
            vec!["No VM markers in I/O Kit platform fields or USB vendor names".to_string()]
        );
    }

    #[test]
    fn platform_output_marks_fields_strong_and_the_placeholder_serial_weak() {
        let out = build_platform_output(Some(VBOX_GUEST), None);
        assert_eq!(out.findings.len(), 3);
        assert!(out.notes.is_empty());
        assert_eq!(out.findings[0].technique, "DMI");
        assert_eq!(out.findings[0].strength, Strength::Strong);
        assert_eq!(out.findings[1].strength, Strength::Strong);
        assert_eq!(out.findings[2].technique, "Placeholder serial");
        assert_eq!(out.findings[2].strength, Strength::Weak);
    }

    #[test]
    fn platform_output_marks_usb_vendor_names_weak() {
        let usb = "\"USB Vendor Name\" = \"VirtualBox\"";
        let out = build_platform_output(Some(REAL_MAC), Some(usb));
        assert_eq!(out.findings.len(), 1);
        assert_eq!(out.findings[0].technique, "DMI");
        assert_eq!(out.findings[0].strength, Strength::Weak);
        assert!(out.findings[0].detail.contains("USB Vendor Name"));
    }
}
