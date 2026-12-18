// src/macos/macos.rs
//! macOS VM detection using `sysctl` and `ioreg`. The command output is parsed
//! by small pure functions so they can be unit tested on any OS.

use std::process::Command;

/// Lowercase markers found in the hardware model and I/O Kit platform device
/// of macOS guests: (marker, product, whole_word). Short markers must match a
/// whole word to avoid hits inside unrelated strings.
const MARKERS: [(&str, &str, bool); 7] = [
    ("vmware", "VMware", false),
    ("virtualbox", "VirtualBox", false),
    ("innotek", "VirtualBox", false),
    ("parallels", "Parallels", false),
    ("qemu", "QEMU", false),
    ("virtualmac", "Apple Virtualization", false),
    ("xen", "Xen", true),
];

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

#[cfg(test)]
mod tests {
    use super::*;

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
}
