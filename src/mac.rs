// src/mac.rs
//! MAC address based VM detection.
//!
//! Hypervisors assign virtual NICs addresses from vendor-owned OUI ranges
//! (for example 08:00:27 for VirtualBox or 00:0C:29 for VMware). Matching the
//! first three bytes of every interface address reveals the hypervisor unless
//! the guest has been configured with a custom MAC.

use crate::report::{CheckOutput, Strength};
use sysinfo::Networks;

const TITLE: &str = "Checking MAC address prefixes";

/// Label of the VirtualBox host-only prefix.
const HOST_ONLY: &str = "VirtualBox host-only adapter";

/// Known hypervisor OUI prefixes (first three bytes of the MAC address).
///
/// 0A:00:27 is given to VirtualBox host-only adapters, which also exist on
/// the host, so it shows VirtualBox is installed rather than that this
/// machine is a guest.
const PREFIXES: [([u8; 3], &str); 14] = [
    ([0x08, 0x00, 0x27], "VirtualBox"),
    ([0x0A, 0x00, 0x27], HOST_ONLY),
    ([0x00, 0x05, 0x69], "VMware"),
    ([0x00, 0x0C, 0x29], "VMware"),
    ([0x00, 0x1C, 0x14], "VMware"),
    ([0x00, 0x50, 0x56], "VMware"),
    ([0x00, 0x1C, 0x42], "Parallels"),
    ([0x00, 0x16, 0x3E], "Xen"),
    ([0x00, 0x15, 0x5D], "Microsoft Hyper-V"),
    ([0x52, 0x54, 0x00], "QEMU/KVM"),
    ([0xBC, 0x24, 0x11], "Proxmox VE"),
    ([0x00, 0x03, 0xFF], "Microsoft Virtual PC"),
    ([0x00, 0x80, 0x27], "Sun/Oracle"),
    ([0x00, 0x0F, 0x4B], "Virtual Iron"),
];

/// A network interface whose MAC address matched a known hypervisor prefix.
#[derive(Debug, PartialEq, Eq)]
pub struct MacFinding {
    pub interface: String,
    pub mac: String,
    pub product: &'static str,
}

/// Format a MAC address as lowercase colon-separated hex.
pub fn format_mac(mac: &[u8; 6]) -> String {
    mac.iter()
        .map(|b| format!("{:02x}", b))
        .collect::<Vec<_>>()
        .join(":")
}

/// Return the product name if the MAC address uses a known hypervisor prefix.
pub fn match_prefix(mac: &[u8; 6]) -> Option<&'static str> {
    PREFIXES
        .iter()
        .find(|(prefix, _)| mac[..3] == prefix[..])
        .map(|(_, product)| *product)
}

/// Scan (interface, MAC) pairs and return every interface that matches.
pub fn scan(interfaces: &[(String, [u8; 6])]) -> Vec<MacFinding> {
    interfaces
        .iter()
        .filter_map(|(name, mac)| {
            match_prefix(mac).map(|product| MacFinding {
                interface: name.clone(),
                mac: format_mac(mac),
                product,
            })
        })
        .collect()
}

/// A prefix is medium evidence, since a custom MAC hides it and some prefixes
/// are used by tools that also run on hosts. The VirtualBox host-only prefix
/// only shows that VirtualBox is installed, so it is weak.
pub fn strength_of(product: &str) -> Strength {
    if product == HOST_ONLY {
        Strength::Weak
    } else {
        Strength::Medium
    }
}

/// Turn the interface list into a check output.
pub fn build_output(interfaces: &[(String, [u8; 6])]) -> CheckOutput {
    let mut out = CheckOutput::new(TITLE);
    if interfaces.is_empty() {
        out.note("MAC address information not available");
        return out;
    }

    let findings = scan(interfaces);
    if findings.is_empty() {
        out.note("No hypervisor MAC prefixes found");
    }
    for f in findings {
        out.vm(
            "MAC prefix",
            strength_of(f.product),
            format!("MAC {} ({}) indicates {}", f.mac, f.interface, f.product),
        );
    }
    out
}

/// Read the MAC address of every network interface and report VM prefixes.
pub fn collect_mac() -> CheckOutput {
    let networks = Networks::new_with_refreshed_list();
    let mut interfaces: Vec<(String, [u8; 6])> = networks
        .iter()
        .map(|(name, data)| (name.to_string(), data.mac_address().0))
        .filter(|(_, mac)| *mac != [0u8; 6])
        .collect();
    interfaces.sort();

    build_output(&interfaces)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::Kind;
    use std::collections::HashSet;

    #[test]
    fn matches_known_hypervisors() {
        assert_eq!(
            match_prefix(&[0x08, 0x00, 0x27, 0x12, 0x34, 0x56]),
            Some("VirtualBox")
        );
        assert_eq!(
            match_prefix(&[0x00, 0x0C, 0x29, 0xAA, 0xBB, 0xCC]),
            Some("VMware")
        );
        assert_eq!(
            match_prefix(&[0x00, 0x15, 0x5D, 0x01, 0x02, 0x03]),
            Some("Microsoft Hyper-V")
        );
        assert_eq!(
            match_prefix(&[0x52, 0x54, 0x00, 0x01, 0x02, 0x03]),
            Some("QEMU/KVM")
        );
    }

    #[test]
    fn matches_added_prefixes() {
        assert_eq!(
            match_prefix(&[0x0A, 0x00, 0x27, 0x00, 0x00, 0x0D]),
            Some("VirtualBox host-only adapter")
        );
        assert_eq!(
            match_prefix(&[0xBC, 0x24, 0x11, 0x01, 0x02, 0x03]),
            Some("Proxmox VE")
        );
        assert_eq!(
            match_prefix(&[0x00, 0x80, 0x27, 0x01, 0x02, 0x03]),
            Some("Sun/Oracle")
        );
        assert_eq!(
            match_prefix(&[0x00, 0x0F, 0x4B, 0x01, 0x02, 0x03]),
            Some("Virtual Iron")
        );
    }

    #[test]
    fn host_only_adapter_is_not_labelled_plain_virtualbox() {
        assert_ne!(
            match_prefix(&[0x0A, 0x00, 0x27, 0x00, 0x00, 0x00]),
            match_prefix(&[0x08, 0x00, 0x27, 0x00, 0x00, 0x00])
        );
    }

    #[test]
    fn ignores_physical_hardware() {
        assert_eq!(match_prefix(&[0x3C, 0x52, 0x82, 0x01, 0x02, 0x03]), None);
        assert_eq!(match_prefix(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x00]), None);
    }

    #[test]
    fn prefixes_are_unique_and_labelled() {
        let mut seen = HashSet::new();
        for (prefix, product) in PREFIXES.iter() {
            assert!(!product.is_empty());
            assert!(seen.insert(*prefix), "{:?} listed twice", prefix);
        }
    }

    #[test]
    fn formats_mac_as_lowercase_hex() {
        assert_eq!(
            format_mac(&[0x08, 0x00, 0x27, 0xAB, 0x0C, 0xFF]),
            "08:00:27:ab:0c:ff"
        );
    }

    #[test]
    fn scan_reports_only_matching_interfaces() {
        let interfaces = vec![
            ("eth0".to_string(), [0x08, 0x00, 0x27, 0x01, 0x02, 0x03]),
            ("eth1".to_string(), [0x3C, 0x52, 0x82, 0x01, 0x02, 0x03]),
        ];
        let findings = scan(&interfaces);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].interface, "eth0");
        assert_eq!(findings[0].mac, "08:00:27:01:02:03");
        assert_eq!(findings[0].product, "VirtualBox");
    }

    #[test]
    fn host_only_prefix_is_weak_and_others_are_medium() {
        assert_eq!(strength_of("VirtualBox host-only adapter"), Strength::Weak);
        assert_eq!(strength_of("VirtualBox"), Strength::Medium);
        assert_eq!(strength_of("VMware"), Strength::Medium);
    }

    #[test]
    fn output_without_interfaces_says_not_available() {
        let out = build_output(&[]);
        assert!(out.findings.is_empty());
        assert_eq!(
            out.notes,
            vec!["MAC address information not available".to_string()]
        );
    }

    #[test]
    fn output_for_physical_nics_has_only_a_note() {
        let interfaces = vec![("eth0".to_string(), [0x3C, 0x52, 0x82, 0x01, 0x02, 0x03])];
        let out = build_output(&interfaces);
        assert!(out.findings.is_empty());
        assert_eq!(
            out.notes,
            vec!["No hypervisor MAC prefixes found".to_string()]
        );
    }

    #[test]
    fn output_marks_matches_with_their_strength() {
        let interfaces = vec![
            ("eth0".to_string(), [0x08, 0x00, 0x27, 0x01, 0x02, 0x03]),
            ("vboxnet0".to_string(), [0x0A, 0x00, 0x27, 0x00, 0x00, 0x00]),
        ];
        let out = build_output(&interfaces);
        assert_eq!(out.findings.len(), 2);
        assert!(out
            .findings
            .iter()
            .all(|f| f.technique == "MAC prefix" && f.kind == Kind::Vm));
        assert_eq!(out.findings[0].strength, Strength::Medium);
        assert_eq!(out.findings[1].strength, Strength::Weak);
        assert_eq!(
            out.findings[0].detail,
            "MAC 08:00:27:01:02:03 (eth0) indicates VirtualBox"
        );
    }
}
