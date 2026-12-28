// src/cpuid_vendor.rs
//! Hypervisor vendor ID from CPUID leaf 0x40000000. The table and the byte
//! matching are plain functions so they can be unit tested on any architecture.

use crate::report::{CheckOutput, Strength};

/// Technique name shared by every check that reads the CPUID hypervisor data.
pub const TECHNIQUE: &str = "CPUID hypervisor";

/// Known 12-byte hypervisor IDs (EBX, ECX, EDX of leaf 0x40000000) and the
/// product they indicate. QEMU with Hyper-V enlightenments reports
/// "Microsoft Hv", so that ID does not prove the host is Hyper-V.
pub const VENDORS: &[(&[u8; 12], &str)] = &[
    (b"KVMKVMKVM\0\0\0", "KVM"),
    (b"Linux KVM Hv", "KVM (Hyper-V enlightenments)"),
    (b"Microsoft Hv", "Microsoft Hyper-V"),
    (b"VMwareVMware", "VMware"),
    (b"XenVMMXenVMM", "Xen"),
    (b"VBoxVBoxVBox", "VirtualBox"),
    (b"TCGTCGTCGTCG", "QEMU (TCG)"),
    (b"prl hyperv  ", "Parallels"),
    (b" lrpepyh  vr", "Parallels"),
    (b"bhyve bhyve ", "bhyve"),
    (b"BHyVE BHyVE ", "bhyve"),
    (b"ACRNACRNACRN", "Project ACRN"),
];

/// Outcome of reading the hypervisor CPUID leaves.
#[derive(Debug, PartialEq, Eq)]
pub enum Probe {
    /// CPUID is not available on this architecture.
    NotSupported,
    /// CPUID.1:ECX[31] is clear, so no hypervisor announces itself.
    NoHypervisorBit,
    /// The 12-byte vendor ID from leaf 0x40000000.
    Vendor([u8; 12]),
}

/// Join EBX, ECX and EDX of leaf 0x40000000 into the 12-byte vendor ID.
pub fn vendor_bytes(ebx: u32, ecx: u32, edx: u32) -> [u8; 12] {
    let mut id = [0u8; 12];
    id[0..4].copy_from_slice(&ebx.to_le_bytes());
    id[4..8].copy_from_slice(&ecx.to_le_bytes());
    id[8..12].copy_from_slice(&edx.to_le_bytes());
    id
}

/// Product named by a vendor ID, if it is in the table.
pub fn match_vendor(id: &[u8; 12]) -> Option<&'static str> {
    VENDORS
        .iter()
        .find(|(known, _)| *known == id)
        .map(|(_, product)| *product)
}

/// One-line description of a vendor ID, known or not.
pub fn describe(id: &[u8; 12]) -> String {
    match match_vendor(id) {
        Some(name) => format!("Match hypervisor vendor {}", name),
        None => format!(
            "Unknown hypervisor vendor: {}",
            String::from_utf8_lossy(id).trim_end_matches('\0')
        ),
    }
}

/// Read CPUID leaf 1 and, if the hypervisor bit is set, leaf 0x40000000.
#[cfg(target_arch = "x86_64")]
// `__cpuid` is a safe function on recent Rust and an unsafe one on older
// toolchains, so the unsafe blocks stay and the lint is silenced.
#[allow(unused_unsafe)]
pub fn probe() -> Probe {
    use std::arch::x86_64::__cpuid;

    // SAFETY: CPUID is available on every x86_64 CPU.
    let leaf1 = unsafe { __cpuid(1) };
    if (leaf1.ecx & (1 << 31)) == 0 {
        return Probe::NoHypervisorBit;
    }
    // SAFETY: see above.
    let leaf_hv = unsafe { __cpuid(0x4000_0000) };
    Probe::Vendor(vendor_bytes(leaf_hv.ebx, leaf_hv.ecx, leaf_hv.edx))
}

/// CPUID is only read on x86_64.
#[cfg(not(target_arch = "x86_64"))]
pub fn probe() -> Probe {
    Probe::NotSupported
}

/// Add the vendor finding when the probe shows a hypervisor, and nothing
/// otherwise, so platform checks that report their own flags stay unchanged.
/// The vendor ID is strong evidence.
pub fn add_vendor(out: &mut CheckOutput, probe: &Probe) {
    if let Probe::Vendor(id) = probe {
        out.vm(TECHNIQUE, Strength::Strong, describe(id));
    }
}

/// Run the probe and add the vendor finding if a hypervisor announces itself.
pub fn add_vendor_if_present(out: &mut CheckOutput) {
    add_vendor(out, &probe());
}

/// Describe every probe outcome: a note when nothing is found, and the vendor
/// finding plus a note about the hypervisor bit when one is.
pub fn add_probe_result(out: &mut CheckOutput, probe: &Probe) {
    match probe {
        Probe::NotSupported => {
            out.note("CPUID hypervisor check not supported on this architecture")
        }
        Probe::NoHypervisorBit => out.note("Hypervisor bit (CPUID.1:ECX[31]) not set"),
        Probe::Vendor(_) => {
            out.note("Hypervisor bit (CPUID.1:ECX[31]) set");
            add_vendor(out, probe);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::Kind;
    use std::collections::HashSet;

    #[test]
    fn matches_every_table_entry() {
        for (id, product) in VENDORS.iter() {
            assert_eq!(match_vendor(id), Some(*product));
        }
    }

    #[test]
    fn matches_common_vendors() {
        assert_eq!(match_vendor(b"KVMKVMKVM\0\0\0"), Some("KVM"));
        assert_eq!(match_vendor(b"VMwareVMware"), Some("VMware"));
        assert_eq!(match_vendor(b"VBoxVBoxVBox"), Some("VirtualBox"));
        assert_eq!(match_vendor(b"TCGTCGTCGTCG"), Some("QEMU (TCG)"));
        assert_eq!(match_vendor(b"bhyve bhyve "), Some("bhyve"));
    }

    #[test]
    fn both_parallels_spellings_match() {
        assert_eq!(match_vendor(b"prl hyperv  "), Some("Parallels"));
        assert_eq!(match_vendor(b" lrpepyh  vr"), Some("Parallels"));
    }

    #[test]
    fn unknown_id_is_none() {
        assert_eq!(match_vendor(b"NoSuchVendor"), None);
        assert_eq!(match_vendor(&[0u8; 12]), None);
    }

    #[test]
    fn registers_join_in_ebx_ecx_edx_order() {
        let ebx = u32::from_le_bytes(*b"VMwa");
        let ecx = u32::from_le_bytes(*b"reVM");
        let edx = u32::from_le_bytes(*b"ware");
        assert_eq!(&vendor_bytes(ebx, ecx, edx), b"VMwareVMware");
    }

    #[test]
    fn describe_names_known_and_unknown_ids() {
        assert_eq!(describe(b"VMwareVMware"), "Match hypervisor vendor VMware");
        assert_eq!(
            describe(b"NoSuchVendor"),
            "Unknown hypervisor vendor: NoSuchVendor"
        );
        assert_eq!(
            describe(b"Jailhouse\0\0\0"),
            "Unknown hypervisor vendor: Jailhouse"
        );
    }

    #[test]
    fn table_ids_are_unique_and_labelled() {
        let mut seen = HashSet::new();
        for (id, product) in VENDORS.iter() {
            assert!(!product.is_empty());
            assert!(seen.insert(**id), "{:?} listed twice", id);
        }
    }

    #[test]
    fn add_vendor_adds_a_strong_finding_for_a_vendor_id() {
        let mut out = CheckOutput::new("test");
        add_vendor(&mut out, &Probe::Vendor(*b"VMwareVMware"));
        assert_eq!(out.findings.len(), 1);
        assert_eq!(out.findings[0].technique, TECHNIQUE);
        assert_eq!(out.findings[0].strength, Strength::Strong);
        assert_eq!(out.findings[0].kind, Kind::Vm);
        assert_eq!(out.findings[0].detail, "Match hypervisor vendor VMware");
        assert!(out.notes.is_empty());
    }

    #[test]
    fn add_vendor_stays_silent_without_a_vendor_id() {
        let mut out = CheckOutput::new("test");
        add_vendor(&mut out, &Probe::NoHypervisorBit);
        add_vendor(&mut out, &Probe::NotSupported);
        assert!(out.findings.is_empty());
        assert!(out.notes.is_empty());
    }

    #[test]
    fn probe_result_notes_when_nothing_is_found() {
        let mut out = CheckOutput::new("test");
        add_probe_result(&mut out, &Probe::NoHypervisorBit);
        add_probe_result(&mut out, &Probe::NotSupported);
        assert!(out.findings.is_empty());
        assert_eq!(
            out.notes,
            vec![
                "Hypervisor bit (CPUID.1:ECX[31]) not set".to_string(),
                "CPUID hypervisor check not supported on this architecture".to_string(),
            ]
        );
    }

    #[test]
    fn probe_result_reports_the_bit_and_the_vendor() {
        let mut out = CheckOutput::new("test");
        add_probe_result(&mut out, &Probe::Vendor(*b"KVMKVMKVM\0\0\0"));
        assert_eq!(
            out.notes,
            vec!["Hypervisor bit (CPUID.1:ECX[31]) set".to_string()]
        );
        assert_eq!(out.findings.len(), 1);
        assert_eq!(out.findings[0].detail, "Match hypervisor vendor KVM");
    }
}
