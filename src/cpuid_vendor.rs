// src/cpuid_vendor.rs
//! Hypervisor vendor ID from CPUID leaf 0x40000000. The table and the byte
//! matching are plain functions so they can be unit tested on any architecture.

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

/// Print the vendor line when a hypervisor announces itself. Prints nothing
/// otherwise, so platform checks that report their own flags stay unchanged.
pub fn report_vendor_if_present() {
    if let Probe::Vendor(id) = probe() {
        println!("[*] {}", describe(&id));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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
}
