// src/linux/linux.rs
//! Linux VM detection from `/proc` and `/sys`. File contents are parsed by
//! small pure functions so they can be unit tested on any OS.

use crate::report::{CheckOutput, Strength};
use std::fs;

/// Technique name of the disk vendor, model and driver checks.
const DISK_TECHNIQUE: &str = "Disk model";

/// Lowercase substrings of virtual disk vendor/model strings, with the product
/// they indicate (for example "VBOX HARDDISK" or "VMware Virtual disk").
const DISK_MARKERS: [(&str, &str); 5] = [
    ("vbox", "VirtualBox"),
    ("vmware", "VMware"),
    ("qemu", "QEMU"),
    ("virtual disk", "Microsoft Hyper-V"),
    ("virtualbox", "VirtualBox"),
];

/// Products with their own check (`detect_vbox` and `detect_vmware`). The disk
/// strings of every other product are reported by the hypervisor check, so no
/// disk is reported twice.
const DEDICATED_PRODUCTS: [&str; 2] = ["VirtualBox", "VMware"];

/// Kernel drivers behind paravirtual block devices. Virtio disks (vda, vdb)
/// expose no SCSI style vendor or model, so they are matched by the driver
/// that /sys/block/<disk>/device/driver points to.
const DISK_DRIVERS: [(&str, &str); 1] = [("virtio_blk", "QEMU/KVM (virtio)")];

/// True if a `flags` (x86) or `Features` (ARM) line in `/proc/cpuinfo` lists
/// the `hypervisor` flag.
pub fn has_hypervisor_flag(cpuinfo: &str) -> bool {
    cpuinfo.lines().any(|line| {
        let Some((key, value)) = line.split_once(':') else {
            return false;
        };
        let key = key.trim();
        (key == "flags" || key == "Features") && value.split_whitespace().any(|f| f == "hypervisor")
    })
}

/// Find a virtual disk marker in a "vendor model" string.
pub fn match_disk(text: &str) -> Option<&'static str> {
    let lower = text.to_lowercase();
    DISK_MARKERS
        .iter()
        .find(|(marker, _)| lower.contains(marker))
        .map(|(_, product)| *product)
}

/// Match the target of a `driver` symlink such as
/// "../../../bus/virtio/drivers/virtio_blk" by its last path component.
pub fn match_disk_driver(link: &str) -> Option<&'static str> {
    let name = link
        .trim()
        .trim_end_matches('/')
        .rsplit('/')
        .next()
        .unwrap_or("");
    DISK_DRIVERS
        .iter()
        .find(|(driver, _)| *driver == name)
        .map(|(_, product)| *product)
}

/// Disks whose string names a product that has no check of its own (QEMU and
/// Hyper-V), as (disk string, product).
pub fn other_disk_matches(disks: &[String]) -> Vec<(String, &'static str)> {
    disks
        .iter()
        .filter_map(|d| {
            let product = match_disk(d)?;
            if DEDICATED_PRODUCTS.contains(&product) {
                None
            } else {
                Some((d.trim().to_string(), product))
            }
        })
        .collect()
}

fn read_trimmed(path: &str) -> Option<String> {
    fs::read_to_string(path).ok().map(|s| s.trim().to_string())
}

/// "vendor model" strings of the block devices under /sys/block.
fn disk_strings() -> Vec<String> {
    let Ok(entries) = fs::read_dir("/sys/block") else {
        return Vec::new();
    };
    let mut disks: Vec<String> = entries
        .filter_map(|e| e.ok())
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().to_string();
            let vendor = read_trimmed(&format!("/sys/block/{}/device/vendor", name));
            let model = read_trimmed(&format!("/sys/block/{}/device/model", name));
            if vendor.is_none() && model.is_none() {
                return None;
            }
            Some(format!(
                "{} {}",
                vendor.unwrap_or_default(),
                model.unwrap_or_default()
            ))
        })
        .collect();
    disks.sort();
    disks
}

/// Block devices under /sys/block whose driver is a paravirtual disk driver.
fn paravirtual_disks() -> Vec<(String, &'static str)> {
    let Ok(entries) = fs::read_dir("/sys/block") else {
        return Vec::new();
    };
    let mut disks: Vec<(String, &'static str)> = entries
        .filter_map(|e| e.ok())
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().to_string();
            let link = fs::read_link(format!("/sys/block/{}/device/driver", name)).ok()?;
            let product = match_disk_driver(&link.to_string_lossy())?;
            Some((name, product))
        })
        .collect();
    disks.sort();
    disks
}

/// Report the disks whose vendor or model string names `wanted`. A disk model
/// is medium evidence: a virtual disk is easy to rename.
pub fn build_disk_output(title: &'static str, wanted: &str, disks: &[String]) -> CheckOutput {
    let mut out = CheckOutput::new(title);
    let hits: Vec<&String> = disks
        .iter()
        .filter(|d| match_disk(d) == Some(wanted))
        .collect();
    if hits.is_empty() {
        out.note(format!(
            "No {} marker in disk vendor or model strings",
            wanted
        ));
    }
    for d in hits {
        out.vm(
            DISK_TECHNIQUE,
            Strength::Medium,
            format!("Disk \"{}\" indicates {}", d.trim(), wanted),
        );
    }
    out
}

/// Report the CPU hypervisor flag, `/sys/hypervisor/type`, the paravirtual
/// disks and the disk strings of products without their own check (QEMU and
/// Hyper-V). The flag and the sysfs type are strong evidence.
pub fn build_hypervisor_output(
    flag: bool,
    sys_type: Option<&str>,
    paravirtual: &[(String, &'static str)],
    disks: &[String],
) -> CheckOutput {
    let mut out = CheckOutput::new("Checking hypervisor based on CPUID");

    if flag {
        out.vm(
            crate::cpuid_vendor::TECHNIQUE,
            Strength::Strong,
            "/proc/cpuinfo lists the hypervisor flag: running under a hypervisor",
        );
    }
    if let Some(t) = sys_type {
        out.vm(
            crate::cpuid_vendor::TECHNIQUE,
            Strength::Strong,
            format!("/sys/hypervisor/type reports \"{}\"", t),
        );
    }
    if !flag && sys_type.is_none() {
        out.note("No hypervisor flag in /proc/cpuinfo or /sys/hypervisor");
    }

    if paravirtual.is_empty() {
        out.note("No paravirtual disk driver behind /sys/block devices");
    }
    for (name, product) in paravirtual {
        out.vm(
            DISK_TECHNIQUE,
            Strength::Medium,
            format!(
                "Disk \"{}\" uses a paravirtual driver that indicates {}",
                name, product
            ),
        );
    }

    let others = other_disk_matches(disks);
    if others.is_empty() {
        out.note("No QEMU or Hyper-V marker in disk vendor or model strings");
    }
    for (disk, product) in &others {
        out.vm(
            DISK_TECHNIQUE,
            Strength::Medium,
            format!("Disk \"{}\" indicates {}", disk, product),
        );
    }
    out
}

pub fn detect_vbox_usage() -> CheckOutput {
    build_disk_output(
        "Checking VirtualBox disk strings",
        "VirtualBox",
        &disk_strings(),
    )
}

pub fn detect_vmware_usage() -> CheckOutput {
    build_disk_output("Checking VMware disk strings", "VMware", &disk_strings())
}

/// Detect a hypervisor through the `hypervisor` CPU flag and `/sys/hypervisor/type`,
/// and report paravirtual (virtio), QEMU and Hyper-V disks.
pub fn detect_hypervisor_based_on_cpuid() -> CheckOutput {
    let flag = fs::read_to_string("/proc/cpuinfo")
        .map(|c| has_hypervisor_flag(&c))
        .unwrap_or(false);
    let sys_type = read_trimmed("/sys/hypervisor/type").filter(|t| !t.is_empty());

    build_hypervisor_output(
        flag,
        sys_type.as_deref(),
        &paravirtual_disks(),
        &disk_strings(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::Kind;

    #[test]
    fn finds_hypervisor_flag_on_x86() {
        let info = "processor\t: 0\nflags\t\t: fpu vme sse2 hypervisor lahf_lm\n";
        assert!(has_hypervisor_flag(info));
    }

    #[test]
    fn no_flag_on_bare_metal() {
        let info = "processor\t: 0\nflags\t\t: fpu vme sse2 vmx lahf_lm\n";
        assert!(!has_hypervisor_flag(info));
        assert!(!has_hypervisor_flag(""));
    }

    #[test]
    fn flag_must_be_a_whole_token_on_a_flags_line() {
        assert!(!has_hypervisor_flag("flags : nothypervisor\n"));
        assert!(!has_hypervisor_flag("model name : hypervisor cpu\n"));
    }

    #[test]
    fn reads_arm_features_line() {
        assert!(has_hypervisor_flag("Features\t: fp asimd hypervisor\n"));
    }

    #[test]
    fn matches_virtual_disks() {
        assert_eq!(match_disk("ATA VBOX HARDDISK"), Some("VirtualBox"));
        assert_eq!(match_disk("VMware Virtual disk"), Some("VMware"));
        assert_eq!(match_disk("QEMU QEMU HARDDISK"), Some("QEMU"));
        assert_eq!(match_disk("Msft Virtual Disk"), Some("Microsoft Hyper-V"));
    }

    #[test]
    fn matches_qemu_nvme_controller_model() {
        assert_eq!(match_disk("QEMU NVMe Ctrl"), Some("QEMU"));
        assert_eq!(match_disk(" QEMU NVMe Ctrl"), Some("QEMU"));
    }

    #[test]
    fn ignores_physical_disks() {
        assert_eq!(match_disk("ATA Samsung SSD 860"), None);
        assert_eq!(match_disk("NVMe WD Blue SN570"), None);
        assert_eq!(match_disk(""), None);
    }

    #[test]
    fn matches_virtio_block_driver_links() {
        let product = Some("QEMU/KVM (virtio)");
        assert_eq!(
            match_disk_driver("../../../bus/virtio/drivers/virtio_blk"),
            product
        );
        assert_eq!(
            match_disk_driver("../../../bus/virtio/drivers/virtio_blk/"),
            product
        );
        assert_eq!(match_disk_driver("virtio_blk\n"), product);
    }

    #[test]
    fn ignores_other_disk_drivers() {
        assert_eq!(match_disk_driver("../../../bus/pci/drivers/nvme"), None);
        assert_eq!(match_disk_driver("../../../bus/scsi/drivers/sd"), None);
        assert_eq!(
            match_disk_driver("../../../bus/virtio/drivers/virtio_scsi"),
            None
        );
        assert_eq!(match_disk_driver("../drivers/not_virtio_blk"), None);
        assert_eq!(match_disk_driver(""), None);
    }

    #[test]
    fn markers_are_lowercase_and_labelled() {
        for (marker, product) in DISK_MARKERS.iter() {
            assert_eq!(*marker, marker.to_lowercase());
            assert!(!product.is_empty());
        }
    }

    #[test]
    fn dedicated_products_are_known_marker_products() {
        for product in DEDICATED_PRODUCTS {
            assert!(DISK_MARKERS.iter().any(|(_, p)| *p == product));
        }
    }

    #[test]
    fn driver_table_is_lowercase_and_labelled() {
        for (driver, product) in DISK_DRIVERS.iter() {
            assert_eq!(*driver, driver.to_lowercase());
            assert!(
                !driver.contains('/'),
                "{} must be a bare driver name",
                driver
            );
            assert!(!product.is_empty());
        }
    }

    fn disks(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn other_disk_matches_skip_dedicated_products_and_physical_disks() {
        let list = disks(&[
            "ATA VBOX HARDDISK",
            "VMware Virtual disk",
            "QEMU QEMU HARDDISK",
            "Msft Virtual Disk",
            "ATA Samsung SSD 860",
        ]);
        assert_eq!(
            other_disk_matches(&list),
            vec![
                ("QEMU QEMU HARDDISK".to_string(), "QEMU"),
                ("Msft Virtual Disk".to_string(), "Microsoft Hyper-V"),
            ]
        );
    }

    #[test]
    fn disk_output_reports_only_the_wanted_product_as_medium() {
        let list = disks(&["ATA VBOX HARDDISK", "QEMU QEMU HARDDISK"]);
        let out = build_disk_output("t", "VirtualBox", &list);
        assert_eq!(out.findings.len(), 1);
        assert_eq!(out.findings[0].technique, "Disk model");
        assert_eq!(out.findings[0].strength, Strength::Medium);
        assert_eq!(out.findings[0].kind, Kind::Vm);
        assert_eq!(
            out.findings[0].detail,
            "Disk \"ATA VBOX HARDDISK\" indicates VirtualBox"
        );
        assert!(out.notes.is_empty());
    }

    #[test]
    fn disk_output_without_a_match_has_a_note() {
        let out = build_disk_output("t", "VMware", &disks(&["ATA Samsung SSD 860"]));
        assert!(out.findings.is_empty());
        assert_eq!(
            out.notes,
            vec!["No VMware marker in disk vendor or model strings".to_string()]
        );
    }

    #[test]
    fn hypervisor_output_reports_the_flag_and_sysfs_type_as_strong() {
        let out = build_hypervisor_output(true, Some("xen"), &[], &[]);
        assert_eq!(out.findings.len(), 2);
        assert!(out
            .findings
            .iter()
            .all(|f| f.technique == "CPUID hypervisor" && f.strength == Strength::Strong));
        assert_eq!(
            out.findings[1].detail,
            "/sys/hypervisor/type reports \"xen\""
        );
        assert_eq!(
            out.notes,
            vec![
                "No paravirtual disk driver behind /sys/block devices".to_string(),
                "No QEMU or Hyper-V marker in disk vendor or model strings".to_string(),
            ]
        );
    }

    #[test]
    fn hypervisor_output_on_bare_metal_has_only_notes() {
        let out = build_hypervisor_output(false, None, &[], &disks(&["ATA Samsung SSD 860"]));
        assert!(out.findings.is_empty());
        assert_eq!(out.notes.len(), 3);
        assert!(out.notes[0].contains("No hypervisor flag"));
    }

    #[test]
    fn hypervisor_output_reports_paravirtual_disks_as_medium_disk_findings() {
        let paravirtual = vec![("vda".to_string(), "QEMU/KVM (virtio)")];
        let out = build_hypervisor_output(false, None, &paravirtual, &[]);
        assert_eq!(out.findings.len(), 1);
        assert_eq!(out.findings[0].technique, "Disk model");
        assert_eq!(out.findings[0].strength, Strength::Medium);
        assert_eq!(
            out.findings[0].detail,
            "Disk \"vda\" uses a paravirtual driver that indicates QEMU/KVM (virtio)"
        );
    }

    #[test]
    fn hypervisor_output_reports_qemu_and_hyper_v_disk_strings() {
        let list = disks(&[
            "ATA VBOX HARDDISK",
            "QEMU QEMU HARDDISK",
            "Msft Virtual Disk",
        ]);
        let out = build_hypervisor_output(false, None, &[], &list);
        assert_eq!(out.findings.len(), 2);
        assert!(out
            .findings
            .iter()
            .all(|f| f.technique == "Disk model" && f.strength == Strength::Medium));
        assert_eq!(
            out.findings[0].detail,
            "Disk \"QEMU QEMU HARDDISK\" indicates QEMU"
        );
        assert_eq!(
            out.findings[1].detail,
            "Disk \"Msft Virtual Disk\" indicates Microsoft Hyper-V"
        );
        assert!(!out
            .notes
            .iter()
            .any(|n| n.contains("No QEMU or Hyper-V marker")));
    }
}
