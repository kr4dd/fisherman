// src/linux/linux.rs
//! Linux VM detection from `/proc` and `/sys`. File contents are parsed by
//! small pure functions so they can be unit tested on any OS.

use std::fs;

/// Lowercase substrings of virtual disk vendor/model strings, with the product
/// they indicate (for example "VBOX HARDDISK" or "VMware Virtual disk").
const DISK_MARKERS: [(&str, &str); 5] = [
    ("vbox", "VirtualBox"),
    ("vmware", "VMware"),
    ("qemu", "QEMU"),
    ("virtual disk", "Microsoft Hyper-V"),
    ("virtualbox", "VirtualBox"),
];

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
        (key == "flags" || key == "Features")
            && value.split_whitespace().any(|f| f == "hypervisor")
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
    let name = link.trim().trim_end_matches('/').rsplit('/').next().unwrap_or("");
    DISK_DRIVERS
        .iter()
        .find(|(driver, _)| *driver == name)
        .map(|(_, product)| *product)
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

fn report_disk(wanted: &str) {
    let hits: Vec<String> = disk_strings()
        .into_iter()
        .filter(|d| match_disk(d) == Some(wanted))
        .collect();
    if hits.is_empty() {
        println!("[*] No {} marker in disk vendor or model strings", wanted);
    }
    for d in hits {
        println!("[*] Disk \"{}\" indicates {}", d.trim(), wanted);
    }
}

/// Report disks that use a paravirtual block driver such as virtio_blk.
fn report_paravirtual_disks() {
    let disks = paravirtual_disks();
    if disks.is_empty() {
        println!("[*] No paravirtual disk driver behind /sys/block devices");
    }
    for (name, product) in disks {
        println!("[*] Disk \"{}\" uses a paravirtual driver that indicates {}", name, product);
    }
}

pub fn detect_vbox_usage() {
    report_disk("VirtualBox");
}

pub fn detect_vmware_usage() {
    report_disk("VMware");
}

/// Detect a hypervisor through the `hypervisor` CPU flag and `/sys/hypervisor/type`,
/// and report paravirtual (virtio) disks.
pub fn detect_hypervisor_based_on_cpuid() {
    let flag = fs::read_to_string("/proc/cpuinfo")
        .map(|c| has_hypervisor_flag(&c))
        .unwrap_or(false);
    let sys_type = read_trimmed("/sys/hypervisor/type").filter(|t| !t.is_empty());

    if flag {
        println!("[*] /proc/cpuinfo lists the hypervisor flag: running under a hypervisor");
    }
    if let Some(t) = &sys_type {
        println!("[*] /sys/hypervisor/type reports \"{}\"", t);
    }
    if !flag && sys_type.is_none() {
        println!("[*] No hypervisor flag in /proc/cpuinfo or /sys/hypervisor");
    }
    report_paravirtual_disks();
}

#[cfg(test)]
mod tests {
    use super::*;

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
        assert_eq!(match_disk_driver("../../../bus/virtio/drivers/virtio_blk"), product);
        assert_eq!(match_disk_driver("../../../bus/virtio/drivers/virtio_blk/"), product);
        assert_eq!(match_disk_driver("virtio_blk\n"), product);
    }

    #[test]
    fn ignores_other_disk_drivers() {
        assert_eq!(match_disk_driver("../../../bus/pci/drivers/nvme"), None);
        assert_eq!(match_disk_driver("../../../bus/scsi/drivers/sd"), None);
        assert_eq!(match_disk_driver("../../../bus/virtio/drivers/virtio_scsi"), None);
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
    fn driver_table_is_lowercase_and_labelled() {
        for (driver, product) in DISK_DRIVERS.iter() {
            assert_eq!(*driver, driver.to_lowercase());
            assert!(!driver.contains('/'), "{} must be a bare driver name", driver);
            assert!(!product.is_empty());
        }
    }
}
