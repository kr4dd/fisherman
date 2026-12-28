// src/resources.rs
//! Low resource detection: sandboxes and analysis VMs are often given very
//! few CPU cores, little RAM or a small disk. This is weak evidence on its own.

use crate::report::{CheckOutput, Strength};
use sysinfo::{Disks, System};

/// Flag machines with fewer logical CPUs than this.
pub const MIN_CPUS: usize = 2;

/// Flag machines with less total RAM than this (3 GiB). A VM configured with
/// 4 GB reports somewhat less than 4 GiB, so the limit sits below that.
pub const MIN_RAM_BYTES: u64 = 3 * 1024 * 1024 * 1024;

/// Flag machines whose largest fixed disk is smaller than this (100 GiB).
pub const MIN_DISK_BYTES: u64 = 100 * 1024 * 1024 * 1024;

#[derive(Debug, PartialEq, Eq)]
pub enum ResourceFinding {
    LowCpu { cpus: usize },
    LowRam { bytes: u64 },
    SmallDisk { bytes: u64 },
}

/// One mounted disk as reported by the OS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiskInfo {
    pub total_bytes: u64,
    pub removable: bool,
}

/// Size of the largest non-removable disk, or `None` when there is none.
/// Zero-size entries are skipped. The largest disk is used instead of the sum
/// because the same device can be listed under several mount points.
pub fn largest_fixed_disk(disks: &[DiskInfo]) -> Option<u64> {
    disks
        .iter()
        .filter(|d| !d.removable && d.total_bytes > 0)
        .map(|d| d.total_bytes)
        .max()
}

/// Compare the given resources against the thresholds.
pub fn evaluate(cpus: usize, ram_bytes: u64, disks: &[DiskInfo]) -> Vec<ResourceFinding> {
    let mut findings = Vec::new();
    if cpus < MIN_CPUS {
        findings.push(ResourceFinding::LowCpu { cpus });
    }
    if ram_bytes < MIN_RAM_BYTES {
        findings.push(ResourceFinding::LowRam { bytes: ram_bytes });
    }
    if let Some(bytes) = largest_fixed_disk(disks) {
        if bytes < MIN_DISK_BYTES {
            findings.push(ResourceFinding::SmallDisk { bytes });
        }
    }
    findings
}

fn gib(bytes: u64) -> f64 {
    bytes as f64 / (1024.0 * 1024.0 * 1024.0)
}

fn describe(f: &ResourceFinding) -> String {
    match f {
        ResourceFinding::LowCpu { cpus } => {
            format!("Only {} logical CPU(s), fewer than {}", cpus, MIN_CPUS)
        }
        ResourceFinding::LowRam { bytes } => format!(
            "Only {:.1} GiB of RAM, less than {:.1} GiB",
            gib(*bytes),
            gib(MIN_RAM_BYTES)
        ),
        ResourceFinding::SmallDisk { bytes } => format!(
            "Largest fixed disk is only {:.1} GiB, less than {:.1} GiB",
            gib(*bytes),
            gib(MIN_DISK_BYTES)
        ),
    }
}

/// Build the check output for the given resources. Each low resource is a weak
/// finding, since old laptops, containers and small cloud instances trip them too.
pub fn build_output(cpus: usize, ram_bytes: u64, disks: &[DiskInfo]) -> CheckOutput {
    let mut out = CheckOutput::new("Checking CPU count, RAM and disk size");
    out.note(format!(
        "Logical CPUs: {}, total RAM: {:.1} GiB",
        cpus,
        gib(ram_bytes)
    ));
    match largest_fixed_disk(disks) {
        Some(bytes) => out.note(format!("Largest fixed disk: {:.1} GiB", gib(bytes))),
        None => out.note("No fixed disk size available"),
    }

    let findings = evaluate(cpus, ram_bytes, disks);
    if findings.is_empty() {
        out.note("CPU count, RAM and disk size are above the low-resource thresholds");
    }
    for f in &findings {
        out.vm("Low resources", Strength::Weak, describe(f));
    }
    out
}

/// Read the CPU count, total RAM and disk sizes and report anything below the thresholds.
pub fn collect_low_resources() -> CheckOutput {
    let mut sys = System::new();
    sys.refresh_cpu_all();
    sys.refresh_memory();

    let disks: Vec<DiskInfo> = Disks::new_with_refreshed_list()
        .iter()
        .map(|d| DiskInfo {
            total_bytes: d.total_space(),
            removable: d.is_removable(),
        })
        .collect();

    build_output(sys.cpus().len(), sys.total_memory(), &disks)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::Kind;

    const GIB: u64 = 1024 * 1024 * 1024;

    fn disk(gib: u64, removable: bool) -> DiskInfo {
        DiskInfo {
            total_bytes: gib * GIB,
            removable,
        }
    }

    fn big_disk() -> [DiskInfo; 1] {
        [disk(500, false)]
    }

    #[test]
    fn typical_desktop_is_not_flagged() {
        assert!(evaluate(8, 16 * GIB, &big_disk()).is_empty());
    }

    #[test]
    fn one_cpu_is_flagged() {
        assert_eq!(
            evaluate(1, 16 * GIB, &big_disk()),
            vec![ResourceFinding::LowCpu { cpus: 1 }]
        );
    }

    #[test]
    fn zero_cpus_is_flagged() {
        assert_eq!(
            evaluate(0, 16 * GIB, &big_disk()),
            vec![ResourceFinding::LowCpu { cpus: 0 }]
        );
    }

    #[test]
    fn cpu_threshold_is_exclusive() {
        assert!(evaluate(MIN_CPUS, 16 * GIB, &big_disk()).is_empty());
        assert_eq!(evaluate(MIN_CPUS - 1, 16 * GIB, &big_disk()).len(), 1);
    }

    #[test]
    fn low_ram_is_flagged() {
        assert_eq!(
            evaluate(8, 2 * GIB, &big_disk()),
            vec![ResourceFinding::LowRam { bytes: 2 * GIB }]
        );
    }

    #[test]
    fn ram_threshold_is_exclusive() {
        assert!(evaluate(8, MIN_RAM_BYTES, &big_disk()).is_empty());
        assert_eq!(evaluate(8, MIN_RAM_BYTES - 1, &big_disk()).len(), 1);
    }

    #[test]
    fn four_gb_vm_reporting_slightly_less_is_not_flagged() {
        let reported = 4 * GIB - 256 * 1024 * 1024;
        assert!(evaluate(4, reported, &big_disk()).is_empty());
    }

    #[test]
    fn both_low_returns_cpu_then_ram() {
        assert_eq!(
            evaluate(1, GIB, &big_disk()),
            vec![
                ResourceFinding::LowCpu { cpus: 1 },
                ResourceFinding::LowRam { bytes: GIB },
            ]
        );
    }

    #[test]
    fn small_fixed_disk_is_flagged() {
        assert_eq!(
            evaluate(8, 16 * GIB, &[disk(60, false)]),
            vec![ResourceFinding::SmallDisk { bytes: 60 * GIB }]
        );
    }

    #[test]
    fn disk_threshold_is_exclusive() {
        let at = [DiskInfo {
            total_bytes: MIN_DISK_BYTES,
            removable: false,
        }];
        let below = [DiskInfo {
            total_bytes: MIN_DISK_BYTES - 1,
            removable: false,
        }];
        assert!(evaluate(8, 16 * GIB, &at).is_empty());
        assert_eq!(evaluate(8, 16 * GIB, &below).len(), 1);
    }

    #[test]
    fn removable_disks_are_ignored() {
        assert!(evaluate(8, 16 * GIB, &[disk(500, false), disk(8, true)]).is_empty());
        assert!(evaluate(8, 16 * GIB, &[disk(8, true)]).is_empty());
    }

    #[test]
    fn no_disk_data_is_not_flagged() {
        assert!(evaluate(8, 16 * GIB, &[]).is_empty());
    }

    #[test]
    fn largest_disk_is_used_not_the_sum() {
        assert_eq!(
            evaluate(8, 16 * GIB, &[disk(60, false), disk(60, false)]),
            vec![ResourceFinding::SmallDisk { bytes: 60 * GIB }]
        );
    }

    #[test]
    fn zero_size_entries_are_skipped() {
        let disks = [
            DiskInfo {
                total_bytes: 0,
                removable: false,
            },
            disk(500, false),
        ];
        assert_eq!(largest_fixed_disk(&disks), Some(500 * GIB));
        assert_eq!(largest_fixed_disk(&[]), None);
    }

    #[test]
    fn describe_mentions_the_values() {
        let cpu = describe(&ResourceFinding::LowCpu { cpus: 1 });
        assert!(cpu.contains('1') && cpu.contains("CPU"));
        let ram = describe(&ResourceFinding::LowRam { bytes: 2 * GIB });
        assert!(ram.contains("2.0 GiB"));
        let disk = describe(&ResourceFinding::SmallDisk { bytes: 60 * GIB });
        assert!(disk.contains("disk") && disk.contains("60.0 GiB"));
    }

    #[test]
    fn thresholds_are_sane() {
        const { assert!(MIN_CPUS >= 2) };
        const { assert!(MIN_RAM_BYTES >= 2 * GIB && MIN_RAM_BYTES < 4 * GIB) };
        const { assert!(MIN_DISK_BYTES >= 20 * GIB) };
    }

    #[test]
    fn output_reports_each_low_resource_as_a_weak_vm_finding() {
        let out = build_output(1, GIB, &[disk(60, false)]);
        assert_eq!(out.findings.len(), 3);
        assert!(out
            .findings
            .iter()
            .all(|f| f.strength == Strength::Weak && f.kind == Kind::Vm));
        assert!(out.findings.iter().all(|f| f.technique == "Low resources"));
    }

    #[test]
    fn output_for_a_typical_desktop_has_only_notes() {
        let out = build_output(8, 16 * GIB, &big_disk());
        assert!(out.findings.is_empty());
        assert!(out
            .notes
            .iter()
            .any(|n| n.contains("above the low-resource")));
        assert!(out
            .notes
            .iter()
            .any(|n| n.contains("Largest fixed disk: 500.0 GiB")));
    }

    #[test]
    fn output_without_disk_data_says_so() {
        let out = build_output(8, 16 * GIB, &[]);
        assert!(out.findings.is_empty());
        assert!(out
            .notes
            .iter()
            .any(|n| n.contains("No fixed disk size available")));
    }
}
