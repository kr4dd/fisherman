// src/resources.rs
//! Low resource detection: sandboxes and analysis VMs are often given very
//! few CPU cores or little RAM. This is weak evidence on its own.

use sysinfo::System;

/// Flag machines with fewer logical CPUs than this.
pub const MIN_CPUS: usize = 2;

/// Flag machines with less total RAM than this (3 GiB). A VM configured with
/// 4 GB reports somewhat less than 4 GiB, so the limit sits below that.
pub const MIN_RAM_BYTES: u64 = 3 * 1024 * 1024 * 1024;

#[derive(Debug, PartialEq, Eq)]
pub enum ResourceFinding {
    LowCpu { cpus: usize },
    LowRam { bytes: u64 },
}

/// Compare the given resources against the thresholds.
pub fn evaluate(cpus: usize, ram_bytes: u64) -> Vec<ResourceFinding> {
    let mut findings = Vec::new();
    if cpus < MIN_CPUS {
        findings.push(ResourceFinding::LowCpu { cpus });
    }
    if ram_bytes < MIN_RAM_BYTES {
        findings.push(ResourceFinding::LowRam { bytes: ram_bytes });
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
    }
}

/// Read the CPU count and total RAM and report anything below the thresholds.
pub fn detect_low_resources() {
    let mut sys = System::new();
    sys.refresh_cpu_all();
    sys.refresh_memory();

    let cpus = sys.cpus().len();
    let ram = sys.total_memory();
    println!("[*] Logical CPUs: {}, total RAM: {:.1} GiB", cpus, gib(ram));

    let findings = evaluate(cpus, ram);
    if findings.is_empty() {
        println!("[*] CPU count and RAM are above the low-resource thresholds");
    }
    for f in &findings {
        println!("[*] {}", describe(f));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GIB: u64 = 1024 * 1024 * 1024;

    #[test]
    fn typical_desktop_is_not_flagged() {
        assert!(evaluate(8, 16 * GIB).is_empty());
    }

    #[test]
    fn one_cpu_is_flagged() {
        assert_eq!(evaluate(1, 16 * GIB), vec![ResourceFinding::LowCpu { cpus: 1 }]);
    }

    #[test]
    fn zero_cpus_is_flagged() {
        assert_eq!(evaluate(0, 16 * GIB), vec![ResourceFinding::LowCpu { cpus: 0 }]);
    }

    #[test]
    fn cpu_threshold_is_exclusive() {
        assert!(evaluate(MIN_CPUS, 16 * GIB).is_empty());
        assert_eq!(evaluate(MIN_CPUS - 1, 16 * GIB).len(), 1);
    }

    #[test]
    fn low_ram_is_flagged() {
        assert_eq!(
            evaluate(8, 2 * GIB),
            vec![ResourceFinding::LowRam { bytes: 2 * GIB }]
        );
    }

    #[test]
    fn ram_threshold_is_exclusive() {
        assert!(evaluate(8, MIN_RAM_BYTES).is_empty());
        assert_eq!(evaluate(8, MIN_RAM_BYTES - 1).len(), 1);
    }

    #[test]
    fn four_gb_vm_reporting_slightly_less_is_not_flagged() {
        let reported = 4 * GIB - 256 * 1024 * 1024;
        assert!(evaluate(4, reported).is_empty());
    }

    #[test]
    fn both_low_returns_cpu_then_ram() {
        assert_eq!(
            evaluate(1, GIB),
            vec![
                ResourceFinding::LowCpu { cpus: 1 },
                ResourceFinding::LowRam { bytes: GIB },
            ]
        );
    }

    #[test]
    fn describe_mentions_the_values() {
        let cpu = describe(&ResourceFinding::LowCpu { cpus: 1 });
        assert!(cpu.contains('1') && cpu.contains("CPU"));
        let ram = describe(&ResourceFinding::LowRam { bytes: 2 * GIB });
        assert!(ram.contains("2.0 GiB"));
    }

    #[test]
    fn thresholds_are_sane() {
        assert!(MIN_CPUS >= 2);
        assert!(MIN_RAM_BYTES >= 2 * GIB && MIN_RAM_BYTES < 4 * GIB);
    }
}
