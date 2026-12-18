// src/hypervisor_devices.rs
//! Hypervisor device node detection: Linux device/sysfs paths and Windows
//! device objects created by guest drivers.

use std::path::Path;

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const LINUX_PATHS: [(&str, &str); 3] = [
    ("/dev/vboxguest", "VirtualBox"),
    ("/dev/vboxuser", "VirtualBox"),
    ("/sys/bus/vmbus", "Microsoft Hyper-V"),
];

#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
const WINDOWS_DEVICES: [(&str, &str); 4] = [
    (r"\\.\VBoxMiniRdrDN", "VirtualBox"),
    (r"\\.\VBoxGuest", "VirtualBox"),
    (r"\\.\HGFS", "VMware"),
    (r"\\.\vmci", "VMware"),
];

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct DeviceFinding {
    pub path: &'static str,
    pub product: &'static str,
}

/// Keep the table entries for which `exists` returns true.
pub fn scan(
    table: &[(&'static str, &'static str)],
    exists: impl Fn(&str) -> bool,
) -> Vec<DeviceFinding> {
    table
        .iter()
        .filter(|(path, _)| exists(path))
        .map(|&(path, product)| DeviceFinding { path, product })
        .collect()
}

#[cfg(target_os = "linux")]
fn path_exists(path: &str) -> bool {
    Path::new(path).exists()
}

// A device object counts as present unless opening it reports "not found".
// Access denied still proves the device exists.
#[cfg(target_os = "windows")]
fn path_exists(path: &str) -> bool {
    match std::fs::OpenOptions::new().read(true).open(Path::new(path)) {
        Ok(_) => true,
        Err(e) => e.kind() != std::io::ErrorKind::NotFound,
    }
}

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
fn path_exists(_path: &str) -> bool {
    let _ = Path::new(_path);
    false
}

#[cfg(target_os = "linux")]
fn table() -> &'static [(&'static str, &'static str)] {
    &LINUX_PATHS
}

#[cfg(target_os = "windows")]
fn table() -> &'static [(&'static str, &'static str)] {
    &WINDOWS_DEVICES
}

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
fn table() -> &'static [(&'static str, &'static str)] {
    &[]
}

/// Look for hypervisor device nodes and report them.
pub fn detect_hypervisor_devices() {
    let findings = scan(table(), path_exists);
    if findings.is_empty() {
        println!("[*] No hypervisor device nodes found");
    }
    for f in findings {
        println!("[*] Device \"{}\" indicates {}", f.path, f.product);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn scan_returns_only_existing_paths() {
        let found = scan(&LINUX_PATHS, |p| p == "/dev/vboxguest");
        assert_eq!(
            found,
            vec![DeviceFinding { path: "/dev/vboxguest", product: "VirtualBox" }]
        );
    }

    #[test]
    fn scan_with_nothing_present_is_empty() {
        assert!(scan(&LINUX_PATHS, |_| false).is_empty());
        assert!(scan(&WINDOWS_DEVICES, |_| false).is_empty());
    }

    #[test]
    fn scan_with_everything_present_returns_whole_table() {
        assert_eq!(scan(&LINUX_PATHS, |_| true).len(), LINUX_PATHS.len());
        assert_eq!(scan(&WINDOWS_DEVICES, |_| true).len(), WINDOWS_DEVICES.len());
    }

    #[test]
    fn linux_paths_are_absolute_and_unique() {
        let mut seen = HashSet::new();
        for (path, product) in LINUX_PATHS.iter() {
            assert!(path.starts_with("/dev/") || path.starts_with("/sys/"));
            assert!(!product.is_empty());
            assert!(seen.insert(*path), "{} listed twice", path);
        }
    }

    #[test]
    fn windows_devices_use_the_dos_device_prefix_and_are_unique() {
        let mut seen = HashSet::new();
        for (path, product) in WINDOWS_DEVICES.iter() {
            assert!(path.starts_with(r"\\.\"), "{} needs the \\\\.\\ prefix", path);
            assert!(!product.is_empty());
            assert!(seen.insert(*path), "{} listed twice", path);
        }
    }
}
