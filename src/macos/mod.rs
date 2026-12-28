// src/macos/mod.rs
#[allow(clippy::module_inception)]
pub mod macos;

use crate::report::CheckOutput;
use crate::strategy::OSStrategy;

pub struct MacOSStrategy;

impl MacOSStrategy {
    pub fn new() -> Self {
        Self
    }
}

impl Default for MacOSStrategy {
    fn default() -> Self {
        Self::new()
    }
}

impl OSStrategy for MacOSStrategy {
    fn detect_vbox(&self) -> CheckOutput {
        macos::detect_vbox_usage()
    }

    fn detect_vmware(&self) -> CheckOutput {
        macos::detect_vmware_usage()
    }

    fn detect_hypervisor_based_on_cpuid(&self) -> CheckOutput {
        let mut out = macos::detect_hypervisor_based_on_cpuid();
        crate::cpuid_vendor::add_vendor_if_present(&mut out);
        out
    }

    /// macOS has no SMBIOS tables to read; the I/O Kit platform fields play the same role.
    fn detect_dmi(&self) -> CheckOutput {
        macos::detect_platform_fields()
    }
}
