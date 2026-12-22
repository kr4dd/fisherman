// src/macos/mod.rs
pub mod macos;

use crate::strategy::OSStrategy;

pub struct MacOSStrategy;

impl MacOSStrategy {
    pub fn new() -> Self {
        Self
    }
}

impl OSStrategy for MacOSStrategy {

    fn detect_vbox(&self) {
        macos::detect_vbox_usage();
    }

    fn detect_vmware(&self) {
        macos::detect_vmware_usage();
    }

    fn detect_hypervisor_based_on_cpuid(&self) {
        macos::detect_hypervisor_based_on_cpuid();
        crate::cpuid_vendor::report_vendor_if_present();
    }

    /// macOS has no SMBIOS tables to read; the I/O Kit platform fields play the same role.
    fn detect_dmi(&self) {
        macos::detect_platform_fields();
    }
}
