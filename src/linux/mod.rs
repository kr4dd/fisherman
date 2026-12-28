// src/linux/mod.rs
#[allow(clippy::module_inception)]
pub mod linux;

use crate::report::CheckOutput;
use crate::strategy::OSStrategy;

pub struct LinuxStrategy;

impl LinuxStrategy {
    pub fn new() -> Self {
        Self
    }
}

impl Default for LinuxStrategy {
    fn default() -> Self {
        Self::new()
    }
}

impl OSStrategy for LinuxStrategy {
    fn detect_vbox(&self) -> CheckOutput {
        linux::detect_vbox_usage()
    }

    fn detect_vmware(&self) -> CheckOutput {
        linux::detect_vmware_usage()
    }

    fn detect_hypervisor_based_on_cpuid(&self) -> CheckOutput {
        let mut out = linux::detect_hypervisor_based_on_cpuid();
        crate::cpuid_vendor::add_vendor_if_present(&mut out);
        out
    }
}
