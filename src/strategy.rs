// src/strategy.rs
use crate::report::CheckOutput;

pub trait OSStrategy {

    /// Virtual environment techniques detection
    fn detect_vbox(&self) -> CheckOutput;
    fn detect_vmware(&self) -> CheckOutput;

    /// Hypervisor cpuid based
    fn detect_hypervisor_based_on_cpuid(&self) -> CheckOutput;

    /// CPUID latency (VM exit) timing. Shared across all OSes by default.
    fn detect_cpuid_timing(&self) -> CheckOutput {
        crate::timing::collect_cpuid_timing()
    }

    /// SMBIOS/DMI firmware strings. Shared across all OSes by default.
    fn detect_dmi(&self) -> CheckOutput {
        crate::dmi::collect_dmi()
    }

    /// Hypervisor MAC address prefixes. Shared across all OSes by default.
    fn detect_mac(&self) -> CheckOutput {
        crate::mac::collect_mac()
    }

    /// Guest tool processes, kernel modules and drivers. Shared across all OSes by default.
    fn detect_guest_tools(&self) -> CheckOutput {
        crate::guest_tools::collect_guest_tools()
    }

    /// Hypervisor device nodes. Shared across all OSes by default.
    fn detect_hypervisor_devices(&self) -> CheckOutput {
        crate::hypervisor_devices::collect_hypervisor_devices()
    }

    /// Guest tool registry keys. Windows only; other OSes report a notice.
    fn detect_registry_keys(&self) -> CheckOutput {
        crate::registry_keys::collect_registry_keys()
    }

    /// Virtual disk and adapter names. Windows only; other OSes report a notice.
    fn detect_windows_hardware(&self) -> CheckOutput {
        crate::windows_hardware::collect_windows_hardware()
    }

    /// Container indicators. Linux only; other OSes report a notice.
    fn detect_container(&self) -> CheckOutput {
        crate::container::collect_container()
    }

    /// Low CPU count, RAM size and disk size. Shared across all OSes by default.
    fn detect_low_resources(&self) -> CheckOutput {
        crate::resources::collect_low_resources()
    }
}
