// src/strategy.rs
pub trait OSStrategy {

    /// Virtual environment techniques detection
    fn detect_vbox(&self);
    fn detect_vmware(&self);

    /// Hypervisor cpuid based
    fn detect_hypervisor_based_on_cpuid(&self);

    /// CPUID latency (VM exit) timing. Shared across all OSes by default.
    fn detect_cpuid_timing(&self) {
        crate::timing::detect_cpuid_timing();
    }

    /// SMBIOS/DMI firmware strings. Shared across all OSes by default.
    fn detect_dmi(&self) {
        crate::dmi::detect_dmi();
    }

    /// Hypervisor MAC address prefixes. Shared across all OSes by default.
    fn detect_mac(&self) {
        crate::mac::detect_mac();
    }

    /// Guest tool processes, kernel modules and drivers. Shared across all OSes by default.
    fn detect_guest_tools(&self) {
        crate::guest_tools::detect_guest_tools();
    }

    /// Hypervisor device nodes. Shared across all OSes by default.
    fn detect_hypervisor_devices(&self) {
        crate::hypervisor_devices::detect_hypervisor_devices();
    }

    /// Guest tool registry keys. Windows only; other OSes print a notice.
    fn detect_registry_keys(&self) {
        crate::registry_keys::detect_registry_keys();
    }

    /// Virtual disk and adapter names. Windows only; other OSes print a notice.
    fn detect_windows_hardware(&self) {
        crate::windows_hardware::detect_windows_hardware();
    }

    /// Container indicators. Linux only; other OSes print a notice.
    fn detect_container(&self) {
        crate::container::detect_container();
    }

    /// Low CPU count and RAM size. Shared across all OSes by default.
    fn detect_low_resources(&self) {
        crate::resources::detect_low_resources();
    }
}
