pub fn detect_vbox_usage() {
    println!("vbox");
}

pub fn detect_vmware_usage() {
    println!("vmware");
} 

/// Detect VM based on CPUID
pub fn detect_hypervisor_based_on_cpuid() {
    println!("cpuid");
}