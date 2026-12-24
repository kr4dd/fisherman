// src/operations.rs
use fisherman::OSContext;

pub fn run_os_specific_operations() {
    let context = OSContext::new();
    println!("=== {} - Operations ===\n", context.get_current_os());

    println!("[-] Checking virtualized processes");
    context.detect_vbox();
    context.detect_vmware();

    println!("\n[-] Checking hypervisor based on CPUID");
    context.detect_hypervisor_based_on_cpuid();

    println!("\n[-] Checking CPUID timing (VM exit latency)");
    context.detect_cpuid_timing();

    println!("\n[-] Checking DMI/SMBIOS firmware strings");
    context.detect_dmi();

    println!("\n[-] Checking MAC address prefixes");
    context.detect_mac();

    println!("\n[-] Checking guest tool processes and drivers");
    context.detect_guest_tools();

    println!("\n[-] Checking hypervisor device nodes");
    context.detect_hypervisor_devices();

    println!("\n[-] Checking guest tool registry keys");
    context.detect_registry_keys();

    println!("\n[-] Checking virtual disk and adapter names");
    context.detect_windows_hardware();

    println!("\n[-] Checking container indicators");
    context.detect_container();

    println!("\n[-] Checking CPU count and RAM size");
    context.detect_low_resources();

}
