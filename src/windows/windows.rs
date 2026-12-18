use crate::windows::find_running_processes;
#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::__cpuid;


/// Detect VBOX environment processes 
pub fn detect_vbox_usage() {
    let target_processes = vec!["VBoxService.exe", "VBoxTray.exe"];
    let running = find_running_processes(target_processes);

    for process in running {
        println!("[*] Virtual environment process VBOX found: {}", process);
    }
}

/// Detect VMWARE environment processes
pub fn detect_vmware_usage() {
    let target_processes = vec!["VMwareService.exe",
     "VMwareTray.exe", "TPAutoConnSvc.exe", "VMtoolsd.exe", "VMwareuser.exe"];
    let running = find_running_processes(target_processes);

    for process in running {
        println!("[*] Virtual environment process VMWARE found: {}", process);
    }
} 

/// Known hypervisor vendor IDs (12 bytes: EBX, ECX, EDX of CPUID leaf 0x40000000)
#[cfg(target_arch = "x86_64")]
const HYPERVISOR_VENDORS: [(&[u8; 12], &str); 5] = [
    (b"KVMKVMKVM\0\0\0", "KVM"),
    (b"Microsoft Hv", "Microsoft Hyper-V"),
    (b"VMwareVMware", "VMware"),
    (b"XenVMMXenVMM", "Xen"),
    (b"VBoxVBoxVBox", "VirtualBox"),
];

/// Detect VM based on CPUID
#[cfg(target_arch = "x86_64")]
pub fn detect_hypervisor_based_on_cpuid() {
    // SAFETY: CPUID is available on every x86_64 CPU.
    let leaf1 = unsafe { __cpuid(1) };

    // CPUID.1:ECX[31] is the hypervisor-present bit. If it is clear, leaf
    // 0x40000000 is not guaranteed to be meaningful, so stop here.
    if (leaf1.ecx & (1 << 31)) == 0 {
        println!("[*] Hypervisor bit (CPUID.1:ECX[31]) not set");
        return;
    }
    println!("[*] Hypervisor bit (CPUID.1:ECX[31]) set");

    // SAFETY: see above.
    let leaf_hv = unsafe { __cpuid(0x4000_0000) };

    let mut vendor_id = [0u8; 12];
    vendor_id[0..4].copy_from_slice(&leaf_hv.ebx.to_le_bytes());
    vendor_id[4..8].copy_from_slice(&leaf_hv.ecx.to_le_bytes());
    vendor_id[8..12].copy_from_slice(&leaf_hv.edx.to_le_bytes());

    match HYPERVISOR_VENDORS.iter().find(|(id, _)| **id == vendor_id) {
        Some((_, name)) => println!("[*] Match hypervisor vendor {}", name),
        None => println!(
            "[*] Unknown hypervisor vendor: {}",
            String::from_utf8_lossy(&vendor_id).trim_end_matches('\0')
        ),
    }
}

/// The CPUID check is only implemented for x86_64.
#[cfg(not(target_arch = "x86_64"))]
pub fn detect_hypervisor_based_on_cpuid() {
    println!("[*] CPUID hypervisor check not supported on this architecture");
}
