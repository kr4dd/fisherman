use crate::windows::find_running_processes;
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

/// Detect VM based on CPUID
pub fn detect_hypervisor_based_on_cpuid() {
    let mut cpu_info: [u32; 4] = [0; 4];

    unsafe {
        let res = __cpuid(1);
        cpu_info = [res.eax, res.ebx, res.ecx, res.edx];

        // Verify ECX bit 31 (hypervisor)
        if (cpu_info[2] & (1 << 31)) == 0 {
            println!("[*] Cannot verify bit 31 hypervisor");
        }

        // Check provider ID for hypervisor
        let query_vendor_id_magic = 0x40000000;
        let res_vendor = __cpuid(query_vendor_id_magic);
        cpu_info = [res_vendor.eax, res_vendor.ebx, res_vendor.ecx, res_vendor.edx];

        let mut hyper_vendor_id = [0u8; 13];
        hyper_vendor_id[0..4].copy_from_slice(&cpu_info[1].to_le_bytes());
        hyper_vendor_id[4..8].copy_from_slice(&cpu_info[2].to_le_bytes());
        hyper_vendor_id[8..12].copy_from_slice(&cpu_info[3].to_le_bytes());
        hyper_vendor_id[12] = 0;

        let vendors = [
            (b"KVMKVMKVM\x00\x00\x00", "KVM"),
            (b"Microsoft Hv", "Microsoft Hyper-V"),
            (b"VMwareVMware", "VMware"),
            (b"XenVMMXenVMM", "Xen"),
            (b"VBoxVBoxVBox", "VirtualBox"),
        ];

        for &(vendor_bytes, vendor_name) in vendors.iter() {
            if let (Ok(hyper_vendor_id_str), Ok(vendor_str)) = (
                std::str::from_utf8(&hyper_vendor_id),
                std::str::from_utf8(vendor_bytes),
            ) {
                let hv_str = hyper_vendor_id_str.trim_end_matches('\0').to_lowercase();
                let v_str = vendor_str.trim_end_matches('\0').to_lowercase();

                if hv_str == v_str {
                    println!("[*] Match hypervisor vendor {}", vendor_name);
                }
            }
        }

    }
}