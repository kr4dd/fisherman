use crate::cpuid_vendor::{self, Probe};
use crate::windows::find_running_processes;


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

/// Detect VM based on CPUID (hypervisor bit and vendor ID)
pub fn detect_hypervisor_based_on_cpuid() {
    match cpuid_vendor::probe() {
        Probe::NotSupported => {
            println!("[*] CPUID hypervisor check not supported on this architecture")
        }
        Probe::NoHypervisorBit => println!("[*] Hypervisor bit (CPUID.1:ECX[31]) not set"),
        Probe::Vendor(id) => {
            println!("[*] Hypervisor bit (CPUID.1:ECX[31]) set");
            println!("[*] {}", cpuid_vendor::describe(&id));
        }
    }
}
