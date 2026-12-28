// src/lib.rs
pub mod cli;
pub mod container;
pub mod cpuid_vendor;
pub mod dmi;
pub mod guest_tools;
pub mod hypervisor_devices;
pub mod linux;
pub mod mac;
pub mod macos;
pub mod registry_keys;
pub mod report;
pub mod resources;
pub mod strategy;
pub mod timing;
pub mod windows;
pub mod windows_hardware;

use cli::Selection;
use report::{CheckOutput, Report};
use std::env;
use strategy::OSStrategy;

pub struct OSContext {
    strategy: Box<dyn OSStrategy>,
    current_os: String,
}

impl OSContext {
    pub fn new() -> Self {
        let current_os = env::consts::OS.to_string();
        let strategy = Self::create_strategy_for_os(&current_os);

        Self {
            strategy,
            current_os,
        }
    }

    pub fn with_specific_os(os_name: &str) -> Self {
        let strategy = Self::create_strategy_for_os(os_name);

        Self {
            strategy,
            current_os: os_name.to_string(),
        }
    }

    fn create_strategy_for_os(os_name: &str) -> Box<dyn OSStrategy> {
        match os_name {
            "windows" => Box::new(windows::WindowsStrategy::new()),
            "linux" => Box::new(linux::LinuxStrategy::new()),
            "macos" => Box::new(macos::MacOSStrategy::new()),
            _ => {
                println!("Unknown OS: {}", os_name);
                std::process::exit(1);
            }
        }
    }

    pub fn switch_strategy(&mut self, os_name: &str) {
        self.strategy = Self::create_strategy_for_os(os_name);
        self.current_os = os_name.to_string();
        println!("Switched to {} strategy", os_name);
    }

    pub fn get_current_os(&self) -> &str {
        &self.current_os
    }

    // Delegate methods to the current strategy
    pub fn detect_vbox(&self) -> CheckOutput {
        self.strategy.detect_vbox()
    }

    pub fn detect_vmware(&self) -> CheckOutput {
        self.strategy.detect_vmware()
    }

    pub fn detect_hypervisor_based_on_cpuid(&self) -> CheckOutput {
        self.strategy.detect_hypervisor_based_on_cpuid()
    }

    pub fn detect_cpuid_timing(&self) -> CheckOutput {
        self.strategy.detect_cpuid_timing()
    }

    pub fn detect_dmi(&self) -> CheckOutput {
        self.strategy.detect_dmi()
    }

    pub fn detect_mac(&self) -> CheckOutput {
        self.strategy.detect_mac()
    }

    pub fn detect_guest_tools(&self) -> CheckOutput {
        self.strategy.detect_guest_tools()
    }

    pub fn detect_hypervisor_devices(&self) -> CheckOutput {
        self.strategy.detect_hypervisor_devices()
    }

    pub fn detect_registry_keys(&self) -> CheckOutput {
        self.strategy.detect_registry_keys()
    }

    pub fn detect_windows_hardware(&self) -> CheckOutput {
        self.strategy.detect_windows_hardware()
    }

    pub fn detect_container(&self) -> CheckOutput {
        self.strategy.detect_container()
    }

    pub fn detect_low_resources(&self) -> CheckOutput {
        self.strategy.detect_low_resources()
    }

    /// Run one check by the name listed in `cli::CHECKS`.
    fn run_check(&self, name: &str) -> CheckOutput {
        match name {
            "vbox" => self.detect_vbox(),
            "vmware" => self.detect_vmware(),
            "hypervisor" => self.detect_hypervisor_based_on_cpuid(),
            "timing" => self.detect_cpuid_timing(),
            "dmi" => self.detect_dmi(),
            "mac" => self.detect_mac(),
            "guest-tools" => self.detect_guest_tools(),
            "devices" => self.detect_hypervisor_devices(),
            "registry" => self.detect_registry_keys(),
            "windows-hardware" => self.detect_windows_hardware(),
            "container" => self.detect_container(),
            "resources" => self.detect_low_resources(),
            other => unreachable!("check {} is listed in cli::CHECKS but not wired", other),
        }
    }

    /// Run the selected checks in order and collect the results into one report.
    pub fn run(&self, selection: &Selection) -> Report {
        let mut report = Report::new();
        for check in cli::CHECKS.iter().filter(|c| selection.includes(c.name)) {
            report.push(self.run_check(check.name));
        }
        report
    }

    /// Run every check in order and collect the results into one report.
    pub fn run_all(&self) -> Report {
        self.run(&Selection::all())
    }
}

impl Default for OSContext {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_listed_check_is_wired() {
        let context = OSContext::new();
        for check in cli::CHECKS.iter() {
            context.run_check(check.name);
        }
    }
}
