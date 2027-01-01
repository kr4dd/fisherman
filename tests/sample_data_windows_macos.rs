//! Sample-data tests for the Windows registry and macOS I/O Kit parsers. The
//! fixtures in tests/fixtures/ are hand-written samples in the real formats
//! (registry key paths and subkey names, `ioreg` output), not captures from
//! real machines. Replace them with real captures when the checks have been
//! run on real guests.

use fisherman::macos::macos::{has_placeholder_serial, scan_platform, scan_usb_vendors};
use fisherman::registry_keys;
use fisherman::windows_hardware::{scan_adapters, scan_disks};

fn lines(sample: &str) -> Vec<String> {
    sample
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(String::from)
        .collect()
}

fn key_hits(sample: &str) -> Vec<(&'static str, &'static str)> {
    let present = lines(sample);
    registry_keys::scan(|path| present.iter().any(|k| k.eq_ignore_ascii_case(path)))
        .into_iter()
        .map(|f| (f.key, f.product))
        .collect()
}

fn disk_hits(sample: &str) -> Vec<(String, &'static str)> {
    scan_disks(&lines(sample))
        .into_iter()
        .map(|f| (f.name, f.product))
        .collect()
}

fn adapter_hits(sample: &str) -> Vec<(String, &'static str)> {
    scan_adapters(&lines(sample))
        .into_iter()
        .map(|f| (f.name, f.product))
        .collect()
}

fn platform_hits(sample: &str) -> Vec<(String, &'static str)> {
    scan_platform(sample)
        .into_iter()
        .map(|f| (f.field, f.product))
        .collect()
}

fn owned(items: &[(&str, &'static str)]) -> Vec<(String, &'static str)> {
    items.iter().map(|(n, p)| (n.to_string(), *p)).collect()
}

#[test]
fn virtualbox_guest_keys_match_every_virtualbox_entry() {
    let hits = key_hits(include_str!("fixtures/reg_vbox_guest.txt"));
    assert_eq!(hits.len(), 9);
    assert!(hits.iter().all(|(_, product)| *product == "VirtualBox"));
    assert_eq!(hits[0].0, r"SOFTWARE\Oracle\VirtualBox Guest Additions");
}

#[test]
fn host_with_hypervisors_installed_has_no_registry_findings() {
    let hits = key_hits(include_str!("fixtures/reg_host_with_hypervisors.txt"));
    assert!(hits.is_empty());
}

#[test]
fn vmware_guest_keys_are_found_in_table_order() {
    let hits = key_hits(include_str!("fixtures/reg_vmware_guest.txt"));
    let keys: Vec<&str> = hits.iter().map(|(key, _)| *key).collect();
    assert_eq!(
        keys,
        vec![
            r"SOFTWARE\VMware, Inc.\VMware Tools",
            r"SYSTEM\CurrentControlSet\Services\vmci",
            r"SYSTEM\CurrentControlSet\Services\vmmouse",
            r"SYSTEM\CurrentControlSet\Services\vmhgfs",
        ]
    );
    assert!(hits.iter().all(|(_, product)| *product == "VMware"));
}

#[test]
fn hyperv_guest_parameters_key_is_found() {
    let hits = key_hits(include_str!("fixtures/reg_hyperv_guest.txt"));
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].1, "Microsoft Hyper-V");
}

#[test]
fn virtualbox_guest_disk_and_optical_drive_are_found() {
    let hits = disk_hits(include_str!("fixtures/win_disks_vbox_guest.txt"));
    assert_eq!(hits.len(), 2);
    assert!(hits.iter().all(|(_, product)| *product == "VirtualBox"));
}

#[test]
fn hyperv_guest_virtual_disk_is_found_but_the_dvd_drive_is_not() {
    let hits = disk_hits(include_str!("fixtures/win_disks_hyperv_guest.txt"));
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].0, "Disk&Ven_Msft&Prod_Virtual_Disk");
    assert_eq!(hits[0].1, "Microsoft Hyper-V");
}

#[test]
fn physical_host_disks_are_not_flagged() {
    let hits = disk_hits(include_str!("fixtures/win_disks_physical_host.txt"));
    assert!(hits.is_empty());
}

#[test]
fn virtio_adapter_is_found_in_a_kvm_guest() {
    let hits = adapter_hits(include_str!("fixtures/win_adapters_kvm_guest.txt"));
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].1, "QEMU/KVM (virtio)");
}

#[test]
fn vmxnet_adapter_is_found_in_a_vmware_guest() {
    let hits = adapter_hits(include_str!("fixtures/win_adapters_vmware_guest.txt"));
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].1, "VMware");
}

#[test]
fn host_side_adapters_of_installed_hypervisors_are_not_flagged() {
    let hits = adapter_hits(include_str!(
        "fixtures/win_adapters_host_with_hypervisors.txt"
    ));
    assert!(hits.is_empty());
}

#[test]
fn real_mac_platform_has_no_findings_and_a_real_serial() {
    let sample = include_str!("fixtures/ioreg_platform_real_mac.txt");
    assert!(scan_platform(sample).is_empty());
    assert!(!has_placeholder_serial(sample));
}

#[test]
fn vmware_guest_platform_matches_model_and_manufacturer() {
    let sample = include_str!("fixtures/ioreg_platform_vmware.txt");
    let expected = owned(&[("model", "VMware"), ("manufacturer", "VMware")]);
    assert_eq!(platform_hits(sample), expected);
    assert!(!has_placeholder_serial(sample));
}

#[test]
fn apple_virtualization_platform_matches_board_model_and_product() {
    let sample = include_str!("fixtures/ioreg_platform_apple_vm.txt");
    let expected = owned(&[
        ("board-id", "Apple Virtualization"),
        ("model", "Apple Virtualization"),
        ("product-name", "Apple Virtualization"),
    ]);
    assert_eq!(platform_hits(sample), expected);
    assert!(!has_placeholder_serial(sample));
}

#[test]
fn virtualbox_guest_platform_matches_board_and_manufacturer_with_placeholder_serial() {
    let sample = include_str!("fixtures/ioreg_platform_vbox.txt");
    let expected = owned(&[("board-id", "VirtualBox"), ("manufacturer", "VirtualBox")]);
    assert_eq!(platform_hits(sample), expected);
    assert!(has_placeholder_serial(sample));
}

#[test]
fn usb_vendor_names_report_only_the_hypervisor_vendor_once() {
    let hits = scan_usb_vendors(include_str!("fixtures/ioreg_usb_vendors.txt"));
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].field, "USB Vendor Name");
    assert_eq!(hits[0].value, "VMware, Inc.");
    assert_eq!(hits[0].product, "VMware");
}
