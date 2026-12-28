//! Sample-data tests: whole-system inputs in the real file formats, fed through
//! the public parsers. The fixtures in tests/fixtures/ are representative
//! hand-written samples, not captures from real machines. Replace them with
//! real captures when the checks have been run on real guests.

use fisherman::container::{classify_cgroup, parse_environ_container, scan, Inputs};
use fisherman::dmi;
use fisherman::linux::linux::{has_hypervisor_flag, match_disk, other_disk_matches};

fn dmi_fields(sample: &str) -> Vec<(String, String)> {
    sample
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| {
            let (name, value) = l.split_once('=').expect("name=value line");
            (name.to_string(), value.trim().to_string())
        })
        .collect()
}

fn dmi_hits(sample: &str) -> Vec<(String, &'static str)> {
    dmi::scan(&dmi_fields(sample))
        .into_iter()
        .map(|f| (f.field, f.product))
        .collect()
}

fn pairs(items: &[(&str, &'static str)]) -> Vec<(String, &'static str)> {
    items.iter().map(|(f, p)| (f.to_string(), *p)).collect()
}

#[test]
fn qemu_seabios_guest_matches_five_fields() {
    let hits = dmi_hits(include_str!("fixtures/dmi_qemu_seabios.txt"));
    assert_eq!(
        hits,
        pairs(&[
            ("sys_vendor", "QEMU"),
            ("board_vendor", "QEMU"),
            ("bios_vendor", "QEMU (SeaBIOS)"),
            ("bios_version", "QEMU"),
            ("chassis_vendor", "QEMU"),
        ])
    );
}

#[test]
fn vmware_guest_matches_vendor_and_product() {
    let hits = dmi_hits(include_str!("fixtures/dmi_vmware.txt"));
    assert_eq!(
        hits,
        pairs(&[("sys_vendor", "VMware"), ("product_name", "VMware")])
    );
}

#[test]
fn hyperv_azure_guest_matches_product_board_and_asset_tag() {
    let hits = dmi_hits(include_str!("fixtures/dmi_hyperv_azure.txt"));
    assert_eq!(
        hits,
        pairs(&[
            ("product_name", "Microsoft Hyper-V"),
            ("board_name", "Microsoft Hyper-V"),
            ("chassis_asset_tag", "Microsoft Azure"),
        ])
    );
}

#[test]
fn dell_laptop_has_no_dmi_findings() {
    assert!(dmi_hits(include_str!("fixtures/dmi_dell_laptop.txt")).is_empty());
}

#[test]
fn cgroup_samples_classify_as_expected() {
    assert_eq!(
        classify_cgroup(include_str!("fixtures/cgroup_docker_v1.txt")),
        Some("Docker")
    );
    assert_eq!(
        classify_cgroup(include_str!("fixtures/cgroup_k8s_v1.txt")),
        Some("Kubernetes")
    );
    assert_eq!(
        classify_cgroup(include_str!("fixtures/cgroup_podman_v2.txt")),
        Some("Podman")
    );
    assert_eq!(
        classify_cgroup(include_str!("fixtures/cgroup_host.txt")),
        None
    );
}

#[test]
fn private_cgroup_namespace_is_a_known_miss() {
    assert_eq!(
        classify_cgroup(include_str!("fixtures/cgroup_v2_private_ns.txt")),
        None
    );
}

#[test]
fn private_namespace_container_is_still_found_by_other_signals() {
    let inputs = Inputs {
        cgroup: Some(include_str!("fixtures/cgroup_v2_private_ns.txt").to_string()),
        present_files: vec!["/.dockerenv"],
        ..Inputs::default()
    };
    let findings = scan(&inputs);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].product, "Docker");
}

#[test]
fn lxc_environ_block_yields_the_container_value() {
    let environ = "PATH=/usr/local/sbin:/usr/bin\0container=lxc\0HOME=/root\0TERM=linux\0";
    assert_eq!(parse_environ_container(environ), Some("lxc".to_string()));
}

#[test]
fn kvm_guest_cpuinfo_has_the_hypervisor_flag() {
    assert!(has_hypervisor_flag(include_str!(
        "fixtures/cpuinfo_kvm.txt"
    )));
}

#[test]
fn bare_metal_cpuinfo_with_vmx_has_no_hypervisor_flag() {
    assert!(!has_hypervisor_flag(include_str!(
        "fixtures/cpuinfo_bare_metal.txt"
    )));
}

#[test]
fn vmware_scsi_disk_string_matches_vmware_only() {
    let list = vec!["VMware, VMware Virtual S".to_string()];
    assert_eq!(match_disk(&list[0]), Some("VMware"));
    assert!(other_disk_matches(&list).is_empty());
}
