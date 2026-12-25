// src/container.rs
//! Container detection (Linux).
//!
//! Containers share the host kernel, so CPUID, DMI and MAC checks do not see
//! them. This module looks at the signals a container runtime leaves behind
//! so a container can be told apart from a VM: the cgroup path of PID 1,
//! the `container=` variable that runtimes set for PID 1, marker files, and
//! the output of `systemd-detect-virt --container`.

use crate::report::CheckOutput;

const TITLE: &str = "Checking container indicators";

/// Marker files: (path, product).
pub const FILE_MARKERS: [(&str, &str); 3] = [
    ("/.dockerenv", "Docker"),
    ("/run/.containerenv", "Podman"),
    ("/proc/sys/fs/binfmt_misc/WSLInterop", "WSL"),
];

/// Substrings of the PID 1 cgroup file: (marker, product).
pub const CGROUP_MARKERS: [(&str, &str); 6] = [
    ("kubepods", "Kubernetes"),
    ("/docker/", "Docker"),
    ("docker-", "Docker"),
    ("libpod", "Podman"),
    ("/lxc/", "LXC"),
    ("lxc.payload", "LXC"),
];

/// Everything the checks read, so the matching can be tested without a container.
#[derive(Debug, Default)]
pub struct Inputs {
    /// Contents of /proc/1/cgroup.
    pub cgroup: Option<String>,
    /// Contents of /proc/1/environ (only readable as root).
    pub environ: Option<String>,
    /// Marker files from FILE_MARKERS that exist.
    pub present_files: Vec<&'static str>,
    /// Output of `systemd-detect-virt --container`.
    pub systemd_virt: Option<String>,
}

/// One container indicator.
#[derive(Debug, PartialEq, Eq)]
pub struct ContainerFinding {
    pub source: &'static str,
    pub product: String,
}

/// Return the product named by a container marker in the PID 1 cgroup file.
pub fn classify_cgroup(content: &str) -> Option<&'static str> {
    CGROUP_MARKERS
        .iter()
        .find(|(marker, _)| content.contains(marker))
        .map(|(_, product)| *product)
}

/// Return the value of the `container=` variable in a NUL-separated environ block.
pub fn parse_environ_container(content: &str) -> Option<String> {
    content
        .split('\0')
        .find_map(|entry| entry.strip_prefix("container="))
        .filter(|value| !value.is_empty())
        .map(|value| value.to_string())
}

/// Return the technology reported by systemd-detect-virt, or None for "none" or empty output.
pub fn parse_systemd_virt(output: &str) -> Option<String> {
    let value = output.trim();
    if value.is_empty() || value == "none" {
        None
    } else {
        Some(value.to_string())
    }
}

/// Collect every container indicator from the inputs.
pub fn scan(inputs: &Inputs) -> Vec<ContainerFinding> {
    let mut findings = Vec::new();

    if let Some(product) = inputs.cgroup.as_deref().and_then(classify_cgroup) {
        findings.push(ContainerFinding {
            source: "/proc/1/cgroup",
            product: product.to_string(),
        });
    }
    if let Some(value) = inputs.environ.as_deref().and_then(parse_environ_container) {
        findings.push(ContainerFinding {
            source: "/proc/1/environ container=",
            product: value,
        });
    }
    for (path, product) in FILE_MARKERS.iter() {
        if inputs.present_files.contains(path) {
            findings.push(ContainerFinding {
                source: path,
                product: product.to_string(),
            });
        }
    }
    if let Some(value) = inputs.systemd_virt.as_deref().and_then(parse_systemd_virt) {
        findings.push(ContainerFinding {
            source: "systemd-detect-virt --container",
            product: value,
        });
    }

    findings
}

/// Turn the findings into a check output. Container indicators are reported
/// as container findings, which do not count towards the VM verdict.
pub fn build_output(findings: &[ContainerFinding]) -> CheckOutput {
    let mut out = CheckOutput::new(TITLE);
    if findings.is_empty() {
        out.note("No container indicators found");
    }
    for f in findings {
        out.container(
            "Container",
            format!(
                "Container indicator {} indicates {} (container, not a VM)",
                f.source, f.product
            ),
        );
    }
    out
}

/// Read the container signals from the system.
#[cfg(target_os = "linux")]
pub fn collect_container() -> CheckOutput {
    use std::path::Path;
    use std::process::Command;

    let inputs = Inputs {
        cgroup: std::fs::read_to_string("/proc/1/cgroup").ok(),
        environ: std::fs::read("/proc/1/environ")
            .ok()
            .map(|bytes| String::from_utf8_lossy(&bytes).into_owned()),
        present_files: FILE_MARKERS
            .iter()
            .filter(|(path, _)| Path::new(path).exists())
            .map(|(path, _)| *path)
            .collect(),
        systemd_virt: Command::new("systemd-detect-virt")
            .arg("--container")
            .output()
            .ok()
            .filter(|out| out.status.success())
            .map(|out| String::from_utf8_lossy(&out.stdout).into_owned()),
    };

    build_output(&scan(&inputs))
}

/// Container detection is only implemented for Linux.
#[cfg(not(target_os = "linux"))]
pub fn collect_container() -> CheckOutput {
    let mut out = CheckOutput::new(TITLE);
    out.note("Container detection not supported on this OS");
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::Kind;

    #[test]
    fn cgroup_v1_docker_and_lxc() {
        assert_eq!(
            classify_cgroup("6:devices:/docker/3601745b3bd54d97\n1:name=systemd:/"),
            Some("Docker")
        );
        assert_eq!(classify_cgroup("1:name=systemd:/lxc/web01"), Some("LXC"));
    }

    #[test]
    fn cgroup_kubernetes_and_systemd_scope() {
        assert_eq!(
            classify_cgroup("11:pids:/kubepods/burstable/pod44d5a51b/7b2a2f9b"),
            Some("Kubernetes")
        );
        assert_eq!(
            classify_cgroup("0::/system.slice/docker-3601745b3bd5.scope"),
            Some("Docker")
        );
    }

    #[test]
    fn cgroup_of_a_normal_host_has_no_marker() {
        assert_eq!(classify_cgroup("0::/init.scope"), None);
        assert_eq!(classify_cgroup("1:name=systemd:/\n0::/"), None);
        assert_eq!(classify_cgroup(""), None);
    }

    #[test]
    fn environ_container_variable() {
        assert_eq!(
            parse_environ_container("PATH=/usr/bin\0container=lxc\0HOME=/root\0"),
            Some("lxc".to_string())
        );
        assert_eq!(parse_environ_container("PATH=/usr/bin\0HOME=/root\0"), None);
        assert_eq!(parse_environ_container("container=\0"), None);
    }

    #[test]
    fn systemd_detect_virt_output() {
        assert_eq!(parse_systemd_virt("docker\n"), Some("docker".to_string()));
        assert_eq!(parse_systemd_virt("none\n"), None);
        assert_eq!(parse_systemd_virt("  \n"), None);
    }

    #[test]
    fn scan_with_no_signals_is_empty() {
        assert!(scan(&Inputs::default()).is_empty());
    }

    #[test]
    fn scan_reports_each_signal_once() {
        let inputs = Inputs {
            cgroup: Some("0::/system.slice/docker-abc.scope".to_string()),
            environ: Some("container=podman\0".to_string()),
            present_files: vec!["/.dockerenv"],
            systemd_virt: Some("docker\n".to_string()),
        };
        let findings = scan(&inputs);
        assert_eq!(findings.len(), 4);
        assert_eq!(findings[0].source, "/proc/1/cgroup");
        assert_eq!(findings[1].product, "podman");
        assert_eq!(findings[2].source, "/.dockerenv");
        assert_eq!(findings[3].product, "docker");
    }

    #[test]
    fn marker_files_map_to_products() {
        let inputs = Inputs {
            present_files: vec!["/run/.containerenv", "/proc/sys/fs/binfmt_misc/WSLInterop"],
            ..Inputs::default()
        };
        let products: Vec<String> = scan(&inputs).into_iter().map(|f| f.product).collect();
        assert_eq!(products, vec!["Podman", "WSL"]);
    }

    #[test]
    fn output_without_findings_has_a_note_and_no_findings() {
        let out = build_output(&[]);
        assert!(out.findings.is_empty());
        assert_eq!(out.notes, vec!["No container indicators found".to_string()]);
    }

    #[test]
    fn output_reports_container_findings_that_are_not_vm_findings() {
        let inputs = Inputs {
            present_files: vec!["/.dockerenv"],
            ..Inputs::default()
        };
        let out = build_output(&scan(&inputs));
        assert_eq!(out.findings.len(), 1);
        assert_eq!(out.findings[0].technique, "Container");
        assert_eq!(out.findings[0].kind, Kind::Container);
        assert_eq!(
            out.findings[0].detail,
            "Container indicator /.dockerenv indicates Docker (container, not a VM)"
        );
    }
}
