# <img src="logo.svg" width="50" height="50"> fisherman

fisherman is a tool that uses different techniques to detect virtual machines and malware analysis environments.


# Dependencies
```bash

# Windows
libcpuid-dev
mingw-w64
```

## Usage

```bash
cargo run --release                              # text report, every check
cargo run --release -- --json                    # JSON report
cargo run --release -- --list                    # list the check names
cargo run --release -- --only dmi,mac            # run only these checks
cargo run --release -- --skip timing,resources   # run everything except these
```

Every check runs by default and the results are combined into one verdict. The exit code is `1` when the verdict is Detected and `0` otherwise, so scripts can branch on it. A usage error exits with `2`. `--help` prints the usage.

### Selecting checks

`--only` takes a comma-separated list of check names and runs just those. `--skip` runs every check except the listed ones. Both can be repeated, accept `--only=a,b`, ignore case and combine with `--json`. If both are given, `--skip` is applied after `--only`.

An unknown name, an empty name, a missing list or a selection that leaves no check all exit with `2`. The score, verdict and exit code cover the selected checks only, so a partial run cannot show more than the checks you chose. A partial text report adds a `=== Checks: ... ===` line under the header, and the JSON report lists only the checks that ran.

| Name | Check |
|---|---|
| `vbox` | VirtualBox markers specific to the OS |
| `vmware` | VMware markers specific to the OS |
| `hypervisor` | CPUID hypervisor flag and vendor, plus OS hypervisor signals |
| `timing` | CPUID latency (VM exit timing) |
| `dmi` | DMI/SMBIOS firmware strings (I/O Kit fields on macOS) |
| `mac` | MAC address prefixes of known hypervisors |
| `guest-tools` | Guest tool processes, modules, drivers and install paths |
| `devices` | Hypervisor device nodes |
| `registry` | Guest tool registry keys (Windows) |
| `windows-hardware` | Virtual disk and adapter names (Windows) |
| `container` | Container indicators (Linux) |
| `resources` | Low CPU count, RAM and disk size |

The names select checks, not scoring techniques. One check can report findings for more than one technique, and the findings in the report show which technique each counts towards.

## Scoring and verdict

Each finding has a strength, and each strength is worth points:

| Strength | Points | Typical evidence |
|---|---|---|
| Strong | 5 | CPUID hypervisor flag and vendor, DMI/SMBIOS and I/O Kit platform strings, guest tool processes, modules, drivers and install paths, hypervisor device nodes, Windows registry keys, Windows disk and adapter names |
| Medium | 3 | MAC address prefix, CPUID timing, Linux disk model strings and paravirtual disk drivers |
| Weak | 1 | Low CPU, RAM or disk size, a placeholder macOS serial number, macOS USB vendor names |

The verdict follows from the total score:

| Score | Verdict |
|---|---|
| 0 | Not detected |
| 1 to 4 | Suspicious |
| 5 or more | Detected |

A technique counts once, at its strongest finding, so a check that reports many hits (several registry keys, for example) does not inflate the score. One strong technique is enough for Detected. Two medium techniques also reach it (3 + 3), while two weak techniques stay Suspicious. A few individual findings are weaker than the usual strength of their technique, and the output shows the strength of every finding.

Container findings are listed in the report but do not count towards the score, the verdict or the exit code, because a container is not a VM. The strengths and thresholds are judgment calls, not measured values, and they will change once the false-positive rate on real machines is known.

The JSON report has this shape:

```json
{
  "verdict": "detected",
  "score": 5,
  "checks": [
    {
      "title": "Checking DMI/SMBIOS firmware strings",
      "notes": [],
      "findings": [
        {
          "technique": "DMI",
          "strength": "strong",
          "kind": "vm",
          "detail": "sys_vendor = \"QEMU\" indicates QEMU"
        }
      ]
    }
  ]
}
```

`verdict` is `not_detected`, `suspicious` or `detected`. `strength` is `weak`, `medium` or `strong`, and `kind` is `vm` or `container`. `notes` holds informational lines such as "No VM markers found".

## Detection techniques

| Technique | Linux | Windows | macOS |
|---|---|---|---|
| CPUID timing check | Yes | Yes | Shared check, untested |
| DMI/SMBIOS string check | Yes | Yes | I/O Kit platform fields, untested |
| MAC address prefix check | Yes | Yes | Shared check, untested |
| Guest tool processes and drivers | Yes | Yes | Processes and install paths, untested |
| Hypervisor device nodes | Yes | Yes | No |
| Guest tool registry keys | No | Yes | No |
| Disk and network adapter names from the registry | No | Yes | No |
| Container indicators | Yes | No | No |
| Low CPU count, RAM and disk size | Yes | Yes | Shared check, untested |
| `/proc/cpuinfo` hypervisor flag and disk model strings | Yes | No | No |
| `sysctl` hypervisor flags and `ioreg` model | No | No | Yes |

The DMI check reads the vendor, product and BIOS strings and matches them against known hypervisor markers (VirtualBox, VMware, QEMU, KVM, Bochs, Xen, Parallels, Hyper-V) and cloud platform markers (Amazon EC2, Google Compute Engine, DigitalOcean, OpenStack and the Azure chassis asset tag). The short `xen` and `kvm` markers only match as whole words. On Linux it reads `sys_vendor`, `product_name`, `product_version`, `product_family`, `product_serial`, `board_vendor`, `board_name`, `bios_vendor`, `bios_version`, `chassis_vendor` and `chassis_asset_tag` from `/sys/class/dmi/id/`; `product_serial` is only readable as root and is skipped otherwise. On Windows it reads `HKLM\HARDWARE\DESCRIPTION\System\BIOS`. Amazon EC2 bare-metal instances also report `Amazon EC2`, so that marker can flag a bare-metal host.

The MAC check lists the network interfaces and compares the first three bytes of each address with the OUI prefixes of known hypervisors (VirtualBox, VMware, Parallels, Xen, Hyper-V, QEMU/KVM, Proxmox VE, Sun/Oracle, Virtual Iron, Virtual PC). The VirtualBox host-only prefix `0A:00:27` has its own label, because host-only adapters also exist on the host and a match only shows that VirtualBox is installed. The check can be bypassed by assigning a custom MAC to the virtual NIC.

The guest tool check looks for helper processes such as `vboxservice` and `vmtoolsd` on every OS. On Linux it also reads the loaded kernel modules from `/proc/modules` (for example `vboxguest`, `vmw_vmci`, `hv_vmbus`); on Windows it checks for guest driver files such as `VBoxGuest.sys` in `System32\drivers`. On macOS it also looks for the VMware Tools directory `/Library/Application Support/VMware Tools` and the VirtualBox Guest Additions kernel extension `VBoxGuest.kext` in `/Library/Extensions` and `/Library/StagedExtensions/Library/Extensions`. macOS does not remove the files when the extension is not loaded, so they are still found. A VM that never installed the tools shows none of them, and these paths have not been checked on a real macOS guest yet. The `virtio_pci` and `virtio_net` modules can also be loaded on a KVM host, so they may flag a host as a guest.

The device node check looks for device files created by guest drivers. On Linux it checks `/dev/vboxguest`, `/dev/vboxuser` and `/sys/bus/vmbus`; on Windows it tries to open `\\.\VBoxMiniRdrDN`, `\\.\VBoxGuest`, `\\.\HGFS` and `\\.\vmci`. A Windows device counts as present unless the open fails with "not found". macOS has no device node check, because no `/dev` node of a macOS guest has been confirmed.

The Windows registry check tests whether keys left by guest tools and virtual hardware exist under `HKLM`: the VirtualBox Guest Additions key, the `VBOX__` ACPI tables, the `VBoxGuest`, `VBoxMouse`, `VBoxService`, `VBoxSF` and `VBoxVideo` services, the VMware Tools key and the `vmci`, `vmmouse` and `vmhgfs` services, and the Hyper-V `Virtual Machine\Guest\Parameters` key. Host-side keys such as `Oracle\VirtualBox` and the `VBoxDrv` service are left out so a host is not flagged. A key that cannot be opened for any reason, including access denied, counts as absent. It has not been run on a real VM yet.

The Windows disk and adapter check reads the device instance names under `HKLM\SYSTEM\CurrentControlSet\Enum\SCSI`, `IDE` and `NVME`, and the `DriverDesc` of each network adapter in the network device class. It matches them against VirtualBox, VMware, QEMU/KVM, virtio, Hyper-V, Xen and Parallels markers. Host-side adapters such as the VirtualBox Host-Only and VMware VMnet adapters are not matched, because they also exist on hosts, so a VirtualBox guest that uses the default Intel adapter is flagged by its disk only. The registry paths and name patterns have not been run on a real VM yet.

The Linux container check tells containers apart from VMs, since a container shares the host kernel and the hypervisor checks do not see it. It looks for Docker, Kubernetes, Podman and LXC markers in the `/proc/1/cgroup` path, the `container=` variable in `/proc/1/environ` (readable as root only), the files `/.dockerenv`, `/run/.containerenv` and `/proc/sys/fs/binfmt_misc/WSLInterop`, and the output of `systemd-detect-virt --container` when systemd is installed. A container with a private cgroup namespace on cgroup v2 shows only `0::/` in the cgroup file, so it may match nothing there. Runtimes do not guarantee these signals, so a miss does not prove the process is outside a container. It has not been run in a real container yet.

The resource check reports the logical CPU count, total RAM and the size of the largest fixed disk, and flags fewer than 2 CPUs, less than 3 GiB of RAM or a largest fixed disk under 100 GiB. The RAM limit sits below 4 GiB because a VM configured with 4 GB reports a little less. Removable drives and zero-size entries are skipped, and the largest disk is used instead of a sum because one device can appear under several mount points. A machine that reports no fixed disk is not flagged. The 100 GiB limit is a judgment call, not a measured value. This is weak evidence on its own, since old laptops, containers and small cloud instances can also trip it, and the disk limit is the most likely to flag a real machine.

The Linux check reads the `hypervisor` flag from the `flags` (x86) or `Features` (ARM) line of `/proc/cpuinfo`, and `/sys/hypervisor/type` when it exists. It also reads the vendor and model of each disk under `/sys/block/*/device` and matches them against VirtualBox (`VBOX`), VMware, QEMU and Hyper-V (`Virtual Disk`) strings. Virtio block disks are recognised by their `virtio_blk` driver link and reported as QEMU/KVM (virtio), and a QEMU NVMe controller is matched by its model string. Other NVMe disks may not expose a `model` file, so they may not match the disk check. The `hypervisor` flag also appears on WSL2 and in nested setups. It has not been run on a real VM yet.

The macOS check runs `sysctl` and `ioreg`. It reports `kern.hv_vmm_present` and the VMM flag in `machdep.cpu.features`, and matches `hw.model` and the `IOPlatformExpertDevice` entry against markers for VMware, VirtualBox, Parallels, QEMU, Xen and Apple's Virtualization framework (`VirtualMac`, `Apple Virtual Machine` and the board ID `VMA2MACOSAP`). The short `xen` marker only matches as a whole word. macOS has no SMBIOS tables, so the DMI step reads the `IOPlatformExpertDevice` properties `board-id`, `model`, `manufacturer` and `product-name` and every `USB Vendor Name` from `IOUSBHostDevice`, and reports hypervisor names in them. It also notes an empty or `0` `IOPlatformSerialNumber`, a placeholder some hypervisors use; this is weak evidence because it is not tied to a named product. A USB device whose vendor string names a hypervisor can also appear on a host that has such software installed. It has not been run on a real Mac or Mac VM yet.

## Roadmap

### Done
- [x] Run `cargo test` in CI so the unit tests execute on every PR.
- [x] Windows DMI detection, reading `HKLM\HARDWARE\DESCRIPTION\System\BIOS`.
- [x] MAC address prefixes of known hypervisors.
- [x] Tighten the DMI markers (`xen`, `kvm`) to reduce false positives on real hardware.
- [x] Guest-tool drivers and processes (for example `vboxguest`, `vmtoolsd`).
- [x] Hypervisor device nodes (for example `/dev/vboxguest`, `\\.\VBoxGuest`).
- [x] Low CPU core count or RAM size.
- [x] Replace the stubbed macOS functions with `sysctl` and `ioreg` checks (hypervisor flag, hardware model, platform device).
- [x] Replace the stubbed Linux functions with `/proc/cpuinfo`, `/sys/hypervisor` and disk model checks.
- [x] Windows registry keys left by guest tools, such as `HKLM\SOFTWARE\VMware, Inc.` and VirtualBox Guest Additions keys.
- [x] Linux container detection with `systemd-detect-virt` output and `/proc/1/cgroup`.
- [x] More `/sys/class/dmi/id/` fields (chassis, BIOS version, product family and serial) and cloud platform markers.
- [x] More `IOPlatformExpertDevice` fields (serial number, board-id) and USB vendor names on macOS.
- [x] Detect virtio block disks by the `virtio_blk` driver and match the QEMU NVMe model string on Linux.
- [x] Windows virtual disk and network adapter names from the registry.
- [x] Disk size check on the largest fixed disk, skipping removable drives.
- [x] Give each finding a strength, add up one score per technique and print an overall verdict.
- [x] Add `--json` output and a non-zero exit code when a VM is detected.
- [x] Add `--only`, `--skip` and `--list` to run or skip individual checks.
- [x] Report every hypervisor the macOS hardware model matches (Parallels, QEMU, Xen and Apple Virtualization as well as VirtualBox and VMware).
- [x] Report every disk marker the Linux parser recognises (QEMU and Hyper-V `Virtual Disk` as well as VirtualBox and VMware).
- [x] Check the VMware Tools directory and the VirtualBox `VBoxGuest.kext` install paths on macOS guests.

### Next: macOS support
- [ ] Test the macOS checks, including the I/O Kit fields and the guest tool install paths, on a real Mac and on VMware, Parallels, VirtualBox and Apple Virtualization guests.
- [ ] List `/dev` on VMware, VirtualBox and Parallels macOS guests and add a device node check for any guest driver node found.
- [ ] Find the Parallels Tools install paths on a macOS guest and add them to the guest tool install paths.

### Next: Linux depth
- [ ] Test the Linux checks on real VirtualBox, VMware, QEMU/KVM and Hyper-V guests and on bare metal.
- [ ] Test the container check in Docker, Podman, LXC and Kubernetes containers, and on a host without systemd.
- [ ] Check the new DMI fields and cloud markers on real EC2, GCE, DigitalOcean, OpenStack and Azure instances.
- [ ] Check NVMe `model` files on real NVMe guests and cloud NVMe disks (EBS, Google Persistent Disk, Azure).

### Next: Windows depth
- [ ] Test the registry key check on real VirtualBox, VMware and Hyper-V guests and on a host with each product installed.
- [ ] Test the disk and adapter name check on real guests and on hosts with each product installed.

### Later: scoring and output
- [ ] Tune the strengths and the 5-point threshold against the false-positive rate recorded on real machines.

### Later: testing and quality
- [ ] Run the checks on real VirtualBox, VMware, Hyper-V and QEMU guests and on bare metal, then record the false-positive rate, including the 100 GiB disk threshold.
- [ ] Add sample-data tests that feed captured DMI, `/proc` and registry output through the parsers.
- [ ] Track where the CI checks fall short of a full `cargo test` run on every OS.

### Ideas
- Hypervisor-specific traits such as the CPUID hypervisor vendor string and timing under load.
- Uptime, installed software and username heuristics for sandboxes.
- Hypervisor-hiding detection, for example inconsistent signals between CPUID and DMI.

## Legal disclaimer

This software is provided exclusively for educational purposes and for the validation of analysis environments. The author is not responsible for any misuse, damage, or consequences arising from its use outside of these purposes.
