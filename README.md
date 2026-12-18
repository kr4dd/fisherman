# <img src="logo.svg" width="50" height="50"> fisherman

fisherman is a tool that uses different techniques to detect virtual machines and malware analysis environments.


# Dependencies
```bash

# Windows
libcpuid-dev
mingw-w64
```

## Detection techniques

| Technique | Linux | Windows |
|---|---|---|
| CPUID timing check | Yes | Yes |
| DMI/SMBIOS string check | Yes | Yes |
| MAC address prefix check | Yes | Yes |
| Guest tool processes and drivers | Yes | Yes |
| Hypervisor device nodes | Yes | Yes |
| Low CPU count and RAM size | Yes | Yes |

The DMI check reads the vendor, product and BIOS strings and matches them against known hypervisor markers (VirtualBox, VMware, QEMU, KVM, Bochs, Xen, Parallels, Hyper-V). The short `xen` and `kvm` markers only match as whole words. On Linux it reads `/sys/class/dmi/id/`; on Windows it reads `HKLM\HARDWARE\DESCRIPTION\System\BIOS`.

The MAC check lists the network interfaces and compares the first three bytes of each address with the OUI prefixes of known hypervisors (VirtualBox, VMware, Parallels, Xen, Hyper-V, QEMU/KVM, Virtual PC). It can be bypassed by assigning a custom MAC to the virtual NIC.

The guest tool check looks for helper processes such as `vboxservice` and `vmtoolsd` on every OS. On Linux it also reads the loaded kernel modules from `/proc/modules` (for example `vboxguest`, `vmw_vmci`, `hv_vmbus`); on Windows it checks for guest driver files such as `VBoxGuest.sys` in `System32\drivers`. The `virtio_pci` and `virtio_net` modules can also be loaded on a KVM host, so they may flag a host as a guest.

The device node check looks for device files created by guest drivers. On Linux it checks `/dev/vboxguest`, `/dev/vboxuser` and `/sys/bus/vmbus`; on Windows it tries to open `\\.\VBoxMiniRdrDN`, `\\.\VBoxGuest`, `\\.\HGFS` and `\\.\vmci`. A Windows device counts as present unless the open fails with "not found".

The resource check reports the logical CPU count and total RAM, and flags fewer than 2 CPUs or less than 3 GiB of RAM. The RAM limit sits below 4 GiB because a VM configured with 4 GB reports a little less. This is weak evidence on its own, since old laptops, containers and small cloud instances can also trip it.

## Roadmap

### Next
- [x] Run `cargo test` in CI so the unit tests execute on every PR.
- [x] Windows DMI detection, reading `HKLM\HARDWARE\DESCRIPTION\System\BIOS`.
- [x] MAC address prefixes of known hypervisors.
- [x] Tighten the DMI markers (`xen`, `kvm`) to reduce false positives on real hardware.
- [x] Guest-tool drivers and processes (for example `vboxguest`, `vmtoolsd`).
- [x] Hypervisor device nodes (for example `/dev/vboxguest`, `\\.\VBoxGuest`).
- [x] Low CPU core count or RAM size.

## Legal disclaimer

This software is provided exclusively for educational purposes and for the validation of analysis environments. The author is not responsible for any misuse, damage, or consequences arising from its use outside of these purposes.
