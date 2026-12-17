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

The DMI check reads the vendor, product and BIOS strings and matches them against known hypervisor markers (VirtualBox, VMware, QEMU, KVM, Bochs, Xen, Parallels, Hyper-V). The short `xen` and `kvm` markers only match as whole words. On Linux it reads `/sys/class/dmi/id/`; on Windows it reads `HKLM\HARDWARE\DESCRIPTION\System\BIOS`.

The MAC check lists the network interfaces and compares the first three bytes of each address with the OUI prefixes of known hypervisors (VirtualBox, VMware, Parallels, Xen, Hyper-V, QEMU/KVM, Virtual PC). It can be bypassed by assigning a custom MAC to the virtual NIC.

## Roadmap

### Next
- [x] Run `cargo test` in CI so the unit tests execute on every PR.
- [x] Windows DMI detection, reading `HKLM\HARDWARE\DESCRIPTION\System\BIOS`.
- [x] MAC address prefixes of known hypervisors.
- [x] Tighten the DMI markers (`xen`, `kvm`) to reduce false positives on real hardware.

### Ideas
- Guest-tool drivers and processes (for example `vboxguest`, `vmtoolsd`).
- Hypervisor devices and files.
- Low CPU core count or RAM size.

## Legal disclaimer

This software is provided exclusively for educational purposes and for the validation of analysis environments. The author is not responsible for any misuse, damage, or consequences arising from its use outside of these purposes.
