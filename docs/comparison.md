# Comparing protection boundaries

Choose an isolation boundary based on what a compromised application could reach. For example, isolating a single process leaves the desktop and device drivers on the host. A deployment that needs separate USB and network domains requires a different boundary. The local kernel and boot score cannot rank these systems.

| System | Main boundary | Where Tungral helps | Remaining difference |
| --- | --- | --- | --- |
| Tungral 0.2.0 | Selected processes on a Debian 13 host | Combines per-UID Grid cancellation, system-wide BPF rules, live boot evidence, radio observations and offline launchers | Depends on the host kernel, display server, administrator and hardware. No anonymity network by default. |
| [Qubes OS](https://www.qubes-os.org/intro/) | Separate Xen domains for security contexts, devices and applications | Add checks and per-command restrictions on an existing workstation without migrating the whole desktop | A compromised display service or host kernel can still cross Tungral workloads. No separate network or USB domain. |
| [Tails](https://tails.net/about/) | Live system with Tor routing and explicit persistence | Keep installed applications and local radios while making selected paths volatile | Logs, other filesystems and traffic can persist or identify the user. No system-wide amnesia or Tor routing. |
| Tinfoil Hat Linux | Historical offline environment for sensitive operations | Supports current Debian workloads, TPM 2.0 evidence and selective network access | An installed, connected general-purpose system has a larger attack surface than a minimal offline environment. |
| [macOS](https://support.apple.com/guide/security/welcome/web) | Platform secure boot, signed system volume, SIP and application policy | Exposes local Linux policy, per-control evidence and independently provisioned signing keys | No equivalent integrated hardware, update or recovery chain. Root and firmware remain trusted. |
| [Ubuntu USG](https://ubuntu.com/security/certifications/docs/usg) | Benchmark profiles, reporting and remediation for supported Ubuntu versions | Selected checks with JSON and Markdown evidence on Debian plus runtime policy | No official benchmark bundle, full rule coverage, exceptions workflow or certification. |
| [Kicksecure](https://www.kicksecure.com/wiki/Main_Page) | Distribution-level hardening and package integration | Adds selected workload isolation and runtime observations when compatible | Audit existing AppArmor, ptrace, user namespace, systemd and boot restrictions first. No blanket compatibility guarantee. |

## Why a microVM matters

A separate guest kernel can contain failures below a userspace sandbox. Qubes also separates long-lived domains and mediates interactions between them. Tungral launches selected commands with gVisor, which supplies its own userspace kernel. Access to KVM changes how the sentry runs. It does not create separate Linux desktop VMs. Firecracker detection is informational. Use separate machines or a suitable hypervisor when device ownership, separate kernels or isolation of the whole desktop is required.

Compare two deployments by recording the image, firmware, kernel, privileges, tool version, enabled policies and unknown readings. Include negative tests of the exact paths that should be denied. A successful launch or a high [score](hardening-score.md) alone gives no such evidence.
