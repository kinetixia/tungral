# Kernel and boot score

The panel shows the percentage of local kernel and boot checks that passed. Every check has equal weight. The calculation rounds `100 × passed / total` down to an integer and returns zero for an empty list. Missing readings stay in the denominator. The JSON report includes the expected value, the observation or `null` and the pass flag.

| Scope | Checks | Pass condition |
| --- | ---: | --- |
| sysctl | 15 | The value under `/proc/sys` equals the baseline or is stricter: a higher `vm.mmap_min_addr`, or `kernel.sysrq` with a subset of the functions. A key that the kernel does not have fails. |
| Boot parameters | 16 | Each key occurs exactly once with the required value, before any `--`. A mitigation flag also fails while `mitigations=off`, `nopti`, `nospectre_v2` or `nospec_store_bypass_disable` overrides it. |
| Lockdown | 1 | The active mode is confidentiality. |
| Root | 1 | The root filesystem is mounted directly, read-only, on a device with a CRYPT-VERITY UUID prefix. |
| LSM | 3 | Landlock, BPF and AppArmor appear on the active LSM list. |
| DMA | 1 | At least one IOMMU group is visible. |
| UEFI | 1 | SecureBoot is 1, SetupMode is 0 and the Platform Key contains neither `DO NOT TRUST` nor `DO NOT SHIP`, as ASCII or UTF-16. |
| CPU | 1 | Every file under `/sys/devices/system/cpu/vulnerabilities` reports the CPU as not affected or mitigated. |

For example, 26 passes out of 39 give 66/100. Boot flags and device UUIDs provide configuration evidence. A kernel report of a mitigation does not cover the sibling-thread notes it may carry. Verify the running verity mapping, UKI signature and actual confinement separately. An active LSM may have no rules for a particular program.

Privileges, containers and securityfs visibility affect results. Compare runs with the same version and privileges. Radios, `wg0`, attestation, WIDS and LSM counters appear separately and carry no points. A perfect score can coexist with an unavailable TPM. The score cannot estimate the probability of stopping an attack.

## Reading v0.2.0 reports

v0.2.0 reports have 29 checks. The current report adds `cpu-vulnerabilities`, six sysctls and three boot parameters that disable the initramfs shell, and applies stricter Secure Boot and mitigation flag conditions, so compare scores only between reports of the same version. `audit --cis --stig` adds a separate view of selected controls, including overlapping kernel checks. Each row has evidence and a status: `pass`, `fail`, `unknown` for a missing reading, or `not_applicable`. Avoid adding overlapping rows to the denominator. `--strict` requires 100/100 and every selected row to be `pass` or `not_applicable`. A missing SSH server or `gshadow` file is inapplicable. A missing reading for an applicable rule is `unknown`, which does not pass.

Check `TG-AA-01` for enforcing profiles and confined processes of the installed programs, and `TG-LSM-01` for a recent enforce report from an active loader. Inspect `doctor` and `amnesia status` for runtime, logind, storage and boot evidence. A label, a requested mount, KVM access or a signed inventory cannot establish the safety of a specific process. Use negative tests and independent signature verification. Leave these observations outside the numeric score.

See [system comparison](comparison.md) for limits on numerical comparisons.
