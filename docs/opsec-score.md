# OpSec Score

The score measures compliance with the local kernel and boot baseline. Every check has equal weight. The calculation rounds `100 × passed / total` down to an integer and returns zero for an empty list. Missing readings stay in the denominator. The JSON report includes the expected value, the observation or `null` and the pass flag.

| Scope | Checks | Pass condition |
| --- | ---: | --- |
| sysctl | 9 | The value under `/proc/sys` equals the baseline. |
| Boot parameters | 13 | Each key occurs exactly once with the required value. |
| Lockdown | 1 | The active mode is confidentiality. |
| Root | 1 | The root filesystem is mounted directly, read-only, on a device with a CRYPT-VERITY UUID prefix. |
| LSM | 3 | Landlock, BPF and AppArmor appear on the active LSM list. |
| DMA | 1 | At least one IOMMU group is visible. |
| UEFI | 1 | SecureBoot has value 1. |

For example, 20 passes out of 29 give 68/100. Boot flags and device UUIDs provide configuration evidence. Verify CPU mitigations, the running verity mapping, UKI signature and actual confinement separately. An active LSM may have no rules for a particular program. Exact comparison may flag a stricter setting, such as a higher `vm.mmap_min_addr`, which deployment preserves.

Privileges, containers and securityfs visibility affect results. Compare runs with the same version and privileges. Radios, `wg0`, attestation, WIDS and LSM counters appear separately and carry no points. A perfect score can coexist with an unavailable TPM. The score cannot estimate the probability of stopping an attack.

See [system comparison](comparison.md) for limits on numerical comparisons.
