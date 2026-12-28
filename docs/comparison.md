# Scope of protection

| System | Main mechanism | Interpretation of a score out of 100 |
| --- | --- | --- |
| Tungral | Local process isolation, boot measurements and host configuration checks | Run `tungral audit` on each installation. |
| Tails | Live session, limited persistence and Tor | No comparable hardware measurement. The score does not measure anonymity. |
| Tinfoil Hat Linux | Historical offline GPG environment | The baseline assumes modern kernel features. No comparable measurement is available. |
| Tinfoil.sh | Confidential computing attestation | This uses a different trust boundary. Workstation checks cannot establish guest confidentiality. |
| macOS | Secure Boot, SIP, Gatekeeper, signed applications and sandboxing | The audit depends on Linux interfaces, so the scores are incomparable. |

When comparing Linux installations, record the image, kernel, hardware, privileges and tool version. Include both reports and count unknown controls. A ranking requires comparable measurements.

See [Tails](https://tails.net/about/), [Tinfoil](https://docs.tinfoil.sh/) and [Apple Platform Security](https://support.apple.com/guide/security/welcome/web).
