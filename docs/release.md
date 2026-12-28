# Pre-release checks

All checks run locally. The project claims no OpenSSF badge or SLSA level.

1. Record the source revision, clean working tree, compiler versions and both lockfiles. Review dependencies with cargo-audit and a current RustSec database.
2. Run the [contributor checks](../CONTRIBUTING.md), including negative TPM tests, isolation and fuzzing. Verify systemd units, AppArmor profiles and sudoers syntax. Document platform limits.
3. Build two clean copies of the same revision using identical tools and paths. Compare binary SHA-256 digests and investigate differences with diffoscope. A fixed archive timestamp alone cannot establish reproducibility.
4. Use a verified Syft build and the release owner's local GPG key. Choose a new directory outside the source tree. The release script creates a staged installation, two CycloneDX inventories, a tar archive, SHA-256 checksums and a detached signature.
5. Verify the signature against an independently confirmed key fingerprint. Check SBOM coverage of Rust, eBPF and external runtime programs. Preserve sources, tool versions, test logs and provenance that accurately describes the build.

```sh
SIGNING_KEY="$FINGERPRINT" scripts/release.sh "$OUT"
cd "$OUT"
gpg --verify SHA256SUMS.asc SHA256SUMS
sha256sum --check SHA256SUMS
```

## OpenSSF checklist

- [x] License and public source history.
- [x] Build and private reporting instructions.
- [x] Locked dependencies, regression tests, static checks and fuzz targets.
- [ ] Independent security review and current dependency audit.
- [ ] Reproducibility confirmation, signed release and verified SBOMs.
- [ ] Published provenance and assessment against the [OpenSSF criteria](https://www.bestpractices.dev/en/criteria/0).

## References

- [Landlock](https://docs.kernel.org/userspace-api/landlock.html), [seccomp](https://docs.kernel.org/userspace-api/seccomp_filter.html) and [BPF LSM](https://docs.kernel.org/bpf/prog_lsm.html)
- [dm-verity](https://docs.kernel.org/admin-guide/device-mapper/verity.html) and [systemd-stub](https://www.freedesktop.org/software/systemd/man/latest/systemd-stub.html)
- [tpm2_checkquote](https://tpm2-tools.readthedocs.io/en/latest/man/tpm2_checkquote.1/) and [gVisor](https://gvisor.dev/docs/)
- [NetworkManager settings](https://networkmanager.dev/docs/api/latest/nm-settings-nmcli.html) and [BlueZ configuration](https://github.com/bluez/bluez/blob/master/src/main.conf)
