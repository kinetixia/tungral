# Pre-release checks

All checks run locally. The project claims no OpenSSF badge or SLSA level.

1. Record the source revision, clean working tree, compiler versions and both lockfiles. Review dependencies with cargo-audit and a current RustSec database.
2. Run the [contributor checks](../CONTRIBUTING.md), including negative TPM tests, isolation and fuzzing. Verify systemd units, AppArmor profiles and sudoers syntax. Document platform limits.
3. Build two clean copies of the same revision using identical tools and paths. Compare binary SHA-256 digests and investigate differences with diffoscope. A fixed archive timestamp alone cannot establish reproducibility.
4. Use a clean checkout and a new output directory outside it. Run `scripts/sbom.sh /tmp/tungral.cdx.json` or `scripts/release.sh --dry-run /tmp/tungral-review`. A dry run records HEAD and its source tarball plus the working tree SBOM. It never signs and needs no key. With local modifications the two inputs can differ.
5. For a full build set `SIGNING_KEY` to the release owner's key fingerprint, or `COSIGN_KEY`. Before it creates the output directory or builds anything, the script makes a trial signature and stops when no configured key can sign. `--unsigned` builds without a signature and writes the file `UNSIGNED` into the output directory. The script then builds the workspace and BPF artifacts and stages the installation without host changes. It covers REVISION, the source archive, installation tar and inventory files with SHA256SUMS.
6. Verify the signature against an independently confirmed key fingerprint. Check SBOM coverage of Rust, eBPF and external runtime programs. Preserve sources, tool versions, test logs and provenance that accurately describes the build.

```sh
SIGNING_KEY="$FINGERPRINT" scripts/release.sh "$OUT"
cd "$OUT"
gpg --verify SHA256SUMS.asc SHA256SUMS
sha256sum --check SHA256SUMS
```

## Review the source archive

Check the archive against the revision in `REVISION` before sharing it. A version number alone cannot distinguish two builds of the same version. Run the check in a clean checkout with `OUT` set to the release directory.

```bash
set -e
revision=$(cat "$OUT/REVISION")
test "$revision" = "$(git rev-parse HEAD)" || exit 1
version=$(python3 -c 'import tomllib; print(tomllib.load(open("Cargo.toml", "rb"))["workspace"]["package"]["version"])')
cmp <(git archive --prefix="tungral-$version/" "$revision") <(gzip -dc "$OUT/tungral-$version-source.tar.gz")
```

## Inventory and signing boundaries

The SBOM script tries cargo-cyclonedx in a temporary copy. It requires a workspace-wide CycloneDX 1.5 document covering the locked Linux x86_64 graph. Otherwise it builds JSON from `cargo metadata --locked`, including the eight workspace packages, package relationships and available registry SHA-256 digests. Validate against the [CycloneDX 1.5 schema](https://cyclonedx.org/schema/bom-1.5.schema.json). The graph includes build and test dependencies. External tools, firmware and OS packages require separate inventories. Syft adds a staged binary inventory when installed.

Reject a set with an `UNSIGNED` file or without a signature for authenticated distribution. `COSIGN_KEY` requests a local cosign blob signature over the same file with transparency upload disabled. Verify it with `cosign verify-blob --key release.pub --signature SHA256SUMS.sig --insecure-ignore-tlog SHA256SUMS` only under a separately authenticated offline-key policy. There is no public transparency or keyless identity claim. Neither a test key nor a valid checksum alone establishes release ownership.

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
