# Pre-release checks

All checks run locally. The project claims no OpenSSF badge or SLSA level.

1. Record the source revision, clean working tree, compiler versions and both lockfiles. Review dependencies with cargo-audit and a current RustSec database.
2. Run the [contributor checks](../CONTRIBUTING.md), including negative TPM tests, isolation and fuzzing. Verify systemd units, AppArmor profiles and sudoers syntax. Document platform limits.
3. Run `tests/integration/reproducible.sh NEW-DIRECTORY`. It builds HEAD twice with `release.sh --unsigned` from two checkouts with different paths, umask, time zone, locale and `USER`, and compares every file. Run as root it makes the second build under another user ID, with copies of the toolchain and the Cargo registry, without creating an account. For other users both builds use the same account. The last line says which of the two was tested.
4. Use a clean checkout and a new output directory outside it. `scripts/release.sh --dry-run /tmp/tungral-review` takes every input from HEAD and says when the checkout has changes that are left out. It never signs, needs no key and marks the directory with `DRY-RUN`. `--test` marks a build with `TEST-RELEASE`. `BUILD-INFO` records the tool versions.
5. For a full build set `SIGNING_KEY` to the release owner's key fingerprint, or `COSIGN_KEY`. Before it creates the output directory or builds anything, the script makes a trial signature and stops when no configured key can sign. `--unsigned` builds without a signature and writes the file `UNSIGNED` into the output directory. The script then builds the workspace and BPF artifacts and stages the installation without host changes. It covers REVISION, the source archive, installation tar and inventory files with SHA256SUMS.
6. Verify the signature against an independently confirmed key fingerprint. Check SBOM coverage of Rust, eBPF and external runtime programs. Preserve sources, tool versions, test logs and provenance that accurately describes the build.

```sh
SIGNING_KEY="$FINGERPRINT" scripts/release.sh "$OUT"
scripts/verify-release.sh "$OUT" "$FINGERPRINT" "$VERSION"
```

`verify-release.sh` uses the keyring of the account that runs it and accepts only the given full fingerprint. It refuses marked directories, changed, missing and unlisted files, and another version than the expected one. A fourth argument also requires a revision.

## Review the source archive

Check the archive against the revision in `REVISION` before sharing it. A version number alone cannot distinguish two builds of the same version. Run the check in a clean checkout with `OUT` set to the release directory.

```bash
set -e
revision=$(cat "$OUT/REVISION")
test "$revision" = "$(git rev-parse HEAD)" || exit 1
version=$(python3 -c 'import tomllib; print(tomllib.load(open("Cargo.toml", "rb"))["workspace"]["package"]["version"])')
cmp <(git -c tar.umask=0022 archive --format=tar --prefix="tungral-$version/" "$revision") <(gzip -dc "$OUT/tungral-$version-source.tar.gz")
```

## Inventory and signing boundaries

The SBOM script builds CycloneDX 1.5 JSON from `cargo metadata --locked` for Linux x86_64: every resolved package with its dependency edges, and the registry SHA-256 digests where the lockfile has them. cargo-cyclonedx is not used, because it writes one file per workspace member and leaves out development dependencies. `tests/integration/release.py` validates it against the [CycloneDX 1.5 schema](https://github.com/CycloneDX/specification/tree/1.5/schema) when `CYCLONEDX_SCHEMAS` names a directory with `bom-1.5.schema.json`, `spdx.schema.json` and `jsf-0.82.schema.json`, checked against pinned SHA-256 values. The graph includes build and test dependencies. External tools, firmware and OS packages require separate inventories. Syft adds a staged binary inventory when installed.

Reject a set with an `UNSIGNED` file or without a signature for authenticated distribution. `COSIGN_KEY` requests a local cosign blob signature over the same file with transparency upload disabled. Verify it with `cosign verify-blob --key release.pub --signature SHA256SUMS.sig --insecure-ignore-tlog SHA256SUMS`, then the files with `sha256sum --check --strict SHA256SUMS`, and only under a separately authenticated offline-key policy. There is no public transparency or keyless identity claim. Neither a test key nor a valid checksum alone establishes release ownership.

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
