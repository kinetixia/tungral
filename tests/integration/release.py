#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Check the refusal to build without a signing key and a local dry run."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import tomllib

root = Path(__file__).resolve().parents[2]


def refusal(temp):
    """A full release from a clean throwaway checkout, with a stand-in for the build tools."""
    checkout, tools, home = Path(temp) / "checkout", Path(temp) / "tools", Path(temp) / "gnupg"
    shutil.copytree(root / "scripts", checkout / "scripts")
    shutil.copy(root / "Cargo.toml", checkout)
    git = ["git", "-C", checkout, "-c", "user.name=test", "-c", "user.email=test@example.invalid"]
    for command in (["init", "-q"], ["add", "-A"], ["commit", "-qm", "fixture", "--no-gpg-sign"]):
        subprocess.run([*git, *command], check=True)
    tools.mkdir()
    home.mkdir(mode=0o700)
    (tools / "cargo").write_text("#!/bin/sh\necho build-started >&2\nexit 97\n")
    (tools / "cargo").chmod(0o755)
    env = dict(os.environ, PATH=f"{tools}:{os.environ['PATH']}", GNUPGHOME=str(home))
    env.pop("SIGNING_KEY", None)
    env.pop("COSIGN_KEY", None)
    for extra in ({}, {"SIGNING_KEY": "0" * 40}):
        out = Path(temp) / "refused"
        result = subprocess.run([checkout / "scripts/release.sh", out], env=env | extra,
                                capture_output=True, text=True)
        assert result.returncode != 0 and not out.exists(), result.stderr
        assert "build-started" not in result.stderr and "SIGNING_KEY" in result.stderr, result.stderr
    out = Path(temp) / "unsigned"
    result = subprocess.run([checkout / "scripts/release.sh", "--unsigned", out], env=env,
                            capture_output=True, text=True)
    assert "build-started" in result.stderr, result.stderr
    assert "--unsigned" in (out / "UNSIGNED").read_text()
    subprocess.run(["gpg", "--batch", "--quiet", "--passphrase", "", "--quick-gen-key", "release@example.invalid",
                    "ed25519", "sign", "1d"], env=env, check=True)
    result = subprocess.run([checkout / "scripts/release.sh", Path(temp) / "signed"],
                            env=env | {"SIGNING_KEY": "release@example.invalid"}, capture_output=True, text=True)
    assert "build-started" in result.stderr, result.stderr
    subprocess.run(["gpgconf", "--kill", "all"], env=env, check=True)


def inventory(temp):
    """Every package that the lock resolves for the target, each with exactly its edges."""
    metadata = subprocess.run(["cargo", "metadata", "--locked", "--format-version", "1",
                               "--filter-platform", "x86_64-unknown-linux-gnu"],
                              cwd=root, check=True, capture_output=True, text=True).stdout
    work, out = Path(temp) / "work", Path(temp) / "sources.cdx.json"
    work.mkdir()
    (work / "metadata.json").write_text(metadata)
    subprocess.run([sys.executable, root / "scripts/sbom.py", work, out], cwd=root, check=True)
    doc, resolved = json.loads(out.read_text()), json.loads(metadata)
    named = {p["id"]: (p["name"], p["version"]) for p in resolved["packages"]}
    refs = {c["bom-ref"]: (c["name"], c["version"]) for c in doc["components"]}
    assert set(refs.values()) == set(named.values())
    edges = {refs[d["ref"]]: {refs[r] for r in d["dependsOn"]}
             for d in doc["dependencies"] if d["ref"] in refs}
    assert edges == {named[n["id"]]: {named[k] for k in n["dependencies"]}
                     for n in resolved["resolve"]["nodes"]}
    schema(doc)


SCHEMAS = {
    "bom-1.5.schema.json": "067f7824b08653839ea050ae9e09ca48375eadc2652b0e2a299476e7db90335b",
    "jsf-0.82.schema.json": "8bae002c25e723db7ee1f26afde680ae1a2b1a8f6b4b4b0fd65dc3becb090aae",
    "spdx.schema.json": "4f6e2b05c05d26a4f2dc5879fbc2fca94b0a28db46289d0c51345621b71cfbfc",
}


def schema(doc):
    """CYCLONEDX_SCHEMAS names a directory with the schema files of CycloneDX 1.5."""
    directory = os.environ.get("CYCLONEDX_SCHEMAS")
    if not directory:
        print("SKIP: CYCLONEDX_SCHEMAS is not set, the inventory is not validated", file=sys.stderr)
        return
    # python3-jsonschema and python3-referencing of Debian.
    import jsonschema
    import referencing

    loaded = {}
    for name, expected in SCHEMAS.items():
        data = (Path(directory) / name).read_bytes()
        assert hashlib.sha256(data).hexdigest() == expected, name
        loaded[name] = json.loads(data)
    registry = referencing.Registry().with_resources(
        (content["$id"], referencing.Resource.from_contents(content)) for content in loaded.values())
    jsonschema.Draft7Validator(loaded["bom-1.5.schema.json"], registry=registry).validate(doc)
    print("CycloneDX 1.5 schema OK")


def signatures(temp):
    """verify-release.sh with a signer's keyring and a separate one of the verifier."""
    signer, verifier = Path(temp) / "signer", Path(temp) / "verifier"
    for home in (signer, verifier):
        home.mkdir(mode=0o700)

    def gpg(home, *args, **kwargs):
        return subprocess.run(["gpg", "--batch", "--quiet", *args], env=dict(os.environ, GNUPGHOME=str(home)),
                              check=True, capture_output=True, **kwargs).stdout

    def key(name):
        gpg(signer, "--passphrase", "", "--quick-gen-key", f"{name}@example.invalid", "ed25519", "sign", "1d")
        listing = gpg(signer, "--with-colons", "--list-keys", f"{name}@example.invalid").decode()
        return next(line.split(":")[9] for line in listing.splitlines() if line.startswith("fpr:"))

    release, other = key("release"), key("other")
    gpg(verifier, "--import", input=gpg(signer, "--export"))

    def candidate(name, version, extra=()):
        out = Path(temp) / name
        out.mkdir()
        files = {"REVISION": "0" * 40 + "\n", f"tungral-{version}-source.tar.gz": name, **dict.fromkeys(extra, "x")}
        for filename, text in files.items():
            (out / filename).write_text(text)
        sums = subprocess.run(["sha256sum", "--", *sorted(files)], cwd=out, check=True, capture_output=True).stdout
        (out / "SHA256SUMS").write_bytes(sums)
        gpg(signer, "--local-user", release, "--armor", "--detach-sign", out / "SHA256SUMS")
        return out

    def verdict(out, fingerprint=release, version="2.0", *revision):
        result = subprocess.run([root / "scripts/verify-release.sh", out, fingerprint, version, *revision],
                                env=dict(os.environ, GNUPGHOME=str(verifier)), capture_output=True, text=True)
        return result.returncode, result.stderr

    good = candidate("good", "2.0")
    assert verdict(good)[0] == 0, verdict(good)
    for case, (code, error) in {
            "wrong key": verdict(good, other), "short id": verdict(good, release[-16:]),
            "old release": verdict(candidate("old", "1.0")),
            "old revision": verdict(good, release, "2.0", "1" * 40),
            "test": verdict(candidate("test", "2.0", ["TEST-RELEASE"])),
            "dry run": verdict(candidate("dry", "2.0", ["DRY-RUN"]))}.items():
        assert code == 1 and "Refused" in error, (case, code, error)
    changed = candidate("changed", "2.0")
    (changed / "REVISION").write_text("1" * 40 + "\n")
    assert "changed" in verdict(changed)[1]
    removed = candidate("removed", "2.0")
    (removed / "REVISION").unlink()
    assert "differ" in verdict(removed)[1]
    added = candidate("added", "2.0")
    (added / "extra").write_text("x")
    assert "differ" in verdict(added)[1]
    subprocess.run(["gpgconf", "--kill", "all"], env=dict(os.environ, GNUPGHOME=str(signer)), check=True)
    subprocess.run(["gpgconf", "--kill", "all"], env=dict(os.environ, GNUPGHOME=str(verifier)), check=True)


with tempfile.TemporaryDirectory() as temp:
    inventory(temp)
with tempfile.TemporaryDirectory() as temp:
    signatures(temp)
with tempfile.TemporaryDirectory() as temp:
    refusal(temp)
with tempfile.TemporaryDirectory() as temp:
    out = Path(temp) / "dry"
    subprocess.run([root / "scripts/release.sh", "--dry-run", out], check=True)
    assert not any(out.glob("*.asc")) and not any(out.glob("*.sig"))
    assert (out / "DRY-RUN").is_file() and "rustc:" in (out / "BUILD-INFO").read_text()
    subprocess.run(["sha256sum", "--check", "--quiet", "SHA256SUMS"], cwd=out, check=True)
    assert " BUILD-INFO" in (out / "SHA256SUMS").read_text()
    with tarfile.open(next(out.glob("*-source.tar.gz"))) as source:
        for filename in ("LICENSE", "README.md", "CHANGELOG.md", "TRADEMARK.md",
                         "docs/images/banner.webp", "docs/images/banner-still.webp"):
            assert any(p.endswith("/" + filename) for p in source.getnames()), filename
    doc = json.loads((out / "sources.cdx.json").read_text())
    assert doc["bomFormat"] == "CycloneDX" and doc["specVersion"] == "1.5"
    packages = {(c["name"], c["version"]) for c in doc["components"]}
    version = tomllib.loads((root / "Cargo.toml").read_text())["workspace"]["package"]["version"]
    for manifest in root.glob("crates/*/Cargo.toml"):
        name = tomllib.loads(manifest.read_text())["package"]["name"]
        assert (name, version) in packages
    refs = {c["bom-ref"] for c in doc["components"]}
    refs.add(doc["metadata"]["component"]["bom-ref"])
    for dep in doc["dependencies"]:
        assert dep["ref"] in refs and set(dep.get("dependsOn", [])) <= refs
    # The documented comparison of the source archive, as written, with git's default settings.
    section = (root / "docs/release.md").read_text().split("## Review the source archive")[1]
    command = section.split("```bash\n")[1].split("```")[0]
    subprocess.run(["bash", "-c", command], cwd=root, check=True,
                   env=dict(os.environ, OUT=str(out), GIT_CONFIG_GLOBAL="/dev/null", GIT_CONFIG_NOSYSTEM="1"))
    print("Release refusal and dry run OK")
