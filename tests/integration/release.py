#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Check the refusal to build without a signing key and a local dry run."""
import json
import os
from pathlib import Path
import shutil
import subprocess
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


with tempfile.TemporaryDirectory() as temp:
    refusal(temp)
with tempfile.TemporaryDirectory() as temp:
    out = Path(temp) / "dry"
    subprocess.run([root / "scripts/release.sh", "--dry-run", out], check=True)
    assert not any(out.glob("*.asc")) and not any(out.glob("*.sig"))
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
    print("Release refusal and dry run OK")
