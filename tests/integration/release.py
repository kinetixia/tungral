#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Check a local dry run, including dependency references and signature absence."""
import json
from pathlib import Path
import subprocess
import tarfile
import tempfile
import tomllib

root = Path(__file__).resolve().parents[2]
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
    print("Release dry run OK")
