#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Select a workspace inventory or build CycloneDX 1.5 from locked Cargo metadata.

The inventory covers the Rust dependency graph for the target platform.
Collect system tools and installed binaries separately.
"""
import json
from pathlib import Path
import sys
import tomllib
from urllib.parse import quote

work, output = map(Path, sys.argv[1:])
metadata = json.loads((work / "metadata.json").read_text())
packages = {p["id"]: p for p in metadata["packages"]}
members = metadata["workspace_members"]
required = {(p["name"], p["version"]) for p in packages.values()}
lock = tomllib.loads(Path("Cargo.lock").read_text())
checksums = {(p["name"], p["version"]): p["checksum"] for p in lock["package"] if "checksum" in p}


def fallback():
    components = []
    refs = {}
    for key, package in sorted(packages.items()):
        name, version = package["name"], package["version"]
        ref = f"pkg:cargo/{quote(name)}@{quote(version, safe='+.-')}"
        if ref in refs.values():
            raise ValueError(f"Ambiguous source for {ref}")
        refs[key] = ref
        item = {"type": "library", "name": name, "version": version, "bom-ref": ref, "purl": ref}
        if (name, version) in checksums:
            item["hashes"] = [{"alg": "SHA-256", "content": checksums[name, version]}]
        if key in members:
            item["licenses"] = [{"license": {"id": "MPL-2.0"}}]
            if any("bin" in target["kind"] for target in package["targets"]):
                item["type"] = "application"
        components.append(item)
    root = {"type": "application", "name": "tungral", "version": packages[members[0]]["version"],
            "bom-ref": "tungral-workspace"}
    graph = [{"ref": root["bom-ref"], "dependsOn": sorted(refs[key] for key in members)}]
    for node in metadata["resolve"]["nodes"]:
        graph.append({"ref": refs[node["id"]], "dependsOn": sorted(refs[k] for k in node["dependencies"])})
    return {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
            "metadata": {"component": root}, "components": components, "dependencies": graph}


for candidate in sorted(work.rglob("*.json")):
    if candidate.name == "metadata.json":
        continue
    try:
        doc = json.loads(candidate.read_text())
        if not isinstance(doc, dict) or doc.get("bomFormat") != "CycloneDX" or doc.get("specVersion") != "1.5":
            continue
        present = {(p["name"], p["version"]) for p in doc["components"]}
        if required.issubset(present) and doc.get("dependencies") and doc["metadata"]["component"].get("bom-ref"):
            break
    except (ValueError, KeyError, TypeError, AttributeError):
        continue
else:
    doc = fallback()

with output.open("x") as stream:
    json.dump(doc, stream, indent=2, sort_keys=True)
    stream.write("\n")
print(f"CycloneDX 1.5: {len(doc['components'])} components, {len(members)} workspace members")
