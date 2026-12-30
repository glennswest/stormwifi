#!/usr/bin/env python3
"""Write the licences of the crates that are linked into the programs: third-party.py TARGET."""
import json
import subprocess
import sys
from pathlib import Path


def main():
    data = json.loads(subprocess.run(
        ["cargo", "metadata", "--locked", "--format-version", "1", "--filter-platform", sys.argv[1]],
        check=True, stdout=subprocess.PIPE).stdout)
    packages = {package["id"]: package for package in data["packages"]}
    nodes = {node["id"]: node for node in data["resolve"]["nodes"]}
    # The programs of the package. The test guest is not in it.
    ours = {key for key, package in packages.items() if package["name"] in ("stormwifi", "stormwifi-settings")}
    wanted, found = list(ours), set()
    while wanted:
        key = wanted.pop()
        if key in found:
            continue
        found.add(key)
        wanted += [dep["pkg"] for dep in nodes[key]["deps"] if any(kind["kind"] is None for kind in dep["dep_kinds"])]
    found -= ours
    for package in sorted((packages[key] for key in found), key=lambda one: (one["name"], one["version"])):
        print(f"{'=' * 78}\n{package['name']} {package['version']}: {package['license']}\n{package['repository'] or ''}\n")
        texts = [path for path in sorted(Path(package["manifest_path"]).parent.iterdir())
                 if path.is_file() and path.name.upper().startswith(("LICEN", "COPYING", "COPYRIGHT", "NOTICE"))]
        for path in texts:
            print(path.read_text(errors="replace").strip() + "\n")


main()
