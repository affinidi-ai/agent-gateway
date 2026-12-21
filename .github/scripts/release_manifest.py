#!/usr/bin/env python3
"""Check that a release changes Cargo.toml and Cargo.lock only in the root package's version.

Usage:
    release_manifest.py BASE HEAD

BASE and HEAD are git revisions of the repository in the current directory. The files are compared
as parsed TOML, so a version anywhere else (a dependency table, [workspace.package], another crate in
Cargo.lock) counts as a change. Prints each difference, if any, and exits 0 once it has compared
them; any other exit status means it could not compare them.
"""

from __future__ import annotations

import json
import subprocess
import sys
import tomllib
from typing import Any


def read(revision: str, path: str) -> dict[str, Any]:
    result = subprocess.run(
        ["git", "show", f"{revision}:{path}"], check=True, capture_output=True, text=True
    )
    return tomllib.loads(result.stdout)


def manifest_without_version(manifest: dict[str, Any]) -> dict[str, Any]:
    package = {key: value for key, value in manifest.get("package", {}).items() if key != "version"}
    return {**manifest, "package": package}


def lock_without_version(lock: dict[str, Any], name: str) -> dict[str, Any]:
    """Drop the version of the root package's entry, the one named `name` with no source."""
    packages = [
        {key: value for key, value in entry.items() if key != "version"}
        if entry.get("name") == name and "source" not in entry
        else entry
        for entry in lock.get("package", [])
    ]
    return {**lock, "package": packages}


def changed_keys(base: dict[str, Any], head: dict[str, Any]) -> list[str]:
    return sorted(key for key in base.keys() | head.keys() if base.get(key) != head.get(key))


def changed_packages(base: dict[str, Any], head: dict[str, Any]) -> list[str]:
    def keyed(lock: dict[str, Any]) -> dict[str, dict[str, Any]]:
        return {
            json.dumps(entry, sort_keys=True, default=str): entry for entry in lock.get("package", [])
        }

    base_entries, head_entries = keyed(base), keyed(head)
    changed = [base_entries[key] for key in base_entries.keys() - head_entries.keys()]
    changed += [head_entries[key] for key in head_entries.keys() - base_entries.keys()]
    return sorted({f"{entry.get('name')} {entry.get('version', '')}".strip() for entry in changed})


def problems(base: str, head: str) -> list[str]:
    base_manifest, head_manifest = read(base, "Cargo.toml"), read(head, "Cargo.toml")
    name = head_manifest.get("package", {}).get("name")
    found = []
    if base_manifest.get("package", {}).get("name") != name:
        found.append("Cargo.toml: the package name changed")
    keys = changed_keys(manifest_without_version(base_manifest), manifest_without_version(head_manifest))
    if keys:
        found.append(f"Cargo.toml: more than the package version changed, in {', '.join(keys)}")
    base_lock = lock_without_version(read(base, "Cargo.lock"), name)
    head_lock = lock_without_version(read(head, "Cargo.lock"), name)
    if base_lock != head_lock:
        packages = changed_packages(base_lock, head_lock) or ["its header"]
        found.append(f"Cargo.lock: more than the {name} version changed, in {', '.join(packages)}")
    return found


def main() -> None:
    if len(sys.argv) != 3:
        print(__doc__.strip(), file=sys.stderr)
        raise SystemExit(2)
    for problem in problems(sys.argv[1], sys.argv[2]):
        print(f"  {problem}")


if __name__ == "__main__":
    main()
