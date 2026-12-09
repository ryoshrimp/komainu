#!/usr/bin/env python3
"""Verify the workspace package by default; --publish publishes missing versions in order."""

import argparse
import json
from pathlib import Path
import re
import subprocess
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parent.parent
ORDER = (
    "komainu-jose",
    "komainu-cose",
    "komainu-status-list",
    "komainu-mdoc",
    "komainu-sd-jwt",
    "komainu-domain",
    "komainu-application",
    "komainu-adapter-std",
    "komainu-adapter-reqwest",
    "komainu-testkit",
    "komainu-adapter-postgres",
    "komainu-resource-server",
    "komainu-vci",
    "komainu-vc-postgres",
    "komainu-vc-http",
    "komainu-http",
    "komainu",
    "komainu-server",
)


def published(name, version):
    request = urllib.request.Request(
        f"https://crates.io/api/v1/crates/{name}/{version}",
        headers={"User-Agent": "komainu-release (https://github.com/ryoshrimp/komainu)"},
    )
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            data = json.load(response)
    except urllib.error.HTTPError as error:
        if error.code == 404:
            return False
        raise
    if data["version"]["yanked"]:
        raise RuntimeError(f"{name} {version} is yanked; choose a new version")
    return True


def load_packages():
    metadata = json.loads(subprocess.check_output(
        ["cargo", "metadata", "--no-deps", "--format-version", "1", "--locked"],
        cwd=ROOT, text=True,
    ))
    return {p["name"]: p for p in metadata["packages"]
            if p["id"] in metadata["workspace_members"]}


def keyword_problems(keywords):
    """Return the crates.io rules that `keywords` break. `cargo publish --dry-run` does not check them."""
    problems = []
    if len(keywords) > 5:
        problems.append(f"{len(keywords)} keywords (crates.io allows 5)")
    for keyword in keywords:
        if len(keyword) > 20:
            problems.append(f"keyword {keyword!r} is longer than 20 characters")
        elif not re.fullmatch(r"[a-z0-9][a-z0-9_+-]*", keyword):
            problems.append(f"keyword {keyword!r} has a character crates.io refuses")
    return problems


def check_order(packages, order=ORDER):
    """Return the problems of `order` against the workspace `packages` (name -> cargo metadata package)."""
    problems = [f"unknown crate in ORDER: {name}" for name in order if name not in packages]
    first = {}
    for position, name in enumerate(order):
        if name in first:
            problems.append(f"duplicate crate in ORDER: {name}")
        else:
            first[name] = position
    for name in order:
        if name in packages and packages[name]["publish"] == []:
            problems.append(f"crate not published but in ORDER: {name}")
    for name in sorted(packages):
        if packages[name]["publish"] != [] and name not in first:
            problems.append(f"crate missing from ORDER: {name}")
    for name in first:
        if name in packages:
            problems.extend(f"{name}: {p}" for p in keyword_problems(packages[name].get("keywords", [])))
    for name in first:
        if name not in packages:
            continue
        deps = sorted({d["name"] for d in packages[name]["dependencies"]
                       if d["name"] in first and d["req"] != "*"})
        for dep in deps:
            if first[dep] >= first[name]:
                problems.append(f"{name} must come after {dep} in ORDER")
    return problems


def release(publish=False):
    packages = load_packages()
    # Validate the entire plan before starting any irreversible operation.
    problems = check_order(packages)
    if problems:
        raise RuntimeError("ORDER does not match the workspace:\n"
                           + "\n".join(f"- {p}" for p in problems))
    plan = [(name, packages[name]["version"]) for name in ORDER]
    for name, version in plan:
        print(f"{name} {version}", flush=True)
    if not publish:
        # The crates depend on each other at the unpublished version, so only a
        # multi-package dry-run (verified against a local overlay) can succeed.
        subprocess.run(["cargo", "publish", "--workspace", "--dry-run", "--locked"],
                       cwd=ROOT, check=True)
        return
    for name, version in plan:
        if published(name, version):
            print(f"Skipping already published {name} {version}", flush=True)
            continue
        # Cargo waits for registry availability before the next dependent crate.
        subprocess.run(["cargo", "publish", "--locked", "-p", name], cwd=ROOT, check=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--publish", action="store_true",
                        help="actually publish to crates.io (requires a token)")
    args = parser.parse_args()
    release(args.publish)
