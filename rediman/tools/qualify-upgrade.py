#!/usr/bin/env python3
"""Capture and replay a replacement in a disposable ZFS guest.

Produces candidate release files in a new directory. Never changes the shipped
policy. The caller supplies a fresh clone of the completed Portage install.
"""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tomllib


def run(tool, *args):
    subprocess.run([sys.executable, tool, *args], check=True)


def qualify(args):
    tools = Path(__file__).resolve().parent
    previous = args.install_capture / "reference.lock"
    installed = previous.read_bytes()
    completion = json.loads((args.install_capture / "complete.json").read_bytes())
    if (completion["mode"] != "install" or completion["portage_status"] != 0
            or completion["reference_lock"] != hashlib.blake2b(installed).hexdigest()):
        raise ValueError("expected a completed original install capture")
    lock = tomllib.loads(args.lock.read_text())
    if not lock.get("package") or not lock.get("remove"):
        raise ValueError("expected a replacement lock")
    if args.output.is_relative_to(args.root):
        raise ValueError("output must be outside the reference dataset")
    args.output.mkdir(parents=True, exist_ok=False)
    capture = args.output / "capture"
    replay = args.output / "replay"
    common = ["--binary", args.binary, "--observer", args.observer,
              "--state", args.output / "state"]
    # Rebuild the saved native environments for the outgoing builds only.
    selected = sorted(set(lock["remove"]) & {p["cpv"] for p in tomllib.loads(installed.decode())["package"]})
    if not selected:
        raise ValueError("no outgoing package in the install capture")
    run(tools / "replay-phases.py", *common, "--context", "install",
        "--capture", args.install_capture, "--packages", args.previous_packages,
        "--output", args.output / "original",
        *(arg for cpv in selected for arg in ("--package", cpv)))
    run(tools / "capture-portage.py", "--mode", "replace", "--root", args.root,
        "--lock", args.lock, "--packages", args.packages, "--previous-lock", previous,
        "--previous-packages", args.previous_packages, "--output", capture)
    run(tools / "replay-phases.py", *common, "--context", "replace",
        "--capture", capture, "--packages", args.packages,
        "--install-capture", args.install_capture, "--previous-packages", args.previous_packages,
        "--output", replay)
    pairs = sorted(replay.glob("pair-*.json"))
    if not pairs or len(pairs) != json.loads((capture / "complete.json").read_bytes())["phases"]:
        raise ValueError("expected one matching observation per captured hook")
    pack = args.output / "evidence.jsonl.gz"
    manifest = args.output / "phases.toml"
    run(args.observer, "amend", "--pack", args.pack, "--pack-output", pack,
        "--output", manifest, "--schedule-capture", capture, *pairs)
    run(args.observer, "audit", "--pack", pack, "--manifest", manifest)
    print(f"Review {manifest} and verify the frozen upgrade on a native clone before release.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("root", "install-capture", "previous-packages", "lock", "packages",
                 "binary", "observer", "pack", "output"):
        parser.add_argument("--" + name, type=lambda path: Path(path).resolve(), required=True)
    try:
        qualify(parser.parse_args())
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as error:
        sys.exit(f"Qualification stopped: {error}")
