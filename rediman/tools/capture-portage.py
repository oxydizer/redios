#!/usr/bin/env python3
"""Capture one real Portage run, snapshotting immediately around each signed pkg_* phase.

Run as root in a disposable ZFS guest. The observer socket, phase logs and source
mounts are external to the target. Ordinary Portage and ebuild status semantics
are preserved. The input lock must describe the actual offline binary selection.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import tomllib

PHASES = {"pretend", "setup", "preinst", "postinst", "prerm", "postrm"}
REMOVAL_PHASES = {"pkg_prerm", "pkg_postrm"}
CPV = re.compile(r"(.+?)-[0-9]+(?:\.[0-9]+)*[a-z]?(?:_(?:alpha|beta|pre|rc|p)[0-9]*)*(?:-r[0-9]+)?")
CONTROL = "/run/rediman-observe"


def zfs(*args):
    return subprocess.check_output(["/usr/bin/zfs", *args], text=True).strip()


def send():
    with socket.socket(socket.AF_UNIX) as channel:
        channel.connect(CONTROL + "/events")
        channel.sendall(json.dumps(sys.argv[2:]).encode() + b"\n")
        with channel.makefile("rb") as stream:
            reply = stream.readline(256).decode().strip()
    if not re.fullmatch(r"(skip|done|[0-9]+)", reply):
        raise RuntimeError("phase observer failed")
    print(reply)


def inventory(lock, packages):
    expected = {}
    paths = set()
    for entry in lock["package"]:
        path = (packages / entry["path"]).resolve(strict=True)
        if not path.is_relative_to(packages):
            raise ValueError("archive outside package mirror")
        paths.add(path)
        with path.open("rb") as stream:
            if hashlib.file_digest(stream, "blake2b").hexdigest() != entry["blake2b"]:
                raise ValueError(f"archive differs from lock: {path}")
        with tarfile.open(path) as outer:
            member = next(i for i in outer if re.fullmatch(r"[^/]+/metadata\.tar\.(xz|zst)", i.name))
            with tarfile.open(fileobj=outer.extractfile(member), mode="r|*") as metadata:
                for item in metadata:
                    if item.name == "metadata/DEFINED_PHASES":
                        for phase in PHASES.intersection(metadata.extractfile(item).read().decode().split()):
                            expected[(entry["cpv"], "pkg_" + phase)] = entry["blake2b"]
                        break
    if paths != {p.resolve() for p in packages.rglob("*.gpkg.tar")}:
        raise ValueError("reference mirror must contain exactly the locked GPKGs")
    return expected


def installed(root):
    vdb = root / "var/db/pkg"
    return {str(p.parent.relative_to(vdb)) for p in vdb.glob("*/*/SLOT")}


def check_selected(root, lock):
    for pkg in lock["package"]:
        path = root / "var/db/pkg" / pkg["cpv"]
        for field, value in (("BINPKGMD5", pkg["md5"]), ("BUILD_ID", str(pkg["build_id"])),
                             ("BUILD_TIME", str(pkg["build_time"]))):
            if (path / field).read_text().strip() != value:
                raise ValueError(f'{pkg["cpv"]}: reference {field} differs from locked archive')


def primary_slot(entry):
    cpv = entry["cpv"]
    match = CPV.fullmatch(cpv)
    if not match:
        raise ValueError(f"invalid locked CPV: {cpv}")
    return match[1], entry["slot"].split("/", 1)[0]


def transition(root, initial, lock, previous, previous_packages, expected):
    removed = set(lock["remove"])
    outgoing = {p["cpv"]: p for p in previous["package"] if p["cpv"] in removed}
    if not lock["package"] or not removed:
        raise ValueError("replacement needs incoming and outgoing builds")
    if not removed <= initial:
        raise ValueError("replacement selection names an outgoing build absent from the reference VDB")
    for cpv in removed - outgoing.keys():
        vdb = root / "var/db/pkg" / cpv
        phases = (vdb / "DEFINED_PHASES").read_text().split()
        if {"prerm", "postrm"}.intersection(phases) or not phases:
            raise ValueError(f"{cpv}: retirement needs a previous install lock for its removal phases")
        outgoing[cpv] = {"cpv": cpv, "slot": (vdb / "SLOT").read_text().strip()}
    incoming = {p["cpv"]: p for p in lock["package"]}
    successors = {primary_slot(p): p["cpv"] for p in incoming.values()}
    contexts = {(cpv, False): "install" for cpv in incoming}
    for cpv, pkg in outgoing.items():
        new = cpv if cpv in incoming else successors.get(primary_slot(pkg))
        if new is None:
            contexts[cpv, True] = "remove"
            continue
        context = "reinstall" if cpv == new else "replace"
        contexts[cpv, True] = contexts[new, False] = context
    old_phases = inventory(previous, previous_packages) if previous_packages is not None else {}
    expected = {k: v for k, v in expected.items() if k[1] not in REMOVAL_PHASES}
    expected.update({k: v for k, v in old_phases.items() if k[0] in removed and k[1] in REMOVAL_PHASES})
    return removed, expected, contexts


def instrument(text):
    start = '\tdeclare -F "$1" >/dev/null && __qa_call $1'
    if text.count(start) != 1:
        raise ValueError("unknown Portage __ebuild_phase implementation")
    body = r'''    local __review_event=skip __review_status
    case "$1" in
        pkg_setup|pkg_pretend|pkg_preinst|pkg_postinst|pkg_prerm|pkg_postrm)
            if declare -F "$1" >/dev/null; then
                __review_event=$(/usr/bin/python3 -IB /run/rediman-observe/observer.py signal begin "${CATEGORY}/${PF}" "$1" "${D-}" "${T-}" "${REPLACING_VERSIONS-}" "${REPLACED_BY_VERSION-}") || die "snapshot before hook failed"
            fi ;;
    esac
    if [[ $__review_event == skip ]]; then
        declare -F "$1" >/dev/null && __qa_call "$1"
    else
        __qa_call "$1" >/run/rediman-observe/logs/"$__review_event".log 2>&1
        __review_status=$?
        /usr/bin/python3 -IB /run/rediman-observe/observer.py signal end "$__review_event" "$__review_status" >/dev/null || die "snapshot after hook failed"
        cat /run/rediman-observe/logs/"$__review_event".log
    fi'''
    return text.replace(start, body)


def capture(args):
    root = args.root.resolve(strict=True)
    packages = args.packages.resolve(strict=True)
    output = args.output.resolve()
    dataset = subprocess.check_output(["findmnt", "-nro", "SOURCE", "--mountpoint", root], text=True).strip()
    if (os.geteuid() or root in (Path("/"), Path("/apps/gentoo")) or output.is_relative_to(root)
            or "ROOT" in dataset.split("/") or dataset.endswith("/apps/gentoo")
            or zfs("get", "-H", "-o", "value,source", "org.redios:rediman-disposable", dataset) != "on\tlocal"
            or Path(zfs("get", "-H", "-o", "value", "mountpoint", dataset)) != root):
        raise ValueError("reference collection requires a dedicated, locally marked disposable dataset and external output")
    raw_lock = args.lock.read_bytes()
    lock = tomllib.loads(raw_lock.decode())
    expected = inventory(lock, packages)
    initial = installed(root)
    selected = {p["cpv"] for p in lock["package"]}
    # A removal normally unmerges the whole study selection. --only unmerges just
    # the named builds, in the order given, as `emerge --unmerge` does for the
    # same atoms. The lock stays the complete selection so the install capture's
    # identity and native environments keep applying.
    removed = selected
    if args.only:
        if args.mode != "remove" or len(set(args.only)) != len(args.only) or not set(args.only) <= selected:
            raise ValueError("--only names distinct locked builds and needs --mode remove")
        removed = set(args.only)
        expected = {key: value for key, value in expected.items() if key[0] in removed}
    if args.mode == "install" and initial.intersection(selected):
        raise ValueError("fresh install requires previously absent selected builds")
    if args.mode in ("remove", "reinstall"):
        check_selected(root, lock)
    previous_raw = None
    contexts = {}
    if args.mode == "replace":
        if (args.previous_lock is None) != (args.previous_packages is None):
            raise ValueError("supply --previous-lock and --previous-packages together")
        previous = {"package": []}
        previous_packages = None
        if args.previous_lock is not None:
            previous_raw = args.previous_lock.read_bytes()
            previous = tomllib.loads(previous_raw.decode())
            previous_packages = args.previous_packages.resolve(strict=True)
            check_selected(root, previous)
        removed, expected, contexts = transition(
            root, initial, lock, previous, previous_packages, expected
        )
        if initial.intersection(selected) - removed:
            raise ValueError("replacement lock omits the retirement of an installed incoming CPV")
    elif args.previous_lock is not None or args.previous_packages is not None:
        raise ValueError("--previous-lock and --previous-packages require --mode replace")
    output.mkdir(parents=True, exist_ok=False)
    (output / "reference.lock").write_bytes(raw_lock)
    if previous_raw is not None:
        (output / "previous.lock").write_bytes(previous_raw)
    reference = hashlib.blake2b(raw_lock).hexdigest()
    with tempfile.TemporaryDirectory(prefix="rediman-observer-", dir="/var/tmp") as temp:
        # The outer directory stays root-only on the host. Portage's build
        # users can reach the observer and its log spool only inside bwrap.
        ctrl = Path(temp) / "control"
        ctrl.mkdir(mode=0o755)
        (ctrl / "logs").mkdir(mode=0o777)
        (ctrl / "logs").chmod(0o777)
        shutil.copyfile(__file__, ctrl / "observer.py")
        scripts = list((root / "usr/lib/portage").glob("python*/phase-functions.sh"))
        if len(scripts) != 1:
            raise ValueError("expected one installed Portage shell library")
        patched = ctrl / "phase-functions.sh"
        patched.write_text(instrument(scripts[0].read_text()))
        patched.chmod(0o644)
        (ctrl / "observer.py").chmod(0o644)
        # fetch --export provides the locked archives. Generate Portage's index
        # in a private copy so the caller's mirror stays read-only.
        mirror = packages
        needs_index = args.mode != "remove" and not (packages / "Packages").is_file()
        if needs_index:
            mirror = Path(temp) / "binpkgs"
            shutil.copytree(packages, mirror)
        cmd = ["bwrap", "--die-with-parent", "--new-session", "--unshare-pid", "--unshare-uts",
               "--unshare-net", "--unshare-ipc", "--bind", str(root), "/",
               "--dev", "/dev", "--proc", "/proc", "--tmpfs", "/run", "--bind", str(ctrl), CONTROL,
               "--ro-bind", str(patched), "/" + str(scripts[0].relative_to(root)),
               "--chdir", "/", "--clearenv"]
        for k, v in {"HOME": "/root", "PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "TERM": "dumb",
                     "LANG": "C", "LC_ALL": "C", "NOCOLOR": "true", "CLEAN_DELAY": "0",
                     "EMERGE_WARNING_DELAY": "0", "SANDBOX_WRITE": CONTROL,
                     "PORTAGE_TRUST_HELPER": "/bin/true", "FEATURES": "binpkg-request-signature -binpkg-ignore-signature -parallel-install"}.items():
            cmd += ["--setenv", k, v]
        if needs_index:
            with (output / "portage-index.log").open("wb") as index_log:
                subprocess.run(
                    cmd + ["--bind", str(mirror), "/var/cache/binpkgs", "--", "/usr/bin/emaint", "binhost", "--fix"],
                    stdout=index_log, stderr=subprocess.STDOUT, check=True,
                )
        cmd += ["--ro-bind", str(mirror), "/var/cache/binpkgs"]
        cmd += ["--", "/usr/bin/emerge", "--ask=n", "--nospinner", "--color=n"]
        if args.mode == "remove":
            order = args.only or [p["cpv"] for p in reversed(lock["package"])]
            cmd += ["--unmerge"] + ["=" + cpv for cpv in order]
        else:
            cmd += ["--usepkgonly", "--getbinpkg=n", "--binpkg-respect-use=y", "--with-bdeps=n", "--jobs=1"]
            cmd += lock["requests"] if args.mode == "install" else ["--oneshot"] + ["=" + p["cpv"] for p in lock["package"]]
        with socket.socket(socket.AF_UNIX) as server, (output / "portage.log").open("wb") as log, (output / "events.jsonl").open("w") as events:
            server.bind(str(ctrl / "events"))
            (ctrl / "events").chmod(0o666)
            server.listen()
            server.settimeout(0.5)
            job = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT)
            pending = None
            count = 0
            try:
                while job.poll() is None:
                    try:
                        channel, _ = server.accept()
                    except TimeoutError:
                        continue
                    with channel, channel.makefile("rb") as stream:
                        channel.settimeout(30)
                        obj = json.loads(stream.readline(16384))
                        if obj[0] == "begin":
                            _, cpv, phase, image, work, replacing, replaced_by = obj
                            if (cpv,phase) not in expected:
                                if args.mode == "replace" and cpv in removed and phase in REMOVAL_PHASES:
                                    raise RuntimeError(f"{cpv}: unexpected outgoing phase {phase}")
                                channel.sendall(b"skip\n")
                                continue
                            if pending:
                                raise RuntimeError("reference phases overlap")
                            count += 1
                            tag = f"p3-{args.mode}-{count:03}"
                            snap = dataset + "@" + tag + "-pre"
                            zfs("snapshot", snap)
                            pending = dict(id=count, cpv=cpv, phase=phase, archive=expected[cpv,phase],
                                           reference_lock=reference, before=snap, root=str(root),
                                           image=image, work=work, replacing=replacing.split(), replaced_by=replaced_by,
                                           context=contexts.get((cpv, phase in REMOVAL_PHASES), args.mode))
                            channel.sendall(f"{count}\n".encode())
                        else:
                            if obj[0] != "end" or not pending or int(obj[1]) != pending["id"]:
                                raise RuntimeError("mismatched phase boundary")
                            snap = pending["before"].removesuffix("-pre") + "-post"
                            zfs("snapshot", snap)
                            name = f"{count:03}.log"
                            shutil.copyfile(ctrl / "logs" / f"{count}.log", output / name)
                            pending.update(after=snap, status=int(obj[2]), log=name)
                            events.write(json.dumps(pending) + "\n")
                            events.flush()
                            pending = None
                            channel.sendall(b"done\n")
                if job.returncode or pending:
                    raise RuntimeError(f"Portage capture failed: status {job.returncode}, pending {pending}. See {log.name}")
            finally:
                if job.poll() is None:
                    job.kill()
                    job.wait()
    if args.mode != "remove":
        check_selected(root, lock)
    final = initial
    if args.mode in ("remove", "replace"):
        final = final - removed
    if args.mode != "remove":
        final = final | selected
    if installed(root) != final:
        raise ValueError("Portage changed packages outside the locked selection")
    phases = {
        "install": {"setup", "pretend", "preinst", "postinst"},
        "remove": {"prerm", "postrm"},
        "reinstall": PHASES,
        "replace": PHASES,
    }[args.mode]
    required = {pair for pair in expected if pair[1].removeprefix("pkg_") in phases}
    observations = [json.loads(line) for line in (output / "events.jsonl").read_text().splitlines()]
    if len(observations) != len(required) or {(e["cpv"], e["phase"]) for e in observations} != required:
        raise ValueError("captured functions differ from signed phase declarations")
    completion = dict(portage_status=0, mode=args.mode, phases=count, reference_lock=reference)
    if previous_raw is not None:
        completion["previous_lock"] = hashlib.blake2b(previous_raw).hexdigest()
    (output / "complete.json").write_text(json.dumps(completion) + "\n")
    print(f"Captured {count} phases in {output}", flush=True)


if __name__ == "__main__":
    if sys.argv[1:2] == ["signal"]:
        send()
    else:
        p = argparse.ArgumentParser(description=__doc__)
        p.add_argument("--root", required=True, type=Path)
        p.add_argument("--packages", required=True, type=Path)
        p.add_argument("--lock", required=True, type=Path)
        p.add_argument("--output", required=True, type=Path)
        p.add_argument("--mode", choices=["install", "reinstall", "replace", "remove"], required=True)
        p.add_argument("--previous-lock", type=Path, help="Install lock for the outgoing builds")
        p.add_argument("--previous-packages", type=Path, help="Exact mirror for the outgoing install lock")
        p.add_argument("--only", action="append", default=[], metavar="CPV",
                       help="with --mode remove, unmerge only this locked build (repeat; order is kept)")
        capture(p.parse_args())
