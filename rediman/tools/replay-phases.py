#!/usr/bin/env python3
"""Qualify signed phases individually on throwaway clones of captured Portage state."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess as sp
import tempfile
import time
import tomllib
import uuid


def zfs(*args):
    return sp.check_output(["/usr/bin/zfs", *args], text=True).strip()


def retire(dataset):
    # Another short-lived private mount namespace may still reference a clone.
    # Only retry this tool's exact snapshot or dataset, with no force flags.
    for attempt in range(120):
        proc = sp.run(["/usr/bin/zfs", "destroy", dataset],capture_output=True,text=True)
        if not proc.returncode:
            return
        if "busy" not in proc.stderr.lower() or attempt == 119:
            raise RuntimeError(f"Could not release {dataset}: {proc.stderr.strip()}")
        time.sleep(0.25)


def call(argv):
    process = sp.run(argv, stdin=sp.DEVNULL, stdout=sp.PIPE, stderr=sp.PIPE)
    if process.returncode:
        raise RuntimeError((process.stderr or process.stdout).decode(errors="replace")[-8192:])


def observe_reference(args, event, capture, destination):
    root = Path(event["root"])
    dataset = event["before"].split("@")[0]
    if zfs("get", "-H", "-o", "value,source", "org.redios:rediman-disposable", dataset) != "on\tlocal":
        raise ValueError("expected a disposable reference dataset")
    cmd = ["python3", args.observer, "observe", "--implementation", "reference",
           "--context", event.get("context", args.context), "--root", root, "--before", event["before"],
           "--after", event["after"], "--cpv", event["cpv"], "--phase", event["phase"],
           "--reference-lock", event["reference_lock"], "--archive", event["archive"],
           "--status", str(event["status"]), "--driver-status", "0",
           "--log", capture / event["log"], "--output", destination]
    if event["work"]:
        cmd += ["--builddir", (root / event["work"].lstrip("/")).parent]
    if event["phase"] == "pkg_preinst":
        cmd += ["--image", root / event["image"].lstrip("/")]
    call(cmd)


def install_state(args, capture, prior_lock, revision):
    digest = hashlib.blake2b(prior_lock).hexdigest()
    if (capture / "reference.lock").read_bytes() != prior_lock:
        raise ValueError("install capture does not match the previous lock")
    completion = json.loads((capture / "complete.json").read_text())
    if (completion["portage_status"] != 0 or completion["mode"] != "install"
            or completion["reference_lock"] != digest):
        raise ValueError("expected a completed Portage install capture")
    events = (capture / "events.jsonl").read_bytes()
    identity = {"runner": revision, "lock": digest,
                "install_events": hashlib.sha256(events).hexdigest()}
    identity_file = args.state / "source.json"
    if identity_file.exists():
        if json.loads(identity_file.read_bytes()) != identity:
            raise ValueError("state directory belongs to another install capture or shim")
    elif args.context == "install" and not any(args.state.iterdir()):
        identity_file.write_text(json.dumps(identity) + "\n")
    else:
        raise ValueError("replay the install first using a fresh state directory")
    return {e["cpv"] for e in map(json.loads, events.splitlines()) if e["phase"] != "pkg_pretend"}


def replay(args):
    capture = args.capture.resolve(strict=True)
    out = args.output.resolve()
    # Reruns must never mix a previous passing pair into a failed attempt.
    out.mkdir(parents=True, exist_ok=False)
    args.state.mkdir(parents=True, exist_ok=True)
    lock_bytes = (capture / "reference.lock").read_bytes()
    completion = json.loads((capture / "complete.json").read_text())
    lock_digest = hashlib.blake2b(lock_bytes).hexdigest()
    if completion["portage_status"] != 0 or completion["reference_lock"] != lock_digest or completion["mode"] != args.context:
        raise ValueError("expected a successful matching Portage capture")
    packages = {p["cpv"]: p for p in tomllib.loads(lock_bytes.decode())["package"]}
    revision = sp.check_output([args.binary, "review-revision"], text=True).strip()
    (out / "revision").write_text(revision+"\n")
    records = [json.loads(l) for l in (capture / "events.jsonl").read_text().splitlines()]
    if len(records) != completion["phases"] or any(e["reference_lock"] != lock_digest for e in records):
        raise ValueError("phase count or lock identity differs from completed capture")
    mode = args.context
    install_capture = (capture if mode == "install" else args.install_capture or capture.parent / "install")
    prior_lock = lock_bytes
    previous = packages
    if mode == "replace":
        previous_digest = completion.get("previous_lock")
        if previous_digest is None:
            if args.previous_packages is not None or args.install_capture is not None:
                raise ValueError("the replacement capture has no previous install lock")
            if any(e["phase"] in ("pkg_prerm", "pkg_postrm") for e in records):
                raise ValueError("outgoing phases require a previous install lock")
            prior_lock = None
        else:
            if args.previous_packages is None:
                raise ValueError("supply --previous-packages for the previous install lock")
            prior_lock = (capture / "previous.lock").read_bytes()
            if hashlib.blake2b(prior_lock).hexdigest() != previous_digest:
                raise ValueError("previous install lock differs from the completed replacement capture")
            previous = {p["cpv"]: p for p in tomllib.loads(prior_lock.decode())["package"]}
    elif args.previous_packages is not None:
        raise ValueError("--previous-packages requires --context replace")
    saved_builds = install_state(args, install_capture, prior_lock, revision) if prior_lock is not None else set()
    failed_sessions = set()
    started_sessions = set()
    results = []
    # An outgoing build starts from the environment actually saved by the
    # corresponding native install. New builds start with the signed archive.
    for event in records:
        cpv = event["cpv"]
        if args.package and cpv not in args.package:
            continue
        event_number = f"{event['id']:03d}"
        phase = event["phase"].removeprefix("pkg_")
        is_removal = phase in ("prerm", "postrm")
        role = mode
        if mode in ("reinstall", "replace"):
            role = "old" if is_removal else "new"
        session_key = (cpv, role)
        package = (previous if is_removal else packages)[cpv]
        archive_digest = package["blake2b"]
        mirror = args.previous_packages if is_removal and mode == "replace" else args.packages
        state_directory = out if mode == "replace" else args.state
        state = state_directory / f"{role}-{archive_digest}.bz2"
        if phase == "pretend":
            # Portage cleans the pretend directory before setup. The normal
            # installer likewise discards the session after this stage.
            state = state_directory / f"pretend-{mode}-{archive_digest}.bz2"
        if event["archive"] != archive_digest:
            raise ValueError(f"{cpv}: captured archive differs from reference lock")
        reference_record = out / f"reference-{event_number}.json"
        observe_reference(args, event, capture, reference_record)
        if session_key in failed_sessions:
            results.append([event_number, cpv, phase, "previous native phase failed"])
            continue
        use_archive_environment = phase == "pretend" or session_key not in started_sessions
        if is_removal and use_archive_environment:
            saved_environment = args.state / f"install-{archive_digest}.bz2"
            checksum = saved_environment.with_suffix(".sha256")
            if saved_environment.exists() and checksum.is_file():
                environment_bytes = saved_environment.read_bytes()
                if hashlib.sha256(environment_bytes).hexdigest() != checksum.read_text().strip():
                    raise ValueError(f"saved install environment changed for {cpv}")
                state.write_bytes(environment_bytes)
                use_archive_environment = False
            elif cpv in saved_builds:
                results.append([event_number, cpv, phase, "missing native install environment for removal"])
                continue
        if phase != "pretend":
            started_sessions.add(session_key)
        target_pool = event["before"].split("/", 1)[0]
        replay_dataset = f"{target_pool}/rediman-review-{uuid.uuid4().hex}"
        error = None
        clone_directory = Path(tempfile.mkdtemp(prefix="rediman-replay-"))
        root = clone_directory / "root"
        root.mkdir()
        zfs(
            "clone", "-o", f"mountpoint={root}", "-o", "org.redios:rediman-disposable=on",
            event["before"], replay_dataset,
        )
        snapshots = []
        native_record = out / f"native-{event_number}.json"
        try:
            before = f"{replay_dataset}@before"
            after = f"{replay_dataset}@after"
            zfs("snapshot", before)
            snapshots.append(before)
            raw_status_file = out / f"{event_number}.status"
            raw_status_file.unlink(missing_ok=True)
            review_command = [
                args.binary, "--root", root, "review-phase", "--archive", mirror / package["path"],
                "--blake2b", archive_digest, "--phase", phase, "--state", state,
                "--function-status", raw_status_file,
            ]
            if use_archive_environment:
                review_command += ["--initial"]
            for version in event["replacing"]:
                review_command += ["--replacing", version]
            if event["replaced_by"]:
                review_command += ["--replaced-by", event["replaced_by"]]
            image = None
            if phase == "preinst":
                image = root / event["image"].strip("/")
                review_command += ["--image", image]
            log = out / f"{event_number}.log"
            with log.open("wb") as stream:
                process = sp.run(review_command, stdin=sp.DEVNULL, stdout=stream, stderr=sp.STDOUT)
            if process.returncode:
                log_tail = log.read_text(errors="replace")[-1600:]
                raise RuntimeError(f"dispatcher exit {process.returncode}: {log_tail}")
            zfs("snapshot", after)
            snapshots.append(after)
            observe_command = [
                "python3", args.observer, "observe", "--implementation", "native", "--root", root,
                "--before", before, "--after", after, "--cpv", cpv, "--archive", archive_digest,
                "--phase", phase, "--context", event.get("context", mode),
                "--reference-lock", event["reference_lock"], "--shim-revision", revision,
                "--log", log, "--status", raw_status_file.read_text().strip(), "--driver-status", "0",
                "--output", native_record,
            ]
            if image:
                observe_command += ["--image", image]
            call(observe_command)
            call([
                "python3", args.observer, "compare", "--reference", reference_record,
                "--native", native_record, "--output", out / f"pair-{event_number}.json",
            ])
        except (OSError, RuntimeError, sp.CalledProcessError) as exc:
            error = str(exc)
            if not native_record.exists():
                failed_sessions.add(session_key)
        finally:
            for snapshot in reversed(snapshots):
                retire(snapshot)
            retire(replay_dataset)
            root.rmdir()
            clone_directory.rmdir()
        results.append([event_number, cpv, phase, error])
        (out / "results.json").write_text(json.dumps(results, indent=2) + "\n")
        print(event_number, cpv, phase, error or "MATCH", flush=True)
    (out / "results.json").write_text(json.dumps(results, indent=2) + "\n")
    if mode == "install":
        for cpv in {result[1] for result in results}:
            if any(result[1] == cpv and result[-1] for result in results):
                continue
            state = args.state / ("install-" + packages[cpv]["blake2b"] + ".bz2")
            if cpv in saved_builds:
                state.with_suffix(".sha256").write_text(hashlib.sha256(state.read_bytes()).hexdigest() + "\n")
    return 1 if any(result[-1] for result in results) else 0


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("binary","capture","packages","state","output","observer"):
        p.add_argument("--"+k,required=True,type=Path)
    p.add_argument("--context",required=True,choices=["install","remove","reinstall","replace"])
    p.add_argument("--install-capture",type=Path,help="Matching capture for the previous install (default: sibling install)")
    p.add_argument("--previous-packages",type=Path,help="Archive mirror for the outgoing builds in a replacement")
    p.add_argument("--package",action="append",help="Restrict replay to an exact CPV")
    raise SystemExit(replay(p.parse_args()))
