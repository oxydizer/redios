#!/usr/bin/env python3
"""Observe a single Gentoo hook across ZFS checkpoints and compare paired runs.

observe takes two existing snapshots of a single ZFS app dataset. The reference
instrumentation must surround just the named function. A native replay uses a
clone of the reference's before snapshot. Capture stdout and stderr together.
compare emits an enrollment record only on an exact successful match. bundle
rechecks both evidence files before writing a release approval manifest.
"""

import argparse
import base64
import contextlib
import errno
import gzip
import hashlib
import hmac
import tarfile
from functools import lru_cache
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import sys
import tempfile
import tomllib

PHASES = {"pretend", "setup", "preinst", "postinst", "prerm", "postrm"}
HEX = re.compile(r"[0-9a-f]+")
ESCAPE = re.compile(rb"\\([0-7]{4})")
PRESENTATION = re.compile(r"\x1b\[[0-9;]*m")
DIRECTORY = os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY | os.O_CLOEXEC


# The exact signed NSS build uses shlibsign's keyed HMAC-SHA256 profile.
# Each output embeds a fresh 32-byte random HMAC key and a 32-byte digest.
# Pinned ELF digests are from the three regular files in this GPKG's image.
NSS_CPV = "dev-libs/nss-3.125.1"
NSS_ARCHIVE = "e70229c4cef11b12b54b5f0b731551b3fdc6b585fc7e7c258ce7d37b8a2e2c2d45768c9439d3c1781fc32b6ffeb0680e2081b20813b526d44e179de3e60a7227"
NSS_CHECKS = {
    "/usr/lib64/libfreebl3.chk": "c76ef4cdf7de86e4dc2665da87b0309ddfbef1080602f619a49914d6e4a4b5aa",
    "/usr/lib64/libnssdbm3.chk": "77f5540bf32a38c8fb047294e24fc626a6241435d3ce88f9bf40812673d0eb92",
    "/usr/lib64/libsoftokn3.chk": "aa8805827a7cfef6557a6a986ad7f24a9dd4a2d67406182d24b25278943dad1a",
}
NSS_HEADER = bytes.fromhex("f1c502010000000c80000004")


def nss_scope(cpv, digest, phase):
    return (cpv, digest) == (NSS_CPV, NSS_ARCHIVE) and phase in ("postinst", "postrm")


@lru_cache(maxsize=1)
def nss_libraries(path):
    require(path, "supply the exact signed NSS build with --nss-archive or REDIMAN_NSS_EVIDENCE_ARCHIVE")
    result = {}
    names = {"image"+check.removesuffix(".chk")+".so": check for check in NSS_CHECKS}
    with Path(path).open("rb") as archive:
        require(hashlib.file_digest(archive, "blake2b").hexdigest() == NSS_ARCHIVE, "wrong NSS archive")
        archive.seek(0)
        with tarfile.open(fileobj=archive) as outer:
            image = next(m for m in outer if re.fullmatch(r"[^/]+/image\.tar\.(xz|zst)", m.name))
            with tarfile.open(fileobj=outer.extractfile(image), mode="r|*") as inner:
                for item in inner:
                    check=names.get(item.name)
                    if check is not None:
                        require(item.isfile() and 0 < item.size < 1024*1024 and check not in result, "unexpected NSS library member")
                        data=inner.extractfile(item).read()
                        require(hashlib.sha256(data).hexdigest()==NSS_CHECKS[check], "wrong NSS library in GPKG")
                        result[check]=data
    require(result.keys() == NSS_CHECKS.keys(), "incomplete NSS library set")
    return result


def verify_chk(data, library):
    require(len(data) == 84 and data[:12] == NSS_HEADER and
            data[12:16] == data[48:52] == bytes.fromhex("00000020"), "invalid NSS v2.1 SHA256 HMAC encoding")
    require(hmac.compare_digest(data[52:84], hmac.digest(data[16:48],library,"sha256")), "NSS HMAC mismatch")


def nss_state(state, path, library):
    if state is None:
        return None
    require(state["type"] == "file" and state["size"] == 84 and state["links"] == 1, f"unexpected {path} file identity")
    raw=base64.b64decode(state["nss_check"], validate=True)
    require(hashlib.sha256(raw).hexdigest() == state["sha256"], f"incorrect recorded digest for {path}")
    verify_chk(raw,library)
    # Keep the original raw evidence in the pair. Only the independently
    # verified randomized contents are normalized for the equality comparison.
    result=state.copy()
    del result["nss_check"]
    del result["sha256"]
    result["hmac_sha256_of_library"]=NSS_CHECKS[path]
    return result


def require(ok, message):
    if not ok:
        raise ValueError(message)


def hex_digest(text, lengths):
    require(len(text) in lengths and HEX.fullmatch(text), "invalid hexadecimal identity")
    return text


def canonical(data):
    return json.dumps(data, ensure_ascii=True, separators=(",", ":"), sort_keys=True).encode()


def checksum(data):
    return hashlib.sha256(canonical(data)).hexdigest()


def put(path, text):
    path = Path(path)
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as out:
        try:
            out.write(text)
            out.flush()
            os.fsync(out.fileno())
            os.replace(out.name, path)
        finally:
            Path(out.name).unlink(missing_ok=True)


def output(*cmd):
    return subprocess.check_output(cmd, env={"LC_ALL": "C", "PATH": "/usr/sbin:/usr/bin:/sbin:/bin"})


def zfs_value(name, key):
    return output("zfs", "get", "-Hp", "-o", "value", key, name).decode().strip()


def snap_name(dataset, name):
    if "@" in name:
        actual, name = name.split("@", 1)
        require(actual == dataset, "snapshot is on a different dataset")
    require(re.fullmatch(r"[\w.:%-]+", name) and name not in (".", ".."), "invalid snapshot name")
    return name


def mount_relative(root, path):
    p = Path(os.path.abspath(path)).relative_to(root)
    require(".." not in p.parts and ".zfs" not in p.parts, "invalid snapshot-relative path")
    return p


def diff_paths(root, before, after):
    data = output("zfs", "diff", "-FH", before, after)
    for row in data.splitlines():
        fields = row.split(b"\t")
        require(len(fields) >= 3 and fields[0] in (b"+", b"-", b"R", b"M"), f"invalid zfs diff row {row!r}")
        count = 2 if fields[0] == b"R" else 1
        require(len(fields) >= 2 + count, "incomplete zfs diff row")
        for raw in fields[2:2 + count]:
            # OpenZFS diff escapes special bytes with a backslash and four octal digits.
            path = ESCAPE.sub(lambda m: bytes([int(m[1], 8)]), raw).decode()
            yield mount_relative(root, path), fields[1] == b"/" and fields[0] != b"M"


class Snapshot:
    def __init__(self, path):
        self.fd = os.open(path, DIRECTORY)
        self.device = os.fstat(self.fd).st_dev

    def close(self):
        os.close(self.fd)

    @contextlib.contextmanager
    def parent(self, p):
        fd = os.dup(self.fd)
        try:
            for component in p.parts[:-1]:
                nextfd = os.open(component, DIRECTORY, dir_fd=fd)
                os.close(fd)
                fd = nextfd
                require(os.fstat(fd).st_dev == self.device, "unexpected snapshot submount")
            yield fd, p.name or "."
        finally:
            os.close(fd)

    def state(self, p):
        try:
            with self.parent(p) as (fd, name):
                st = os.stat(name, dir_fd=fd, follow_symlinks=False)
                require(st.st_dev == self.device, f"unexpected submount at {p}")
                kind = {
                    stat.S_IFREG: "file", stat.S_IFDIR: "dir", stat.S_IFLNK: "symlink",
                    stat.S_IFIFO: "fifo", stat.S_IFCHR: "char", stat.S_IFBLK: "block",
                    stat.S_IFSOCK: "socket",
                }[stat.S_IFMT(st.st_mode)]
                state = {"type": kind, "mode": stat.S_IMODE(st.st_mode), "uid": st.st_uid, "gid": st.st_gid}
                if kind == "file":
                    with os.fdopen(os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=fd), "rb") as file:
                        state["sha256"] = hashlib.file_digest(file, "sha256").hexdigest()
                    state["links"] = st.st_nlink
                    state["size"] = st.st_size
                if kind == "symlink":
                    state["target"] = os.readlink(name, dir_fd=fd)
                if kind in ("char", "block"):
                    state["rdev"] = st.st_rdev
                # Never follow the final symlink or an archive-controlled ancestor.
                pinned = f"/proc/self/fd/{fd}/{name}"
                state["xattrs"] = {
                    k: base64.b64encode(os.getxattr(pinned, k, follow_symlinks=False)).decode("ascii")
                    for k in sorted(os.listxattr(pinned, follow_symlinks=False))
                }
                return state, st.st_mtime_ns, (st.st_ino if kind == "file" and st.st_nlink > 1 else None)
        except (FileNotFoundError, NotADirectoryError):
            return None, None, None
        except OSError as exc:
            # A replaced parent symlink cannot contain a physical child.
            if exc.errno == errno.ELOOP:
                return None, None, None
            raise

    def nss_check(self, path, state, library):
        if state is None:
            return
        with self.parent(path) as (fd,name):
            require(state["type"] == "file" and state["size"] == 84, "unexpected NSS .chk type/size")
            with os.fdopen(os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=fd), "rb") as f:
                raw = f.read(85)
        state["nss_check"] = base64.b64encode(raw).decode("ascii")
        nss_state(state,"/"+path.as_posix(),library)
        elf, _, _ = self.state(path.with_suffix(".so"))
        state["library_present"] = elf is not None
        if elf is not None:
            require(elf["type"] == "file" and elf["sha256"] == hashlib.sha256(library).hexdigest(),
                    f"NSS checksum's installed library differs from signed archive at {path}")

    def children(self, p):
        if (self.state(p)[0] or {}).get("type") != "dir":
            return []
        with self.parent(p) as (fd, name):
            child = os.open(name, DIRECTORY, dir_fd=fd)
            try:
                return [p / n for n in sorted(os.listdir(child)) if n != ".zfs"]
            finally:
                os.close(child)

    def hardlink_names(self, wanted, image, builddir):
        if not wanted:
            return {}
        result = {inode: [] for inode in wanted}
        def walk(fd, parent):
            for name in os.listdir(fd):
                if name == ".zfs":
                    continue
                p = parent / name
                key = effect_key(p, image, builddir)
                # T is private but Portage's D can be nested within its tree.
                if key is None and not (image and image.is_relative_to(p)):
                    continue
                st = os.stat(name, dir_fd=fd, follow_symlinks=False)
                require(st.st_dev == self.device, f"unexpected submount at {p}")
                if stat.S_ISREG(st.st_mode) and st.st_ino in wanted and key is not None:
                    result[st.st_ino].append(list(key))
                if stat.S_ISDIR(st.st_mode):
                    child = os.open(name, DIRECTORY, dir_fd=fd)
                    try:
                        walk(child, p)
                    finally:
                        os.close(child)
        walk(self.fd, Path("."))
        for group in result.values():
            group.sort()
        return result



def effect_key(path, image, builddir):
    if image is not None and path.is_relative_to(image):
        rel = path.relative_to(image).as_posix()
        return "image", "/" if rel == "." else "/" + rel
    # Portage's per-build scratch directory contains its T, WORKDIR, and D
    # assembly state. A declared D takes precedence above for pkg_preinst.
    if path.is_relative_to(builddir) or any(path.is_relative_to(prefix) for prefix in ("tmp", "run", "dev", "sys", "proc")):
        return None
    return "root", "/" if not path.parts else "/" + path.as_posix()


def observe(args):
    root = Path(args.root).resolve(strict=True)
    ds = output("findmnt", "-nr", "-o", "SOURCE", "--mountpoint", str(root)).decode().strip()
    require(ds and "@" not in ds and "[" not in ds, "expected an entire mounted dataset")
    before = snap_name(ds, args.before)
    after = snap_name(ds, args.after)
    pre, post = f"{ds}@{before}", f"{ds}@{after}"
    require(before != after and int(zfs_value(pre, "createtxg")) <= int(zfs_value(post, "createtxg")), "invalid snapshot order")
    origin = zfs_value(ds, "origin")
    phase = args.phase.removeprefix("pkg_")
    require(phase in PHASES, "invalid phase")
    require(re.fullmatch(r"[\w+.\-]+/[\w+.\-]+", args.cpv), "invalid CPV")
    image = mount_relative(root, args.image) if args.image else None
    require(image is None or (image.parts and phase == "preinst"), "D effects require pkg_preinst")
    builddir = PurePosixPath("var/tmp/portage") / args.cpv
    if args.builddir:
        builddir = mount_relative(root, args.builddir)
        require(len(builddir.parts) >= 5 and builddir.is_relative_to("var/tmp/portage"), "unexpected Portage build directory")
    changes = {"root": {}, "image": {}}
    snapshots = root / ".zfs/snapshot"
    left = Snapshot(snapshots / before)
    try:
        right = Snapshot(snapshots / after)
        try:
            linked = {"before": {}, "after": {}}
            todo = list(diff_paths(root, pre, post))
            expanded = set()
            visited = set()
            while todo:
                path, descend = todo.pop()
                key = effect_key(path, image, builddir)
                if not key:
                    continue
                if descend and path not in expanded:
                    expanded.add(path)
                    todo.extend((p, True) for p in set(left.children(path)) | set(right.children(path)))
                if path in visited:
                    continue
                visited.add(path)
                old, old_mtime, old_inode = left.state(path)
                new, new_mtime, new_inode = right.state(path)
                touched = old == new and new is not None and new["type"] != "dir" and old_mtime != new_mtime
                rewired = old_inode is not None and new_inode is not None and old_inode != new_inode
                if old != new or touched or rewired:
                    if key[0] == "root" and key[1] in NSS_CHECKS and nss_scope(args.cpv,args.archive,phase):
                        lib=nss_libraries(args.nss_archive)[key[1]]
                        left.nss_check(path,old,lib)
                        right.nss_check(path,new,lib)
                    changes[key[0]][key[1]] = {"before": old, "after": new}
                    if touched:
                        changes[key[0]][key[1]]["touched"] = True
                    if old_inode is not None:
                        linked["before"].setdefault(old_inode, []).append(key)
                    if new_inode is not None:
                        linked["after"].setdefault(new_inode, []).append(key)
            for side, snapshot in (("before", left), ("after", right)):
                for inode, aliases in snapshot.hardlink_names(linked[side], image, builddir).items():
                    for scope, keyname in linked[side][inode]:
                        state = changes[scope][keyname][side]
                        require(len(aliases) == state["links"], f"hardlink(s) outside observed state for {scope} {keyname!r}")
                        state["hardlinks"] = aliases
            # Replacing a hardlink group with identical bytes and the same
            # topology/content represents no durable semantic change.
            for section in changes.values():
                for key in list(section):
                    state = section[key]
                    if state["before"] == state["after"] and not state.get("touched"):
                        del section[key]
        finally:
            right.close()
    finally:
        left.close()
    message = Path(args.log).read_bytes()
    require(len(message) < 8 * 1024 * 1024, "oversized phase output")
    message = PRESENTATION.sub("", message.decode().replace("\r\n", "\n"))
    result = {
        "format": 1, "implementation": args.implementation, "cpv": args.cpv, "phase": phase,
        "archive": hex_digest(args.archive, (128,)), "reference_lock": hex_digest(args.reference_lock, (64, 128)),
        "context": args.context, "shim_revision": hex_digest(args.shim_revision, (128,)) if args.shim_revision else None,
        "before": zfs_value(pre, "guid"),
        "after": zfs_value(post, "guid"), "origin": zfs_value(origin, "guid") if origin != "-" else None,
        "status": args.status, "driver_status": args.driver_status, "message": message, "changes": changes,
    }
    require(args.implementation == "reference" or args.shim_revision, "native observation needs shim revision")
    put(args.output, canonical(result).decode() + "\n")


def decision(reference, native, nss_archive):
    for obj, role in ((reference, "reference"), (native, "native")):
        require(obj["phase"] in PHASES and obj["context"] in ("install","reinstall","replace","remove"), "invalid phase/context")
        require(re.fullmatch(r"[A-Za-z0-9_][\w+.\-]*/[A-Za-z0-9_][\w+\-]*-[0-9][\w.\-]*",obj["cpv"]), "invalid observed CPV")
        hex_digest(obj["archive"], (128,))
        hex_digest(obj["reference_lock"], (64, 128))
        require(obj["before"].isdigit() and obj["after"].isdigit() and obj["before"] != obj["after"], "invalid snapshot identity")
        require(set(obj["changes"]) == {"root","image"}, "missing observation scope")
        require(obj["format"] == 1 and obj["implementation"] == role, f"expected {role} observation")
        require(obj["driver_status"] == 0, f"{role} phase driver failed: {obj['driver_status']}")
        require(0 <= obj["status"] <= 255, "invalid raw function return")
    require(native["origin"] == reference["before"], "native replay must originate from this phase's pre-hook snapshot")
    for k in ("cpv", "phase", "context", "archive", "reference_lock", "status"):
        require(reference[k] == native[k], f"{k} differs")
    require(not reference["shim_revision"] or reference["shim_revision"] == native["shim_revision"], "reference expects a different shim")
    require(reference["message"] == native["message"], "phase output differs")
    forbidden = [PurePosixPath("/" + p) for p in ("boot", "dev", "home", "proc", "run", "sys", "tmp", ".zfs", "etc/portage",
                 "var/cache/edb", "var/db/pkg", "var/db/.pkg.portage_lockfile", "var/db/repos", "var/lib/portage",
                 "var/lib/rediman", "var/log/rediman", "var/tmp/portage")]
    for scope in ("root", "image"):
        left, right = reference["changes"][scope], native["changes"][scope]
        def normalized(name, item):
            if (scope != "root" or name not in NSS_CHECKS or item is None or
                    not nss_scope(reference["cpv"], reference["archive"], reference["phase"])):
                return item
            lib = nss_libraries(nss_archive)[name]
            result = item.copy()
            for side in ("before","after"):
                result[side]=nss_state(result[side],name,lib)
            return result
        if scope == "root" and nss_scope(reference["cpv"],reference["archive"],reference["phase"]) and reference["phase"] == "postinst":
            require(all(((left.get(p) or {}).get("after") or {}).get("library_present") for p in NSS_CHECKS),
                    "NSS postinst must regenerate every sidecar for an installed signed library")
        bad = sorted(p for p in set(left) | set(right) if normalized(p,left.get(p)) != normalized(p,right.get(p)))
        require(not bad, f"{scope} effects differ for {len(bad)} path(s): {', '.join(bad[:15])}")
        if scope == "image":
            require(not left or reference["phase"] == "preinst", "D changes outside pkg_preinst")
        for name in left:
            path = PurePosixPath(name)
            require(path.is_absolute() and str(path) == name and name != "/" and ".." not in path.parts and
                    not any(ord(c) < 32 or 127 <= ord(c) <= 159 for c in name), f"invalid observed effect path {name!r}")
            require(not any(path.is_relative_to(prefix) for prefix in forbidden), f"protected {scope} effect {name!r}")
    approval = {
        "cpv": reference["cpv"], "phase": "pkg_" + reference["phase"],
        "gpkg_blake2b": reference["archive"], "reference_lock": reference["reference_lock"],
        "context": reference["context"], "function_status": reference["status"], "shim_revision": hex_digest(native["shim_revision"], (128,)),
        "reference_evidence": checksum(reference),
        "native_evidence": checksum(native), "effects": sorted(reference["changes"]["root"]),
        "image_effects": sorted(reference["changes"]["image"]),
    }
    if nss_scope(reference["cpv"], reference["archive"], reference["phase"]):
        approval["validator"] = "nss-hmac-sha256-v2.1"
    return approval


def load(path):
    return json.loads(path.read_bytes())


def compare(args):
    reference, native = Path(args.reference).resolve(), Path(args.native).resolve()
    approved = decision(load(reference), load(native), args.nss_archive)
    put(args.output, canonical({"approval": approved, "reference": str(reference), "native": str(native)}).decode() + "\n")


def schedule(evidence):
    # Derive order from the complete original control log and its frozen
    # archive selection, verifying every numbered binary merge and completion.
    context=evidence["context"]
    require(context in ("install", "reinstall", "replace"), "invalid scheduling reference")
    lock=tomllib.loads(evidence["reference_lock"])
    pkgs={p["cpv"]:p for p in lock["package"]}
    require(len(pkgs)==len(lock["package"]) and bool(pkgs), "invalid reference selection")
    text=evidence["portage_log"]
    extract = r"^>>> %s \((\d+) of (\d+)\) ([^\s:]+)::([^\s]+)\r?$"
    merges=re.findall(extract % "Emerging binary",text,re.MULTILINE)
    finished=re.findall(extract % "Completed",text,re.MULTILINE)
    require(len(merges)==len(pkgs) and merges==finished, "incomplete or inconsistent Portage binary merge order")
    order=[]
    for ordinal,(idx,total,cpv,repo) in enumerate(merges,1):
        require(int(idx)==ordinal and int(total)==len(pkgs) and cpv in pkgs and pkgs[cpv]["repository"]==repo,
                "Portage merge order differs from its selected archives")
        order.append(hex_digest(pkgs[cpv]["blake2b"],(128,)))
    require(len(set(order))==len(order), "duplicate reference archive")
    return dict(context=context,reference_lock=hashlib.blake2b(evidence["reference_lock"].encode()).hexdigest(),
                portage_log_sha256=hashlib.sha256(text.encode()).hexdigest(),archive_order=order)


def manifest(rows, schedules):
    ordered = sorted(rows, key=lambda r:(r["cpv"], r["gpkg_blake2b"], r["phase"], r["context"]))
    keys = [(r["gpkg_blake2b"], r["phase"], r["context"]) for r in ordered]
    require(len(keys) == len(set(keys)), "duplicate exact phase/context approval")
    lines = ["# Generated by scripts/rediman-phase-evidence.py bundle", "format = 1"]
    def table(name, row):
        lines.extend(["", "[[" + name + "]]"])
        for key, value in row.items():
            encoded = json.dumps(value, ensure_ascii=False)
            if isinstance(value, list) and len(encoded) > 100:
                lines.append(key + " = [")
                lines.extend("    " + json.dumps(item, ensure_ascii=False) + "," for item in value)
                lines.append("]")
            else:
                lines.append(f"{key} = {encoded}")
    for item in sorted(schedules, key=lambda row: (row["context"], row["reference_lock"])):
        table("schedule", item)
    for row in ordered:
        table("approval", row)
    return "\n".join(lines) + "\n"


def split_pair(reference, native):
    # Deltas and hook output can be substantial. Share the byte-identical
    # fields, retaining enough information to reconstruct *both* observations.
    shared = {k: v for k, v in reference.items() if k in native and native[k] == v}
    return {"shared": shared,
            "reference": {k: v for k,v in reference.items() if k not in shared},
            "native": {k: v for k,v in native.items() if k not in shared}}


def schedule_control(capture):
    directory = Path(capture)
    completion = load(directory / "complete.json")
    lock = (directory / "reference.lock").read_bytes()
    require(completion["portage_status"] == 0
            and completion["reference_lock"] == hashlib.blake2b(lock).hexdigest(),
            "expected a completed Portage schedule capture")
    return {
        "context": completion["mode"],
        "reference_lock": lock.decode(),
        "portage_log": (directory / "portage.log").read_bytes().decode(),
    }


def bundle(args):
    pairs = []
    for name in args.records:
        record = load(Path(name))
        reference = load(Path(record["reference"]))
        native = load(Path(record["native"]))
        row = decision(reference, native, args.nss_archive)
        require(row == record["approval"], "enrollment record disagrees with observations")
        pairs.append((row, split_pair(reference, native)))
    controls = [schedule_control(capture) for capture in args.schedule_capture]
    text = manifest([row for row, _ in pairs],[schedule(control) for control in controls])
    pairs.sort(key=lambda pair:(pair[0]["cpv"],pair[0]["gpkg_blake2b"],pair[0]["phase"],pair[0]["context"]))
    path = Path(args.pack)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as temp:
        try:
            with gzip.GzipFile(fileobj=temp, mode="wb", mtime=0, filename="") as gz:
                for control in controls:
                    gz.write(canonical({"schedule":control})+b"\n")
                for _, pair in pairs:
                    gz.write(canonical(pair)+b"\n")
            temp.flush()
            os.fsync(temp.fileno())
            os.replace(temp.name, path)
        finally:
            Path(temp.name).unlink(missing_ok=True)
    put(args.output, text)


def write_pack(path, controls, pairs):
    path = Path(path)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as temp:
        try:
            with gzip.GzipFile(fileobj=temp, mode="wb", mtime=0, filename="") as gz:
                for control in controls:
                    gz.write(canonical({"schedule": control}) + b"\n")
                for _, pair in pairs:
                    gz.write(canonical(pair) + b"\n")
            temp.flush()
            os.fsync(temp.fileno())
            os.replace(temp.name, path)
        finally:
            Path(temp.name).unlink(missing_ok=True)


def amend(args):
    """Replace chosen approvals in a published evidence pack with newly paired runs.

    Every pair already in the pack is re-decided first, so nothing unverified carries
    over. A new record may only take the place of an approval that is named with
    --replace (CPV:phase:context), and every --replace must find its record. With no
    records and no --replace the output equals the input."""
    controls, kept = [], {}
    with gzip.open(args.pack, "rt", encoding="utf8") as stream:
        for line in stream:
            pair = json.loads(line)
            if "schedule" in pair:
                controls.append(pair["schedule"])
                continue
            shared = pair["shared"]
            row = decision(shared | pair["reference"], shared | pair["native"], args.nss_archive)
            kept[row["gpkg_blake2b"], row["phase"], row["context"]] = (row, pair)
    named = {}
    for item in args.replace:
        cpv, phase, context = item.rsplit(":", 2)
        named[cpv, phase, context] = item
    replaced = set()
    for name in args.records:
        record = load(Path(name))
        reference, native = load(Path(record["reference"])), load(Path(record["native"]))
        row = decision(reference, native, args.nss_archive)
        require(row == record["approval"], "enrollment record disagrees with observations")
        key = (row["gpkg_blake2b"], row["phase"], row["context"])
        label = (row["cpv"], row["phase"], row["context"])
        if key in kept:
            require(label in named, f"{':'.join(label)} is already approved. Name it with --replace to supersede it")
            replaced.add(label)
        kept[key] = (row, split_pair(reference, native))
    require(replaced == set(named), "--replace names an approval that no new record supersedes")
    controls.extend(schedule_control(capture) for capture in args.schedule_capture)
    schedules = [schedule(control) for control in controls]
    keys = {(row["context"], row["reference_lock"]) for row in schedules}
    require(len(keys) == len(schedules), "duplicate Portage schedule capture context and lock")
    ordered = sorted(kept.values(), key=lambda item: (item[0]["cpv"], item[0]["gpkg_blake2b"], item[0]["phase"], item[0]["context"]))
    text = manifest([row for row, _ in ordered], schedules)
    write_pack(args.pack_output, controls, ordered)
    put(args.output, text)
    print(f"{len(ordered)} approvals, {len(replaced)} superseded")


def audit(args):
    rows = []
    schedules = []
    with gzip.open(args.pack, "rt", encoding="utf8") as stream:
        for line in stream:
            pair = json.loads(line)
            if "schedule" in pair:
                schedules.append(schedule(pair["schedule"]))
                continue
            shared = pair["shared"]
            require(not set(shared).intersection(pair["reference"]) and not set(shared).intersection(pair["native"]),
                    "overlapping evidence fields")
            rows.append(decision(shared | pair["reference"], shared | pair["native"], args.nss_archive))
    require(Path(args.manifest).read_text() == manifest(rows,schedules), "catalog differs from verified paired observations")
    print(f"{len(rows)} verified build/phase/context approvals")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="action", required=True)
    o = sub.add_parser("observe")
    for arg in ("root", "before", "after", "log", "cpv", "archive", "phase", "reference-lock", "output"):
        o.add_argument("--" + arg, required=True)
    o.add_argument("--context", choices=["install", "reinstall", "replace", "remove"], required=True)
    o.add_argument("--shim-revision")
    o.add_argument("--implementation", choices=["reference", "native"], required=True)
    o.add_argument("--image")
    o.add_argument("--builddir")
    o.add_argument("--status", type=int, required=True, help="raw result of the phase function")
    o.add_argument("--driver-status", type=int, required=True, help="status of the phase dispatcher after normal completion")
    o.set_defaults(func=observe)
    c = sub.add_parser("compare")
    for arg in ("reference", "native", "output"):
        c.add_argument("--" + arg, required=True)
    c.set_defaults(func=compare)
    b = sub.add_parser("bundle")
    b.add_argument("--output", required=True)
    b.add_argument("--pack", required=True)
    b.add_argument("--schedule-capture", action="append", default=[], help="Completed Portage install, reinstall or replacement capture")
    b.add_argument("records", nargs="+")
    b.set_defaults(func=bundle)
    m = sub.add_parser("amend", help="supersede named approvals in an evidence pack with new paired runs")
    m.add_argument("--pack", required=True, help="existing evidence pack")
    m.add_argument("--pack-output", required=True)
    m.add_argument("--output", required=True, help="new approval manifest")
    m.add_argument("--replace", action="append", default=[], metavar="CPV:PHASE:CONTEXT")
    m.add_argument("--schedule-capture", action="append", default=[], help="Add a completed Portage capture's merge order")
    m.add_argument("records", nargs="*")
    m.set_defaults(func=amend)
    a = sub.add_parser("audit", help="recompute the published catalog from the portable evidence archive")
    a.add_argument("--pack", required=True)
    a.add_argument("--manifest", required=True)
    a.set_defaults(func=audit)
    for parser in (o,c,b,m,a):
        parser.add_argument("--nss-archive", default=os.environ.get("REDIMAN_NSS_EVIDENCE_ARCHIVE"), help="signed NSS GPKG for checking its randomized shlibsign outputs")
    args = p.parse_args()
    try:
        args.func(args)
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as e:
        p.exit(1, f"{e}\n")


if __name__ == "__main__":
    main()
