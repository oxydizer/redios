"""One offline observation per sandbox. Never call merge or store a registry."""
import bz2
import hashlib
import json
import os
from pathlib import Path
import shutil
import time
import sys
import traceback

import portage
from _emerge.EbuildPhase import EbuildPhase
from portage.dbapi.virtual import fakedbapi
from portage.dep.soname.parse import parse_soname_deps
from portage.package.ebuild.doebuild import _prepare_env_file, doebuild_environment
from portage.util._async.SchedulerInterface import SchedulerInterface
from portage.util._dyn_libs.NeededEntry import NeededEntry
from portage.util._eventloop.global_event_loop import global_event_loop
from portage.versions import cpv_getkey, cpv_getversion, vercmp

INPUT = Path("/run/bridge")
INFO = INPUT / "metadata"


def text(path):
    try:
        return path.read_text(encoding="utf-8").strip()
    except FileNotFoundError:
        return ""


def providers(info):
    path = info / "NEEDED.ELF.2"
    for line in text(path).splitlines():
        obj = NeededEntry.parse(str(path), line)
        if obj.soname:
            yield obj


def sonames(info):
    return {(s.multilib_category, s.soname) for s in parse_soname_deps(text(info / "PROVIDES"))}


def libraries(db, old, reasons):
    # Portage load() tolerates parse errors and prunes absent files in memory.
    # Retain the raw records too so neither condition appears to be a clean root.
    registry = db._plib_registry
    # An empty lock file is normal. Missing or unreadable state on this
    # pinned reference root must not silently bypass the diagnostic.
    content = Path(registry._filename).read_bytes()
    raw = json.loads(content) if content else {}
    if not isinstance(raw, dict):
        raise ValueError("invalid preserved library registry")
    if raw:
        reasons.append("existing preserved library records")
    registry.load()
    preserved = registry.getPreservedLibs()
    paths = {p for files in preserved.values() for p in files}
    incoming = sonames(INFO)
    lost = set()
    for cpv in old:
        directory = Path(db.getpath(cpv))
        if not text(directory / "NEEDED.ELF.2"):
            reasons.append(f"no installed ELF inventory: {cpv}")
        previous = sonames(directory)
        objects = list(providers(directory))
        paths.update(obj.filename for obj in objects)
        lost.update(previous - incoming)
        if previous or objects:
            # Never infer ABI compatibility from a matching SONAME alone.
            reasons.append(f"library provider replacement: {cpv}")
        if text(directory / "SLOT") != text(INFO / "SLOT"):
            reasons.append(f"slot or subslot transition: {cpv}")
    consumers = {}
    owners = {}
    soname_by_path = {}
    if paths:
        linker = db._linkmap
        linker.rebuild()
        for path in sorted(paths):
            consumers[path] = sorted(linker.findConsumers(path))
            soname_by_path[path] = linker.getSoname(path)
            for consumer in consumers[path]:
                owners[consumer] = sorted(linker.getOwners(consumer))
    return {
        "registry": raw,
        "preserved": preserved,
        "consumers": consumers,
        "soname_by_path": soname_by_path,
        "consumer_owners": owners,
        "lost_sonames": sorted(lost),
        "incoming_sonames": sorted(incoming),
    }


def replacement(db, cpv, incoming, md5):
    old = cpv_getversion(cpv)
    order = vercmp(cpv_getversion(incoming), old)
    if order is None:
        raise ValueError("invalid version comparison")
    if order:
        return "upgrade" if order > 0 else "downgrade"
    digest = text(Path(db.getpath(cpv)) / "BINPKGMD5")
    if not digest:
        return "same-version-unknown"
    return "reinstall" if digest == md5 else "rebuild"


def execute(db, cpv, phase, initial, md5, replacing, replaced_by=None):
    if phase not in ("pretend", "setup", "preinst", "postinst", "prerm", "postrm"):
        raise ValueError("unsupported phase")
    # A staged preinst image uses signed metadata. Keep QueryCommand's
    # real installed database lazy for ebuilds that actually query it.
    settings = portage.config() if db is None else portage.config(clone=portage.settings)
    if settings["PORTAGE_TMPDIR"] != "/var/tmp" or settings["EPREFIX"]:
        raise ValueError("unsupported build root")
    outgoing = phase in ("prerm", "postrm")
    build = Path("/var/tmp/portage")
    if outgoing:
        build /= "._unmerge_"
    build /= cpv
    if outgoing:
        # Rust checked the retained archive, receipt, VDB and saved environment.
        info = Path(db.getpath(cpv))
        source = db
    else:
        source = fakedbapi(settings=settings)
        keys = set(settings._setcpv_aux_keys) | {"USE", "BUILD_ID", "BUILD_TIME"}
        source.cpv_inject(cpv, metadata={k: text(INFO / k) for k in keys})
        info = build / "build-info"
        if initial:
            shutil.copytree(INFO, info)
            (info / "BINPKGMD5").write_text(md5 + "\n")
    settings.setcpv(cpv, mydb=source)
    if set(settings.get("PORTAGE_BUILT_USE", "").split()) != set(text(INFO / "USE").split()):
        raise RuntimeError("Portage did not load the signed USE flags")
    ebuild = info / (build.name + ".ebuild")
    if not ebuild.is_file() or not (info / "environment.bz2").is_file():
        raise ValueError("incomplete binary environment")
    settings["EBUILD"] = str(ebuild)
    doebuild_environment(str(ebuild), phase, settings=settings, db=source)
    if settings["PORTAGE_BUILDDIR"] != str(build):
        raise ValueError("unexpected Portage build directory")
    if outgoing:
        if replaced_by is not None:
            settings["REPLACED_BY_VERSION"] = replaced_by
    else:
        settings.configdict["pkg"].update(EMERGE_FROM="binary", MERGE_TYPE="binary")
        settings["PORTAGE_BINPKG_FILE"] = str(INPUT / "input.gpkg.tar")
        settings["REPLACING_VERSIONS"] = " ".join(replacing)
        if phase == "postinst":
            settings["PORTAGE_UPDATE_ENV"] = "/run/saved.bz2"
    if portage.prepare_build_dirs(settings=settings, cleanup=initial):
        raise RuntimeError("Portage build directory preparation failed")
    env = Path(settings["T"]) / "environment"
    # EbuildPhase extracts pretend and prerm itself. Never reinitialize
    # the evolving environment between setup/preinst/postinst or prerm/postrm.
    if initial and phase not in ("pretend", "prerm"):
        if _prepare_env_file(settings) != 0 or not Path(str(env) + ".raw").exists():
            raise RuntimeError("binary environment extraction failed")
    if phase not in ("pretend", "prerm") and not env.stat().st_size:
        raise RuntimeError("missing binary environment")

    # EbuildPhase.wait() can otherwise hang after an exception in a callback.
    def failed(loop, context):
        loop.default_exception_handler(context)
        raise SystemExit(1)

    loop = global_event_loop()
    loop._loop.set_exception_handler(failed)
    task = EbuildPhase(
        phase=phase, scheduler=SchedulerInterface(loop), settings=settings, background=False
    )
    task.start()
    if task.wait() != 0 or not env.stat().st_size:
        raise RuntimeError(f"Portage did not complete pkg_{phase}")
    if phase in ("setup", "pretend") and not (build / f".{phase}ed").is_file():
        raise RuntimeError(f"missing pkg_{phase} completion marker")


def empty_framework(count):
    """Conservative negative check, scoped to the reference Portage profile."""
    settings = portage.config()
    full = [False] * count
    if settings._pbashrc or settings["EPREFIX"] or settings["PORTAGE_CONFIGROOT"] != "/":
        return full
    if any(os.path.lexists("/etc/portage/" + name)
           for name in ("bashrc", "env", "package.env")):
        return full
    if {"sfperms", "suidctl", "chflags", "selinux", "selinux_labels"} & set(settings.features):
        return full
    # The only built-in preinst QA check on this stage3 records desktop
    # cache baselines. It returns early when these tools are absent.
    if any(shutil.which(name) for name in ("update-desktop-database",
                                           "gtk-update-icon-cache", "update-mime-database")):
        return full
    qa = Path("/usr/lib/portage/python3.14/preinst-qa-check.d")
    if sorted(p.name for p in qa.iterdir()) != ["50xdg-utils"]:
        return full
    if hashlib.sha256((qa / "50xdg-utils").read_bytes()).hexdigest() != (
        "d46c96fe1c5ee4341a43e88a7c7607a1868ca02181408d69e0bd156db9194ddb"
    ):
        return full
    dirs = [Path(d) for d in ("/usr/lib", "/usr/local/lib", "/usr/lib/portage")]
    dirs.extend(Path(repo.location) / "metadata" for repo in settings.repositories)
    if any(os.path.lexists(d / "preinst-qa-check.d") for d in dirs):
        return full
    allowed = []
    limit = 16 << 20
    for i in range(count):
        outgoing = (INPUT / f"{i}.remove").exists()
        phases = (b"pkg_prerm", b"pkg_postrm") if outgoing else (b"pkg_setup", b"pkg_preinst")
        with bz2.open(INPUT / f"{i}.bz2") as stream:
            env = stream.read(limit + 1)
        allowed.append(bool(env) and len(env) <= limit and not any(p in env for p in phases))
    return allowed


def main(request):
    if portage.VERSION != "3.0.82.2":
        raise RuntimeError(f"unsupported Portage {portage.VERSION}")
    # Check the actual mount policy, including aliases. The syscall filter
    # prevents hooks creating a new writable mount after admission.
    root_dev = os.stat("/").st_dev
    device = f"{os.major(root_dev)}:{os.minor(root_dev)}"
    for mount in Path("/proc/self/mountinfo").read_text().splitlines():
        fields = mount.split()
        if fields[2] == device and "ro" not in fields[5].split(","):
            raise RuntimeError("writable app dataset mount in bridge")
    if not os.statvfs("/").f_flag & os.ST_RDONLY or os.access("/var/db", os.W_OK):
        raise RuntimeError("expected an immutable app root")
    incoming = request["cpv"]
    # Check the installed version without forcing Portage's legacy global
    # trees into existence just to read a single package identity.
    os.umask(0o022)
    revisions = [p.name for p in Path("/var/db/pkg/sys-apps").glob("portage-[0-9]*") if p.is_dir()]
    if revisions != ["portage-3.0.82.2-r1"]:
        raise RuntimeError("unexpected Portage VDB revision")
    if "empty_framework" in request:
        Path("/run/report").write_text(json.dumps(empty_framework(request["empty_framework"])))
        return
    # Do not share a cached vartree across publication. Setup and postinst
    # see the old and new VDB respectively, even in the same import worker.
    db = None if request.get("phase") == "preinst" else portage.db["/"]["vartree"].dbapi
    if request.get("registry_only"):
        Path("/run/report").write_text(json.dumps(libraries(db, [], [])))
        return
    if "phase" in request:
        execute(db, incoming, request["phase"], request["initial"], request["md5"],
                request["replacing"], request["replaced_by"])
        Path("/run/report").write_text(json.dumps({"cpv": incoming, "phase": request["phase"]}))
        return
    slot = text(INFO / "SLOT").split("/")[0]
    old = sorted(set(db.match(f"{cpv_getkey(incoming)}:{slot}")) |
                 set(db.match("=" + incoming)))
    changes = {str(c): replacement(db, c, incoming, request["md5"]) for c in old}
    versions = sorted({cpv_getversion(c) for c in old})
    reasons = []
    if any(op in ("downgrade", "same-version-unknown") for op in changes.values()):
        reasons.append("downgrade or uncertain same-version identity")
    report = {
        "cpv": incoming,
        "build_id": request["build_id"],
        "portage": portage.VERSION,
        "replacements": changes,
        "replacing_versions": versions,
        "libraries": libraries(db, old, reasons),
        "holds": reasons,
        "setup": "not-requested",
    }
    if request["setup"]:
        report["setup"] = "withheld"
        if not reasons:
            start = time.monotonic()
            execute(db, incoming, "setup", True, request["md5"], versions)
            report["setup_ms"] = round((time.monotonic() - start) * 1000, 2)
            report["setup"] = "completed"
    Path("/run/report").write_text(json.dumps(report))


def run_request():
    main(json.loads((INPUT / "request.json").read_text()))


def worker():
    # Import once. Fork before opening the vartree or starting an event loop
    # so an earlier phase cannot leave stale settings or query caches.
    control = os.dup(1)
    os.dup2(2, 1)
    while os.read(0, 1) == b"P":
        pid = os.fork()
        if not pid:
            os.close(control)
            os.dup2(os.open(os.devnull, os.O_RDONLY), 0)
            try:
                run_request()
                sys.stdout.flush()
                sys.stderr.flush()
            except BaseException:
                traceback.print_exc()
                os._exit(1)
            os._exit(0)
        _, status = os.waitpid(pid, 0)
        if status:
            raise RuntimeError(f"Portage phase process failed ({status})")
        # bwrap's PID 1 and this worker are the only processes allowed to
        # survive the boundary. Fail closed and tear down the namespace.
        if any(p.name.isdecimal() and int(p.name) not in (1, os.getpid())
               for p in Path("/proc").iterdir()):
            raise RuntimeError("phase left a process running")
        os.write(control, b"K")


if __name__ == "__main__":
    if sys.argv[1:] == ["--worker"]:
        worker()
    else:
        run_request()
