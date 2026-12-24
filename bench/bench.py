#!/usr/bin/env python3
"""Compares Ronde with ClamAV on this Mac: python3 bench/bench.py PATH_TO_RONDE [FOLDER]

Speed: both read the same folder whole, and the best run counts. Ronde remembers the files it found
clean, so `--full` makes it read them all again each time.
Archives: both look for EICAR, the harmless file every antivirus agrees to detect, hidden in 16 ways.
This says nothing about how many real threats each tool catches: only independent laboratories can.
"""
import bz2, gzip, io, json, lzma, pathlib, platform, shutil, subprocess, sys, tarfile, tempfile, time, zipfile

ronde = pathlib.Path(sys.argv[1]).resolve()
folder = pathlib.Path(sys.argv[2] if len(sys.argv) > 2 else "/usr/share")
clam = shutil.which("clamscan") or sys.exit("Install ClamAV first: brew install clamav && freshclam")
# Cut in two, so that this script is not detected itself.
EICAR = rb"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-" + b"STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
# Not in a folder that a live antivirus watches: it would move the files before they are counted.
work = pathlib.Path(tempfile.mkdtemp(prefix="ronde-bench-", dir=pathlib.Path.home() / "Library/Caches"))
data = work / "data"
data.mkdir(mode=0o700)


def run(command, **more):
    start = time.perf_counter()
    done = subprocess.run([str(part) for part in command], capture_output=True, text=True, **more)
    return time.perf_counter() - start, done.stdout


def with_ronde(path):
    return run([ronde, "scan", path, "--full", "--lang", "en", "--data", data])


def with_clam(path):
    return run([clam, "-r", "--no-summary", "--infected", path])


def tar(name, content, mode="w"):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode=mode) as archive:
        entry = tarfile.TarInfo(name)
        entry.size = len(content)
        archive.addfile(entry, io.BytesIO(content))
    return out.getvalue()


def zipped(name, content):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr(name, content)
    return out.getvalue()


def hide(place):
    """The same harmless file, hidden in 16 ways."""
    files = {
        "plain.com": EICAR,
        "zip.zip": zipped("a.com", EICAR),
        "zip-in-zip.zip": zipped("b.zip", zipped("a.com", EICAR)),
        "tar.tar": tar("a.com", EICAR),
        "gzip.gz": gzip.compress(EICAR),
        "tar-gz.tgz": tar("a.com", EICAR, "w:gz"),
        "bzip2.bz2": bz2.compress(EICAR),
        "tar-bz2.tbz": tar("a.com", EICAR, "w:bz2"),
        "xz.xz": lzma.compress(EICAR),
        "tar-xz.txz": tar("a.com", EICAR, "w:xz"),
    }
    for name, content in files.items():
        (place / name).write_bytes(content)
    root = work / "root"
    root.mkdir()
    (root / "a.com").write_bytes(EICAR)
    for name, format in [("dmg-zlib", "UDZO"), ("dmg-bzip2", "UDBZ"), ("dmg-lzfse", "ULFO"), ("dmg-lzma", "ULMO")]:
        run(["hdiutil", "create", "-quiet", "-srcfolder", root, "-fs", "HFS+", "-format", format, place / f"{name}.dmg"])
    package = ["pkgbuild", "--quiet", "--root", root, "--identifier", "bench.test", "--version", "1"]
    run([*package, place / "pkg.pkg"])
    run([*package, "--compression", "latest", "--min-os-version", "12.0", place / "pkg-latest.pkg"])
    return sorted(path.name for path in place.iterdir())


try:
    files = [path for path in folder.rglob("*") if path.is_file() and not path.is_symlink()]
    size = sum(path.stat().st_size for path in files)
    speed = {"ronde": min(with_ronde(folder)[0] for _ in range(3)), "clamav": min(with_clam(folder)[0] for _ in range(2))}
    trap = work / "trap"
    trap.mkdir()
    names = hide(trap)
    found = {}
    for tool, scan in [("ronde", with_ronde), ("clamav", with_clam)]:
        said = [line for line in scan(trap)[1].splitlines() if "eicar" in line.lower()]
        found[tool] = [name for name in names if any(f"/{name}" in line for line in said)]
    print(json.dumps({
        "mac": f"{run(['sysctl', '-n', 'machdep.cpu.brand_string'])[1].strip()}, macOS {platform.mac_ver()[0]}",
        "tools": {"clamav": run([clam, "--version"])[1].strip()},
        "folder": {"path": str(folder), "files": len(files), "megabytes": round(size / 1e6)},
        "seconds": {tool: round(seconds, 2) for tool, seconds in speed.items()},
        "archives": {"made": len(names), "found": {tool: len(those) for tool, those in found.items()},
                     "missed": {tool: [name for name in names if name not in those] for tool, those in found.items()}},
    }, indent=2))
finally:
    shutil.rmtree(work)
