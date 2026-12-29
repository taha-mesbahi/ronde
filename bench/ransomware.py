#!/usr/bin/env python3
"""Counts the documents that simulated ransomware damages before Ronde pauses it.

    python3 bench/ransomware.py PATH_TO_RONDE [RUNS]

Quit Ronde first. The two programs are those of tests/ransomware.rs. They only touch invented documents, in
a temporary folder that is removed at the end.
"""
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

DOCUMENTS = 600
LONGEST = 10
TESTS = (Path(__file__).parent.parent / "tests/ransomware.rs").read_text()


def script(name):
    return re.search(rf'const {name}: &str = r#"(.*?)"#', TESTS, re.S).group(1)


PROGRAMS = {
    "script": ["/bin/sh", "-c", script("SCRIPT_WITH_TOOLS"), "script"],
    "fast program": ["/usr/bin/perl", "-e", script("FAST_PROGRAM")],
}


def content(number):
    return (f"Invoice {number}: thank you for your order, payment is due within thirty days.\n" * 260).encode()


def is_whole(folder, number):
    path = folder / f"{number:04}.txt"
    return path.is_file() and path.read_bytes() == content(number)


class Watch:
    """Ronde, at work in an invented home folder."""

    def __init__(self, ronde):
        self.home = Path(tempfile.mkdtemp(prefix="ronde-bench-")).resolve()
        for name in ("Documents", "Desktop"):
            (self.home / name).mkdir()
        self.log = self.home / "log"
        command = [ronde, "watch", self.home / "Documents", "--copies", "--quiet", "--lang", "en", "--data", self.home / "data"]
        self.program = subprocess.Popen(command, env={**os.environ, "HOME": str(self.home)}, stdout=self.log.open("w"))
        self.wait_for("Up to date", 0, 120)

    def heard(self, words):
        return self.log.read_text().count(words)

    def wait_for(self, words, before, seconds):
        end = time.time() + seconds
        while self.heard(words) <= before:
            if time.time() > end:
                raise SystemExit(f"Ronde never said “{words}”:\n{self.log.read_text()}")
            time.sleep(0.02)

    def attack(self, program, run):
        """Damaged documents, and those of them that the safe copies did not give back."""
        folder = self.home / f"Documents/{run}"
        folder.mkdir()
        for number in range(DOCUMENTS):
            (folder / f"{number:04}.txt").write_bytes(content(number))
        # Time for the safe copies of these new documents.
        time.sleep(1.5)
        before = self.heard("Ransomware was paused")
        quiet = {"stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL}
        attacker = subprocess.Popen([*program, folder], start_new_session=True, **quiet)
        try:
            self.wait_for("Ransomware was paused", before, LONGEST)
            damaged = [number for number in range(DOCUMENTS) if not is_whole(folder, number)]
        finally:
            os.killpg(attacker.pid, signal.SIGKILL)
            attacker.wait()
        given_back = list((self.home / "Desktop").glob(f"Ronde */Documents/{run}"))
        lost = [number for number in damaged if not any(is_whole(place, number) for place in given_back)]
        shutil.rmtree(folder)
        return len(damaged), len(lost)

    def stop(self):
        self.program.send_signal(signal.SIGTERM)
        self.program.wait()
        shutil.rmtree(self.home)


def main():
    ronde, runs = str(Path(sys.argv[1]).resolve()), int(sys.argv[2]) if len(sys.argv) > 2 else 8
    watch = Watch(ronde)
    try:
        for name, program in PROGRAMS.items():
            results = [watch.attack(program, f"{name} {run}") for run in range(runs)]
            damaged, lost = sorted(damaged for damaged, _ in results), sum(lost for _, lost in results)
            print(f"{name}: {damaged} of {DOCUMENTS} documents damaged, {lost} not given back", flush=True)
    finally:
        watch.stop()


if __name__ == "__main__":
    if len(sys.argv) < 2:
        raise SystemExit(__doc__)
    main()
