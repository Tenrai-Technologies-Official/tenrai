#!/usr/bin/env python3
"""Rebuilds the patch set of the vendored proving backend against its pinned upstream commit.

Checks the upstream archive against the pinned SHA-256 before extraction.
Compares against the vendor tree ignoring line endings and writes the file
lists and unified diff to OUT.
    py -3 stwo_patch_set.py OUT [ARCHIVE]
"""
import difflib
import hashlib
import sys
import tarfile
import urllib.request
from pathlib import Path

COMMIT = "916aefb53d128fbef51309d7a6ba305bd5fef032"
URL = f"https://codeload.github.com/starkware-libs/proving/tar.gz/{COMMIT}"
ARCHIVE_SHA256 = "19e5958c83ace47b719361b31436c6e9c88d2f4e1848e9f57b404cc6e5da8c01"
VENDORED = Path(__file__).resolve().parents[4] / "vendor" / "tsp2-proving-backend"
SKIPPED = {"target", ".git"}


def files(root):
    return {path.relative_to(root).as_posix() for path in root.rglob("*")
            if path.is_file() and not SKIPPED & set(path.relative_to(root).parts)}


def lines(path):
    return path.read_bytes().decode("utf-8", errors="replace").replace("\r\n", "\n").splitlines(keepends=True)


def write(path, text):
    path.write_bytes(text.encode("utf-8"))


def main():
    out = Path(sys.argv[1])
    out.mkdir(parents=True, exist_ok=True)
    archive = Path(sys.argv[2]) if len(sys.argv) > 2 else out / f"proving-{COMMIT[:8]}.tar.gz"
    if not archive.exists():
        urllib.request.urlretrieve(URL, archive)
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    if digest != ARCHIVE_SHA256:
        raise SystemExit(f"{archive} has SHA-256 {digest}, not the pinned {ARCHIVE_SHA256}")
    unpacked = out / "upstream"
    if not unpacked.exists():
        with tarfile.open(archive) as tar:
            tar.extractall(unpacked, filter="data")
    upstream = unpacked / f"proving-{COMMIT}"
    ours, theirs = files(VENDORED), files(upstream)
    changed, diffs = [], []
    for name in sorted(ours & theirs):
        before, after = lines(upstream / name), lines(VENDORED / name)
        if before == after:
            continue
        diff = list(difflib.unified_diff(before, after, f"upstream/{name}", f"vendored/{name}"))
        changed.append((sum(1 for line in diff if line[:1] in "+-" and line[:3] not in ("+++", "---")), name))
        diffs.extend(diff)
    write(out / "changed-files.tsv", "".join(f"{count}\t{name}\n" for count, name in sorted(changed, reverse=True)))
    write(out / "only-in.txt", "".join(f"upstream only\t{name}\n" for name in sorted(theirs - ours))
                                     + "".join(f"vendored only\t{name}\n" for name in sorted(ours - theirs)))
    write(out / "full.diff", "".join(diffs))
    print(f"{len(changed)} files differ in {sum(count for count, _ in changed):,} lines;"
          f" {len(theirs - ours)} only upstream, {len(ours - theirs)} only vendored")


if __name__ == "__main__":
    main()
