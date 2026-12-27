#!/usr/bin/env python3
"""Write a directory as an initramfs, with the console that the first program needs."""
import os
import sys
from pathlib import Path


def entry(name, body, mode, inode, device=(0, 0)):
    encoded = name.encode() + b"\0"
    fields = (inode, mode, 0, 0, 1, 0, len(body), 0, 0, *device, len(encoded), 0)
    out = b"070701" + b"".join(b"%08x" % field for field in fields) + encoded
    out += b"\0" * (-len(out) % 4) + body
    return out + b"\0" * (-len(out) % 4)


def main():
    tree, output = map(Path, sys.argv[1:])
    records = [("dev", b"", 0o040755, (0, 0)), ("dev/console", b"", 0o020600, (5, 1)), ("dev/null", b"", 0o020666, (1, 3))]
    for path in tree.rglob("*"):
        name = path.relative_to(tree).as_posix()
        if path.is_symlink():
            records.append((name, os.readlink(path).encode(), 0o120777, (0, 0)))
        elif path.is_dir():
            records.append((name, b"", 0o040755, (0, 0)))
        else:
            records.append((name, path.read_bytes(), 0o100755, (0, 0)))
    with output.open("wb") as stream:
        for inode, (name, body, mode, device) in enumerate(sorted(records), 1):
            stream.write(entry(name, body, mode, inode, device))
        stream.write(entry("TRAILER!!!", b"", 0, 0))


main()
