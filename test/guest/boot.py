#!/usr/bin/env python3
"""Boot the test guest's disk in QEMU and wait for its verdict on the serial console."""
import subprocess
import sys
import threading
from pathlib import Path


def main():
    image, code, variables, log, limit = sys.argv[1:]
    command = [
        "qemu-system-x86_64", "-machine", "q35,accel=kvm:tcg", "-cpu", "max", "-m", "1024", "-smp", "2",
        "-display", "none", "-monitor", "none", "-nodefaults", "-serial", "stdio",
        "-drive", f"if=pflash,format=raw,readonly=on,file={code}",
        "-drive", f"if=pflash,format=raw,file={variables}",
        "-drive", f"if=none,id=disk,format=raw,file={image}", "-device", "ide-hd,drive=disk",
    ]
    process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE)
    timer = threading.Timer(int(limit), process.kill)
    timer.start()
    verdict = "no verdict"
    with Path(log).open("wb") as stream:
        for line in process.stdout:
            stream.write(line)
            sys.stdout.buffer.write(line)
            sys.stdout.flush()
            if b"STORMWIFI-GUEST: " in line:
                verdict = line.decode(errors="replace").split("STORMWIFI-GUEST: ")[1].strip()
            if b"Kernel panic" in line:
                process.kill()
    process.wait()
    timer.cancel()
    print(f"the test guest: {verdict}")
    return verdict != "PASS"


sys.exit(main())
