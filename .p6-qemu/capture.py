import hashlib
import json
from pathlib import Path
import re
import shutil
import socket
import struct
import subprocess
import sys
import time
import zlib


def write_png(path, ppm):
    magic, dims, depth, pixels = ppm.split(b"\n", 3)
    width, height = map(int, dims.split())
    assert magic == b"P6" and depth == b"255" and len(pixels) == width * height * 3
    def chunk(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))
    rows = (b"\0" + pixels[i:i+width*3] for i in range(0, len(pixels), width*3))
    path.write_bytes(b"\x89PNG\r\n\x1a\n" +
                     chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)) +
                     chunk(b"IDAT", zlib.compress(b"".join(rows), 2)) + chunk(b"IEND", b""))


firmware = sys.argv[1]
assert firmware in {"bios", "uefi"}
base = Path("/evidence") / firmware
base.mkdir()
image = Path(f"/media/gaslux-installer-{firmware}.iso")
assert image.is_file() and image.stat().st_size > 100_000_000
revision = sys.argv[2]
assert re.fullmatch(r"[0-9a-f]{40}", revision)
serial = base / "boot.serial"
revision_marker = re.compile(rb"LIBERTIX stage=[^ ]+ build=[^ ]+ source_commit=" + revision.encode() + rb"\s")
firmware_marker = re.compile(rb"LIBERTIX firmware=" + (b"bios" if firmware == "bios" else b"uefi secure_boot=unavailable") + rb"\s")
with socket.socket() as reserve:
    reserve.bind(("127.0.0.1", 0))
    port = reserve.getsockname()[1]
args = ["qemu-system-x86_64", "-machine", "q35,smm=on", "-accel", "tcg", "-m", "4096", "-smp", "2",
        "-display", "none", "-monitor", "none", "-serial", f"file:{serial}",
        "-nic", "none", "-boot", "order=d", "-cdrom", str(image), "-no-reboot",
        "-qmp", f"tcp:127.0.0.1:{port},server=on,wait=off"]
if firmware == "bios":
    args += ["-bios", "/usr/share/seabios/bios.bin"]
else:
    ovmf = Path("/usr/share/OVMF")
    code, original_vars = ovmf / "OVMF_CODE_4M.fd", ovmf / "OVMF_VARS_4M.fd"
    vars_path = base / "vars.fd"
    shutil.copyfile(original_vars, vars_path)
    args += ["-drive", f"if=pflash,format=raw,unit=0,readonly=on,file={code}",
             "-drive", f"if=pflash,format=raw,unit=1,file={vars_path}"]
(base / "command.json").write_text(json.dumps(args) + "\n")
with (base / "qemu.log").open("wb") as log, socket.socket() as connection:
    proc = subprocess.Popen(args, stdout=log, stderr=log)
    try:
        deadline = time.monotonic() + 8
        while True:
            try:
                connection.connect(("127.0.0.1", port))
                break
            except (FileNotFoundError, ConnectionRefusedError):
                if time.monotonic() > deadline or proc.poll() is not None:
                    raise
                time.sleep(0.03)
        connection.settimeout(8)
        with connection.makefile("rwb") as stream:
            greeting = json.loads(stream.readline())
            (base / "qmp-version.json").write_text(json.dumps(greeting) + "\n")
            def qmp(execute, arguments=None):
                cmd = {"execute": execute}
                if arguments is not None:
                    cmd["arguments"] = arguments
                stream.write(json.dumps(cmd).encode() + b"\n")
                stream.flush()
                while True:
                    result = json.loads(stream.readline())
                    if "error" in result:
                        raise RuntimeError(result)
                    if "return" in result:
                        return result["return"]
            qmp("qmp_capabilities")
            start = time.monotonic()
            frame = base / "current.ppm"
            prev = None
            for i in range(600):
                if proc.poll() is not None:
                    break
                if i < 150:
                    qmp("screendump", {"filename": str(frame)})
                    data = frame.read_bytes()
                    current = hashlib.sha256(data).digest()
                    if current != prev:
                        write_png(base / f"frame-{i:03d}-{time.monotonic()-start:06.2f}.png", data)
                        prev = current
                if i >= 100 and i % 5 == 0 and serial.is_file():
                    log_bytes = serial.read_bytes()
                    revision_match = revision_marker.search(log_bytes)
                    firmware_match = firmware_marker.search(log_bytes)
                    if revision_match and firmware_match:
                        (base / "observed-markers.txt").write_bytes(revision_match[0].rstrip() + b"\n" + firmware_match[0].rstrip() + b"\n")
                        break
                time.sleep(0.4)
            if proc.poll() is None:
                qmp("quit")
    finally:
        if proc.poll() is None:
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.terminate()
                proc.wait(timeout=5)
        (base / "current.ppm").unlink(missing_ok=True)
