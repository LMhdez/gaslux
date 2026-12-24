"""Offline interpretation of untrusted strace text, derived from #261.

No commands, mountpoints or devices are accessed. A matching line is merely
a claim in the supplied text; it cannot establish a real mount's properties.
"""

from __future__ import annotations

import ast
import re
from pathlib import PurePosixPath

_EXEC = re.compile(r'execve\("([^"]+)",\s*(\[.*?\])\s*,')
_MAX_TRACE_BYTES = 1024 * 1024


def has_readonly_norecover_claim(trace: str, device: str, mountpoint: str) -> bool:
    if (
        not isinstance(trace, str)
        or len(trace) > _MAX_TRACE_BYTES
        or not isinstance(device, str)
        or not device
        or not isinstance(mountpoint, str)
        or not mountpoint
        or device == mountpoint
    ):
        return False
    for line in trace.splitlines():
        match = _EXEC.search(line)
        if not match or not re.search(r"\)\s*=\s*0\s*$", line):
            continue
        try:
            args = ast.literal_eval(match.group(2))
        except (ValueError, SyntaxError, RecursionError):
            continue
        if not isinstance(args, list) or not all(isinstance(arg, str) for arg in args):
            continue
        executable = PurePosixPath(match.group(1)).name
        direct = executable in ("ntfs-3g", "mount.ntfs-3g")
        via_mount = executable == "mount" and any(
            args[i : i + 2] == ["-t", "ntfs-3g"] for i in range(len(args) - 1)
        )
        options = [args[i + 1] for i, arg in enumerate(args[:-1]) if arg == "-o"]
        if not (direct or via_mount) or len(options) != 1:
            continue
        tokens = options[0].split(",")
        if (
            len(tokens) == len(set(tokens))
            and "ro" in tokens
            and "norecover" in tokens
            and all(
                token
                in {
                    "ro",
                    "norecover",
                    "relatime",
                    "strictatime",
                    "noatime",
                    "nodiratime",
                    "nosuid",
                    "nodev",
                    "noexec",
                    "default_permissions",
                    "allow_other",
                }
                or re.fullmatch(r"(?:user_id|group_id|blksize)=\d+", token)
                for token in tokens
            )
            and not any(
                (arg.startswith("-o") and arg != "-o")
                or arg.startswith("--options")
                or arg in ("-w", "--rw", "--read-write")
                for arg in args
            )
            and args.count(device) == 1
            and args.count(mountpoint) == 1
        ):
            return True
    return False
