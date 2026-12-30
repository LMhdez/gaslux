import ctypes
import os
from pathlib import Path
import resource
import sys

root = Path(sys.argv[1]).resolve()
assert (root / "gaslux-test-owned-sandbox").read_text() == "native-witness-v1\n"
resource.setrlimit(resource.RLIMIT_CPU, (120, 120))
resource.setrlimit(resource.RLIMIT_FSIZE, (32 * 1024**2, 32 * 1024**2))
resource.setrlimit(resource.RLIMIT_NOFILE, (256, 256))
libc = ctypes.CDLL(None, use_errno=True)
assert libc.prctl(38, 1, 0, 0, 0) == 0
os.chroot(root)
os.chdir("/sandbox")
os.setgroups([])
os.setgid(65534)
os.setuid(65534)
assert os.geteuid() == 65534
os.closerange(3, 256)
os.execve("/usr/bin/python3.12", [
    "/usr/bin/python3.12", "-B", "-m", "unittest", "discover",
    "-s", "/repo/auto_tests/tests", "-p", "test_gaslux_opencode_native_witness.py", "-v",
], {
    "PATH": "/usr/bin:/bin", "PYTHONHOME": "/usr", "TMPDIR": "/sandbox",
    "HOME": "/sandbox", "GASLUX_NATIVE_WITNESS_BIN": "/usr/bin/opencode",
})
