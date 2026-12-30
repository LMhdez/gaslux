"""Negative contracts for guarded, read-only Q4OS Users -> Summary experiment."""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from PIL import Image

ROOT = Path(__file__).resolve().parents[2]
TOOLS = ROOT / "auto_tests/tools"


def import_file(name: str):
    path = TOOLS / name
    spec = importlib.util.spec_from_file_location(name.replace(".", "_"), path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def install_qemu_img_stub(workspace: Path, *, backing: bool = False) -> None:
    stub = workspace / "qemu-img"
    code = f"""#!{sys.executable}
import struct
import sys

assert sys.argv[1:3] == ["create", "-f"]
assert "-b" not in sys.argv
target = sys.argv[-2]
size = int(sys.argv[-1])
header = bytearray(3 * 65536)
struct.pack_into(
    ">IIQIIQ",
    header,
    0,
    0x514649FB,
    3,
    {104 if backing else 0},
    {7 if backing else 0},
    16,
    size,
)
struct.pack_into(">I", header, 100, 104)
if {backing!r}:
    header[104:111] = b"untrust"
with open(target, "r+b", buffering=0) as image:
    image.truncate(len(header))
    image.seek(0)
    image.write(header)
"""
    stub.write_text(code, encoding="utf-8")
    stub.chmod(0o700)


def native_guard_fixture(patcher) -> str:
    return "\n".join(
        (
            patcher.NATIVE_PROCESS_OLD,
            patcher.NATIVE_IMPORT_OLD,
            patcher.NATIVE_PREPARE_COW_OLD,
            patcher.NATIVE_VERIFY_START_OLD,
            patcher.NATIVE_VERIFY_BASE_HASH_OLD,
            patcher.NATIVE_VERIFY_OVERLAY_OLD,
            patcher.NATIVE_VERIFY_SNAPSHOT_OLD,
            patcher.NATIVE_VERIFY_DELETE_OLD,
            "def verify(workspace: Path, plan_dir: Path, snapshot_dir: Path, evidence: Path) -> dict:",
            patcher.NATIVE_OVERLAY_REPORT_OLD,
        )
    )


def test_random_image_cannot_be_q4os_users(tmp_path: Path) -> None:
    gate = import_file("gaslux_q4os_summary_visual_gate.py")
    image = tmp_path / "untrusted.png"
    Image.new("RGB", (1280, 800), "white").save(image)
    with pytest.raises(gate.ScreenRefusal):
        gate.users_original(image)


def test_wrong_resolution_refused_before_any_vnc(tmp_path: Path) -> None:
    gate = import_file("gaslux_q4os_summary_visual_gate.py")
    image = tmp_path / "small.png"
    Image.new("RGB", (640, 480), "white").save(image)
    with pytest.raises(gate.ScreenRefusal):
        gate.load(image)


def test_symlinked_original_rejected(tmp_path: Path) -> None:
    gate = import_file("gaslux_q4os_summary_visual_gate.py")
    image = tmp_path / "original.png"
    Image.new("RGB", (1280, 800), "white").save(image)
    alias = tmp_path / "alias.png"
    alias.symlink_to(image)
    with pytest.raises(gate.ScreenRefusal):
        gate.load(alias)


def test_patch_requires_exact_once_original_anchor(tmp_path: Path) -> None:
    mod = import_file("gaslux_q4os_patch_summary_lab.py")
    path = tmp_path / "source.sh"
    path.write_text(
        "\n".join(
            (
                mod.UMASK_OLD,
                mod.WORKSPACE_OLD,
                mod.IMAGE_SETUP_OLD,
                mod.PREPARE_OLD,
                mod.QEMU_DRIVE_OLD,
                mod.QEMU_LAUNCH_OLD,
                mod.VERIFY_OLD,
                mod.OLD,
                "calamares_users_view_verified=1",
            )
        )
        + "\n"
    )
    native_guard = tmp_path / mod.NATIVE_GUARD_NAME
    native_guard.write_text(native_guard_fixture(mod))
    import sys

    old_argv = sys.argv
    try:
        sys.argv = ["patch", str(path.resolve())]
        mod.main()
        updated = path.read_text()
        assert "GASLUX_Q4OS_SUMMARY_READONLY_HOOK" in updated
        assert "gaslux_q4os_summary_prewrite_guard.py" in updated
        assert mod.QEMU_GRAPH_TOKEN in updated
        assert "run-qemu" in updated
        assert "reviewed-linux-adversarial-and-independent-review" in updated
        assert mod.VERIFY_NEW in updated
        assert mod.PREPARE_NEW in updated
        assert mod.QEMU_LAUNCH_NEW in updated
        assert "file=$vm_drive_file" not in updated
        assert 'python3 "$guard_script" verify' not in updated
        assert (tmp_path / "gaslux_q4os_summary_prewrite_guard.py").is_file()
        patched_native = native_guard.read_text()
        assert "overlay.unlink()" not in patched_native
        assert "sparse_content_sha256_fd(base_fd)" in patched_native
        assert 'sameUidConcurrentWriterIsolationProven": False' in patched_native
        assert 'qemu-img", "create"' not in patched_native
        with pytest.raises(SystemExit):
            mod.main()
    finally:
        sys.argv = old_argv


def test_fd_writer_pipeline_and_qcow2_paths_fail_closed() -> None:
    patcher = import_file("gaslux_q4os_patch_summary_lab.py")
    source = "\n".join(
        (
            patcher.UMASK_OLD,
            patcher.WORKSPACE_OLD,
            patcher.IMAGE_SETUP_OLD,
            patcher.PREPARE_OLD,
            patcher.QEMU_DRIVE_OLD,
            patcher.QEMU_LAUNCH_OLD,
            patcher.VERIFY_OLD,
            patcher.OLD,
            "calamares_users_view_verified=1",
        )
    )
    patched = patcher.patch_source(source)
    assert patched.index("umask 077") < patched.index("prepare-images")
    assert patched.index('prepare-images "$work" BOOTX64.EFI') < patched.index(
        patcher.QEMU_LAUNCH_NEW
    )
    assert "sgdisk --zap-all" not in patched
    assert "mkfs.vfat" not in patched
    assert "mmd -i" not in patched
    assert "mcopy -i" not in patched
    assert "dd if=" not in patched
    assert patcher.PREPARE_NEW in patched
    assert patched.index(patcher.PREPARE_NEW) < patched.index(patcher.QEMU_LAUNCH_NEW)
    assert patcher.QEMU_LAUNCH_NEW in patched
    assert patcher.QEMU_GRAPH_TOKEN in patched
    assert patcher.VERIFY_NEW in patched
    assert "file=$vm_drive_file" not in patched
    assert 'truncate -s 32G "$work/efi-disk.img"' not in patched
    patched_native = patcher.patch_native_guard(native_guard_fixture(patcher))
    assert "overlay.unlink()" not in patched_native
    assert 'qemu-img", "create"' not in patched_native
    assert 'sameUidConcurrentWriterIsolationProven": False' in patched_native


@pytest.mark.skipif(os.name != "posix", reason="POSIX ownership and no-follow checks")
def test_prewrite_guard_rejects_symlink_and_existing_targets(tmp_path: Path, monkeypatch) -> None:
    guard = import_file("gaslux_q4os_summary_prewrite_guard.py")
    root = tmp_path.resolve()
    workspace = root / "gaslux-q4os-graphics-test"
    workspace.mkdir(mode=0o700)
    workspace.chmod(0o700)
    monkeypatch.setenv("RUNNER_TEMP", str(root))
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setenv("GITHUB_RUN_ID", "100")
    monkeypatch.setenv("GASLUX_Q4OS_GRAPHICS_LAB_ONLY", "1")
    monkeypatch.setenv("GASLUX_Q4OS_NATIVE_COW_VIEW_ONLY", "yes")

    protected = workspace / "protected.bin"
    protected.write_bytes(b"untouched")
    (workspace / "efi-disk.img").symlink_to(protected)
    with pytest.raises(guard.PrewriteRefusal):
        guard.create_image(workspace, "efi-disk.img")
    assert protected.read_bytes() == b"untouched"


@pytest.mark.skipif(os.name != "posix", reason="POSIX ownership and no-follow checks")
def test_prewrite_guard_requires_private_owned_new_images(tmp_path: Path, monkeypatch) -> None:
    guard = import_file("gaslux_q4os_summary_prewrite_guard.py")
    root = tmp_path.resolve()
    workspace = root / "gaslux-q4os-graphics-test"
    workspace.mkdir(mode=0o700)
    workspace.chmod(0o700)
    monkeypatch.setenv("RUNNER_TEMP", str(root))
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setenv("GITHUB_RUN_ID", "100")
    monkeypatch.setenv("GASLUX_Q4OS_GRAPHICS_LAB_ONLY", "1")
    monkeypatch.setenv("GASLUX_Q4OS_NATIVE_COW_VIEW_ONLY", "yes")

    guard.create_image(workspace, "efi-disk.img")
    guard.verify_image(workspace, "efi-disk.img")
    image = workspace / "efi-disk.img"
    assert image.stat().st_size == 32 * 1024**3
    os.link(image, workspace / "hardlink.img")
    with pytest.raises(guard.PrewriteRefusal):
        guard.verify_image(workspace, "efi-disk.img")

    image.unlink()
    (workspace / "hardlink.img").unlink()
    workspace.chmod(0o755)
    with pytest.raises(guard.PrewriteRefusal):
        guard.create_image(workspace, "efi-disk.img")


@pytest.mark.skipif(os.name != "posix", reason="Linux inherited descriptor adversarial test")
@pytest.mark.parametrize("replacement", ["symlink", "renamed-file"])
def test_writer_uses_open_image_when_path_is_replaced(
    tmp_path: Path,
    monkeypatch,
    replacement: str,
) -> None:
    guard = import_file("gaslux_q4os_summary_prewrite_guard.py")
    root = tmp_path.resolve()
    workspace = root / "gaslux-q4os-graphics-test"
    workspace.mkdir(mode=0o700)
    workspace.chmod(0o700)
    monkeypatch.setenv("RUNNER_TEMP", str(root))
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setenv("GITHUB_RUN_ID", "100")
    monkeypatch.setenv("GASLUX_Q4OS_GRAPHICS_LAB_ONLY", "1")
    monkeypatch.setenv("GASLUX_Q4OS_NATIVE_COW_VIEW_ONLY", "yes")

    guard.create_image(workspace, "efi-disk.img")
    image = workspace / "efi-disk.img"
    sentinel = workspace / "replacement.img"
    sentinel.write_bytes(b"sentinel")
    sentinel.chmod(0o600)
    original_fd = os.open(image, os.O_RDONLY)
    run = guard.subprocess.run

    def replace_before_exec(command, **kwargs):
        if replacement == "symlink":
            image.unlink()
            image.symlink_to(sentinel)
        else:
            image.rename(workspace / "original.img")
            (workspace / "replacement.img").rename(image)
        return run(command, **kwargs)

    monkeypatch.setattr(guard.subprocess, "run", replace_before_exec)
    writer = (
        "import sys; target=open(sys.argv[1], 'r+b', buffering=0); "
        "target.seek(0); target.write(b'WRITTEN!'); target.close()"
    )
    try:
        with pytest.raises(guard.PrewriteRefusal, match="path no longer"):
            guard.run_bound_image_command(
                workspace,
                "efi-disk.img",
                [sys.executable, "-c", writer, "@FD:efi-disk.img@"],
            )
        assert os.pread(original_fd, 8, 0) == b"WRITTEN!"
        if replacement == "symlink":
            assert sentinel.read_bytes() == b"sentinel"
        else:
            assert image.read_bytes() == b"sentinel"
    finally:
        os.close(original_fd)


@pytest.mark.skipif(os.name != "posix", reason="POSIX ownership and no-follow checks")
def test_overlay_verification_blocks_without_running_qemu_img(tmp_path: Path, monkeypatch) -> None:
    guard = import_file("gaslux_q4os_summary_prewrite_guard.py")
    root = tmp_path.resolve()
    workspace = root / "gaslux-q4os-graphics-test"
    workspace.mkdir(mode=0o700)
    workspace.chmod(0o700)
    monkeypatch.setenv("RUNNER_TEMP", str(root))
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setenv("GITHUB_RUN_ID", "100")
    monkeypatch.setenv("GASLUX_Q4OS_GRAPHICS_LAB_ONLY", "1")
    monkeypatch.setenv("GASLUX_Q4OS_NATIVE_COW_VIEW_ONLY", "yes")

    guard.create_image(workspace, "efi-disk.img")
    overlay = workspace / guard.OVERLAY_NAME
    overlay.write_bytes(b"qcow2-placeholder")
    overlay.chmod(0o600)

    def no_external_tool(*args, **kwargs):
        pytest.fail("qemu-img must not inspect an unbound backing path")

    monkeypatch.setattr(guard.subprocess, "run", no_external_tool)
    with pytest.raises(guard.PrewriteRefusal, match="QEMU Summary blocked"):
        guard.verify_overlay(workspace)


def test_qemu_fd_graph_has_explicit_read_only_backing_node(monkeypatch) -> None:
    guard = import_file("gaslux_q4os_summary_prewrite_guard.py")
    monkeypatch.setattr(guard, "_proc_fd_path", lambda fd: f"/proc/self/fd/{fd}")
    arguments = guard._qemu_fd_graph_arguments(5, 6)
    nodes = [
        json.loads(arguments[index + 1])
        for index, value in enumerate(arguments[:-1])
        if value == "-blockdev"
    ]
    by_name = {node["node-name"]: node for node in nodes}
    assert by_name["labefi"]["driver"] == "qcow2"
    assert by_name["labefi"]["backing"] == guard.QCOW2_NODE_NAMES["base"]
    assert by_name["labefi"]["read-only"] is True
    assert by_name[guard.QCOW2_NODE_NAMES["base"]]["driver"] == "raw"
    assert all(
        node["filename"].startswith("/proc/self/fd/") for node in nodes if node["driver"] == "file"
    )


@pytest.mark.skipif(os.name != "posix", reason="Linux inherited descriptor adversarial test")
def test_qemu_fd_graph_survives_base_and_overlay_path_replacement(
    tmp_path: Path,
    monkeypatch,
) -> None:
    guard = import_file("gaslux_q4os_summary_prewrite_guard.py")
    root = tmp_path.resolve()
    workspace = root / "gaslux-q4os-graphics-test"
    workspace.mkdir(mode=0o700)
    workspace.chmod(0o700)
    monkeypatch.setenv("RUNNER_TEMP", str(root))
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setenv("GITHUB_RUN_ID", "100")
    monkeypatch.setenv("GASLUX_Q4OS_GRAPHICS_LAB_ONLY", "1")
    monkeypatch.setenv("GASLUX_Q4OS_NATIVE_COW_VIEW_ONLY", "yes")
    monkeypatch.setenv("QEMU_GRAPH_TEST_WORK", str(workspace))
    install_qemu_img_stub(workspace)
    monkeypatch.setenv("PATH", str(workspace) + os.pathsep + os.environ.get("PATH", ""))

    guard.create_image(workspace, "efi-disk.img")
    base = workspace / "efi-disk.img"
    with base.open("r+b") as image:
        image.write(b"BASESAFE")
    overlay = workspace / guard.OVERLAY_NAME
    base_decoy = workspace / "base-decoy.img"
    base_decoy.write_bytes(b"BASE-DECOY")
    base_decoy.chmod(0o600)
    overlay_decoy = workspace / "overlay-decoy.qcow2"
    overlay_decoy.write_bytes(b"OVERLAY-DECOY")
    overlay_decoy.chmod(0o600)

    fake_qemu = r"""
import json
import os
import sys

args = sys.argv[1:]
nodes = [
    json.loads(args[index + 1])
    for index, value in enumerate(args[:-1])
    if value == "-blockdev"
]
by_name = {node["node-name"]: node for node in nodes}
assert by_name["labefi"]["driver"] == "qcow2"
assert by_name["labefi"]["backing"] == "gaslux-q4os-base"
assert by_name["labefi"]["read-only"] is True
assert by_name["gaslux-q4os-base"]["driver"] == "raw"
assert by_name["gaslux-q4os-base"]["read-only"] is True
for node_name, expected in (
    ("gaslux-q4os-base-file", b"BASESAFE"),
    ("gaslux-q4os-overlay-file", b"QFI\xfb"),
):
    node = by_name[node_name]
    path = node["filename"]
    assert path.startswith("/proc/self/fd/")
    descriptor = int(path.rsplit("/", 1)[1])
    assert os.stat(path).st_ino == os.fstat(descriptor).st_ino
    with open(path, "rb") as image:
        assert image.read(len(expected)) == expected
print("fd-graph-ok")
"""
    launcher = f"""
import importlib.util
import os
import sys
from pathlib import Path

source = {str(TOOLS / "gaslux_q4os_summary_prewrite_guard.py")!r}
spec = importlib.util.spec_from_file_location("q4os_guard", source)
guard = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guard)
workspace = Path(os.environ["QEMU_GRAPH_TEST_WORK"])
real_execvpe = os.execvpe

def replace_paths_then_exec(executable, arguments, environment):
    base = workspace / "efi-disk.img"
    overlay = workspace / guard.OVERLAY_NAME
    base.unlink()
    base.symlink_to(workspace / "base-decoy.img")
    overlay.rename(workspace / "held-overlay.qcow2")
    (workspace / "overlay-decoy.qcow2").rename(overlay)
    return real_execvpe(executable, arguments, environment)

os.execvpe = replace_paths_then_exec
guard.exec_qemu_fd_graph(
    workspace,
    [sys.executable, "-c", {fake_qemu!r}, guard.QEMU_GRAPH_TOKEN],
)
"""
    completed = subprocess.run(
        [sys.executable, "-c", launcher],
        capture_output=True,
        check=False,
        text=True,
    )
    assert completed.returncode == 0, completed.stderr
    assert "fd-graph-ok" in completed.stdout
    assert base.is_symlink()
    assert base_decoy.read_bytes() == b"BASE-DECOY"
    assert overlay.read_bytes() == b"OVERLAY-DECOY"


@pytest.mark.skipif(os.name != "posix", reason="Linux inherited descriptor adversarial test")
def test_qemu_img_overlay_writer_stays_bound_when_name_is_replaced(
    tmp_path: Path,
    monkeypatch,
) -> None:
    guard = import_file("gaslux_q4os_summary_prewrite_guard.py")
    root = tmp_path.resolve()
    workspace = root / "gaslux-q4os-graphics-test"
    workspace.mkdir(mode=0o700)
    workspace.chmod(0o700)
    monkeypatch.setenv("RUNNER_TEMP", str(root))
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setenv("GITHUB_RUN_ID", "100")
    monkeypatch.setenv("GASLUX_Q4OS_GRAPHICS_LAB_ONLY", "1")
    monkeypatch.setenv("GASLUX_Q4OS_NATIVE_COW_VIEW_ONLY", "yes")
    install_qemu_img_stub(workspace)
    monkeypatch.setenv("PATH", str(workspace) + os.pathsep + os.environ.get("PATH", ""))
    guard.create_image(workspace, "efi-disk.img")
    replacement = workspace / "replacement.qcow2"
    replacement.write_bytes(b"OVERLAY-DECOY")
    replacement.chmod(0o600)
    overlay = workspace / guard.OVERLAY_NAME
    held = workspace / "held-overlay.qcow2"
    run = guard.subprocess.run

    def replace_before_writer(command, **kwargs):
        overlay.rename(held)
        replacement.rename(overlay)
        return run(command, **kwargs)

    def unexpected_exec(*args, **kwargs):
        pytest.fail("QEMU must not launch after an overlay path replacement")

    monkeypatch.setattr(guard.subprocess, "run", replace_before_writer)
    monkeypatch.setattr(guard.os, "execvpe", unexpected_exec)
    with pytest.raises(guard.PrewriteRefusal, match="path no longer"):
        guard.exec_qemu_fd_graph(
            workspace,
            [sys.executable, "-c", "raise SystemExit(99)", guard.QEMU_GRAPH_TOKEN],
        )
    assert held.read_bytes().startswith(guard.QCOW2_MAGIC)
    assert overlay.read_bytes() == b"OVERLAY-DECOY"


@pytest.mark.skipif(os.name != "posix", reason="Linux inherited descriptor adversarial test")
def test_qemu_fd_graph_rejects_embedded_unvalidated_backing(
    tmp_path: Path,
    monkeypatch,
) -> None:
    guard = import_file("gaslux_q4os_summary_prewrite_guard.py")
    root = tmp_path.resolve()
    workspace = root / "gaslux-q4os-graphics-test"
    workspace.mkdir(mode=0o700)
    workspace.chmod(0o700)
    monkeypatch.setenv("RUNNER_TEMP", str(root))
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setenv("GITHUB_RUN_ID", "100")
    monkeypatch.setenv("GASLUX_Q4OS_GRAPHICS_LAB_ONLY", "1")
    monkeypatch.setenv("GASLUX_Q4OS_NATIVE_COW_VIEW_ONLY", "yes")
    install_qemu_img_stub(workspace, backing=True)
    monkeypatch.setenv("PATH", str(workspace) + os.pathsep + os.environ.get("PATH", ""))

    guard.create_image(workspace, "efi-disk.img")

    def unexpected_exec(*args, **kwargs):
        pytest.fail("QEMU must not launch with an embedded backing pathname")

    monkeypatch.setattr(guard.os, "execvpe", unexpected_exec)
    with pytest.raises(guard.PrewriteRefusal, match="backing path"):
        guard.exec_qemu_fd_graph(
            workspace,
            [sys.executable, "-c", "raise SystemExit(99)", guard.QEMU_GRAPH_TOKEN],
        )


def test_only_one_summary_next_click_in_guarded_hook() -> None:
    hook = (TOOLS / "gaslux_q4os_summary_readonly_hook.sh").read_text()
    workflow = (ROOT / ".github/workflows/q4os-summary-repro-2vm.yml").read_text()
    assert hook.count("move 1002 644 click 1") == 1
    assert hook.count('python3 "$readonly_gate" filled') == 1
    assert hook.count('python3 "$readonly_gate" summary') == 1
    assert "GASLUX_Q4OS_NATIVE_COW_VIEW_ONLY" in hook
    assert "GASLUX_Q4OS_SUMMARY_READONLY: '1'" in workflow
    assert "GASLUX_Q4OS_GRAPHICS_LAB_ONLY: '1'" in workflow
    assert "partitionWriterAuthorized" in hook
    assert '"guestOverlayReadonly": True' in hook
    assert "calamaresInstallClicked" in hook
    assert "retention-days: 14" in workflow
    subprocess.run(["bash", "-n", str(TOOLS / "gaslux_q4os_summary_readonly_hook.sh")], check=True)


def test_two_vm_workflow_is_dev_push_or_manual_only() -> None:
    workflow = (ROOT / ".github/workflows/q4os-summary-repro-2vm.yml").read_text()
    trigger = workflow.split("\npermissions:", maxsplit=1)[0]
    assert "  push:\n    branches:\n      - dev\n    paths:\n" in trigger
    assert trigger.endswith("  workflow_dispatch:")
    assert "\n  pull_request:" not in trigger
