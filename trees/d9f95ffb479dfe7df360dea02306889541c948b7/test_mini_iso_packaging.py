from __future__ import annotations

import ast
import os
import re
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]


def read(relative: str) -> str:
    return (ROOT / relative).read_text(encoding="utf-8-sig")


@pytest.mark.parametrize("firmware", ["bios", "uefi"])
def test_nobara_runtime_imports_are_packaged_and_verified(firmware: str) -> None:
    builder = read("iso-tools/build-iso.sh")
    verifier = read("docker/iso-builder/verify-built-iso.sh")
    installer = read("assets/live/libertix-install-main.sh")
    assert ". /usr/local/lib/libertix/gaslux-nobara-install.sh" in installer

    installation = builder.split("install_live_installer_assets() {", 1)[1].split("\n}\n", 1)[0]
    comparisons = verifier.split("compare_rootfs_file libertix-install.sh ", 1)[1].split(
        "\nwhile IFS= read -r source;", 1
    )[0]
    shell = (
        "set -Eeuo pipefail\n"
        f"FIRMWARE_MODE={firmware}; mode={firmware}\n"
        "ROOT_DIR=/workspace; ISO_DIR=/workspace/iso; WORKDIR=/owned-fixture\n"
        "source_dir=$ISO_DIR; squashfs=/owned-fixture/image\n"
        'install_chroot_asset() { printf \'ASSET|%s|%s\\n\' "$2" "$3"; }\n'
        "mkdir() { :; }; ln() { :; }; cp() { :; }; unsquashfs() { :; }\n"
        'compare_rootfs_file() { printf \'VERIFY|%s|%s\\n\' "$2" "$1"; }\n'
        "install_live_installer_assets() {\n" + installation + "\n}\n"
        "install_live_installer_assets\n"
        "compare_rootfs_file libertix-install.sh " + comparisons
    )
    result = subprocess.run(["bash", "-c", shell], capture_output=True, text=True, check=False)
    assert result.returncode == 0, result.stderr
    records = [line.split("|") for line in result.stdout.splitlines()]
    assets = {destination: source for kind, source, destination in records if kind == "ASSET"}
    verified = {
        "/" + destination: source for kind, source, destination in records if kind == "VERIFY"
    }

    bridge = "/usr/local/lib/libertix/gaslux-nobara-efi-adapter.sh"
    uefi_helper = "/usr/local/lib/libertix/libertix-uefi-adapter.sh"
    if firmware == "bios":
        assert bridge not in assets
        assert bridge not in verified
        assert uefi_helper not in assets
        pending = [
            destination.rsplit("/", 1)[1]
            for destination in assets
            if destination.endswith(".py") and "/gaslux_" in destination
        ]
        pending.append("gaslux-nobara-install.sh")
    else:
        pending = ["gaslux-nobara-install.sh"]
    dependencies = set()
    while pending:
        name = pending.pop()
        if name in dependencies:
            continue
        dependencies.add(name)
        source = read(f"assets/live/{name}")
        if firmware == "bios" and name == "gaslux-nobara-install.sh":
            # BIOS closure excludes deferred EFI execution only because early
            # admission refuses before device writes; read-only probes may precede it.
            continue
        if name.endswith(".sh"):
            pending.extend(
                re.findall(r"\b(?:gaslux|libertix)[-_][A-Za-z0-9_-]+\.(?:py|sh)\b", source)
            )
        else:
            for node in ast.walk(ast.parse(source)):
                modules = []
                if isinstance(node, ast.ImportFrom) and node.module:
                    modules.append(node.module)
                elif isinstance(node, ast.Import):
                    modules.extend(alias.name for alias in node.names)
                pending.extend(
                    f"{module}.py"
                    for module in modules
                    if (ROOT / "assets/live" / f"{module}.py").is_file()
                )
            pending.extend(re.findall(r'with_name\("([^"]+\.py)"\)', source))

    for name in sorted(dependencies):
        destination = f"/usr/local/lib/libertix/{name}"
        assert assets.get(destination) == f"/workspace/assets/live/{name}", name
        assert verified.get(destination) == assets[destination], name


def test_bios_nobara_admission_refuses_before_device_writes() -> None:
    installer = read("assets/live/libertix-install-main.sh")
    admission = installer.split("assert_nobara_early_write_admission_or_exit() {", 1)[1].split(
        "\n}\n", 1
    )[0]
    dispatch_start = installer.index(
        '\nif [ "$DISTRIBUTION_ID" = "nobara" ]; then\n',
        installer.index("assert_nobara_early_write_admission_or_exit() {"),
    )
    dispatch_end = installer.index('\nmark "027-windows-live-boot-cleaned"', dispatch_start)
    read_only_probe = next(
        line
        for line in installer.splitlines()
        if line.startswith("lsblk -o NAME,SIZE,TYPE,FSTYPE,MOUNTPOINT ")
    )
    shell = (
        "set -Eeuo pipefail\n"
        "LIBERTIX_FIRMWARE_MODE=bios; DISTRIBUTION_ID=nobara\n"
        "DISK=synthetic-target; INSTALLATION_PLAN_PATH=synthetic-plan\n"
        "NOBARA_LIB_DIR=/synthetic-bios-lib-without-efi\n"
        "GASLUX_EXPERIMENTAL_NOBARA_BACKEND=1; GASLUX_NOBARA_LAB_VM_WRITE_OPT_IN=1\n"
        "lsblk() { printf 'READ_ONLY_PROBE\\n' >&2; printf 'gpt\\n'; }\n"
        "start_installation_state_step() { :; }; run_live_preflight() { :; }\n"
        "python3() { :; }; complete_installation_state_step() { :; }\n"
        "cleanup_windows_live_boot_artifacts() {\n"
        "    printf 'FORBIDDEN_DEVICE_WRITE\\n' >&2; return 99;\n"
        "}\n"
        "bash() { printf 'FORBIDDEN_EFI_BRIDGE\\n' >&2; return 99; }\n"
        + read("assets/live/gaslux-nobara-install.sh")
        + "\nassert_nobara_early_write_admission_or_exit() {\n"
        + admission
        + "\n}\n"
        + read_only_probe
        + "\n"
        + installer[dispatch_start:dispatch_end]
        + '\nbash "$NOBARA_EFI_BRIDGE_SH"\n'
    )
    result = subprocess.run(["bash", "-c", shell], capture_output=True, text=True, check=False)
    assert result.returncode == 1
    assert "READ_ONLY_PROBE" in result.stderr
    assert "Nobara backend requires UEFI/GPT firmware" in result.stderr
    assert "FORBIDDEN_" not in result.stderr


def test_bios_iso_verifier_rejects_unexpected_nobara_efi_bridge() -> None:
    verifier = read("docker/iso-builder/verify-built-iso.sh")
    comparisons = verifier.split("compare_rootfs_file libertix-install.sh ", 1)[1].split(
        "\nwhile IFS= read -r source;", 1
    )[0]
    shell = (
        "set -Eeuo pipefail\nmode=bios; source_dir=/workspace/iso; squashfs=synthetic-image\n"
        "compare_rootfs_file() { :; }\n"
        "unsquashfs() {\n"
        '    case "$*" in *gaslux-nobara-efi-adapter.sh*)\n'
        '        printf "%s\\n" '
        '"squashfs-root/usr/local/lib/libertix/gaslux-nobara-efi-adapter.sh";;\n'
        "    esac\n}\n"
        "compare_rootfs_file libertix-install.sh " + comparisons
    )
    result = subprocess.run(["bash", "-c", shell], capture_output=True, text=True, check=False)
    assert result.returncode == 1
    assert "Built BIOS rootfs contains the UEFI-only Nobara bridge" in result.stderr


@pytest.mark.parametrize("payload,extract_rc", [("expected", 0), ("tampered", 0), ("", 1)])
def test_iso_runtime_byte_verifier_rejects_drift_and_extraction_failure(
    tmp_path: Path, payload: str, extract_rc: int
) -> None:
    (tmp_path / "source").write_bytes(b"expected")
    verifier = read("docker/iso-builder/verify-built-iso.sh")
    comparison = verifier.split("compare_rootfs_file() {", 1)[1].split("\n}\n", 1)[0]
    shell = (
        "set -Eeuo pipefail\n"
        'workdir="$CHECK_DIRECTORY"\n'
        'if command -v cygpath >/dev/null 2>&1; then workdir="$(cygpath -u "$workdir")"; fi\n'
        "squashfs=synthetic-image\n"
        'unsquashfs() { printf "%s" "$PAYLOAD"; return "$EXTRACT_RC"; }\n'
        "compare_rootfs_file() {\n" + comparison + "\n}\n"
        'compare_rootfs_file usr/local/lib/libertix/gaslux-nobara-install.sh "$workdir/source"\n'
    )
    result = subprocess.run(
        ["bash", "-c", shell],
        env={
            **os.environ,
            "CHECK_DIRECTORY": str(tmp_path),
            "PAYLOAD": payload,
            "EXTRACT_RC": str(extract_rc),
        },
        capture_output=True,
        text=True,
        check=False,
    )
    assert (result.returncode == 0) is (payload == "expected" and extract_rc == 0)
