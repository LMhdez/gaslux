"""CachyOS Ed25519 authenticated Archiso handoff tests (real openssl, offline)."""

from __future__ import annotations

import hashlib
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT / "assets/live") not in sys.path:
    sys.path.insert(0, str(ROOT / "assets/live"))

from gaslux_cachyos_handoff_auth import (  # noqa: E402
    HandoffAuthError,
    canonical_json,
    parse_cmdline_anchors,
    reject_opath_fd,
    render_boot_args,
    validate_handoff_document,
    verify_signed_handoff,
)

RUN_ID = "cachyos-lab-tx-20261225"
NONCE = "0123456789abcdef0123456789abcdef"
ROOT_UUID = "11111111-2222-4333-8444-555555555555"
ISO_EXT4_UUID = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"


def _uefi_doc(**overrides: object) -> dict[str, object]:
    doc: dict[str, object] = {
        "schemaVersion": 1,
        "backend": "archiso-cachyos",
        "distribution": "cachyos",
        "runId": RUN_ID,
        "bootNonce": NONCE,
        "firmware": "uefi",
        "partitionStyle": "gpt",
        "secureBootEnabled": False,
        "bootloader": "grub",
        "isoSha256": "a" * 64,
        "isoSizeBytes": 2_800_000_000,
        "isoStorageUuid": "0123456789ABCDEF",
        "isoStorageFilesystem": "ntfs",
        "isoRelativePath": "/gaslux/cachyos-desktop-linux-261123.iso",
        "rootUuid": ROOT_UUID,
        "targetDiskId": "GASLUX_VM_DISK_0001",
        "windowsEspUuid": "1A2B-3C4D",
        "windowsLoaderSha256": "b" * 64,
    }
    doc.update(overrides)
    return doc


def _bios_doc(**overrides: object) -> dict[str, object]:
    doc: dict[str, object] = {
        "schemaVersion": 1,
        "backend": "archiso-cachyos",
        "distribution": "cachyos",
        "runId": RUN_ID,
        "bootNonce": NONCE,
        "firmware": "bios",
        "partitionStyle": "mbr",
        "secureBootEnabled": False,
        "bootloader": "grub",
        "isoSha256": "a" * 64,
        "isoSizeBytes": 2_800_000_000,
        "isoStorageUuid": ISO_EXT4_UUID,
        "isoStorageFilesystem": "ext4",
        "isoRelativePath": "/gaslux/cachyos-desktop-linux-261123.iso",
        "rootUuid": ROOT_UUID,
        "targetDiskId": "GASLUX_VM_DISK_0002",
        "mbrDiskSignature": "0x1234abcd",
        "windowsBootmgrSha256": "c" * 64,
        "windowsBcdSha256": "d" * 64,
    }
    doc.update(overrides)
    return doc


def _sign_ed25519(tmp_path: Path, doc: dict[str, object]) -> tuple[Path, Path, Path, str]:
    priv = tmp_path / "ed25519-priv.pem"
    pub = tmp_path / "ed25519-pub.pem"
    env_path = tmp_path / "handoff.json"
    sig_path = tmp_path / "handoff.sig"
    subprocess.run(
        ["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(priv)],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["openssl", "pkey", "-in", str(priv), "-pubout", "-out", str(pub)],
        check=True,
        capture_output=True,
    )
    raw = canonical_json(doc)
    env_path.write_bytes(raw)
    subprocess.run(
        [
            "openssl",
            "pkeyutl",
            "-sign",
            "-inkey",
            str(priv),
            "-rawin",
            "-in",
            str(env_path),
            "-out",
            str(sig_path),
        ],
        check=True,
        capture_output=True,
    )
    bootargs = render_boot_args(
        run_id=str(doc["runId"]),
        boot_nonce=str(doc["bootNonce"]),
        plan_sha256=hashlib.sha256(raw).hexdigest(),
        signer_sha256=hashlib.sha256(pub.read_bytes()).hexdigest(),
    )
    return env_path, sig_path, pub, f"quiet rw {bootargs}"


def test_uefi_gpt_ed25519_roundtrip_stays_non_authorizing(tmp_path: Path) -> None:
    env_path, sig_path, pub, cmdline = _sign_ed25519(tmp_path, _uefi_doc())
    result = verify_signed_handoff(
        env_path,
        sig_path,
        pub,
        cmdline,
        expected_run_id=RUN_ID,
        expected_root_uuid=ROOT_UUID,
        expected_firmware="uefi",
        expected_partition_style="gpt",
    )
    assert result["verified"] is True
    assert result["firmwareLayout"] == "uefi/gpt"
    assert result["writesStorage"] is False
    assert result["windowsRecoveryVerified"] is False
    assert result["independentBootChainVerified"] is False
    assert result["productionReady"] is False


def test_bios_mbr_ed25519_roundtrip_distinct_contract(tmp_path: Path) -> None:
    env_path, sig_path, pub, cmdline = _sign_ed25519(tmp_path, _bios_doc())
    result = verify_signed_handoff(
        env_path,
        sig_path,
        pub,
        cmdline,
        expected_run_id=RUN_ID,
        expected_root_uuid=ROOT_UUID,
        expected_firmware="bios",
        expected_partition_style="mbr",
    )
    assert result["verified"] is True
    assert result["firmwareLayout"] == "bios/mbr"
    assert result["productionReady"] is False


def test_firmware_mismatch_between_signed_doc_and_host_rejected(tmp_path: Path) -> None:
    env_path, sig_path, pub, cmdline = _sign_ed25519(tmp_path, _uefi_doc())
    with pytest.raises(HandoffAuthError, match="firmware/partition layout"):
        verify_signed_handoff(
            env_path,
            sig_path,
            pub,
            cmdline,
            expected_run_id=RUN_ID,
            expected_root_uuid=ROOT_UUID,
            expected_firmware="bios",
            expected_partition_style="mbr",
        )


def test_tampered_signature_rejected(tmp_path: Path) -> None:
    env_path, sig_path, pub, cmdline = _sign_ed25519(tmp_path, _uefi_doc())
    sig = bytearray(sig_path.read_bytes())
    sig[0] ^= 0xFF
    sig_path.write_bytes(bytes(sig))
    with pytest.raises(HandoffAuthError, match="signature verification failed"):
        verify_signed_handoff(
            env_path,
            sig_path,
            pub,
            cmdline,
            expected_run_id=RUN_ID,
            expected_root_uuid=ROOT_UUID,
            expected_firmware="uefi",
            expected_partition_style="gpt",
        )


def test_non_canonical_json_and_wrong_transaction_rejected(tmp_path: Path) -> None:
    doc = _uefi_doc()
    env_path, sig_path, pub, cmdline = _sign_ed25519(tmp_path, doc)
    with pytest.raises(HandoffAuthError, match="transaction"):
        verify_signed_handoff(
            env_path,
            sig_path,
            pub,
            cmdline,
            expected_run_id="other-transaction-20261225",
            expected_root_uuid=ROOT_UUID,
            expected_firmware="uefi",
            expected_partition_style="gpt",
        )
    pretty = (env_path.read_text(encoding="utf-8").strip() + " \n").encode("ascii")
    env_path.write_bytes(pretty)
    new_cmd = cmdline.replace(
        hashlib.sha256(canonical_json(doc)).hexdigest(),
        hashlib.sha256(pretty).hexdigest(),
    )
    with pytest.raises(HandoffAuthError, match="canonical"):
        verify_signed_handoff(
            env_path,
            sig_path,
            pub,
            new_cmd,
            expected_run_id=RUN_ID,
            expected_root_uuid=ROOT_UUID,
            expected_firmware="uefi",
            expected_partition_style="gpt",
        )


def test_symlinked_envelope_refused(tmp_path: Path) -> None:
    env_path, sig_path, pub, cmdline = _sign_ed25519(tmp_path, _uefi_doc())
    link = tmp_path / "link.json"
    link.symlink_to(env_path)
    with pytest.raises(HandoffAuthError, match="symlinked"):
        verify_signed_handoff(
            link,
            sig_path,
            pub,
            cmdline,
            expected_run_id=RUN_ID,
            expected_root_uuid=ROOT_UUID,
            expected_firmware="uefi",
            expected_partition_style="gpt",
        )


@pytest.mark.parametrize(
    "bad_override",
    [
        {"secureBootEnabled": True},
        {"firmware": "uefi", "partitionStyle": "mbr"},
        {"firmware": "bios", "partitionStyle": "gpt"},
        {"bootloader": "systemd-boot"},
        {"isoRelativePath": "/gaslux/../evil.iso"},
        {"isoStorageUuid": ROOT_UUID, "isoStorageFilesystem": "ext4"},
        {"windowsEspUuid": "not-fat-uuid"},
    ],
)
def test_unsafe_uefi_handoff_documents_rejected(bad_override: dict[str, object]) -> None:
    with pytest.raises(HandoffAuthError):
        validate_handoff_document(_uefi_doc(**bad_override))


def test_duplicate_cmdline_anchor_rejected() -> None:
    bad = (
        f"gaslux.run={RUN_ID} gaslux.run={RUN_ID} gaslux.nonce={NONCE} "
        f"gaslux.plan_sha256={'a' * 64} gaslux.key_sha256={'b' * 64}"
    )
    with pytest.raises(HandoffAuthError, match="repeated"):
        parse_cmdline_anchors(bad)


def test_opath_fd_explicitly_rejected(tmp_path: Path) -> None:
    o_path = getattr(os, "O_PATH", 0)
    if not o_path:
        pytest.skip("platform has no O_PATH flag")
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"ok")
    fd = os.open(sample, o_path)
    try:
        with pytest.raises(HandoffAuthError, match="O_PATH"):
            reject_opath_fd(fd)
    finally:
        os.close(fd)


def test_verify_uses_private_staged_temp_files(tmp_path: Path) -> None:
    env_path, sig_path, pub, cmdline = _sign_ed25519(tmp_path, _uefi_doc())
    observed_paths: list[Path] = []

    def inspecting_run(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        for flag in ("-inkey", "-sigfile", "-in"):
            staged = Path(argv[argv.index(flag) + 1])
            observed_paths.append(staged)
            assert staged not in {env_path, sig_path, pub}
            assert (staged.stat().st_mode & 0o777) == 0o600
        return subprocess.run(argv, **kwargs)  # type: ignore[arg-type]

    result = verify_signed_handoff(
        env_path,
        sig_path,
        pub,
        cmdline,
        expected_run_id=RUN_ID,
        expected_root_uuid=ROOT_UUID,
        expected_firmware="uefi",
        expected_partition_style="gpt",
        run=inspecting_run,
    )
    assert result["verified"] is True
    assert len(observed_paths) == 3
    assert all(not p.exists() for p in observed_paths)
