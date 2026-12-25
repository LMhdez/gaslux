"""CachyOS strict pacman policy, provisioning & actual update delta tests."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT / "assets/live") not in sys.path:
    sys.path.insert(0, str(ROOT / "assets/live"))

from gaslux_cachyos_pacman_policy import (  # noqa: E402
    PacmanPolicyError,
    assess_pacman_policy,
    compare_alpm_versions,
    evaluate_package_update_delta,
    filter_https_mirrors,
    render_strict_pacman_config,
    validate_target_provisioning_contract,
    verify_siglevel_tokens,
)

RUN_ID = "cachyos-lab-tx-20261225"
ROOT_UUID = "11111111-2222-4333-8444-555555555555"


def _valid_provisioning_spec(**overrides: object) -> dict[str, object]:
    spec: dict[str, object] = {
        "runId": RUN_ID,
        "rootUuid": ROOT_UUID,
        "filesystem": "ext4",
        "firmware": "uefi",
        "partitionStyle": "gpt",
        "bootloader": "grub",
        "packageManager": "pacman",
        "initramfsTool": "mkinitcpio",
        "sudoGroup": "wheel",
        "username": "gasluxuser",
        "hostname": "cachyos-vm",
        "locale": "en_US.UTF-8",
        "timezone": "UTC/UTC",
        "passwordHash": "$6$salt1234$" + ("a" * 86),
        "hooks": ["mkinitcpio", "grub-mkconfig"],
        "ownerMarkerPresent": True,
        "targetEmptyExceptMarker": True,
        "secureBootEnabled": False,
    }
    spec.update(overrides)
    return spec


def test_siglevel_tokens_strictly_reject_weakening() -> None:
    assert verify_siglevel_tokens("Required DatabaseOptional TrustedOnly", label="ok") == [
        "Required",
        "DatabaseOptional",
        "TrustedOnly",
    ]
    for weak in (
        "",
        "Optional TrustAll",
        "Never",
        "PackageOptional DatabaseRequired",
        "Required Required",
        "DatabaseRequired TrustedOnly",
    ):
        with pytest.raises(PacmanPolicyError):
            verify_siglevel_tokens(weak, label="bad")


def test_filter_https_mirrors_drops_http_and_rejects_injection() -> None:
    raw = (
        "# comment\n"
        "Server = http://insecure.example/repo/$arch\n"
        "Server = https://mirror.cachyos.org/repo/$arch/$repo\n"
        "Server = https://mirror.cachyos.org/repo/$arch/$repo\n"
        "Server = ftp://legacy.example/arch\n"
    )
    assert filter_https_mirrors(raw) == "Server = https://mirror.cachyos.org/repo/$arch/$repo\n"
    with pytest.raises(PacmanPolicyError):
        filter_https_mirrors("Server = https://user:pass@mirror.example/repo\n")
    with pytest.raises(PacmanPolicyError):
        filter_https_mirrors("Server = http://only-insecure.example/repo\n")
    with pytest.raises(PacmanPolicyError):
        filter_https_mirrors("Include = /tmp/evil\n")


def test_render_strict_pacman_config_and_assess_runner(tmp_path: Path) -> None:
    rendered = render_strict_pacman_config(f"/run/gaslux-pacman-{RUN_ID}")
    assert "SigLevel = Required DatabaseOptional TrustedOnly" in rendered
    assert "[cachyos]" in rendered
    with pytest.raises(PacmanPolicyError):
        render_strict_pacman_config("/tmp/untrusted")

    conf = tmp_path / "pacman.conf"
    conf.write_text(rendered, encoding="utf-8")

    def fake_pacman_conf(argv: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
        if "--repo-list" in argv:
            out = "core\nextra\ncachyos\n"
        else:
            out = "Required DatabaseOptional TrustedOnly\n"
        return subprocess.CompletedProcess(argv, 0, stdout=out, stderr="")

    report = assess_pacman_policy(conf, run=fake_pacman_conf)
    assert report["ok"] is True
    assert report["packageSignaturesMandatory"] is True
    assert report["installationAuthorized"] is False
    assert report["windowsInstallerStable"] is False

    def weak_cachyos(argv: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
        if "--repo-list" in argv:
            out = "core\nextra\ncachyos\n"
        elif "cachyos" in argv:
            out = "Optional TrustAll\n"
        else:
            out = "Required DatabaseOptional TrustedOnly\n"
        return subprocess.CompletedProcess(argv, 0, stdout=out, stderr="")

    with pytest.raises(PacmanPolicyError, match="weak or unknown"):
        assess_pacman_policy(conf, run=weak_cachyos)


def test_target_provisioning_rejects_debian_hooks_and_enforces_arch_native() -> None:
    ok = validate_target_provisioning_contract(_valid_provisioning_spec())
    assert ok["contractValid"] is True
    assert ok["debianHooksDetected"] is False
    assert ok["pacstrapExecuted"] is False
    assert ok["installationAuthorized"] is False

    for bad in (
        {"hooks": ["dpkg"]},
        {"hooks": ["/usr/bin/dpkg"]},
        {"hooks": ["/usr/sbin/update-grub"]},
        {"hooks": ["/usr/bin/apt-get"]},
        {"hooks": ["/usr/lib/shim-signed"]},
        {"hooks": ["foo\\dpkg"]},
        {"hooks": ["update-grub"]},
        {"hooks": ["shim-signed"]},
        {"packageManager": "apt"},
        {"initramfsTool": "initramfs-tools"},
        {"sudoGroup": "sudo"},
        {"filesystem": "btrfs"},
        {"secureBootEnabled": True},
        {"ownerMarkerPresent": False},
        {"targetEmptyExceptMarker": False},
    ):
        with pytest.raises(PacmanPolicyError):
            validate_target_provisioning_contract(_valid_provisioning_spec(**bad))


def test_alpm_version_comparison() -> None:
    assert compare_alpm_versions("6.12.1-1", "6.12.2-1") == -1
    assert compare_alpm_versions("6.12.2-1", "6.12.10-1") == -1
    assert compare_alpm_versions("2:2.12-1", "2:2.12-2") == -1
    assert compare_alpm_versions("2:2.12-1", "1:2.99-9") == 1
    assert compare_alpm_versions("2:2.12-2", "2:2.12-2") == 0
    # Prerelease ordering matches Arch vercmp.
    assert compare_alpm_versions("6.12.1rc1-1", "6.12.1-1") == -1
    assert compare_alpm_versions("6.12.1-1", "6.12.1rc1-1") == 1
    assert compare_alpm_versions("6.12.1alpha1-1", "6.12.1beta1-1") == -1
    assert compare_alpm_versions("6.12.1beta1-1", "6.12.1pre1-1") == -1
    assert compare_alpm_versions("6.12.1pre1-1", "6.12.1rc1-1") == -1
    assert compare_alpm_versions("6.12.1rc1-1", "6.12.1rc2-1") == -1
    assert compare_alpm_versions("6.12.1-1", "6.12.1.1-1") == -1
    assert compare_alpm_versions("6.12.1rc1-1", "6.12.1.1-1") == -1
    # Non-ASCII digits must be rejected.
    with pytest.raises(PacmanPolicyError):
        compare_alpm_versions("\u0666.12.1-1", "6.12.2-1")


def test_assess_pacman_policy_stages_private_temp_config(tmp_path: Path) -> None:
    rendered = render_strict_pacman_config(f"/run/gaslux-pacman-{RUN_ID}")
    conf = tmp_path / "pacman.conf"
    conf.write_text(rendered, encoding="utf-8")
    seen_paths: list[Path] = []

    def recording_runner(argv: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
        staged = Path(argv[argv.index("--config") + 1])
        seen_paths.append(staged)
        assert staged != conf
        assert (staged.stat().st_mode & 0o777) == 0o600
        out = (
            "core\nextra\ncachyos\n"
            if "--repo-list" in argv
            else "Required DatabaseOptional TrustedOnly\n"
        )
        return subprocess.CompletedProcess(argv, 0, stdout=out, stderr="")

    report = assess_pacman_policy(conf, run=recording_runner)
    assert report["ok"] is True
    assert seen_paths and all(not p.exists() for p in seen_paths)


def test_update_delta_requires_real_version_change_and_rejects_noop() -> None:
    base_kwargs = {
        "run_id": RUN_ID,
        "root_uuid": ROOT_UUID,
        "versions_before": {"linux-cachyos-lts": "6.12.20-1", "grub": "2:2.12-3"},
        "versions_after": {"linux-cachyos-lts": "6.12.25-1", "grub": "2:2.12-4"},
        "mkinitcpio_ok": True,
        "grub_script_check_ok": True,
        "clean_shutdown_verified": True,
        "previous_boot_kernel_release": "6.12.20-1-cachyos-lts",
        "updated_boot_kernel_release": "6.12.25-1-cachyos-lts",
        "pacman_config_sha256": "a" * 64,
    }
    ok = evaluate_package_update_delta(**base_kwargs)
    assert ok["versionDeltaVerified"] is True
    assert ok["kernelPackageUpgraded"] is True
    assert ok["bootedKernelReleaseChanged"] is True
    assert ok["releaseEligible"] is False

    # Fake no-op update must fail closed.
    noop = dict(
        base_kwargs,
        versions_after=dict(base_kwargs["versions_before"]),
        updated_boot_kernel_release=base_kwargs["previous_boot_kernel_release"],
    )
    with pytest.raises(PacmanPolicyError, match="no-op update rejected"):
        evaluate_package_update_delta(**noop)

    # Downgrade must fail closed.
    downgrade = dict(
        base_kwargs,
        versions_after={"linux-cachyos-lts": "6.12.19-1", "grub": "2:2.12-4"},
    )
    with pytest.raises(PacmanPolicyError, match="downgrade"):
        evaluate_package_update_delta(**downgrade)

    # Kernel upgraded without reboot kernel release changing must fail closed.
    stale_kernel = dict(
        base_kwargs,
        updated_boot_kernel_release=base_kwargs["previous_boot_kernel_release"],
    )
    with pytest.raises(PacmanPolicyError, match="rebooted kernel release"):
        evaluate_package_update_delta(**stale_kernel)

    # Failed mkinitcpio or unverified clean shutdown must fail closed.
    with pytest.raises(PacmanPolicyError, match="mkinitcpio"):
        evaluate_package_update_delta(**dict(base_kwargs, mkinitcpio_ok=False))
    with pytest.raises(PacmanPolicyError, match="shut down cleanly"):
        evaluate_package_update_delta(**dict(base_kwargs, clean_shutdown_verified=False))

    # Strict str checks reject non-str types before regex matching.
    class FakeStr(str):
        pass

    for field, bad_val in (
        ("run_id", 123),
        ("run_id", FakeStr(RUN_ID)),
        ("root_uuid", 456),
        ("pacman_config_sha256", FakeStr("a" * 64)),
    ):
        with pytest.raises(PacmanPolicyError):
            evaluate_package_update_delta(**dict(base_kwargs, **{field: bad_val}))
