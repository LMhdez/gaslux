from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]


def write_executable(path: Path, content: str) -> None:
    path.write_text(content, encoding="utf-8")
    path.chmod(0o755)


def update_grub_environment(tmp_path: Path) -> tuple[dict[str, str], Path]:
    boot = tmp_path / "boot" / "grub"
    boot.mkdir(parents=True)
    config = boot / "grub.cfg"
    config.write_text("last-known-good\n", encoding="utf-8")
    log = tmp_path / "logs" / "boot-maintenance.log"
    lock = tmp_path / "locks" / "update-grub.lock"
    validator = tmp_path / "validator"
    sync = tmp_path / "sync-efi"
    write_executable(validator, '#!/bin/sh\nexit "${VALIDATOR_RESULT:-0}"\n')
    write_executable(sync, '#!/bin/sh\nprintf synced > "$SYNC_MARKER"\n')
    environment = {
        **os.environ,
        "LIBERTIX_GRUB_CONFIG": str(config),
        "LIBERTIX_GRUB_VALIDATOR": str(validator),
        "LIBERTIX_PLAN_PATH": str(tmp_path / "installation-plan.json"),
        "LIBERTIX_BOOT_MAINTENANCE_LOG": str(log),
        "LIBERTIX_UPDATE_GRUB_LOCK": str(lock),
        "LIBERTIX_EFI_SYNC": str(sync),
        "SYNC_MARKER": str(tmp_path / "sync.marker"),
    }
    return environment, config


def test_update_grub_preserves_last_known_good_configuration_on_validation_failure(
    tmp_path: Path,
) -> None:
    environment, config = update_grub_environment(tmp_path)
    generator = tmp_path / "grub-mkconfig"
    write_executable(
        generator,
        '#!/bin/sh\n[ "$1" = -o ]\nprintf \'invalid candidate\\n\' > "$2"\n',
    )
    environment["LIBERTIX_GRUB_MKCONFIG"] = str(generator)
    environment["VALIDATOR_RESULT"] = "1"

    result = subprocess.run(
        ["bash", str(ROOT / "assets/live/libertix-update-grub.sh")],
        env=environment,
        capture_output=True,
        text=True,
        check=False,
    )

    assert result.returncode != 0
    assert config.read_text(encoding="utf-8") == "last-known-good\n"
    assert not list(config.parent.glob(".libertix-grub.cfg.*"))
    assert not (tmp_path / "sync.marker").exists()


def test_update_grub_atomically_publishes_validated_configuration_then_syncs_efi(
    tmp_path: Path,
) -> None:
    environment, config = update_grub_environment(tmp_path)
    generator = tmp_path / "grub-mkconfig"
    write_executable(
        generator,
        '#!/bin/sh\n[ "$1" = -o ]\nprintf \'verified candidate\\n\' > "$2"\n',
    )
    environment["LIBERTIX_GRUB_MKCONFIG"] = str(generator)

    subprocess.run(
        ["bash", str(ROOT / "assets/live/libertix-update-grub.sh")],
        env=environment,
        capture_output=True,
        text=True,
        check=True,
    )

    assert config.read_text(encoding="utf-8") == "verified candidate\n"
    assert (tmp_path / "sync.marker").read_text(encoding="utf-8") == "synced"


def test_update_grub_defers_efi_sync_until_package_transaction_completes(
    tmp_path: Path,
) -> None:
    environment, config = update_grub_environment(tmp_path)
    generator = tmp_path / "grub-mkconfig"
    write_executable(
        generator,
        '#!/bin/sh\n[ "$1" = -o ]\nprintf \'package candidate\\n\' > "$2"\n',
    )
    environment["LIBERTIX_GRUB_MKCONFIG"] = str(generator)
    environment["DPKG_MAINTSCRIPT_PACKAGE"] = "grub-efi-amd64-signed"

    result = subprocess.run(
        ["bash", str(ROOT / "assets/live/libertix-update-grub.sh")],
        env=environment,
        capture_output=True,
        text=True,
        check=True,
    )

    assert config.read_text(encoding="utf-8") == "package candidate\n"
    assert "EFI synchronization deferred" in result.stdout
    assert not (tmp_path / "sync.marker").exists()


def test_grub_validator_preserves_root_menu_and_advanced_submenu(tmp_path: Path) -> None:
    commands = tmp_path / "commands"
    commands.mkdir()
    write_executable(commands / "grub-script-check", "#!/bin/sh\nexit 0\n")
    plan = {
        "firmware": "uefi",
        "distribution": {
            "grubDisplayName": "Zorin OS 18.1 Core",
            "grubIcon": "zorin",
        },
    }
    plan_path = tmp_path / "installation-plan.json"
    plan_path.write_text(json.dumps(plan), encoding="utf-8")
    config = tmp_path / "grub.cfg"
    config.write_text(
        "menuentry 'Zorin OS 18.1 Core' --class zorin --id libertix-linux {\n}\n"
        "menuentry 'Windows Boot Manager' --class windows --id libertix-windows {\n}\n"
        "menuentry 'Shutdown' --class shutdown --id libertix-shutdown {\n}\n"
        "submenu 'Advanced options' --class efi --id libertix-advanced {\n"
        "  menuentry 'Older kernel' --id old-kernel {\n  }\n"
        '  if [ "$grub_platform" = "efi" ]; then\n'
        "    menuentry 'UEFI Firmware Settings' $menuentry_id_option "
        "'uefi-firmware' {\n    }\n  fi\n}\n",
        encoding="utf-8",
    )

    result = subprocess.run(
        [
            "bash",
            str(ROOT / "assets/live/libertix-validate-grub.sh"),
            str(config),
            str(plan_path),
        ],
        env={**os.environ, "PATH": f"{commands}:{os.environ['PATH']}"},
        capture_output=True,
        text=True,
        check=True,
    )

    assert "firmware=uefi roots=4" in result.stdout


def create_efi_sync_fixture(
    tmp_path: Path,
    *,
    secure_boot_enabled: bool,
    trusted: list[str],
    supported: list[str],
    firmware_authorities: list[str],
) -> tuple[dict[str, str], Path, Path]:
    commands = tmp_path / "commands"
    shim = tmp_path / "packages" / "shim"
    grub = tmp_path / "packages" / "grub"
    esp = tmp_path / "esp"
    efi = esp / "EFI" / "Libertix"
    for directory in (commands, shim, grub, efi):
        directory.mkdir(parents=True, exist_ok=True)
    run_id = "d" * 32
    (efi / ".libertix-owner").write_text(run_id + "\n", encoding="ascii")
    for name in ("shimx64.efi", "grubx64.efi", "mmx64.efi"):
        (efi / name).write_text(f"old-{name}\n", encoding="ascii")
    (efi / "grub.cfg").write_text("configfile /boot/grub/grub.cfg\n", encoding="ascii")

    (shim / "shimx64.efi.signed.2011").write_text("shim-2011\n", encoding="ascii")
    (shim / "mmx64.efi.signed").write_text("mok-manager\n", encoding="ascii")
    (grub / "grubx64.efi.signed").write_text("signed-grub\n", encoding="ascii")
    plan = {
        "firmware": "uefi",
        "distribution": {"secureBootMicrosoftAuthorities": supported},
        "runtime": {
            "recoveryRunId": run_id,
            "secureBootEnabled": secure_boot_enabled,
            "trustedMicrosoftUefiAuthorities": trusted,
        },
    }
    plan_path = tmp_path / "installation-plan.json"
    plan_path.write_text(json.dumps(plan), encoding="utf-8")

    write_executable(
        commands / "dpkg-query",
        """#!/bin/sh
case "$2" in
  */grubx64*) printf 'grub-efi-amd64-signed: %s\\n' "$2" ;;
  *) printf 'shim-signed: %s\\n' "$2" ;;
esac
""",
    )
    write_executable(
        commands / "sbverify",
        """#!/bin/sh
printf 'signature 1\\n'
if grep -Fq 'shim-2011' "$2"; then
  printf 'subject: CN=Microsoft Corporation UEFI CA 2011\\n'
elif grep -Fq 'shim-2023' "$2"; then
  printf 'subject: CN=Microsoft UEFI CA 2023\\n'
else
  printf 'subject: CN=Canonical Secure Boot Signing 2022\\n'
fi
""",
    )
    db_lines = "".join(
        "Microsoft Corporation UEFI CA 2011\n"
        if authority == "2011"
        else "Microsoft UEFI CA 2023\n"
        for authority in firmware_authorities
    )
    state = "enabled" if secure_boot_enabled else "disabled"
    write_executable(
        commands / "mokutil",
        f"""#!/bin/sh
case "$1" in
  --sb-state) printf 'SecureBoot {state}\\n' ;;
  --db) cat <<'EOF'
{db_lines}EOF
  ;;
esac
""",
    )
    write_executable(
        commands / "secure-boot-verifier",
        """#!/bin/sh
output=
while [ "$#" -gt 0 ]; do
  if [ "$1" = --output ]; then output="$2"; shift 2; else shift; fi
done
[ -n "$output" ]
printf '{"status":"verified"}\n' > "$output"
""",
    )
    write_executable(commands / "mountpoint", "#!/bin/sh\nexit 0\n")

    environment = {
        **os.environ,
        "PATH": f"{commands}:{os.environ['PATH']}",
        "LIBERTIX_PLAN_PATH": str(plan_path),
        "LIBERTIX_ESP_MOUNT": str(esp),
        "LIBERTIX_EFI_HISTORY_ROOT": str(tmp_path / "history"),
        "LIBERTIX_BOOT_MAINTENANCE_LOG": str(tmp_path / "logs" / "boot.log"),
        "LIBERTIX_EFI_SYNC_LOCK": str(tmp_path / "locks" / "efi.lock"),
        "LIBERTIX_SHIM_DIRECTORY": str(shim),
        "LIBERTIX_GRUB_SIGNED_DIRECTORY": str(grub),
        "LIBERTIX_SECURE_BOOT_VERIFIER": str(commands / "secure-boot-verifier"),
    }
    return environment, efi, shim


def test_efi_sync_uses_distribution_2011_chain_when_secure_boot_is_disabled(
    tmp_path: Path,
) -> None:
    environment, efi, shim = create_efi_sync_fixture(
        tmp_path,
        secure_boot_enabled=False,
        trusted=["2023"],
        supported=["2011"],
        firmware_authorities=["2023"],
    )

    subprocess.run(
        ["bash", str(ROOT / "assets/live/libertix-sync-efi.sh")],
        env=environment,
        capture_output=True,
        text=True,
        check=True,
    )

    assert (efi / "shimx64.efi").read_bytes() == (shim / "shimx64.efi.signed.2011").read_bytes()
    histories = list((tmp_path / "history").iterdir())
    assert len(histories) == 1
    assert (histories[0] / "SHA256SUMS").is_file()


def test_efi_sync_refuses_2011_chain_on_2023_only_secure_boot_firmware(
    tmp_path: Path,
) -> None:
    environment, efi, _shim = create_efi_sync_fixture(
        tmp_path,
        secure_boot_enabled=True,
        trusted=["2023"],
        supported=["2011"],
        firmware_authorities=["2023"],
    )

    result = subprocess.run(
        ["bash", str(ROOT / "assets/live/libertix-sync-efi.sh")],
        env=environment,
        capture_output=True,
        text=True,
        check=False,
    )

    assert result.returncode != 0
    assert "mutually trusted Microsoft UEFI authority" in result.stdout + result.stderr
    assert (efi / "shimx64.efi").read_text(encoding="ascii") == "old-shimx64.efi\n"
    assert not (tmp_path / "history").exists()


def test_efi_sync_propagates_installation_plan_parse_failure(tmp_path: Path) -> None:
    environment, efi, _shim = create_efi_sync_fixture(
        tmp_path,
        secure_boot_enabled=False,
        trusted=["2011"],
        supported=["2011"],
        firmware_authorities=["2011"],
    )
    Path(environment["LIBERTIX_PLAN_PATH"]).write_text("{invalid", encoding="utf-8")

    result = subprocess.run(
        ["bash", str(ROOT / "assets/live/libertix-sync-efi.sh")],
        env=environment,
        capture_output=True,
        text=True,
        check=False,
    )

    assert result.returncode != 0
    assert "installation plan boot metadata could not be parsed" in result.stderr
    assert (efi / "shimx64.efi").read_text(encoding="ascii") == "old-shimx64.efi\n"
    assert not (tmp_path / "history").exists()


def test_efi_sync_mounts_esp_before_if_present_owner_check(tmp_path: Path) -> None:
    environment, _efi, _shim = create_efi_sync_fixture(
        tmp_path,
        secure_boot_enabled=False,
        trusted=["2011"],
        supported=["2011"],
        firmware_authorities=["2011"],
    )
    commands = Path(environment["PATH"].split(os.pathsep, 1)[0])
    unmounted_esp = tmp_path / "unmounted-esp"
    unmounted_esp.mkdir()
    mount_attempt = tmp_path / "mount-attempted"
    write_executable(commands / "mountpoint", "#!/bin/sh\nexit 1\n")
    write_executable(
        commands / "mount",
        f"#!/bin/sh\nprintf mounted > {mount_attempt}\nexit 1\n",
    )
    environment["LIBERTIX_ESP_MOUNT"] = str(unmounted_esp)

    result = subprocess.run(
        ["bash", str(ROOT / "assets/live/libertix-sync-efi.sh"), "--if-present"],
        env=environment,
        capture_output=True,
        text=True,
        check=False,
    )

    assert result.returncode != 0
    assert mount_attempt.read_text(encoding="ascii") == "mounted"
    assert "could not be mounted" in result.stdout + result.stderr


@pytest.mark.parametrize(
    ("initially_mounted", "owner", "unmount_fails"),
    [
        (False, "missing", False),
        (False, "valid", False),
        (False, "foreign", False),
        (False, "missing", True),
        (True, "missing", False),
        (True, "valid", False),
        (True, "foreign", False),
    ],
)
def test_efi_sync_releases_only_its_own_mount(
    tmp_path: Path, initially_mounted: bool, owner: str, unmount_fails: bool
) -> None:
    environment, efi, _shim = create_efi_sync_fixture(
        tmp_path,
        secure_boot_enabled=False,
        trusted=["2011"],
        supported=["2011"],
        firmware_authorities=["2011"],
    )
    if owner == "missing":
        (efi / ".libertix-owner").unlink()
    elif owner == "foreign":
        (efi / ".libertix-owner").write_text("e" * 32 + "\n", encoding="ascii")
    commands = Path(environment["PATH"].split(os.pathsep, 1)[0])
    state = tmp_path / "mount-state"
    unmount_attempt = tmp_path / "unmount-attempt"
    if initially_mounted:
        state.touch()
    environment.update(
        TEST_MOUNT_STATE=str(state),
        TEST_UNMOUNT_ATTEMPT=str(unmount_attempt),
        TEST_UNMOUNT_FAILS="1" if unmount_fails else "0",
    )
    write_executable(commands / "mountpoint", '#!/bin/sh\n[ -f "$TEST_MOUNT_STATE" ]\n')
    write_executable(commands / "mount", '#!/bin/sh\ntouch "$TEST_MOUNT_STATE"\n')
    write_executable(
        commands / "umount",
        '#!/bin/sh\ntouch "$TEST_UNMOUNT_ATTEMPT"\n'
        '[ "$TEST_UNMOUNT_FAILS" = 0 ] || exit 1\nrm "$TEST_MOUNT_STATE"\n',
    )

    result = subprocess.run(
        ["bash", str(ROOT / "assets/live/libertix-sync-efi.sh"), "--if-present"],
        env=environment,
        capture_output=True,
        text=True,
        check=False,
    )

    assert (result.returncode == 0) == (owner != "foreign" and not unmount_fails)
    assert unmount_attempt.exists() == (not initially_mounted)
    assert state.exists() == (initially_mounted or unmount_fails)
    if owner != "valid":
        assert (efi / "shimx64.efi").read_text(encoding="ascii") == "old-shimx64.efi\n"


@pytest.mark.parametrize(
    ("mode", "expected_message"),
    [
        ("missing", "mokutil is required"),
        ("exit_error", "could not be read"),
        ("empty", "is empty"),
        ("ambiguous", "is ambiguous"),
    ],
)
def test_efi_sync_fails_closed_on_unverifiable_mokutil_state(
    tmp_path: Path, mode: str, expected_message: str
) -> None:
    environment, efi, _shim = create_efi_sync_fixture(
        tmp_path,
        secure_boot_enabled=False,
        trusted=["2011"],
        supported=["2011"],
        firmware_authorities=["2011"],
    )
    commands = Path(environment["PATH"].split(os.pathsep, 1)[0])
    mokutil = commands / "mokutil"
    if mode == "missing":
        # Mirror PATH without mokutil so system shims (such as pyenv python3)
        # keep working while command -v mokutil fails.
        restricted_bin = tmp_path / "restricted-bin"
        restricted_bin.mkdir()
        for directory in os.environ["PATH"].split(os.pathsep):
            dir_path = Path(directory)
            if not dir_path.is_dir():
                continue
            for entry in dir_path.iterdir():
                if entry.name == "mokutil":
                    continue
                link = restricted_bin / entry.name
                if not link.exists():
                    link.symlink_to(entry)
        mokutil.unlink()
        environment["PATH"] = f"{commands}:{restricted_bin}"
    elif mode == "exit_error":
        write_executable(mokutil, "#!/bin/sh\nexit 1\n")
    elif mode == "empty":
        write_executable(mokutil, "#!/bin/sh\nexit 0\n")
    elif mode == "ambiguous":
        write_executable(mokutil, "#!/bin/sh\nprintf 'Platform is in Setup Mode\\n'\n")

    # When PATH is restricted to test missing mokutil, invoke bash by absolute path.
    result = subprocess.run(
        ["/bin/bash", str(ROOT / "assets/live/libertix-sync-efi.sh")],
        env=environment,
        capture_output=True,
        text=True,
        check=False,
    )

    assert result.returncode != 0
    assert expected_message in result.stdout + result.stderr
    assert (efi / "shimx64.efi").read_text(encoding="ascii") == "old-shimx64.efi\n"
    assert not list((tmp_path / "history").iterdir())


def test_target_mount_runtime_filesystems_bind_mounts_efivars_and_fails_closed() -> None:
    source = (ROOT / "assets/live/libertix-target-common.sh").read_text(encoding="utf-8")
    assert "mount --bind /sys/firmware/efi/efivars /mnt/target/sys/firmware/efi/efivars" in source
    assert 'elif [ "${LIBERTIX_FIRMWARE_MODE:-}" = "uefi" ]; then' in source
    assert "Host /sys/firmware/efi/efivars is missing in UEFI mode" in source
    assert "2>/dev/null || true" not in source.split("mount_target_runtime_filesystems()", 1)[1].split(
        "\n}", 1
    )[0]


@pytest.mark.parametrize(
    ("plan_sb", "efivars_mounted", "mokutil_msg", "expect_ok"),
    [
        (False, True, "This system doesn't support Secure Boot", True),
        (False, False, "This system doesn't support Secure Boot", False),
        (True, True, "This system doesn't support Secure Boot", False),
        (False, True, "EFI variables are not supported on this system", False),
        (False, True, "This system doesn't support Secure Boot\nSecureBoot enabled", False),
    ],
)
def test_efi_sync_non_secboot_ovmf_compatibility_stays_fail_closed(
    tmp_path: Path,
    plan_sb: bool,
    efivars_mounted: bool,
    mokutil_msg: str,
    expect_ok: bool,
) -> None:
    environment, efi, shim = create_efi_sync_fixture(
        tmp_path,
        secure_boot_enabled=plan_sb,
        trusted=["2011"],
        supported=["2011"],
        firmware_authorities=["2011"],
    )
    commands = Path(environment["PATH"].split(os.pathsep, 1)[0])
    fake_efivars = tmp_path / "efivars"
    fake_efivars.mkdir()
    environment["LIBERTIX_EFIVARS_MOUNT"] = str(fake_efivars)
    write_executable(
        commands / "mokutil",
        f"#!/bin/sh\nprintf '%s\\n' \"{mokutil_msg}\" >&2\nexit 255\n",
    )
    write_executable(
        commands / "mountpoint",
        f"""#!/bin/sh
if [ "$2" = "{fake_efivars}" ]; then
  exit {0 if efivars_mounted else 1}
fi
exit 0
""",
    )

    result = subprocess.run(
        ["bash", str(ROOT / "assets/live/libertix-sync-efi.sh")],
        env=environment,
        capture_output=True,
        text=True,
        check=False,
    )

    assert (result.returncode == 0) == expect_ok
    if expect_ok:
        assert (efi / "shimx64.efi").read_bytes() == (shim / "shimx64.efi.signed.2011").read_bytes()
    else:
        assert (efi / "shimx64.efi").read_text(encoding="ascii") == "old-shimx64.efi\n"

