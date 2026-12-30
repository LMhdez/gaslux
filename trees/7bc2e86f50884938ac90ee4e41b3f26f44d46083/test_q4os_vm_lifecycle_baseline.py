"""Lab-only Q4OS kernel baseline selection; no QEMU, disk or network is touched."""

import importlib
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
lab = importlib.import_module("gaslux_q4os_vm_lifecycle")

RUN_ID = "q4os-tx-" + "e6" * 12
BASELINE = "6.12.117-1"
INSTALLER = Path(__file__).resolve().parents[2] / "assets" / "live" / "gaslux-q4os-install.sh"


def _bash_syntax_ok(script: str) -> None:
    if os.name != "posix" or shutil.which("bash") is None:
        pytest.skip("bash syntax check requires a POSIX bash")
    subprocess.run(["bash", "-n"], input=script, text=True, check=True)


def test_default_seed_has_no_baseline_pin():
    script = lab._phase1_install_script(RUN_ID, "$6$x$y")
    assert "preferences.d" not in script
    assert "BASELINE" not in script
    _bash_syntax_ok(script)


def test_baseline_seed_pins_only_at_installer_apt_update_and_removes_pin():
    script = lab._phase1_install_script(RUN_ID, "$6$x$y", BASELINE)
    hook = f"if [ \"$*\" = '{lab._TARGET_APT_UPDATE}' ]; then"
    assert hook in script
    assert "Package: linux-image-cloud-amd64\\nPin: version %s\\nPin-Priority: 1001" in script
    assert f"GASLUX_LAB_BASELINE_KERNEL='{BASELINE}'" in script
    assert "GASLUX_RECEIPT_INSTALL_BASELINE_PKG=" in script
    source_at = script.index("source \"$GASLUX_LIB_DIR/gaslux-q4os-install.sh\"")
    remove_at = script.index(f"rm -f '{lab.BASELINE_PIN_PATH}'")
    receipt_at = script.index("echo \"GASLUX_RECEIPT_INSTALL_RC=$rc\"")
    assert source_at < remove_at < receipt_at
    assert script.index("elif ! lab_select_baseline_grub; then") < remove_at
    _bash_syntax_ok(script)


def test_baseline_hook_matches_the_shared_installer_apt_update_command():
    text = INSTALLER.read_text(encoding="utf-8")
    assert f"run_logged {lab._TARGET_APT_UPDATE} ||" in text


@pytest.mark.parametrize(
    "bad",
    ["", "6.12.117", "6.12.117-1'; rm -rf /", "6.12.117-1\n", "../6.12-1", "6.12.117-1 extra", "-1"],
)
def test_invalid_baseline_version_is_rejected(bad):
    with pytest.raises(lab.LifecycleError):
        lab.validate_baseline_kernel_version(bad)
    with pytest.raises(lab.LifecycleError):
        lab._phase1_install_script(RUN_ID, "$6$x$y", bad)


BASE_ABI = "6.12.117+deb13-cloud-amd64"
NEW_ABI = "6.12.122+deb13-cloud-amd64"
ROOT = "0f3e5c1a-7b2d-4e8f-9a6b-1c2d3e4f5a6b"


def test_baseline_update_must_start_at_running_baseline_clear_override_and_upgrade():
    install = {"RC": "0", "BASELINE_PKG": BASELINE, "BASELINE_ABI": BASE_ABI}
    good = {
        "PKG_BEFORE": BASELINE,
        "PKG_AFTER": "6.12.122-1",
        "KERNEL_BEFORE": BASE_ABI,
        "KERNEL_AFTER": NEW_ABI,
        "EXPECTED_ABI_AFTER": NEW_ABI,
        "OVERRIDE_CLEARED": "1",
    }
    lab.check_baseline_update(BASELINE, install, good)
    lab.check_baseline_update(None, {}, {})
    for bad_install, bad_update in (
        ({**install, "BASELINE_PKG": "6.12.122-1"}, good),
        (install, {**good, "PKG_BEFORE": "6.12.122-1"}),
        (install, {**good, "PKG_AFTER": BASELINE}),
        (install, {**good, "PKG_AFTER": "none"}),
        (install, {**good, "KERNEL_BEFORE": "6.12.122+deb13-amd64"}),  # live generic kernel ran
        (install, {**good, "EXPECTED_ABI_AFTER": BASE_ABI}),
        (install, {**good, "EXPECTED_ABI_AFTER": "none"}),
        (install, {**good, "OVERRIDE_CLEARED": "0"}),
    ):
        with pytest.raises(lab.LifecycleError):
            lab.check_baseline_update(BASELINE, bad_install, bad_update)


def test_first_boot_and_post_update_require_exact_running_abi():
    install = {"BASELINE_PKG": BASELINE, "BASELINE_ABI": BASE_ABI}
    lab.check_baseline_first_boot(BASELINE, install, {"KERNEL": BASE_ABI})
    lab.check_baseline_first_boot(None, {}, {})
    for bad_install, kernel in (
        (install, "6.12.122+deb13-amd64"),  # installed baseline package alone is not a boot
        ({"BASELINE_PKG": BASELINE}, BASE_ABI),  # no GRUB selection receipt
        ({"BASELINE_ABI": NEW_ABI}, NEW_ABI),  # selected ABI is not the pinned baseline
    ):
        with pytest.raises(lab.LifecycleError):
            lab.check_baseline_first_boot(BASELINE, bad_install, {"KERNEL": kernel})
    upd = {"EXPECTED_ABI_AFTER": NEW_ABI}
    lab.check_baseline_post_update(BASELINE, upd, {"KERNEL": NEW_ABI})
    with pytest.raises(lab.LifecycleError):
        lab.check_baseline_post_update(BASELINE, upd, {"KERNEL": "6.12.122+deb13-amd64"})


def _grub_cfg(*abis: str) -> str:
    entries = "".join(
        f"\tmenuentry 'Debian, with Linux {a}' --class debian $menuentry_id_option "
        f"'gnulinux-{a}-advanced-{ROOT}' {{\n\t\tlinux /boot/vmlinuz-{a}\n\t}}\n"
        f"\tmenuentry 'Debian, with Linux {a} (recovery mode)' $menuentry_id_option "
        f"'gnulinux-{a}-recovery-{ROOT}' {{\n\t}}\n"
        for a in abis
    )
    return (
        'if [ "${next_entry}" ] ; then\n   set default="${next_entry}"\nelse\n   set default="0"\nfi\n'
        f"menuentry 'Debian' $menuentry_id_option 'gnulinux-simple-{ROOT}' {{\n}}\n"
        f"submenu 'Advanced options for Debian' $menuentry_id_option 'gnulinux-advanced-{ROOT}' {{\n"
        + entries
        + "}\n"
    )


def _select(tmp_path: Path, *, depends_abi=BASE_ABI, cfg_abis=("6.12.122+deb13-amd64", BASE_ABI), applies=True):
    if os.name != "posix" or shutil.which("bash") is None:
        pytest.skip("GRUB selection harness requires a POSIX bash")
    target = tmp_path / "target"
    (target / "boot/grub").mkdir(parents=True)
    (target / f"boot/vmlinuz-{depends_abi}").write_bytes(b"")
    cfg = target / "boot/grub/grub.cfg"
    cfg.write_text(_grub_cfg(*cfg_abis), encoding="utf-8")
    bindir = tmp_path / "bin"
    bindir.mkdir()
    override = target / lab.BASELINE_GRUB_OVERRIDE.lstrip("/")
    # Fake chroot: answers the metapackage Depends; update-grub copies GRUB_DEFAULT into grub.cfg.
    apply = (
        f"  v=$(sed -n 's/^GRUB_DEFAULT=\"\\(.*\\)\"$/\\1/p' '{override}'); "
        f"sed -i \"s|set default=\\\"0\\\"|set default=\\\"$v\\\"|\" '{cfg}'\n"
        if applies
        else "  :\n"
    )
    stub = bindir / "chroot"
    stub.write_text(
        "#!/bin/bash\nshift\nif [ \"$1\" = dpkg-query ]; then\n"
        f"  echo 'linux-image-{depends_abi} (= 6.12.117-1)'\nelif [ \"$1\" = update-grub ]; then\n"
        + apply
        + "else exit 9; fi\n",
        encoding="utf-8",
    )
    stub.chmod(0o755)
    fn = lab._LAB_SELECT_BASELINE_GRUB.replace("/mnt/target", str(target))
    proc = subprocess.run(
        ["bash", "-c", f"GASLUX_LAB_BASELINE_KERNEL='{BASELINE}'\n{fn}lab_select_baseline_grub"],
        env={**os.environ, "PATH": f"{bindir}:{os.environ['PATH']}"},
        capture_output=True,
        text=True,
    )
    return proc, override, cfg


def test_lab_grub_selects_baseline_by_generated_menuentry_id(tmp_path: Path):
    proc, override, cfg = _select(tmp_path)
    assert proc.returncode == 0, proc.stderr
    want = f"gnulinux-advanced-{ROOT}>gnulinux-{BASE_ABI}-advanced-{ROOT}"
    assert override.read_text(encoding="utf-8") == f'GRUB_DEFAULT="{want}"\n'
    assert f'set default="{want}"' in cfg.read_text(encoding="utf-8")
    assert f"GASLUX_RECEIPT_INSTALL_BASELINE_ABI={BASE_ABI}" in proc.stdout.splitlines()


@pytest.mark.parametrize(
    "kwargs",
    [
        {"cfg_abis": ("6.12.122+deb13-amd64",)},  # no generated entry for the baseline
        {"cfg_abis": (BASE_ABI, BASE_ABI)},  # ambiguous entry id
        {"applies": False},  # update-grub did not carry the override into grub.cfg
        {"depends_abi": NEW_ABI, "cfg_abis": (NEW_ABI,)},  # metapackage is not the baseline
    ],
)
def test_lab_grub_selection_fails_closed(tmp_path: Path, kwargs):
    proc, _, _ = _select(tmp_path, **kwargs)
    assert proc.returncode != 0
    assert "GASLUX_RECEIPT_INSTALL_BASELINE_ABI" not in proc.stdout


def test_update_step_clears_override_before_reboot_and_reports_expected_abi():
    text = Path(lab.__file__).read_text(encoding="utf-8")
    rm_at = text.index('f"rm -f {BASELINE_GRUB_OVERRIDE}; "')
    assert rm_at < text.index('"apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y --only-upgrade "')
    assert "GASLUX_RECEIPT_UPDATE_OVERRIDE_CLEARED=$cleared" in text
    assert "GASLUX_RECEIPT_UPDATE_EXPECTED_ABI_AFTER=$abi_after" in text


_CTL = "PciRoot(0x0)/Pci(0x6,0x0)"
_OPT = 'Boot0001 "UEFI Misc Device" from ' + _CTL
_LOADING = f"BdsDxe: loading {_OPT}\r\n"
# Real OVMF line shapes (OvmfPkg PlatformBmPrintScLib; loading/starting seen in run 52644916667).
_STARTED = _LOADING + f"BdsDxe: starting {_OPT}\r\n"
_STARTED_THEN_EXIT = _STARTED + f"BdsDxe: failed to start {_OPT}: Not Found\r\n"
_SB_REFUSED = _LOADING + f"BdsDxe: failed to load {_OPT}: Access Denied -- rejected probably by Secure Boot\r\n"
_BARE_DENIED = _LOADING + f"BdsDxe: failed to load {_OPT}: Access Denied\r\n"
_UNTIED_REFUSAL = f"BdsDxe: failed to load {_OPT}: Access Denied -- rejected probably by Secure Boot\r\n"
_OTHER_DEVICE = (
    'BdsDxe: loading Boot0004 "Gaslux-Q4OS" from HD(1,GPT,X)/\\EFI\\x.efi\r\n'
    'BdsDxe: failed to load Boot0004 "Gaslux-Q4OS" from HD(1,GPT,X)/\\EFI\\x.efi: '
    "Access Denied -- rejected probably by Secure Boot\r\n"
)


def _classify(positive, negative, disabled):
    return lab.classify_enforcement_control(
        positive_serial=positive, negative_serial=negative, disabled_serial=disabled
    )


def test_enforcement_verified_only_with_tied_sb_refusal_and_sb_off_load():
    ok = _classify(_STARTED_THEN_EXIT, _OTHER_DEVICE + _SB_REFUSED, _STARTED)
    assert ok["enforcement"] == "VERIFIED-BY-HOST-NEGATIVE-CONTROL"
    assert ok["attempts"]["negative"] == [
        {"option": "BOOT0001", "path": _CTL, "outcome": "refused-by-secure-boot", "status": "Access Denied"}
    ]
    assert ok["attempts"]["positive"][0]["startStatus"] == "Not Found"


@pytest.mark.parametrize(
    "positive, negative, disabled",
    [
        (_STARTED, _STARTED, _STARTED),  # firmware ran the tampered image under Secure Boot
        (_STARTED, _BARE_DENIED, _STARTED),  # bare Access Denied without firmware SB attribution
        (_STARTED, _UNTIED_REFUSAL, _STARTED),  # refusal not tied to a loading attempt
        (_STARTED, _OTHER_DEVICE, _STARTED),  # refusal of a different device
        (_STARTED, _SB_REFUSED + _STARTED, _STARTED),  # a later attempt of the tampered image started
        (_STARTED, _LOADING, _STARTED),  # attempt without outcome (timeout)
        (_STARTED, "", _STARTED),  # no firmware verdict at all
        ("", _SB_REFUSED, _STARTED),  # signed control never started
        (_SB_REFUSED, _SB_REFUSED, _STARTED),  # everything refused
        (_STARTED, _SB_REFUSED, _BARE_DENIED),  # tampered image also fails with SB off: corrupt, not SB
        (_STARTED, _SB_REFUSED, ""),  # SB-off control missing
    ],
)
def test_enforcement_unverified_without_all_three_controls(positive, negative, disabled):
    assert _classify(positive, negative, disabled)["enforcement"] == "UNVERIFIED"


def test_tamper_changes_one_byte_and_rejects_non_pe():
    data = b"MZ" + bytes(8190)
    tampered = lab.tamper_efi_binary(data)
    assert len(tampered) == len(data)
    assert sum(a != b for a, b in zip(data, tampered)) == 1
    with pytest.raises(lab.LifecycleError):
        lab.tamper_efi_binary(b"\x7fELF" + bytes(8190))


def test_pinned_ovmf_dir_is_used_without_system_fallback(tmp_path: Path):
    for name in ("OVMF_CODE_4M.secboot.fd", "OVMF_VARS_4M.fd", "OVMF_VARS_4M.ms.fd"):
        (tmp_path / name).write_bytes(name.encode())
    assert lab._find_ovmf(tmp_path) == (
        tmp_path / "OVMF_CODE_4M.secboot.fd", tmp_path / "OVMF_VARS_4M.fd"
    )
    assert lab._find_secure_vars(tmp_path) == tmp_path / "OVMF_VARS_4M.ms.fd"
    (tmp_path / "OVMF_VARS_4M.ms.fd").unlink()
    with pytest.raises(SystemExit, match="pinned lab OVMF"):
        lab._find_secure_vars(tmp_path)
    (tmp_path / "OVMF_CODE_4M.secboot.fd").unlink()
    with pytest.raises(SystemExit, match="pinned lab OVMF"):
        lab._find_ovmf(tmp_path)
