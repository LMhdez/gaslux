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


def test_baseline_update_must_start_at_baseline_and_upgrade():
    install = {"RC": "0", "BASELINE_PKG": BASELINE}
    good = {
        "PKG_BEFORE": BASELINE,
        "PKG_AFTER": "6.12.122-1",
        "KERNEL_BEFORE": "6.12.117+deb13-cloud-amd64",
        "KERNEL_AFTER": "6.12.122+deb13-cloud-amd64",
    }
    lab.check_baseline_update(BASELINE, install, good)
    lab.check_baseline_update(None, {}, {})
    with pytest.raises(lab.LifecycleError):
        lab.check_baseline_update(BASELINE, {"RC": "0", "BASELINE_PKG": "6.12.122-1"}, good)
    with pytest.raises(lab.LifecycleError):
        lab.check_baseline_update(BASELINE, install, {**good, "PKG_BEFORE": "6.12.122-1"})
    with pytest.raises(lab.LifecycleError):
        lab.check_baseline_update(BASELINE, install, {**good, "PKG_AFTER": BASELINE})
    with pytest.raises(lab.LifecycleError):
        lab.check_baseline_update(BASELINE, install, {**good, "PKG_AFTER": "none"})
    with pytest.raises(lab.LifecycleError):
        lab.check_baseline_update(BASELINE, install, {**good, "KERNEL_AFTER": good["KERNEL_BEFORE"]})


_CTL = 'PciRoot(0x0)/Pci(0x6,0x0)'
_STARTED = f'BdsDxe: loading Boot0001 "UEFI Misc Device" from {_CTL}\r\nBdsDxe: starting Boot0001 "UEFI Misc Device" from {_CTL}\r\n'
_REFUSED = f'BdsDxe: failed to load Boot0001 "UEFI Misc Device" from {_CTL}: Security Violation\r\n'
_OTHER_REFUSED = 'BdsDxe: failed to load Boot0004 "Gaslux-Q4OS" from HD(1,GPT,X)/\\EFI\\x.efi: Access Denied\r\n'


def test_enforcement_verified_only_when_tampered_refused_and_untampered_started():
    ok = lab.classify_enforcement_control(positive_serial=_STARTED, negative_serial=_REFUSED)
    assert ok["enforcement"] == "VERIFIED-BY-HOST-NEGATIVE-CONTROL"
    assert ok["negativeFirmwareStatus"] == "Security Violation"
    for positive, negative in (
        (_STARTED, _STARTED),  # firmware ran the tampered image: no enforcement
        (_STARTED, ""),  # no firmware verdict (timeout/absence) is not proof
        (_STARTED, _OTHER_REFUSED),  # refusal of a different device does not count
        ("", _REFUSED),  # signed control never started: configuration unproven
        (_REFUSED, _REFUSED),  # everything refused
    ):
        result = lab.classify_enforcement_control(positive_serial=positive, negative_serial=negative)
        assert result["enforcement"] == "UNVERIFIED"


def test_tamper_changes_one_byte_and_rejects_non_pe():
    data = b"MZ" + bytes(8190)
    tampered = lab.tamper_efi_binary(data)
    assert len(tampered) == len(data)
    assert sum(a != b for a, b in zip(data, tampered)) == 1
    with pytest.raises(lab.LifecycleError):
        lab.tamper_efi_binary(b"\x7fELF" + bytes(8190))