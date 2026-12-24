from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parents[2]


def load_helper():
    path = ROOT / "assets/live/gaslux_distribution_capabilities.py"
    spec = importlib.util.spec_from_file_location("gaslux_capability_test", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def capability(backend, source, secure_boot, bios, uefi, status, layouts):
    return {
        "version": 1,
        "backend": backend,
        "source": source,
        "firmwareLayouts": layouts,
        "secureBoot": secure_boot,
        "bootloader": {"bios": bios, "uefi": uefi},
        "status": status,
        "minimumRamMiB": 8192,
        "minimumDiskGiB": 64,
    }


def test_mint_zorin_v2_capability_is_released_and_schema_valid():
    module = load_helper()
    schema = json.loads(
        (ROOT / "schemas/distribution-capabilities.schema.json").read_text(encoding="utf-8")
    )
    for distribution_id, os_release_id in [("mint", "linuxmint"), ("zorin", "zorin")]:
        cap = capability(
            "debian-squashfs",
            "casper-squashfs",
            "ms-shim",
            "grub",
            "grub",
            "released",
            ["bios/mbr", "uefi/gpt"],
        )
        Draft202012Validator(schema).validate(cap)
        assert module.validate_capabilities(distribution_id, os_release_id, cap)


@pytest.mark.parametrize(
    ("distribution_id", "os_release_id", "backend", "source", "secure_boot", "bios", "uefi"),
    [
        ("cachyos", "cachyos", "archiso-cachyos", "archiso", "unsupported", "grub", "grub"),
        ("popos", "pop", "system76", "pop-live", "unsupported", "grub", "systemd-boot"),
        ("q4os", "q4os", "q4os-native", "q4os-native-iso", "unsupported", "grub", "grub"),
        (
            "nobara",
            "nobara",
            "nobara-calamares",
            "fedora-dracut-iso",
            "unsupported",
            "none",
            "grub",
        ),
        (
            "bazzite",
            "bazzite",
            "fedora-atomic",
            "fedora-atomic-iso",
            "manual-enrollment",
            "none",
            "grub",
        ),
    ],
)
def test_candidate_validates_but_cannot_be_released(
    distribution_id, os_release_id, backend, source, secure_boot, bios, uefi
):
    module = load_helper()
    cap = capability(backend, source, secure_boot, bios, uefi, "lab-only", ["uefi/gpt"])
    assert not module.validate_capabilities(distribution_id, os_release_id, cap)
    cap["status"] = "released"
    with pytest.raises(module.CapabilityError, match="experimental"):
        module.validate_capabilities(distribution_id, os_release_id, cap)


def test_bazzite_rejects_bios_mbr_and_wrong_storage():
    module = load_helper()
    cap = capability(
        "fedora-atomic",
        "fedora-atomic-iso",
        "manual-enrollment",
        "none",
        "grub",
        "lab-only",
        ["uefi/gpt"],
    )
    cap["firmwareLayouts"] = ["bios/mbr", "uefi/gpt"]
    with pytest.raises(module.CapabilityError, match="firmware"):
        module.validate_capabilities("bazzite", "bazzite", cap)
    cap["firmwareLayouts"] = ["uefi/gpt"]
    cap["minimumDiskGiB"] = 20
    with pytest.raises(module.CapabilityError, match="50"):
        module.validate_capabilities("bazzite", "bazzite", cap)


def test_nobara_catalog_contract_is_uefi_only_and_never_released():
    module = load_helper()
    path = ROOT / "iso-tools/generate-release-metadata.py"
    spec = importlib.util.spec_from_file_location("gen_nobara_test", path)
    assert spec is not None and spec.loader is not None
    generator = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(generator)
    schema = json.loads((ROOT / "schemas/distribution-capabilities.schema.json").read_text())
    release_schema = json.loads((ROOT / "schemas/release-config.schema.json").read_text())
    validators = [
        Draft202012Validator(schema),
        Draft202012Validator(release_schema["$defs"]["capabilities"]),
    ]
    cap = capability(
        "nobara-calamares",
        "fedora-dracut-iso",
        "unsupported",
        "none",
        "grub",
        "lab-only",
        ["uefi/gpt"],
    )
    assert all(validator.is_valid(cap) for validator in validators)
    assert module.validate_capabilities("nobara", "nobara", cap) is False
    generator.validate_distribution_capability("nobara", "nobara", cap)

    for field, value in (
        ("firmwareLayouts", ["bios/mbr"]),
        ("firmwareLayouts", ["uefi/mbr"]),
        ("secureBoot", "manual-enrollment"),
        ("source", "fedora-atomic-iso"),
        ("status", "released"),
    ):
        invalid = {**cap, field: value}
        assert all(not validator.is_valid(invalid) for validator in validators)
        with pytest.raises(module.CapabilityError):
            module.validate_capabilities("nobara", "nobara", invalid)
        with pytest.raises(ValueError):
            generator.validate_distribution_capability("nobara", "nobara", invalid)


def test_signed_v1_catalog_is_not_changed_by_new_schema():
    # The historical detached signature must continue to verify the exact
    # v1 byte sequence. The signing key must not be regenerated.
    catalog = json.loads((ROOT / "auto_tests/app/filepool/catalog.json").read_text())
    assert catalog["schemaVersion"] == 1
    assert all("capabilities" not in d for d in catalog["distributions"])


def test_v2_release_schema_requires_capabilities_and_rejects_forged_upgrades():
    schema = json.loads((ROOT / "schemas/release-config.schema.json").read_text())
    cfg = json.loads((ROOT / "release-config.json").read_text())
    validator = Draft202012Validator(schema)
    assert validator.is_valid(cfg)
    v2 = copy.deepcopy(cfg)
    v2["schemaVersion"] = 2
    assert not validator.is_valid(v2)
    for d in v2["distributions"]:
        d["capabilities"] = capability(
            "debian-squashfs",
            "casper-squashfs",
            "ms-shim",
            "grub",
            "grub",
            "released",
            ["bios/mbr", "uefi/gpt"],
        )
    assert validator.is_valid(v2)
    v2["distributions"][0]["capabilities"]["extra"] = "untrusted"
    assert not validator.is_valid(v2)


def test_generator_v2_rejects_wrong_backend_identity(tmp_path):
    path = ROOT / "iso-tools/generate-release-metadata.py"
    spec = importlib.util.spec_from_file_location("gen_v2_test", path)
    assert spec is not None and spec.loader is not None
    gen = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gen)
    cfg = json.loads((ROOT / "release-config.json").read_text())
    cfg["schemaVersion"] = 2
    for d in cfg["distributions"]:
        d["capabilities"] = capability(
            "debian-squashfs",
            "casper-squashfs",
            "ms-shim",
            "grub",
            "grub",
            "released",
            ["bios/mbr", "uefi/gpt"],
        )
    config_path = tmp_path / "config.json"
    config_path.write_text(json.dumps(cfg), encoding="utf-8")
    assert gen.load_config(config_path)["schemaVersion"] == 2
    cfg["distributions"][1]["capabilities"]["backend"] = "system76"
    config_path.write_text(json.dumps(cfg), encoding="utf-8")
    with pytest.raises(ValueError, match="backend"):
        gen.load_config(config_path)


def test_v2_generator_excludes_unreleased_entries_from_main(tmp_path):
    path = ROOT / "iso-tools/generate-release-metadata.py"
    spec = importlib.util.spec_from_file_location("gen_v2_filter_test", path)
    assert spec is not None and spec.loader is not None
    gen = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gen)

    cfg = json.loads((ROOT / "release-config.json").read_text())
    cfg["schemaVersion"] = 2
    for d in cfg["distributions"]:
        d["capabilities"] = capability(
            "debian-squashfs",
            "casper-squashfs",
            "ms-shim",
            "grub",
            "grub",
            "released",
            ["bios/mbr", "uefi/gpt"],
        )
    cfg["distributions"][0]["capabilities"]["status"] = "lab-only"
    cfg_file = tmp_path / "v2-config.json"
    cfg_file.write_text(json.dumps(cfg), encoding="utf-8")
    signed_config = gen.load_config(cfg_file)

    artifacts = {
        name: tmp_path / name
        for name in (
            "libertix-installer-bios.iso",
            "libertix-installer-uefi.iso",
            "aria2-64.zip",
            "ext4-win-driver.exe",
            "grldr",
            "grldr.mbr",
        )
    }
    for name, path in artifacts.items():
        path.write_bytes(name.encode("utf-8"))
    main_zip = tmp_path / f"Libertix-{cfg['mainRelease']['version']}.zip"
    dev_zip = tmp_path / "Libertix-abcdef0.zip"
    main_zip.write_bytes(b"main")
    dev_zip.write_bytes(b"dev")
    kwargs = {
        "bios_iso": artifacts["libertix-installer-bios.iso"],
        "uefi_iso": artifacts["libertix-installer-uefi.iso"],
        "aria2_archive": artifacts["aria2-64.zip"],
        "ext4_driver": artifacts["ext4-win-driver.exe"],
        "grub4dos_loader": artifacts["grldr"],
        "grub4dos_mbr": artifacts["grldr.mbr"],
        "published_at": "2026-11-16T17:00:00Z",
    }
    main, _ = gen.generate_metadata(
        signed_config,
        channel="main",
        tag=cfg["mainRelease"]["version"],
        commit="abcdef0" + "0" * 33,
        wpf_zip=main_zip,
        **kwargs,
    )
    dev, _ = gen.generate_metadata(
        signed_config,
        channel="dev",
        tag="abcdef0",
        commit="abcdef0" + "0" * 33,
        wpf_zip=dev_zip,
        **kwargs,
    )
    assert main["schemaVersion"] == dev["schemaVersion"] == 2
    assert [d["id"] for d in main["distributions"]] == ["zorin"]
    assert [d["id"] for d in dev["distributions"]] == ["mint", "zorin"]
    assert all(d["capabilities"]["status"] == "released" for d in main["distributions"])


@pytest.mark.parametrize("distro", ["mint", "zorin", "cachyos", "popos", "q4os", "bazzite"])
def test_assess_distribution_lifecycle_is_always_fail_closed(distro):
    module = load_helper()
    partial = module.assess_distribution_lifecycle(distro, {"install": True})
    assert partial["backend"] == distro
    assert "source-authenticity" in partial["missingGates"]
    assert "install" not in partial["missingGates"]
    assert partial["installationAuthorized"] is False
    assert partial["releaseEligible"] is False

    all_gates = {
        gate: True
        for gate in (
            "source-authenticity",
            "windows-preflight",
            "install",
            "linux-first-boot",
            "windows-return",
            "linux-update-reboot",
            "uninstall-windows-integrity",
            "fault-injection-rollback",
        )
    }
    complete = module.assess_distribution_lifecycle(distro, all_gates)
    assert complete["missingGates"] == []
    assert complete["installationAuthorized"] is False
    assert complete["releaseEligible"] is False


def test_assess_distribution_lifecycle_rejects_unknown_or_invalid():
    module = load_helper()
    with pytest.raises(module.CapabilityError):
        module.assess_distribution_lifecycle("unknown", {})
    with pytest.raises(module.CapabilityError):
        module.assess_distribution_lifecycle("mint", ["install"])
    mint_compat = module.assess_mint_lifecycle({"install": True})
    assert mint_compat["backend"] == "mint"
    assert mint_compat["installationAuthorized"] is False


def test_match_zorin_and_mint_iso_descriptors():
    module = load_helper()
    cfg = json.loads((ROOT / "release-config.json").read_text(encoding="utf-8"))
    by_id = {d["id"]: d for d in cfg["distributions"]}

    mint_res = module.match_mint_223_iso_descriptor(by_id["mint"])
    assert mint_res == {
        "backend": "mint",
        "pinnedDescriptorMatches": True,
        "sourceAuthenticityVerified": False,
        "installationAuthorized": False,
        "releaseEligible": False,
    }

    zorin_res = module.match_zorin_181_iso_descriptor(by_id["zorin"])
    assert zorin_res == {
        "backend": "zorin",
        "pinnedDescriptorMatches": True,
        "sourceAuthenticityVerified": False,
        "installationAuthorized": False,
        "releaseEligible": False,
    }

    tampered = dict(by_id["zorin"], isoInstallerSha256="0" * 64)
    assert module.match_zorin_181_iso_descriptor(tampered)["pinnedDescriptorMatches"] is False


@pytest.mark.parametrize(
    ("distro", "module_name", "fn_name"),
    [
        ("mint", "gaslux_distribution_capabilities", "assess_mint_lifecycle"),
        ("zorin", "gaslux_distribution_capabilities", "assess_zorin_lifecycle"),
        ("zorin", "gaslux_candidate_handoff", "assess_zorin_lifecycle"),
        ("cachyos", "gaslux_distribution_capabilities", "assess_cachyos_lifecycle"),
        ("cachyos", "gaslux_cachyos_preflight", "assess_cachyos_lifecycle"),
        ("popos", "gaslux_distribution_capabilities", "assess_popos_lifecycle"),
        ("popos", "gaslux_popos_preflight", "assess_popos_lifecycle"),
        ("q4os", "gaslux_distribution_capabilities", "assess_q4os_lifecycle"),
        ("q4os", "gaslux_q4os_preflight", "assess_q4os_lifecycle"),
        ("bazzite", "gaslux_distribution_capabilities", "assess_bazzite_lifecycle"),
        ("bazzite", "gaslux_bazzite_preflight", "assess_bazzite_lifecycle"),
    ],
)
def test_per_distro_lifecycle_helpers_delegate_and_stay_fail_closed(distro, module_name, fn_name):
    import sys

    sys.path.insert(0, str(ROOT / "assets/live"))
    mod = __import__(module_name)
    res = getattr(mod, fn_name)({"source-authenticity": True})
    assert res["backend"] == distro
    assert "install" in res["missingGates"]
    assert "source-authenticity" not in res["missingGates"]
    assert res["installationAuthorized"] is False
    assert res["releaseEligible"] is False


# Cross-language JSON type boundary: bool is a subclass of int in Python.
# C# and PowerShell deserialize version as an integer; do not grant a
# capability when Python sees JSON true in place of protocol version 1.
@pytest.mark.parametrize(
    (
        "distribution_id",
        "os_release_id",
        "backend",
        "source",
        "secure_boot",
        "bios",
        "uefi",
        "layouts",
    ),
    [
        (
            "mint",
            "linuxmint",
            "debian-squashfs",
            "casper-squashfs",
            "ms-shim",
            "grub",
            "grub",
            ["bios/mbr", "uefi/gpt"],
        ),
        (
            "zorin",
            "zorin",
            "debian-squashfs",
            "casper-squashfs",
            "ms-shim",
            "grub",
            "grub",
            ["bios/mbr", "uefi/gpt"],
        ),
        (
            "cachyos",
            "cachyos",
            "archiso-cachyos",
            "archiso",
            "unsupported",
            "grub",
            "grub",
            ["uefi/gpt"],
        ),
        (
            "popos",
            "pop",
            "system76",
            "pop-live",
            "unsupported",
            "grub",
            "systemd-boot",
            ["uefi/gpt"],
        ),
        (
            "q4os",
            "q4os",
            "q4os-native",
            "q4os-native-iso",
            "unsupported",
            "grub",
            "grub",
            ["uefi/gpt"],
        ),
        (
            "bazzite",
            "bazzite",
            "fedora-atomic",
            "fedora-atomic-iso",
            "manual-enrollment",
            "none",
            "grub",
            ["uefi/gpt"],
        ),
    ],
)
@pytest.mark.parametrize("bad_version", [True, False, 1.0, "1", None])
def test_capability_version_is_exact_integer_across_live_and_release_generator(
    distribution_id, os_release_id, backend, source, secure_boot, bios, uefi, layouts, bad_version
):
    live = load_helper()
    path = ROOT / "iso-tools/generate-release-metadata.py"
    spec = importlib.util.spec_from_file_location("gaslux_generator_version_type_test", path)
    assert spec is not None and spec.loader is not None
    generator = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(generator)
    schema = json.loads(
        (ROOT / "schemas/distribution-capabilities.schema.json").read_text(encoding="utf-8")
    )
    status = "released" if distribution_id in {"mint", "zorin"} else "lab-only"
    cap = capability(backend, source, secure_boot, bios, uefi, status, layouts)
    Draft202012Validator(schema).validate(cap)
    assert live.validate_capabilities(distribution_id, os_release_id, cap) == (status == "released")
    generator.validate_distribution_capability(distribution_id, os_release_id, cap)
    cap["version"] = bad_version
    if type(bad_version) is bool:
        assert not Draft202012Validator(schema).is_valid(cap)
    with pytest.raises(live.CapabilityError, match="shape"):
        live.validate_capabilities(distribution_id, os_release_id, cap)
    with pytest.raises(ValueError, match="shape/version"):
        generator.validate_distribution_capability(distribution_id, os_release_id, cap)
