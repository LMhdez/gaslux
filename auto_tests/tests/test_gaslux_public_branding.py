from __future__ import annotations

import importlib.util
import json
from pathlib import Path
from typing import Iterator

REPO_ROOT = Path(__file__).parents[2]

BIOS_ISO = "gaslux-installer-bios.iso"
UEFI_ISO = "gaslux-installer-uefi.iso"
WINDOWS_ZIP_TEMPLATE = "GASLUX-{tag}-windows-x64.zip"
WINDOWS_EXE = "GASLUX.exe"


def _read(relative_path: str) -> str:
    return (REPO_ROOT / relative_path).read_text(encoding="utf-8-sig")


def _load_script(name: str, filename: str):
    script = REPO_ROOT / "iso-tools" / filename
    spec = importlib.util.spec_from_file_location(name, script)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _json_strings(value: object) -> Iterator[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from _json_strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from _json_strings(item)


def test_public_artifact_names_are_gaslux_everywhere() -> None:
    assert "<AssemblyName>GASLUX</AssemblyName>" in _read("Libertix.csproj")
    assert "<AssemblyName>GASLUX</AssemblyName>" in _read(
        "Standalone/Libertix.Standalone.csproj"
    )
    assert f'OUTPUT_ISO="{BIOS_ISO}"' in _read("iso/config/defaults.env")
    assert f'OUTPUT_ISO="{UEFI_ISO}"' in _read("iso-uefi/config/defaults.env")
    assert f"/workspace/{BIOS_ISO}" in _read("docker/iso-builder/build-isos.sh")
    assert f"$ROOT_DIR/{BIOS_ISO}" in _read("iso-tools/build-isos-docker.sh")
    assert f"$ROOT_DIR/{UEFI_ISO}" in _read("iso-tools/build-isos-docker.sh")

    packaging_files = (
        ".github/workflows/gaslux-release-metadata.yml",
        "docker/iso-builder/build-isos.sh",
        "iso-tools/build-iso.sh",
        "iso-tools/build-isos-docker.sh",
        "iso-tools/generate-release-metadata.py",
        "iso-tools/publish-release-assets.py",
        "iso-tools/stage-release-metadata.sh",
        "iso-tools/Test-PackagedCatalogue.ps1",
        "auto_tests/app/published_release.py",
    )
    forbidden = (
        "libertix-installer-bios.iso",
        "libertix-installer-uefi.iso",
        "Libertix.exe",
        "Libertix-{tag}-windows-x64.zip",
    )
    for relative_path in packaging_files:
        text = _read(relative_path)
        for old_name in forbidden:
            assert old_name not in text, f"{old_name} still appears in {relative_path}"

    assert "gaslux-installer-$firmware.iso" in _read(
        ".github/workflows/gaslux-release-metadata.yml"
    )
    assert f'GASLUX-$env:TAG-windows-x64.zip' in _read(
        "iso-tools/Test-PackagedCatalogue.ps1"
    )
    assert "GASLUX.exe" in _read("auto_tests/app/published_release.py")
    assert "GASLUX-" in _read("auto_tests/app/published_release.py")


def test_release_metadata_generates_consistent_gaslux_artifacts(tmp_path: Path) -> None:
    module = _load_script("generate_release_metadata_branding", "generate-release-metadata.py")
    config = module.load_config(REPO_ROOT / "release-config.json")
    tag = "a881918"
    commit = tag + "0" * 33
    main_version = config["mainRelease"]["version"]
    files = {
        "bios": tmp_path / BIOS_ISO,
        "uefi": tmp_path / UEFI_ISO,
        "wpf": tmp_path / WINDOWS_ZIP_TEMPLATE.format(tag=tag),
        "main_wpf": tmp_path / WINDOWS_ZIP_TEMPLATE.format(tag=main_version),
        "aria2": tmp_path / "aria2-64.zip",
        "ext4": tmp_path / "ext4-win-driver.exe",
        "grldr": tmp_path / "grldr",
        "grldr_mbr": tmp_path / "grldr.mbr",
    }
    for name, path in files.items():
        path.write_bytes(name.encode())

    dev_catalog, dev_releases = module.generate_metadata(
        config,
        channel="dev",
        tag=tag,
        commit=commit,
        bios_iso=files["bios"],
        uefi_iso=files["uefi"],
        wpf_zip=files["wpf"],
        aria2_archive=files["aria2"],
        ext4_driver=files["ext4"],
        grub4dos_loader=files["grldr"],
        grub4dos_mbr=files["grldr_mbr"],
        published_at="2026-08-10T00:00:00Z",
    )
    main_catalog, main_releases = module.generate_metadata(
        config,
        channel="main",
        tag=main_version,
        commit=commit,
        bios_iso=files["bios"],
        uefi_iso=files["uefi"],
        wpf_zip=files["main_wpf"],
        aria2_archive=files["aria2"],
        ext4_driver=files["ext4"],
        grub4dos_loader=files["grldr"],
        grub4dos_mbr=files["grldr_mbr"],
        published_at="2026-08-10T00:00:00Z",
    )

    for catalog, expected_wpf in (
        (dev_catalog, WINDOWS_ZIP_TEMPLATE.format(tag=tag)),
        (main_catalog, WINDOWS_ZIP_TEMPLATE.format(tag=main_version)),
    ):
        artifacts = catalog["artifacts"]
        assert artifacts["miniIso"]["bios"]["fileName"] == BIOS_ISO
        assert artifacts["miniIso"]["uefi"]["fileName"] == UEFI_ISO
        assert artifacts["wpf"]["fileName"] == expected_wpf
        assert artifacts["miniIso"]["bios"]["url"].endswith("/" + BIOS_ISO)
        assert artifacts["miniIso"]["uefi"]["url"].endswith("/" + UEFI_ISO)
        assert artifacts["wpf"]["url"].endswith("/" + expected_wpf)
        assert "libertix" not in json.dumps(catalog).lower()

    assert dev_releases["latest"]["title"] == f"GASLUX Alpha {tag}"
    assert dev_releases["latest"]["notes"] == (
        f"Automated GASLUX alpha build for commit {tag}."
    )
    assert main_releases["latest"]["title"] == f"GASLUX {main_version}"

    with_old_name = tmp_path / f"Libertix-{tag}.zip"
    with_old_name.write_bytes(b"old")
    try:
        module.generate_metadata(
            config,
            channel="dev",
            tag=tag,
            commit=commit,
            bios_iso=files["bios"],
            uefi_iso=files["uefi"],
            wpf_zip=with_old_name,
            aria2_archive=files["aria2"],
            ext4_driver=files["ext4"],
            grub4dos_loader=files["grldr"],
            grub4dos_mbr=files["grldr_mbr"],
            published_at="2026-08-10T00:00:00Z",
        )
    except ValueError as error:
        assert "GASLUX" in str(error)
    else:
        raise AssertionError("old Libertix archive name was accepted")


def test_public_ui_uses_gaslux_branding() -> None:
    assert 'Title="GASLUX"' in _read("MainWindow.xaml")
    assert '{DynamicResource AboutProjectBody}' in _read("Pages/About.xaml")
    assert "GASLUX" in _read("Resources/Libertix.Translations.json")
    assert "MENU TITLE GASLUX Installer" in _read("iso/boot/isolinux.cfg")
    assert "MENU TITLE GASLUX Installer" in _read("iso-uefi/boot/isolinux.cfg")
    assert 'self.root.title("GASLUX Installer")' in _read("assets/live/libertix-gui.py")
    assert 'text="GASLUX"' in _read("assets/live/libertix-gui.py")
    assert 'brand = gtk.Label(label="GASLUX"' in _read(
        "assets/live/libertix-first-boot-result.py"
    )
    assert '$brand.Text = "GASLUX"' in _read("Scripts/libertix-post-install-result.ps1")
    assert "Name=GASLUX" in _read("assets/plymouth/libertix.plymouth")

    forbidden_ui = (
        'Title="Libertix"',
        "MENU TITLE Libertix",
        'self.root.title("Libertix',
        'text="Libertix"',
        'brand = gtk.Label(label="Libertix"',
        '$brand.Text = "Libertix"',
        "Name=Libertix",
        '"title": "Libertix',
        "Automated Libertix alpha",
    )
    ui_files = (
        "MainWindow.xaml",
        "iso/boot/isolinux.cfg",
        "iso-uefi/boot/isolinux.cfg",
        "assets/live/libertix-gui.py",
        "assets/live/libertix-first-boot-result.py",
        "Scripts/libertix-post-install-result.ps1",
        "assets/plymouth/libertix.plymouth",
        "release-config.json",
        "iso-tools/generate-release-metadata.py",
    )
    for relative_path in ui_files:
        text = _read(relative_path)
        for pattern in forbidden_ui:
            assert pattern not in text, f"{pattern!r} still appears in {relative_path}"

    translations = json.loads(_read("Resources/Libertix.Translations.json"))
    allowed_libertix_references = (
        "based on Libertix",
        "basé sur Libertix",
        "se basa en Libertix",
        "Libertix를 기반으로",
        "LibertixInstallLogs",
        "/run/libertix/install.log",
    )
    for text in _json_strings(translations):
        remainder = text
        for allowed in allowed_libertix_references:
            remainder = remainder.replace(allowed, "")
        assert "libertix" not in remainder.lower(), text
    assert "Welcome to GASLUX!" in set(_json_strings(translations))
    assert any("GASLUX is based on Libertix" in value for value in _json_strings(translations))


def test_live_and_install_party_public_labels_use_gaslux() -> None:
    runner = _read("assets/live/libertix-runner-main.sh")
    assert runner.count(" GASLUX Installer") == 2
    assert "GASLUX diagnostic mode: automatic installation is disabled." in runner
    page = _read("install-party-kit/Server/wwwroot/index.html")
    assert "<title>GASLUX Install Party</title>" in page
    assert "<h1>GASLUX Install Party</h1>" in page
    assert "Libertix Install Party" not in page


def test_compatibility_identifiers_remain_intact() -> None:
    assert 'name: @"Global\\Libertix.Installation"' in _read("App.xaml.cs")
    assert 'Path.Combine(driveRoot, "ProgramData", "Libertix", "UefiRecovery")' in _read(
        "Installation/InstallationTemporaryArtifacts.cs"
    )
    assert 'recoveryTaskExists("LibertixUefiRecovery_" + planId)' in _read(
        "Installation/InstallationTemporaryArtifacts.cs"
    )
    assert 'ServiceName = "LibertixBootGuardian"' in _read("BootGuardian/ServiceHost.cs")
    assert "<AssemblyName>Libertix.BootGuardian</AssemblyName>" in _read(
        "BootGuardian/Libertix.BootGuardian.csproj"
    )
    assert "EFI\\\\Libertix\\\\.libertix-owner" in _read("BootGuardian/BootGuardianEngine.cs")
    assert '"Libertix BIOS Installer {_installationPlan.Runtime.RecoveryRunId}"' in _read(
        "Installation/InstallationEngine.Bios.cs"
    )
    cleanup = _read("assets/live/cleanup-bcd-main.py")
    assert 'owned_bios_prefix = "libertix bios installer "' in cleanup
    assert 'owned_uefi_prefix = "libertix uefi installer "' in cleanup
    assert '"Libertix.Resources.CatalogPublicKey.xml"' in _read(
        "Installation/DistributionCatalogTrust.cs"
    )
    assert "Libertix.InstallationPolicy.json" in _read(
        "Installation/InstallationPolicy.cs"
    )
    assert "EFI/Libertix" in _read("assets/live/gaslux-nobara-efi-adapter.sh")
    assert "X-Libertix-Request" in _read("install-party-kit/Server/Program.cs")
    uefi_engine = _read("Installation/InstallationEngine.Uefi.cs")
    assert 'Equals("GASLUX.exe"' in uefi_engine
    assert 'Equals("Libertix.exe"' in uefi_engine
    recovery_agent = _read("Scripts/libertix-uefi-recovery-agent.ps1")
    assert 'Join-Path $State.PayloadRoot "GASLUX.exe"' in recovery_agent
    assert 'Join-Path $State.PayloadRoot "Libertix.exe"' in recovery_agent
    assert "libertix.diagnostics=1" in _read(
        "Scripts/config/Libertix.LiveGrubMenu.cfg.in"
    )
    assert (REPO_ROOT / "Scripts/config/Libertix.InstallationPolicy.json").is_file()
    assert (REPO_ROOT / "Scripts/libertix-uefi-install.ps1").is_file()
    assert (REPO_ROOT / "Resources/Libertix.Translations.json").is_file()


def test_upstream_attribution_and_licensing_are_preserved() -> None:
    assert "GNU GENERAL PUBLIC LICENSE" in _read("LICENSE")
    assert "Version 3" in _read("LICENSE")
    assert "ekimiateam/libertix" in _read("UPSTREAM-SOURCE.md")
    assert "ekimiateam/libertix" in _read("README.md")
    assert "Original Libertix development" in _read("README.md")
    assert "Libertix" in _read("THIRD_PARTY.md")
    brand = json.loads(_read("docs/brand/metadata.json"))
    assert brand["origin"]["project"] == "Libertix"
    assert brand["origin"]["license"] == "GPL-3.0"
    about = json.loads(_read("Resources/Libertix.Translations.json"))
    about_values = list(_json_strings(about))
    assert any("Libertix" in value for value in about_values)
    about_page = _read("Pages/About.xaml")
    assert "https://ekimia.fr/libertix/" in about_page
    assert "https://github.com/ekimiateam/libertix" in about_page
