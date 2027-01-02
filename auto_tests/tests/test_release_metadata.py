from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import jsonschema
import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

REPO_ROOT = Path(__file__).parents[2]


def load_script(name: str, filename: str):
    script = REPO_ROOT / "iso-tools" / filename
    spec = importlib.util.spec_from_file_location(name, script)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize("partial_draft", [True, False])
def test_release_retry_reuses_verified_assets_and_rejects_conflicts(
    tmp_path, monkeypatch, partial_draft
):
    publisher = load_script("publish_release_assets", "publish-release-assets.py")
    commit = "ab" * 20
    tag = commit[:7]
    filenames = ("gaslux-installer-bios.iso", "gaslux-installer-uefi.iso", f"GASLUX-{tag}-windows-x64.zip")
    files = [tmp_path / name for name in filenames]
    for file in files:
        file.write_bytes(file.name.encode())

    def verified_asset(file):
        digest = hashlib.sha256(file.read_bytes()).hexdigest()
        return {"name": file.name, "state": "uploaded", "digest": f"sha256:{digest}"}

    release = {
        "id": 5, "tag_name": tag, "target_commitish": commit, "prerelease": True,
        "draft": True, "assets": [verified_asset(files[0])] if partial_draft else [],
    }
    writes = []
    created = partial_draft
    lookup_lag = 0

    def api(*args):
        nonlocal created, lookup_lag
        if args[0] == "api":
            if not created or lookup_lag:
                lookup_lag = max(0, lookup_lag - 1)
                return "[[]]"
            return json.dumps([[release]])
        writes.append(args[1])
        if args[1] == "create":
            created = True
            lookup_lag = 1
        elif args[1] == "upload":
            release["assets"].append(verified_asset(Path(args[-1])))
        elif args[1] == "edit":
            release["draft"] = False
        else:
            pytest.fail(f"unexpected release operation {args[1]}")
        return ""

    def remote(*args, **kwargs):
        return "" if release["draft"] else f"{commit}\trefs/tags/{tag}\n"

    monkeypatch.setattr(publisher, "gh", api)
    monkeypatch.setattr(publisher.subprocess, "check_output", remote)
    monkeypatch.setattr(publisher.time, "sleep", lambda _: None)
    publisher.ensure_release("LMhdez/gaslux", tag, commit, "dev", files)
    expected_writes = (
        ["upload", "upload", "edit"]
        if partial_draft
        else ["create", "upload", "upload", "upload", "edit"]
    )
    assert writes == expected_writes
    writes.clear()
    publisher.ensure_release("LMhdez/gaslux", tag, commit, "dev", files)
    assert not writes
    release["assets"][0]["digest"] = "sha256:" + "0" * 64
    with pytest.raises(RuntimeError, match="conflicting asset"):
        publisher.ensure_release("LMhdez/gaslux", tag, commit, "dev", files)
    assert not writes


def test_release_config_matches_schema_and_packages_every_grub_icon() -> None:
    config = json.loads((REPO_ROOT / "release-config.json").read_text(encoding="utf-8"))
    schema = json.loads(
        (REPO_ROOT / "schemas/release-config.schema.json").read_text(encoding="utf-8")
    )
    jsonschema.Draft202012Validator(schema, format_checker=jsonschema.FormatChecker()).validate(
        config
    )

    assert {entry["id"] for entry in config["distributions"]} == {
        "mint",
        "zorin",
        "nobara",
        "cachyos",
        "popos",
    }
    for distribution in config["distributions"]:
        assert (REPO_ROOT / "assets/grub-theme/icons" / f"{distribution['grubIcon']}.png").is_file()


def test_metadata_generator_separates_dev_and_main_channels(tmp_path: Path) -> None:
    module = load_script("generate_release_metadata", "generate-release-metadata.py")
    config = module.load_config(REPO_ROOT / "release-config.json")
    bios = tmp_path / "gaslux-installer-bios.iso"
    uefi = tmp_path / "gaslux-installer-uefi.iso"
    wpf = tmp_path / "GASLUX-a881918-windows-x64.zip"
    aria2 = tmp_path / "aria2-64.zip"
    ext4 = tmp_path / "ext4-win-driver.exe"
    grldr = tmp_path / "grldr"
    grldr_mbr = tmp_path / "grldr.mbr"
    bios.write_bytes(b"bios")
    uefi.write_bytes(b"uefi")
    wpf.write_bytes(b"wpf")
    aria2.write_bytes(b"aria2")
    ext4.write_bytes(b"ext4")
    grldr.write_bytes(b"grldr")
    grldr_mbr.write_bytes(b"grldr.mbr")
    commit = "a881918" + "0" * 33
    main_version = config["mainRelease"]["version"]

    dev_catalog, dev_releases = module.generate_metadata(
        config,
        channel="dev",
        tag="a881918",
        commit=commit,
        bios_iso=bios,
        uefi_iso=uefi,
        wpf_zip=wpf,
        aria2_archive=aria2,
        ext4_driver=ext4,
        grub4dos_loader=grldr,
        grub4dos_mbr=grldr_mbr,
        published_at="2026-08-10T00:00:00Z",
    )
    main_wpf = tmp_path / f"GASLUX-{main_version}-windows-x64.zip"
    main_wpf.write_bytes(wpf.read_bytes())
    main_catalog, main_releases = module.generate_metadata(
        config,
        channel="main",
        tag=main_version,
        commit=commit,
        bios_iso=bios,
        uefi_iso=uefi,
        wpf_zip=main_wpf,
        aria2_archive=aria2,
        ext4_driver=ext4,
        grub4dos_loader=grldr,
        grub4dos_mbr=grldr_mbr,
        published_at="2026-08-10T00:00:00Z",
    )

    assert dev_releases["latest"]["version"] == "dev_a881918"
    assert dev_catalog["artifacts"]["wpf"]["fileName"] == "GASLUX-a881918-windows-x64.zip"
    assert main_catalog["artifacts"]["wpf"]["fileName"] == f"GASLUX-{main_version}-windows-x64.zip"
    assert dev_releases["latest"]["notes"] == ("Automated GASLUX alpha build for commit a881918.")
    assert main_releases["latest"]["version"] == main_version
    assert main_releases["latest"]["notes"] == config["mainRelease"]["notes"]
    assert "/a881918/" in dev_catalog["artifacts"]["miniIso"]["bios"]["url"]
    assert dev_catalog["artifacts"]["miniIso"]["uefi"]["url"].startswith(
        "https://github.com/LMhdez/gaslux/releases/download/a881918/"
    )
    assert dev_releases["latest"]["releaseUrl"] == (
        "https://github.com/LMhdez/gaslux/releases/tag/a881918"
    )
    assert f"/{main_version}/" in main_catalog["artifacts"]["miniIso"]["bios"]["url"]
    assert main_catalog["artifacts"]["miniIso"]["uefi"]["url"].startswith(
        f"https://github.com/LMhdez/gaslux/releases/download/{main_version}/"
    )
    assert "ekimiateam/libertix" not in json.dumps(dev_catalog)
    assert "ekimiateam/libertix" not in json.dumps(dev_releases)
    assert "ekimiateam/libertix" not in json.dumps(main_catalog)
    assert "ekimiateam/libertix" not in json.dumps(main_releases)
    assert (
        dev_catalog["artifacts"]["miniIso"]["bios"]["sha256"]
        == main_catalog["artifacts"]["miniIso"]["bios"]["sha256"]
    )
    assert (
        dev_catalog["distributions"][0]["isoInstallerSha256"]
        == config["distributions"][0]["isoInstallerSha256"]
    )
    assert "isoUrl" not in dev_catalog["distributions"][0]
    assert dev_catalog["artifacts"]["support"]["aria2Archive"]["url"] == "aria2-64.zip"


def test_lifecycle_product_and_harness_select_the_same_stable_channel(tmp_path: Path) -> None:
    """Regression: the lifecycle product must not keep the dev placeholder.

    A product stamped dev_0000000 selects the dev channel and a stale dev
    mini-ISO, while the harness verifies the signed main release metadata.
    The product build must stamp release-config.json's mainRelease.version and
    the harness must verify that same signed channel and version.
    """
    module = load_script("generate_release_metadata_channel", "generate-release-metadata.py")
    config = module.load_config(REPO_ROOT / "release-config.json")
    main_version = config["mainRelease"]["version"]
    assert module.VERSION_PATTERN.fullmatch(main_version)
    # ApplicationBuild maps a stable version to the main channel and only a
    # dev_<sha7> version to the dev channel.
    assert not main_version.startswith("dev_")

    workflow = (REPO_ROOT / ".github" / "workflows" / "gaslux-agent-lifecycle-research.yml").read_text(
        encoding="utf-8"
    )
    product = workflow.split("\n  product_candidate_build:\n", 1)[1].split(
        "\n  full-installed-lifecycle:\n", 1
    )[0]
    stamp = product.split(
        "      - name: Stamp the product with the published stable version\n", 1
    )[1].split("      - name: Compile the Gaslux WPF installer at the candidate SHA\n", 1)[0]
    assert "release-config.json" in stamp
    assert "mainRelease.version" in stamp
    assert main_version not in stamp
    for assembly in ("Properties\\AssemblyInfo.cs", "Standalone\\AssemblyInfo.cs"):
        assert assembly in stamp
    # The manifest keeps the real candidate identity, not the release commit.
    assert "candidate_sha = $env:CANDIDATE_SHA" in product

    lifecycle = workflow.split("\n  full-installed-lifecycle:\n", 1)[1]
    assert "expected_channel=main" in lifecycle
    assert "releases.json" in lifecycle
    assert "gaslux/${expected_channel}/v2/releases.json" in lifecycle
    assert 'test "$verified_channel" = "$expected_channel"' in lifecycle
    assert 'test "$verified_version" = "$stable_version"' in lifecycle


def test_versioned_support_artifacts_match_the_shared_catalog() -> None:
    module = load_script("prepare_support_artifacts", "prepare-support-artifacts.py")
    catalog_path = REPO_ROOT / "Scripts/config/Libertix.Artifacts.json"
    artifacts = module.load_support_artifacts(catalog_path)

    assert {artifact.file_name for artifact in artifacts} == {
        "aria2-64.zip",
        "ext4-win-driver.exe",
        "grldr",
        "grldr.mbr",
    }
    for artifact in artifacts:
        path = REPO_ROOT / "auto_tests/app/filepool" / artifact.file_name
        assert path.is_file()
        assert module.file_sha256(path) == artifact.sha256


def test_signer_rejects_a_key_that_is_not_the_application_key(tmp_path: Path) -> None:
    module = load_script("sign_release_metadata", "sign-release-metadata.py")
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    private_path = tmp_path / "private.pem"
    private_path.write_bytes(
        private_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    manifest = tmp_path / "catalog.json"
    manifest.write_text('{"schemaVersion":1}\n', encoding="utf-8")

    try:
        module.sign_files(
            private_path,
            REPO_ROOT / "Scripts/config/Libertix.CatalogPublicKey.xml",
            [manifest],
        )
    except ValueError as error:
        assert "does not match" in str(error)
    else:
        raise AssertionError("a foreign private key was accepted")


def test_versioned_catalog_signature_is_pkcs1_sha256() -> None:
    module = load_script("sign_release_metadata_fixture", "sign-release-metadata.py")
    manifest = REPO_ROOT / "auto_tests/app/filepool/catalog.json"
    signature = base64.b64decode(
        (REPO_ROOT / "auto_tests/app/filepool/catalog.json.sig")
        .read_text(encoding="ascii")
        .strip(),
        validate=True,
    )
    public_numbers = module.load_application_public_numbers(
        REPO_ROOT / "Scripts/config/Libertix.CatalogPublicKey.xml"
    )
    public_numbers.public_key().verify(
        signature,
        manifest.read_bytes(),
        padding.PKCS1v15(),
        hashes.SHA256(),
    )


def test_installer_iso_provenance_separates_distro_iso_and_enforces_commit_binding(tmp_path: Path) -> None:
    import sys

    runner_path = REPO_ROOT / "auto_tests/tools/gaslux_vm_lifecycle_runner.py"
    spec = importlib.util.spec_from_file_location("lifecycle_runner_prov", runner_path)
    assert spec is not None and spec.loader is not None
    runner = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = runner
    spec.loader.exec_module(runner)

    mint_sha = "a" * 64
    mini_sha = "b" * 64
    head = "1019a7c" + "0" * 33

    # Stale upstream 63ffbc4 build must fail closed.
    stale = runner._extract_installer_iso_provenance(
        [{"phase": "linux_install_handoff", "qmp_error": "build=20261101-212606-63ffbc4"}],
        distro_iso_sha256=mint_sha,
        candidate_head=head,
        base_sha=None,
    )
    assert stale["distro_iso_sha256"] == mint_sha
    assert stale["installer_mini_iso_sha256"] is None
    assert stale["matches_authorized_commit"] is False
    assert stale["verified"] is False

    # Missing mini-ISO digest must NOT fall back to distro_iso_sha256.
    missing_mini = runner._extract_installer_iso_provenance(
        [
            {
                "phase": "linux_install_handoff",
                "qmp_error": f"build=20261228-102000-1019a7c source_commit={head}",
            }
        ],
        distro_iso_sha256=mint_sha,
        candidate_head=head,
        base_sha=None,
    )
    assert missing_mini["installer_mini_iso_sha256"] is None
    assert missing_mini["matches_authorized_commit"] is False
    assert missing_mini["verified"] is False

    # Short build suffix WITHOUT full 40-char source_commit must fail closed.
    short_only = runner._extract_installer_iso_provenance(
        [
            {
                "phase": "linux_install_handoff",
                "qmp_error": f"build=20261228-102000-1019a7c LIBERTIX_MINI_ISO_SHA256={mini_sha}",
            }
        ],
        distro_iso_sha256=mint_sha,
        candidate_head=head,
        base_sha=None,
    )
    assert short_only["full_commit_match"] is False
    assert short_only["verified"] is False

    # Colliding distro and mini-ISO digests must fail closed.
    colliding = runner._extract_installer_iso_provenance(
        [
            {
                "phase": "linux_install_handoff",
                "qmp_error": (
                    f"build=20261228-102000-1019a7c source_commit={head} "
                    f"LIBERTIX_MINI_ISO_SHA256={mint_sha}"
                ),
            }
        ],
        distro_iso_sha256=mint_sha,
        candidate_head=head,
        base_sha=None,
    )
    assert colliding["verified"] is False

    # Digest mismatch against authenticated plan distribution.liveIsoSha256 must fail closed.
    wrong_catalog = runner._extract_installer_iso_provenance(
        [
            {
                "phase": "linux_install_handoff",
                "qmp_error": (
                    f"build=20261228-102000-1019a7c source_commit={head} "
                    f"LIBERTIX_MINI_ISO_SHA256={mini_sha}"
                ),
            }
        ],
        distro_iso_sha256=mint_sha,
        candidate_head=head,
        base_sha=None,
        product_report={
            "plan": {
                "distribution": {
                    "liveIsoSha256": "f" * 64,
                    "installerIsoSha256": mint_sha,
                }
            }
        },
    )
    assert wrong_catalog["matches_plan_live_iso_sha256"] is False
    assert wrong_catalog["verified"] is False

    # Missing authenticated plan liveIsoSha256 must fail closed (no unauthenticated pass).
    no_plan_digest = runner._extract_installer_iso_provenance(
        [
            {
                "phase": "linux_install_handoff",
                "qmp_error": (
                    f"build=20261228-102000-1019a7c source_commit={head} "
                    f"LIBERTIX_MINI_ISO_SHA256={mini_sha}"
                ),
            }
        ],
        distro_iso_sha256=mint_sha,
        candidate_head=head,
        base_sha=None,
    )
    assert no_plan_digest["plan_live_iso_sha256"] is None
    assert no_plan_digest["matches_plan_live_iso_sha256"] is False
    assert no_plan_digest["verified"] is False

    observed_serial = tmp_path / "handoff.serial"
    observed_serial.write_text(
        f"LIBERTIX stage=140-install-bootloader build=20261228-102000-1019a7c source_commit={head}\n",
        encoding="utf-8",
    )
    # Protected main run (candidate_head=None, base_sha=<commit>) must verify when bound to plan.
    main_ok = runner._extract_installer_iso_provenance(
        [
            {
                "phase": "linux_install_handoff",
                "serial_log": str(observed_serial),
            }
        ],
        distro_iso_sha256=mint_sha,
        candidate_head=None,
        base_sha=head,
        expected_source_commit=head,
        product_report={
            "installer_mini_iso_sha256": mini_sha,
            "installer_mini_iso_source_commit": head,
            "windows_install_log_sha256": "1" * 64,
            "plan": {
                "distribution": {
                    "liveIsoSha256": mini_sha,
                    "installerIsoSha256": mint_sha,
                }
            }
        },
    )
    assert main_ok["authorized_source_commit"] == head
    assert main_ok["embedded_source_commit"] == head
    assert main_ok["full_commit_match"] is True
    assert main_ok["plan_live_iso_sha256"] == mini_sha
    assert main_ok["installer_mini_iso_sha256"] == mini_sha
    assert main_ok["distro_iso_sha256"] == mint_sha
    assert main_ok["matches_plan_live_iso_sha256"] is True
    assert main_ok["verified"] is True

    # Conflicting candidate_head vs product_report.candidate_sha must fail closed.
    conflict = runner._extract_installer_iso_provenance(
        [
            {
                "phase": "linux_install_handoff",
                "qmp_error": (
                    f"build=20261228-102000-1019a7c source_commit={head} "
                    f"LIBERTIX_MINI_ISO_SHA256={mini_sha}"
                ),
            }
        ],
        distro_iso_sha256=mint_sha,
        candidate_head=head,
        base_sha="c" * 40,
        product_report={
            "candidate_sha": "d" * 40,
            "plan": {
                "distribution": {
                    "liveIsoSha256": mini_sha,
                    "installerIsoSha256": mint_sha,
                }
            },
        },
    )
    assert conflict["commit_conflict"] is True
    assert conflict["verified"] is False

    # Genuine cross-OS evidence transport: Windows log line read from
    # documents["windows_install_log"] -> verify_executed_product() ->
    # product_report["installer_mini_iso_sha256"] -> _extract_installer_iso_provenance()
    # paired with Linux serial source_commit/build.
    import base64 as _b64
    import hashlib as _hl

    tx_id = "a" * 32
    gib = 1024**3
    plan_doc = {
        "schemaVersion": 5,
        "planId": tx_id,
        "firmware": "uefi",
        "distribution": {
            "id": "mint",
            "liveIsoSha256": mini_sha,
            "installerIsoSha256": mint_sha,
        },
        "runtime": {"recoveryRunId": tx_id},
        "disk": {
            "number": 0,
            "sizeBytes": 100 * gib,
            "logicalSectorSizeBytes": 512,
            "partitionStyle": "GPT",
            "windows": {"number": 3, "offsetBytes": 1 << 20, "sizeBytes": 60 * gib},
            "boot": {"number": 1, "offsetBytes": 60 * gib + (1 << 20), "sizeBytes": 100 << 20},
            "recovery": {"number": 4, "offsetBytes": 61 * gib, "sizeBytes": gib},
            "installer": {
                "finalOffsetBytes": 62 * gib,
                "finalSizeBytes": 32 * gib,
                "stagingSizeBytes": 34 * gib,
                "resizeMode": "windows-online",
            },
        },
        "allocation": {"sizeBytes": 100 * gib},
    }
    state_doc = {"planId": tx_id, "status": "in-progress"}
    baseline_doc = {"planId": tx_id}
    plan_raw = json.dumps(plan_doc).encode("utf-8")
    state_raw = json.dumps(state_doc).encode("utf-8")
    baseline_raw = json.dumps(baseline_doc).encode("utf-8")
    ack = {"schemaVersion": 1, "sequence": 2, "transactionId": tx_id}
    ack_raw = json.dumps(ack, separators=(",", ":")).encode("utf-8")
    win_log_text = json.dumps({
        "schemaVersion": 1, "transactionId": tx_id, "miniIsoSha256": mini_sha,
        "sourceCommit": head,
    })
    transaction_text = json.dumps({"RecoveryRunId": tx_id})
    docs = {
        "plan": {"name": "installation-plan.json", "sha256": _hl.sha256(plan_raw).hexdigest(), "text": plan_raw.decode("utf-8")},
        "state": {"name": "installation-state.json", "sha256": _hl.sha256(state_raw).hexdigest(), "text": state_raw.decode("utf-8")},
        "baseline": {"name": "storage-before-installation.json", "sha256": _hl.sha256(baseline_raw).hexdigest(), "text": baseline_raw.decode("utf-8")},
        "transaction": {"sha256": _hl.sha256(transaction_text.encode()).hexdigest(), "text": transaction_text},
        "windows_install_log": {"name": "windows-install-media.json", "sha256": _hl.sha256(win_log_text.encode("utf-8")).hexdigest(), "text": win_log_text},
    }
    product_run = {
        "executed": True,
        "transaction_id": tx_id,
        "exe_sha256": "e" * 64,
        "sequence": 2,
        "product_exit_code": 0,
        "ack_consumed": True,
        "stages": ["compatibility-running", "reboot-ready"],
        "ack": ack,
        "ack_sha256": _hl.sha256(ack_raw).hexdigest(),
        "ack_raw_b64": _b64.b64encode(ack_raw).decode("ascii"),
        "plan_sha256": docs["plan"]["sha256"],
        "ledger_sha256": docs["state"]["sha256"],
        "baseline_sha256": docs["baseline"]["sha256"],
        "transaction_sha256": docs["transaction"]["sha256"],
        "media_log_sha256": docs["windows_install_log"]["sha256"],
        "observation": {"recoveryRunId": tx_id},
    }
    verified_report = runner.verify_executed_product(
        product_run,
        docs,
        expected_exe_sha256="e" * 64,
        expected_distro="mint",
        expected_source_commit=head,
        expected_distro_iso_sha256=mint_sha,
        disk_size_bytes=100 * gib,
    )
    assert verified_report["installer_mini_iso_sha256"] == mini_sha

    # Linux handoff carries ONLY Linux build/source_commit (never Windows log text).
    e2e_transport = runner._extract_installer_iso_provenance(
        [
            {
                "phase": "linux_install_handoff",
                "serial_log": str(observed_serial),
            }
        ],
        distro_iso_sha256=mint_sha,
        candidate_head=None,
        base_sha=head,
        expected_source_commit=head,
        product_report=verified_report,
    )
    assert e2e_transport["installer_mini_iso_sha256"] == mini_sha
    assert e2e_transport["plan_live_iso_sha256"] == mini_sha
    assert e2e_transport["verified"] is True

    # Changed bytes must fail even when the offline document supplies its own hash.
    bad_log_text = f"GASLUX UEFI ISO SHA256: {'9' * 64}\n"
    docs["windows_install_log"] = {
        "name": "gaslux-exe-bad.log",
        "sha256": _hl.sha256(bad_log_text.encode("utf-8")).hexdigest(),
        "text": bad_log_text,
    }
    try:
        runner.verify_executed_product(
            product_run,
            docs,
            expected_exe_sha256="e" * 64,
            expected_distro="mint",
        expected_source_commit=head,
        expected_distro_iso_sha256=mint_sha,
            disk_size_bytes=100 * gib,
        )
    except runner.HarnessError as error:
        assert "digest differs" in str(error)
    else:
        raise AssertionError("mismatched Windows install log mini-ISO SHA-256 was accepted")


def test_end_to_end_release_pipeline_with_disposable_key(tmp_path: Path) -> None:
    prep = load_script("prepare_support_e2e", "prepare-support-artifacts.py")
    gen = load_script("generate_meta_e2e", "generate-release-metadata.py")
    signer = load_script("sign_meta_e2e", "sign-release-metadata.py")

    support_dir = tmp_path / "support"
    staged = prep.stage_support_artifacts(
        REPO_ROOT / "Scripts/config/Libertix.Artifacts.json",
        REPO_ROOT / "auto_tests/app/filepool",
        support_dir,
    )
    assert len(staged) == 4

    bios = tmp_path / "gaslux-installer-bios.iso"
    uefi = tmp_path / "gaslux-installer-uefi.iso"
    wpf = tmp_path / "GASLUX-a881918-windows-x64.zip"
    bios.write_bytes(b"bios-e2e")
    uefi.write_bytes(b"uefi-e2e")
    wpf.write_bytes(b"wpf-e2e")
    commit = "a881918" + "0" * 33

    config = gen.load_config(REPO_ROOT / "release-config.json")
    catalog, releases = gen.generate_metadata(
        config,
        channel="dev",
        tag="a881918",
        commit=commit,
        bios_iso=bios,
        uefi_iso=uefi,
        wpf_zip=wpf,
        aria2_archive=support_dir / "aria2-64.zip",
        ext4_driver=support_dir / "ext4-win-driver.exe",
        grub4dos_loader=support_dir / "grldr",
        grub4dos_mbr=support_dir / "grldr.mbr",
        published_at="2026-12-28T11:00:00Z",
    )
    out = tmp_path / "meta"
    gen.write_json(out / "catalog.json", catalog)
    gen.write_json(out / "releases.json", releases)

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    nums = private_key.public_key().public_numbers()
    pub_xml = (
        "<RSAKeyValue><Modulus>"
        + base64.b64encode(nums.n.to_bytes((nums.n.bit_length() + 7) // 8, "big")).decode("ascii")
        + "</Modulus><Exponent>"
        + base64.b64encode(nums.e.to_bytes((nums.e.bit_length() + 7) // 8, "big")).decode("ascii")
        + "</Exponent></RSAKeyValue>"
    )
    priv_path = tmp_path / "disp-priv.pem"
    pub_path = tmp_path / "disp-pub.xml"
    priv_path.write_bytes(
        private_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    pub_path.write_text(pub_xml, encoding="utf-8")

    signer.sign_files(priv_path, pub_path, [out / "catalog.json", out / "releases.json"])
    for name in ("catalog.json", "releases.json"):
        sig = base64.b64decode((out / f"{name}.sig").read_text(encoding="ascii").strip(), validate=True)
        private_key.public_key().verify(
            sig, (out / name).read_bytes(), padding.PKCS1v15(), hashes.SHA256()
        )
    assert "LMhdez/gaslux" in (out / "catalog.json").read_text(encoding="utf-8")
    assert "ekimiateam/libertix" not in (out / "catalog.json").read_text(encoding="utf-8")


def test_tampered_catalog_payload_fails_signature_verification() -> None:
    module = load_script("sign_release_metadata_tamper", "sign-release-metadata.py")
    manifest = (REPO_ROOT / "auto_tests/app/filepool/catalog.json").read_bytes()
    tampered = manifest + b" "
    signature = base64.b64decode(
        (REPO_ROOT / "auto_tests/app/filepool/catalog.json.sig")
        .read_text(encoding="ascii")
        .strip(),
        validate=True,
    )
    public_numbers = module.load_application_public_numbers(
        REPO_ROOT / "Scripts/config/Libertix.CatalogPublicKey.xml"
    )
    try:
        public_numbers.public_key().verify(
            signature, tampered, padding.PKCS1v15(), hashes.SHA256()
        )
    except Exception:
        pass
    else:
        raise AssertionError("tampered catalog payload passed signature verification")

def test_publish_release_pages_writes_v2_without_touching_legacy(tmp_path: Path) -> None:
    prep = load_script("prepare_support_v2", "prepare-support-artifacts.py")
    gen = load_script("generate_meta_v2", "generate-release-metadata.py")
    signer = load_script("sign_meta_v2", "sign-release-metadata.py")

    work = tmp_path / "work"
    work.mkdir()
    repo = work / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "Test"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "test@example.invalid"], check=True)
    (repo / "history.txt").write_text("parent\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "history.txt"], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "parent"], check=True)
    parent_commit = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()
    (repo / "history.txt").write_text("source\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "commit", "-qam", "source"], check=True)
    source_commit = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()

    remote = work / "remote.git"
    subprocess.run(["git", "init", "-q", "--bare", str(remote)], check=True)
    seed = work / "seed"
    seed.mkdir()
    subprocess.run(["git", "init", "-q", str(seed)], check=True)
    subprocess.run(["git", "-C", str(seed), "config", "user.name", "Test"], check=True)
    subprocess.run(["git", "-C", str(seed), "config", "user.email", "test@example.invalid"], check=True)
    legacy = seed / "dev"
    legacy.mkdir()
    legacy_releases = json.dumps({"schemaVersion": 1, "channel": "dev", "latest": {"commit": parent_commit}}).encode()
    legacy_files = {
        "releases.json": legacy_releases,
        "catalog.json": b'{"legacy":true}\n',
        "aria2-64.zip": b"legacy-support",
    }
    for name, content in legacy_files.items():
        (legacy / name).write_bytes(content)
    subprocess.run(["git", "-C", str(seed), "add", "dev"], check=True)
    subprocess.run(["git", "-C", str(seed), "commit", "-q", "-m", "legacy"], check=True)
    subprocess.run(["git", "-C", str(seed), "push", "-q", str(remote), "HEAD:refs/heads/gh-pages"], check=True)

    support_dir = tmp_path / "support"
    staged = prep.stage_support_artifacts(
        REPO_ROOT / "Scripts/config/Libertix.Artifacts.json",
        REPO_ROOT / "auto_tests/app/filepool",
        support_dir,
    )
    assert len(staged) == 4
    bios = tmp_path / "gaslux-installer-bios.iso"
    uefi = tmp_path / "gaslux-installer-uefi.iso"
    wpf = tmp_path / f"GASLUX-{source_commit[:7]}-windows-x64.zip"
    bios.write_bytes(b"bios-v2")
    uefi.write_bytes(b"uefi-v2")
    wpf.write_bytes(b"wpf-v2")
    config = gen.load_config(REPO_ROOT / "release-config.json")
    catalog, releases = gen.generate_metadata(
        config,
        channel="dev",
        tag=source_commit[:7],
        commit=source_commit,
        bios_iso=bios,
        uefi_iso=uefi,
        wpf_zip=wpf,
        aria2_archive=support_dir / "aria2-64.zip",
        ext4_driver=support_dir / "ext4-win-driver.exe",
        grub4dos_loader=support_dir / "grldr",
        grub4dos_mbr=support_dir / "grldr.mbr",
        published_at="2026-12-28T11:00:00Z",
    )
    metadata = tmp_path / "meta"
    gen.write_json(metadata / "catalog.json", catalog)
    gen.write_json(metadata / "releases.json", releases)
    for name in ("aria2-64.zip", "ext4-win-driver.exe", "grldr", "grldr.mbr"):
        shutil.copyfile(support_dir / name, metadata / name)
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    nums = private_key.public_key().public_numbers()
    pub_xml = (
        "<RSAKeyValue><Modulus>"
        + base64.b64encode(nums.n.to_bytes((nums.n.bit_length() + 7) // 8, "big")).decode("ascii")
        + "</Modulus><Exponent>"
        + base64.b64encode(nums.e.to_bytes((nums.e.bit_length() + 7) // 8, "big")).decode("ascii")
        + "</Exponent></RSAKeyValue>"
    )
    private_path = tmp_path / "lab-private.pem"
    public_path = tmp_path / "lab-public.xml"
    private_path.write_bytes(
        private_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    public_path.write_text(pub_xml, encoding="utf-8")
    signer.sign_files(private_path, public_path, [metadata / "catalog.json", metadata / "releases.json"])
    env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    env["PATH"] = str(Path(sys.executable).parent) + os.pathsep + env.get("PATH", "")
    env.update({
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_NO_LAZY_FETCH": "1",
        "HOME": str(tmp_path),
    })
    (repo / "iso-tools").symlink_to(REPO_ROOT / "iso-tools")
    (repo / "Scripts").symlink_to(REPO_ROOT / "Scripts")
    command = [
        "bash", "iso-tools/publish-release-pages.sh", "dev", source_commit,
        str(metadata), str(repo), str(remote), str(public_path),
    ]
    subprocess.run(command, cwd=repo, env=env, check=True)
    for name, content in legacy_files.items():
        assert subprocess.check_output(
            ["git", "--git-dir", str(remote), "show", f"refs/heads/gh-pages:dev/{name}"]
        ) == content
    for name in ("catalog.json", "releases.json", "aria2-64.zip", "ext4-win-driver.exe", "grldr", "grldr.mbr"):
        assert subprocess.check_output(
            ["git", "--git-dir", str(remote), "show", f"refs/heads/gh-pages:dev/v2/{name}"]
        ) == (metadata / name).read_bytes()
    first_sha = subprocess.check_output(["git", "--git-dir", str(remote), "rev-parse", "refs/heads/gh-pages"], text=True).strip()
    subprocess.run(command, cwd=repo, env=env, check=True)
    second_sha = subprocess.check_output(["git", "--git-dir", str(remote), "rev-parse", "refs/heads/gh-pages"], text=True).strip()
    assert second_sha == first_sha


def test_invalid_download_url_rejected_by_config_validator(tmp_path: Path) -> None:
    """Regression: invalid download URLs must be rejected by the config validator.

    Reproduces the corrupted-catalogue blocker: the published dev catalogue
    contained GASLOX instead of GASLUX in the Windows download URL, an
    incorrect archive filename, and corrupted Zorin metadata (zormin, rorin).
    The validator must reject non-HTTPS, malformed, or brand-mismatched URLs.
    """
    module = load_script("generate_release_metadata", "generate-release-metadata.py")
    config = json.loads((REPO_ROOT / "release-config.json").read_text(encoding="utf-8"))

    # Non-HTTPS imageUrl must be rejected
    bad_config = json.loads(json.dumps(config))
    bad_config["distributions"][0]["imageUrl"] = "http://example.com/img.png"
    bad_path = tmp_path / "bad-http.json"
    bad_path.write_text(json.dumps(bad_config), encoding="utf-8")
    with pytest.raises(ValueError, match="imageUrl must use HTTPS"):
        module.load_config(bad_path)

    # Non-HTTPS isoInstaller must be rejected
    bad_config2 = json.loads(json.dumps(config))
    bad_config2["distributions"][0]["isoInstaller"] = "http://example.com/iso.iso"
    bad_path2 = tmp_path / "bad-iso-http.json"
    bad_path2.write_text(json.dumps(bad_config2), encoding="utf-8")
    with pytest.raises(ValueError, match="isoInstaller must use HTTPS"):
        module.load_config(bad_path2)

    # Invalid osReleaseId (zormin) must be rejected by IDENTIFIER_PATTERN
    bad_config3 = json.loads(json.dumps(config))
    bad_config3["distributions"][1]["osReleaseId"] = "zormin!"
    bad_path3 = tmp_path / "bad-osrelease.json"
    bad_path3.write_text(json.dumps(bad_config3), encoding="utf-8")
    with pytest.raises(ValueError, match="osReleaseId is invalid"):
        module.load_config(bad_path3)

    # Invalid grubIcon (rorin) must be rejected
    bad_config4 = json.loads(json.dumps(config))
    bad_config4["distributions"][1]["grubIcon"] = "rorin!"
    bad_path4 = tmp_path / "bad-grubicon.json"
    bad_path4.write_text(json.dumps(bad_config4), encoding="utf-8")
    with pytest.raises(ValueError, match="grubIcon is invalid"):
        module.load_config(bad_path4)

    # Invalid isoInstallerFileName (zormin.iso with bad chars) must be rejected
    bad_config5 = json.loads(json.dumps(config))
    bad_config5["distributions"][1]["isoInstallerFileName"] = "zormin!.iso"
    bad_path5 = tmp_path / "bad-isofilename.json"
    bad_path5.write_text(json.dumps(bad_config5), encoding="utf-8")
    with pytest.raises(ValueError, match="isoInstallerFileName is invalid"):
        module.load_config(bad_path5)


def test_stale_mini_iso_source_commit_fails_provenance(tmp_path: Path) -> None:
    """Regression: published mini-ISO built at a stale commit must fail provenance.

    Reproduces the product_provenance_failed blocker: the dev catalog on
    GitHub Pages pointed to a mini-ISO whose embedded libertix-source-commit
    (983382f7...) did not match the authorized source commit (8a4ee7cb...).
    """
    import sys

    runner_path = REPO_ROOT / "auto_tests/tools/gaslux_vm_lifecycle_runner.py"
    spec = importlib.util.spec_from_file_location("lifecycle_runner_stale", runner_path)
    assert spec is not None and spec.loader is not None
    runner = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = runner
    spec.loader.exec_module(runner)

    authorized = "8" * 40  # 8a4ee7cb... (current main)
    stale_embedded = "9" * 40  # 983382f7... (old published mini-ISO)
    mint_sha = "a" * 64
    mini_sha = "b" * 64

    # Use a temp file for the serial log
    import tempfile, os
    fd, serial_path = tempfile.mkstemp()
    os.close(fd)
    with open(serial_path, "w") as f:
        f.write(
            f"LIBERTIX stage=140-install-bootloader build=20261230-000000-983382f "
            f"source_commit={stale_embedded}\n"
        )

    result = runner._extract_installer_iso_provenance(
        [{"phase": "linux_install_handoff", "serial_log": serial_path}],
        distro_iso_sha256=mint_sha,
        candidate_head=None,
        base_sha=authorized,
        expected_source_commit=authorized,
        product_report={
            "installer_mini_iso_sha256": mini_sha,
            "installer_mini_iso_source_commit": stale_embedded,
            "windows_install_log_sha256": "1" * 64,
            "plan": {
                "distribution": {
                    "liveIsoSha256": mini_sha,
                    "installerIsoSha256": mint_sha,
                }
            },
        },
    )

    os.unlink(serial_path)

    assert result["embedded_source_commit"] == stale_embedded
    assert result["authorized_source_commit"] == authorized
    assert result["full_commit_match"] is False
    assert result["matches_authorized_commit"] is False
    assert result["verified"] is False


def test_harness_revision_newer_than_published_release_uses_signed_commit(tmp_path: Path) -> None:
    """Regression: when harness HEAD is newer than the published release commit,
    authorized_source_commit must be resolved from signed release metadata, not
    from the harness (base) SHA.  This is the core fix from PR #809.
    """
    import sys

    runner_path = REPO_ROOT / "auto_tests/tools/gaslux_vm_lifecycle_runner.py"
    spec = importlib.util.spec_from_file_location("lifecycle_runner_newer", runner_path)
    assert spec is not None and spec.loader is not None
    runner = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = runner
    spec.loader.exec_module(runner)

    published_commit = "7" * 40  # published release commit
    harness_sha = "c" * 40  # newer harness HEAD
    mint_sha = "a" * 64
    mini_sha = "b" * 64

    import tempfile, os
    fd, serial_path = tempfile.mkstemp()
    os.close(fd)
    with open(serial_path, "w") as f:
        f.write(
            f"LIBERTIX stage=140-install-bootloader build=20261231-000000-{published_commit[:7]} "
            f"source_commit={published_commit}\n"
        )

    result = runner._extract_installer_iso_provenance(
        [{"phase": "linux_install_handoff", "serial_log": serial_path}],
        distro_iso_sha256=mint_sha,
        candidate_head=None,
        base_sha=harness_sha,
        expected_source_commit=published_commit,
        product_report={
            "installer_mini_iso_sha256": mini_sha,
            "installer_mini_iso_source_commit": published_commit,
            "windows_install_log_sha256": "1" * 64,
            "plan": {
                "distribution": {
                    "liveIsoSha256": mini_sha,
                    "installerIsoSha256": mint_sha,
                }
            },
        },
    )

    os.unlink(serial_path)

    assert result["authorized_source_commit"] == published_commit
    assert result["base_sha"] == harness_sha
    assert result["embedded_source_commit"] == published_commit
    assert result["full_commit_match"] is True
    assert result["matches_authorized_commit"] is True
    assert result["verified"] is True


def test_subsequent_release_with_different_commit_verifies(tmp_path: Path) -> None:
    """Regression: a subsequent release published with a different commit must
    be handled correctly — authorized_source_commit follows the new commit.
    """
    import sys

    runner_path = REPO_ROOT / "auto_tests/tools/gaslux_vm_lifecycle_runner.py"
    spec = importlib.util.spec_from_file_location("lifecycle_runner_subsequent", runner_path)
    assert spec is not None and spec.loader is not None
    runner = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = runner
    spec.loader.exec_module(runner)

    new_commit = "d" * 40  # subsequent release commit (different from previous)
    harness_sha = "c" * 40
    mint_sha = "a" * 64
    mini_sha = "b" * 64

    import tempfile, os
    fd, serial_path = tempfile.mkstemp()
    os.close(fd)
    with open(serial_path, "w") as f:
        f.write(
            f"LIBERTIX stage=140-install-bootloader build=20270101-000000-{new_commit[:7]} "
            f"source_commit={new_commit}\n"
        )

    result = runner._extract_installer_iso_provenance(
        [{"phase": "linux_install_handoff", "serial_log": serial_path}],
        distro_iso_sha256=mint_sha,
        candidate_head=None,
        base_sha=harness_sha,
        expected_source_commit=new_commit,
        product_report={
            "installer_mini_iso_sha256": mini_sha,
            "installer_mini_iso_source_commit": new_commit,
            "windows_install_log_sha256": "1" * 64,
            "plan": {
                "distribution": {
                    "liveIsoSha256": mini_sha,
                    "installerIsoSha256": mint_sha,
                }
            },
        },
    )

    os.unlink(serial_path)

    assert result["authorized_source_commit"] == new_commit
    assert result["embedded_source_commit"] == new_commit
    assert result["full_commit_match"] is True
    assert result["matches_authorized_commit"] is True
    assert result["verified"] is True
