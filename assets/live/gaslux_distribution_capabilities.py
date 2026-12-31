"""Read-only capability assertions shared by experimental live backend validators.

A capability object is not an authorization. Only a verified, signed v2
catalogue may supply it. Legacy installation plans remain restricted to
Mint/Zorin by the independent plan validators.
"""

from __future__ import annotations


class CapabilityError(ValueError):
    """The signed metadata describes an unsupported installation backend."""


def validate_capabilities(distribution_id: str, os_release_id: str, cap: object) -> bool:
    """Validate v1 capability semantics, returning whether dispatch is released."""
    expected_keys = {
        "version",
        "backend",
        "source",
        "firmwareLayouts",
        "secureBoot",
        "bootloader",
        "status",
        "minimumRamMiB",
        "minimumDiskGiB",
    }
    profiles = {
        ("nobara", "nobara"): (
            "nobara-calamares",
            "fedora-dracut-iso",
            "nobara-ms-shim-mok",
            "none",
            "grub",
        ),
        ("mint", "linuxmint"): ("debian-squashfs", "casper-squashfs", "ms-shim", "grub", "grub"),
        ("zorin", "zorin"): ("debian-squashfs", "casper-squashfs", "ms-shim", "grub", "grub"),
        ("cachyos", "cachyos"): (
            "archiso-cachyos",
            "archiso",
            "sbctl-custom-keys",
            "grub",
            "grub",
        ),
        ("popos", "pop"): (
            "system76",
            "pop-live",
            "disabled-required",
            "grub",
            "systemd-boot",
        ),
        ("q4os", "q4os"): (
            "q4os-native",
            "q4os-native-iso",
            "debian-signed-shim",
            "grub",
            "grub",
        ),
        ("bazzite", "bazzite"): (
            "fedora-atomic",
            "fedora-atomic-iso",
            "ublue-mok-enrollment",
            "none",
            "grub",
        ),
    }
    legacy_secure_boot = {
        "nobara": "unsupported",
        "cachyos": "unsupported",
        "popos": "unsupported",
        "q4os": "unsupported",
        "bazzite": "manual-enrollment",
    }
    expected = profiles.get((distribution_id, os_release_id))
    if (
        not isinstance(cap, dict)
        or set(cap) != expected_keys
        or type(cap["version"]) is not int
        or cap["version"] != 1
        or not expected
    ):
        raise CapabilityError("unknown identity or invalid capability shape")
    boot = cap["bootloader"]
    if not isinstance(boot, dict) or set(boot) != {"bios", "uefi"}:
        raise CapabilityError("invalid bootloader declaration")
    if (
        cap["backend"] != expected[0]
        or cap["source"] != expected[1]
        or cap["secureBoot"]
        not in {expected[2], legacy_secure_boot.get(distribution_id, expected[2])}
        or boot["bios"] != expected[3]
        or boot["uefi"] != expected[4]
    ):
        raise CapabilityError("backend, source or bootloader mismatch")
    layouts = cap["firmwareLayouts"]
    if (
        not isinstance(layouts, list)
        or not 1 <= len(layouts) <= 2
        or any(x not in {"bios/mbr", "uefi/gpt"} for x in layouts)
        or len(layouts) != len(set(layouts))
        or ("bios/mbr" in layouts and boot["bios"] == "none")
        or ("uefi/gpt" in layouts and boot["uefi"] == "none")
        or (distribution_id == "bazzite" and layouts != ["uefi/gpt"])
        or (distribution_id in {"mint", "zorin"} and layouts != ["bios/mbr", "uefi/gpt"])
    ):
        raise CapabilityError("unsupported firmware/partition combination")
    if cap["status"] not in {"released", "lab-only", "unavailable"}:
        raise CapabilityError("invalid status")
    for key, minimum in (("minimumRamMiB", 1024), ("minimumDiskGiB", 20)):
        value = cap[key]
        if type(value) is not int or value < minimum:
            raise CapabilityError(f"invalid {key}")
    if distribution_id == "bazzite" and cap["minimumDiskGiB"] < 50:
        raise CapabilityError("Bazzite requires at least 50 GiB metadata")
    if cap["status"] == "released" and distribution_id not in {"mint", "zorin"}:
        raise CapabilityError("experimental backend cannot be released")
    return cap["status"] == "released"


_LIFECYCLE_GATES = (
    "source-authenticity",
    "windows-preflight",
    "install",
    "linux-first-boot",
    "windows-return",
    "linux-update-reboot",
    "uninstall-windows-integrity",
    "fault-injection-rollback",
)
_SUPPORTED_DISTRIBUTIONS = frozenset({"mint", "zorin", "cachyos", "popos", "q4os", "bazzite", "nobara"})


def assess_distribution_lifecycle(distribution_id: str, evidence: dict) -> dict:
    """Assess recorded lifecycle gates for one backend without granting authority."""
    if distribution_id not in _SUPPORTED_DISTRIBUTIONS or type(evidence) is not dict:
        raise CapabilityError("unknown distribution or invalid lifecycle evidence")
    missingGates = sorted([name for name in _LIFECYCLE_GATES if evidence.get(name) is not True])
    return {
        "backend": distribution_id,
        "missingGates": missingGates,
        "installationAuthorized": False,
        "releaseEligible": False,
    }


def assess_mint_lifecycle(evidence: dict) -> dict:
    return assess_distribution_lifecycle("mint", evidence)


def assess_zorin_lifecycle(evidence: dict) -> dict:
    return assess_distribution_lifecycle("zorin", evidence)


def assess_cachyos_lifecycle(evidence: dict) -> dict:
    return assess_distribution_lifecycle("cachyos", evidence)


def assess_popos_lifecycle(evidence: dict) -> dict:
    return assess_distribution_lifecycle("popos", evidence)


def assess_q4os_lifecycle(evidence: dict) -> dict:
    return assess_distribution_lifecycle("q4os", evidence)


def assess_bazzite_lifecycle(evidence: dict) -> dict:
    return assess_distribution_lifecycle("bazzite", evidence)


def assess_nobara_lifecycle(evidence: dict) -> dict:
    return assess_distribution_lifecycle("nobara", evidence)


def _match_iso_descriptor(
    candidate: dict,
    *,
    distribution_id: str,
    expected_url: str,
    expected_sha256: str,
    expected_size_bytes: int,
) -> dict:
    matched = (
        type(candidate) is dict
        and type(candidate.get("id")) is str
        and candidate.get("id") == distribution_id
        and type(candidate.get("isoInstaller")) is str
        and candidate.get("isoInstaller") == expected_url
        and type(candidate.get("isoInstallerSha256")) is str
        and candidate.get("isoInstallerSha256") == expected_sha256
        and type(candidate.get("isoInstallerSizeBytes")) is int
        and candidate.get("isoInstallerSizeBytes") == expected_size_bytes
    )
    return {
        "backend": distribution_id,
        "pinnedDescriptorMatches": matched,
        "sourceAuthenticityVerified": False,
        "installationAuthorized": False,
        "releaseEligible": False,
    }


def match_mint_223_iso_descriptor(candidate: dict, *, casper_metadata=None) -> dict:
    result = _match_iso_descriptor(
        candidate,
        distribution_id="mint",
        expected_url="https://pub.linuxmint.io/stable/22.3/linuxmint-22.3-cinnamon-64bit.iso",
        expected_sha256="a081ab202cfda17f6924128dbd2de8b63518ac0531bcfe3f1a1b88097c459bd4",
        expected_size_bytes=3091660800,
    )
    if casper_metadata is not None:
        from gaslux_mint_live_adapter import boot_paths

        result["casperBootPaths"] = boot_paths(casper_metadata)
    return result


def match_zorin_181_iso_descriptor(candidate: dict, *, casper_metadata=None) -> dict:
    result = _match_iso_descriptor(
        candidate,
        distribution_id="zorin",
        expected_url=(
            "https://mirrors.univ-reims.fr/IMAGES/zorinos/18/Zorin-OS-18.1-Core-64-bit.iso"
        ),
        expected_sha256="44649b97bd307fc4c8529205d098ebbf98575a1e1ba2ee7d7005b697af1721d5",
        expected_size_bytes=3909091328,
    )
    if casper_metadata is not None:
        from gaslux_zorin_live_adapter import boot_paths

        result["casperBootPaths"] = boot_paths(casper_metadata)
    return result


def validate_catalog_entry_with_hop_adapter(entry: dict) -> dict:
    from gaslux_hop_catalog_adapter import validate_hop_catalog_entry

    return validate_hop_catalog_entry(entry)
