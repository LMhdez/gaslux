"""CachyOS Archiso media metadata and upstream capability reference (read-only).

Never fabricates ISO digests/sizes, never runs pacstrap, and never authorizes
disk or firmware mutations. Official signing metadata reflects the CachyOS Wiki
download validation page (https://wiki.cachyos.org/cachyos_basic/download/).
"""

from __future__ import annotations

import re

# Official CachyOS ISO release signing key documented on wiki.cachyos.org.
# Verification requires an independently fetched .iso.sig and local GPG keyring;
# this constant is reference metadata only, not an authorization grant.
OFFICIAL_ISO_GPG_KEY_ID = "F3B607488DB35A47"
OFFICIAL_ISO_GPG_FINGERPRINT = "882DCFE48E2051D48E2562ABF3B607488DB35A47"
OFFICIAL_ISO_GPG_UID = "CachyOS <admin@cachyos.org>"
OFFICIAL_ISO_KEYSERVER = "hkps://keys.openpgp.org"

# Upstream boot managers documented by CachyOS (wiki.cachyos.org/installation/boot_managers/).
# Gaslux's current signed capability contract (archiso-cachyos) permits only "grub"
# on both bios/mbr and uefi/gpt with Secure Boot disabled.
UPSTREAM_BOOT_MANAGERS: dict[str, dict[str, object]] = {
    "grub": {
        "firmware": ("bios", "uefi"),
        "bootFilesystems": ("ext2", "ext3", "ext4", "btrfs", "xfs", "vfat"),
        "windowsDualBoot": "os-prober-or-manual-chainload",
        "btrfsSnapshots": "grub-btrfs-support",
        "tpmMeasuredBoot": True,
        "msiUefiQuirkRisk": True,
        "gasluxContractAllowed": True,
    },
    "systemd-boot": {
        "firmware": ("uefi",),
        "bootFilesystems": ("vfat",),
        "windowsDualBoot": "same-esp-autodetect",
        "btrfsSnapshots": None,
        "tpmMeasuredBoot": True,
        "msiUefiQuirkRisk": False,
        "gasluxContractAllowed": False,
    },
    "limine": {
        "firmware": ("bios", "uefi"),
        "bootFilesystems": ("vfat", "iso9660"),
        "windowsDualBoot": "limine-scan",
        "btrfsSnapshots": "limine-snapper-sync",
        "tpmMeasuredBoot": False,
        "msiUefiQuirkRisk": False,
        "gasluxContractAllowed": False,
    },
    "refind": {
        "firmware": ("uefi",),
        "bootFilesystems": ("vfat", "ext2", "ext3", "ext4", "btrfs", "iso9660", "hfsplus", "ntfs"),
        "windowsDualBoot": "efi-autodetect",
        "btrfsSnapshots": None,
        "tpmMeasuredBoot": False,
        "msiUefiQuirkRisk": True,
        "gasluxContractAllowed": False,
    },
}

_IDENTIFIER = re.compile(r"[A-Za-z0-9_-]{1,64}\Z")
_HEX64 = re.compile(r"[0-9a-f]{64}\Z")


def root_image_path(metadata: object) -> str:
    if type(metadata) is not dict:
        raise TypeError("metadata must be a dict")
    required_keys = {"label", "basedir", "rootImage"}
    if set(metadata) != required_keys:
        raise ValueError("metadata must have exactly keys label, basedir, rootImage")
    label = metadata.get("label")
    basedir = metadata.get("basedir")
    root_image = metadata.get("rootImage")
    if type(label) is not str:
        raise TypeError("label must be a string")
    if type(basedir) is not str:
        raise TypeError("basedir must be a string")
    if type(root_image) is not str:
        raise TypeError("rootImage must be a string")
    if _IDENTIFIER.fullmatch(label) is None or _IDENTIFIER.fullmatch(basedir) is None:
        raise ValueError("label and basedir must match ASCII [A-Za-z0-9_-]{1,64}")
    expected_sfs = f"{basedir}/x86_64/airootfs.sfs"
    expected_erofs = f"{basedir}/x86_64/airootfs.erofs"
    if root_image not in {expected_sfs, expected_erofs}:
        raise ValueError(
            "rootImage must equal basedir + '/x86_64/airootfs.sfs' "
            "or basedir + '/x86_64/airootfs.erofs'"
        )
    return root_image


def validate_upstream_iso_signing_record(record: object) -> dict[str, object]:
    """Validate an offline GPG verification record for a CachyOS ISO (read-only).

    Never invokes gpg, never imports keys, and never promotes a candidate ISO
    into release-config.json or authorizes installation.
    """
    required_keys = {
        "isoFilename",
        "isoSha256",
        "gpgKeyFingerprint",
        "gpgUid",
        "goodSignature",
        "detachedSigPresent",
    }
    if type(record) is not dict or set(record) != required_keys:
        raise ValueError("signing record must contain exact required fields")
    iso_name = record["isoFilename"]
    iso_sha = record["isoSha256"]
    fingerprint = record["gpgKeyFingerprint"]
    uid = record["gpgUid"]
    if (
        type(iso_name) is not str
        or re.fullmatch(r"cachyos-[a-z0-9-]+-[0-9]{6}\.iso", iso_name, re.ASCII) is None
    ):
        raise ValueError("invalid CachyOS ISO filename")
    if type(iso_sha) is not str or _HEX64.fullmatch(iso_sha) is None:
        raise ValueError("invalid ISO SHA-256 digest")
    if type(fingerprint) is not str or fingerprint.replace(" ", "").upper() != (
        OFFICIAL_ISO_GPG_FINGERPRINT
    ):
        raise ValueError("GPG fingerprint does not match official CachyOS signing key")
    if uid != OFFICIAL_ISO_GPG_UID:
        raise ValueError("GPG UID does not match official CachyOS signer")
    if record["goodSignature"] is not True or record["detachedSigPresent"] is not True:
        raise ValueError("detached GPG signature was not verified as good")
    return {
        "isoFilename": iso_name,
        "isoSha256": iso_sha,
        "gpgFingerprintMatchesOfficial": True,
        "sourceRecordSelfReported": True,
        "liveGpgExecutionVerified": False,
        "stableCatalogEligible": False,
        "installationAuthorized": False,
    }


def validate_bootloader_choice(firmware: str, partition_style: str, bootloader: str) -> str:
    """Validate bootloader against Gaslux's current CachyOS capability contract."""
    if firmware not in {"bios", "uefi"} or partition_style not in {"mbr", "gpt"}:
        raise ValueError("unknown firmware or partition style")
    if (firmware, partition_style) not in {("bios", "mbr"), ("uefi", "gpt")}:
        raise ValueError("unsupported firmware/partition-style combination")
    info = UPSTREAM_BOOT_MANAGERS.get(bootloader)
    if info is None:
        raise ValueError(f"unknown CachyOS boot manager: {bootloader}")
    if firmware not in info["firmware"]:  # type: ignore[operator]
        raise ValueError(f"{bootloader} does not support {firmware} firmware")
    if info["gasluxContractAllowed"] is not True:
        raise ValueError(
            f"{bootloader} is documented upstream on CachyOS but not enabled in Gaslux's "
            "archiso-cachyos contract (grub only)"
        )
    return bootloader
