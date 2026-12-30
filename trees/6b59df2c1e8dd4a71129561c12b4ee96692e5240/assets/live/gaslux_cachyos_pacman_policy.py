"""CachyOS strict pacman policy, target provisioning & update delta contracts.

Consolidates the fail-closed pacman SigLevel and HTTPS mirror filtering guards
from draft PR #42, adds an Arch-native target provisioning contract (rejecting
Debian dpkg/apt/shim hooks), and provides strict kernel/bootloader package
version delta validation (rejecting fake no-op updates and downgrades).

Read-only contract module: never runs pacman, pacstrap, mkinitcpio, or writes
to disks.
"""

from __future__ import annotations

import hashlib
import os
import re
import subprocess
import tempfile
from collections.abc import Callable
from pathlib import Path, PurePosixPath
from typing import Any
from urllib.parse import urlsplit

from gaslux_contract_utils import SHA256_RE as _HEX64
from gaslux_contract_utils import UUID_RE as _UUID
from gaslux_contract_utils import read_regular_owned_file, write_private_file

_ALLOWED_SIGLEVEL = frozenset(
    {
        "Required",
        "PackageRequired",
        "DatabaseRequired",
        "DatabaseOptional",
        "TrustedOnly",
        "PackageTrustedOnly",
        "DatabaseTrustedOnly",
    }
)
_PACKAGE_REQUIRED = frozenset({"Required", "PackageRequired"})
_FIXED_POLICY = "Required DatabaseOptional TrustedOnly"
_REPO_MIRRORS = {
    "core": "mirrorlist",
    "extra": "mirrorlist",
    "cachyos": "cachyos-mirrorlist",
}
_MINIMUM_REPOS = frozenset(_REPO_MIRRORS)
_FORBIDDEN_DEBIAN_HOOKS = frozenset(
    {
        "dpkg",
        "apt",
        "apt-get",
        "update-grub",
        "update-initramfs",
        "grub-install-shim",
        "shim-signed",
    }
)
_REQUIRED_UPDATE_PACKAGES = frozenset({"grub"})
_KERNEL_PACKAGES = frozenset({"linux-cachyos", "linux-cachyos-lts"})

_REPO_NAME = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}\Z")
_RUN_ID = re.compile(r"[A-Za-z0-9_-]{12,100}\Z")
_SERVER = re.compile(r"Server\s*=\s*(\S+)\s*\Z")
_SAFE_URL_PATH = re.compile(r"/[A-Za-z0-9._~%+$/-]*\Z")
_USERNAME = re.compile(r"[a-z_][a-z0-9_-]{0,30}\Z")
_HOSTNAME = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\Z")
_LOCALE = re.compile(r"[a-z]{2,3}_[A-Z]{2}\.UTF-8\Z")
_TIMEZONE = re.compile(r"[A-Za-z0-9_+-]+(?:/[A-Za-z0-9_+-]+)+\Z")
_SHA512_CRYPT = re.compile(r"\$6\$[A-Za-z0-9./]{1,16}\$[A-Za-z0-9./]{40,120}\Z")
# ALPM version: optional epoch:, ASCII pkgver (alnum/._+), -pkgrel (int or dotted).
_ALPM_VER = re.compile(
    r"(?:([0-9]+):)?([A-Za-z0-9._+]+)-([0-9]+(?:\.[0-9]+)?)\Z", re.ASCII
)
_ALPM_SEGMENTS = re.compile(r"[0-9]+|[A-Za-z]+", re.ASCII)


class PacmanPolicyError(ValueError):
    """Fail-closed rejection of weak trust policy, foreign hooks, or fake updates."""


def _require(ok: bool, reason: str) -> None:
    if not ok:
        raise PacmanPolicyError(reason)


def _write_private_file(directory: Path, name: str, data: bytes) -> Path:
    return write_private_file(
        directory,
        name,
        data,
        exc_type=PacmanPolicyError,
        label="private temp file",
    )


def _read_regular_config(path: Path, *, max_bytes: int = 2_000_000) -> bytes:
    """Single-read O_NOFOLLOW/O_PATH-safe reader with before/after fstat checks."""
    return read_regular_owned_file(
        path,
        max_bytes=max_bytes,
        max_bytes_inclusive=False,
        canonical=True,
        exc_type=PacmanPolicyError,
        label="pacman configuration",
    )


def verify_siglevel_tokens(value: str, *, label: str) -> list[str]:
    """Validate effective SigLevel tokens emitted by ``pacman-conf``."""
    _require(type(value) is str and len(value) < 4096, f"{label}: invalid SigLevel")
    tokens = value.strip().split()
    _require(
        bool(tokens) and len(set(tokens)) == len(tokens),
        f"{label}: missing or duplicated SigLevel tokens",
    )
    _require(
        set(tokens).issubset(_ALLOWED_SIGLEVEL),
        f"{label}: weak or unknown SigLevel token",
    )
    _require(
        bool(set(tokens).intersection(_PACKAGE_REQUIRED)),
        f"{label}: package signatures are not mandatory",
    )
    return tokens


def require_https_mirror_url(url: str) -> None:
    _require(
        type(url) is str and len(url) <= 2048 and all(32 < ord(ch) < 127 for ch in url),
        "invalid mirror URL",
    )
    parsed = urlsplit(url)
    _require(
        parsed.scheme == "https"
        and bool(parsed.hostname)
        and parsed.username is None
        and parsed.password is None
        and not parsed.query
        and not parsed.fragment
        and _SAFE_URL_PATH.fullmatch(parsed.path) is not None
        and parsed.netloc == parsed.netloc.lower()
        and ".." not in parsed.path.split("/"),
        "mirror must be an HTTPS URL without credentials, injection or traversal",
    )
    try:
        port = parsed.port
    except ValueError as error:
        raise PacmanPolicyError("invalid mirror port") from error
    _require(port is None or 1 <= port <= 65535, "invalid mirror port")


def filter_https_mirrors(content: str) -> str:
    """Keep only validated HTTPS Server entries; drop plain HTTP/FTP mirrors."""
    _require(
        type(content) is str and 0 < len(content) <= 256_000,
        "missing or oversized mirrorlist",
    )
    servers: list[str] = []
    for line in content.splitlines():
        value = line.strip()
        if not value or value.startswith("#"):
            continue
        matched = _SERVER.fullmatch(value)
        _require(matched is not None, "unexpected active mirrorlist directive")
        assert matched is not None
        url = matched.group(1)
        if not url.startswith("https://"):
            _require(
                url.startswith(("http://", "ftp://")),
                "unexpected non-HTTPS mirror scheme",
            )
            continue
        require_https_mirror_url(url)
        if url not in servers:
            servers.append(url)
    _require(1 <= len(servers) <= 128, "no usable or too many HTTPS mirrors")
    return "".join(f"Server = {item}\n" for item in servers)


def render_strict_pacman_config(mirrors_prefix: str) -> str:
    """Render a strict Arch/CachyOS pacman.conf with mandatory signature checks."""
    _require(
        type(mirrors_prefix) is str
        and (
            mirrors_prefix == "/etc/pacman.d"
            or re.fullmatch(r"/run/gaslux-pacman-[A-Za-z0-9_-]{12,100}", mirrors_prefix)
            is not None
        ),
        "unsafe pacman mirror directory",
    )
    lines = [
        "# Generated by Gaslux for a disposable QEMU VM, NOT production authorization",
        "[options]",
        "Architecture = auto",
        "CheckSpace",
        f"SigLevel = {_FIXED_POLICY}",
        "LocalFileSigLevel = Required TrustedOnly",
        "RemoteFileSigLevel = Required TrustedOnly",
    ]
    for repo, mirror in _REPO_MIRRORS.items():
        lines.extend(
            [
                "",
                f"[{repo}]",
                f"SigLevel = {_FIXED_POLICY}",
                f"Include = {mirrors_prefix}/{mirror}",
            ]
        )
    return "\n".join(lines) + "\n"


def assess_pacman_policy(
    config: Path,
    *,
    run: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> dict[str, object]:
    """Query effective SigLevel and repositories via ``pacman-conf`` (read-only).

    Reads and hashes ``config`` once via ``O_NOFOLLOW``/``fstat`` guards, then
    passes the exact staged bytes from a private ``0700``/``0600`` temporary
    directory to ``pacman-conf`` to eliminate TOCTOU on the root config file.
    (Note: external ``Include`` targets remain resolved by ``pacman-conf``.)
    """
    raw_config = _read_regular_config(config)
    config_sha256 = hashlib.sha256(raw_config).hexdigest()

    with tempfile.TemporaryDirectory(prefix="gaslux-pacman-conf-") as tmpdir:
        tmp_root = Path(tmpdir)
        os.chmod(tmp_root, 0o700)
        staged_conf = _write_private_file(tmp_root, "pacman.conf", raw_config)

        def query(*args: str) -> str:
            try:
                result = run(
                    ["pacman-conf", "--config", str(staged_conf), *args],
                    capture_output=True,
                    text=True,
                    timeout=12,
                    check=False,
                )
            except (OSError, subprocess.TimeoutExpired) as error:
                raise PacmanPolicyError(
                    "pacman-conf is unavailable or did not finish"
                ) from error
            _require(
                result.returncode == 0 and type(result.stdout) is str,
                "pacman-conf rejected configuration or repository",
            )
            _require(
                len(result.stdout) < 24_000, "unexpectedly large pacman-conf output"
            )
            return result.stdout.strip()

        global_level = verify_siglevel_tokens(query("SigLevel"), label="global options")
        raw_repos = query("--repo-list").splitlines()
        _require(
            3 <= len(raw_repos) <= 40,
            "unexpected number of active package repositories",
        )
        repos: dict[str, list[str]] = {}
        for raw in raw_repos:
            repo = raw.strip()
            _require(
                _REPO_NAME.fullmatch(repo) is not None and repo not in repos,
                "invalid or duplicated repository identity",
            )
            repos[repo] = verify_siglevel_tokens(
                query("--repo", repo, "SigLevel"),
                label=f"repository {repo}",
            )
        _require(
            _MINIMUM_REPOS.issubset(repos),
            "Arch core/extra and CachyOS signed repositories are required",
        )
    return {
        "ok": True,
        "pacmanConfigSha256": config_sha256,
        "packageSignaturesMandatory": True,
        "configuredRepositories": sorted(repos),
        "globalSigLevel": global_level,
        "repositorySigLevels": repos,
        "installationAuthorized": False,
        "windowsInstallerStable": False,
    }


def validate_target_provisioning_contract(
    spec: object,
    *,
    secure_boot_observation: object = None,
    secure_boot_binding: object = None,
    secure_boot_host_report: object = None,
) -> dict[str, object]:
    """Validate an Arch-native CachyOS target provisioning spec without executing it.

    Enforces transaction ownership, ext4 target, Arch-native tooling (pacstrap,
    mkinitcpio, pacman), and explicitly rejects Debian/Ubuntu dpkg/shim hooks.
    """
    required_keys = {
        "runId",
        "rootUuid",
        "filesystem",
        "firmware",
        "partitionStyle",
        "bootloader",
        "packageManager",
        "initramfsTool",
        "sudoGroup",
        "username",
        "hostname",
        "locale",
        "timezone",
        "passwordHash",
        "hooks",
        "ownerMarkerPresent",
        "targetEmptyExceptMarker",
        "secureBootEnabled",
    }
    _require(
        type(spec) is dict and set(spec) == required_keys,
        "invalid provisioning spec shape",
    )
    assert isinstance(spec, dict)
    _require(
        type(spec["runId"]) is str and _RUN_ID.fullmatch(spec["runId"]) is not None,
        "invalid transaction runId",
    )
    _require(
        type(spec["rootUuid"]) is str and _UUID.fullmatch(spec["rootUuid"]) is not None,
        "invalid target rootUuid",
    )
    _require(spec["filesystem"] == "ext4", "CachyOS target root must be ext4")
    _require(
        (spec["firmware"], spec["partitionStyle"])
        in {("uefi", "gpt"), ("bios", "mbr")},
        "unsupported firmware/partition layout",
    )
    _require(spec["bootloader"] == "grub", "bootloader must be grub")
    secure_boot_assessment = None
    _require(
        type(spec["secureBootEnabled"]) is bool,
        "Secure Boot status must be boolean",
    )
    from gaslux_secure_boot_compat import (
        SecureBootObservationError,
        assert_observation_matches_plan,
        assess_secure_boot,
    )

    expected_binding = {"transactionId": spec["runId"]}
    if secure_boot_binding is not None:
        _require(
            type(secure_boot_binding) is dict,
            "secure_boot_binding must be a dict",
        )
        expected_binding.update(secure_boot_binding)
    if secure_boot_observation is not None:
        try:
            assert_observation_matches_plan(
                secure_boot_observation,
                firmware_mode=spec["firmware"],
                secure_boot_enabled=spec["secureBootEnabled"],
                host_report=secure_boot_host_report,
                expected_binding=expected_binding,
            )
        except SecureBootObservationError as exc:
            _require(False, str(exc))
    if spec["secureBootEnabled"]:
        _require(
            secure_boot_observation is not None,
            "Active Secure Boot requires a verified CachyOS observation",
        )
        secure_boot_assessment = assess_secure_boot(
            "cachyos",
            secure_boot_observation,
            host_report=secure_boot_host_report,
            expected_binding=expected_binding,
        )
        _require(
            secure_boot_assessment["compatible"],
            "Secure Boot is not compatible with this configuration: "
            + str(secure_boot_assessment["reasonCode"]),
        )
    _require(
        spec["packageManager"] == "pacman", "CachyOS must use pacman, not dpkg/apt"
    )
    _require(spec["initramfsTool"] == "mkinitcpio", "CachyOS must use mkinitcpio")
    _require(spec["sudoGroup"] == "wheel", "CachyOS admin group must be wheel")
    _require(
        type(spec["username"]) is str
        and spec["username"] != "root"
        and _USERNAME.fullmatch(spec["username"]) is not None,
        "invalid username",
    )
    _require(
        type(spec["hostname"]) is str
        and _HOSTNAME.fullmatch(spec["hostname"]) is not None,
        "invalid hostname",
    )
    _require(
        type(spec["locale"]) is str and _LOCALE.fullmatch(spec["locale"]) is not None,
        "invalid locale",
    )
    _require(
        type(spec["timezone"]) is str
        and _TIMEZONE.fullmatch(spec["timezone"]) is not None,
        "invalid timezone",
    )
    _require(
        type(spec["passwordHash"]) is str
        and _SHA512_CRYPT.fullmatch(spec["passwordHash"]) is not None,
        "passwordHash must be SHA512-crypt",
    )
    hooks = spec["hooks"]
    _require(
        type(hooks) is list
        and all(type(h) is str and bool(h) and "\\" not in h for h in hooks),
        "hooks must be a list of non-empty POSIX hook names or paths",
    )
    forbidden_found = sorted(
        name
        for h in hooks
        for name in (h.lower(), PurePosixPath(h).name.lower())
        if name in _FORBIDDEN_DEBIAN_HOOKS
    )
    forbidden_found = sorted(set(forbidden_found))
    _require(
        not forbidden_found, f"forbidden Debian/shim hooks reused: {forbidden_found}"
    )
    _require(spec["ownerMarkerPresent"] is True, "target ownership marker missing")
    _require(
        spec["targetEmptyExceptMarker"] is True,
        "refusing to provision into a non-empty target partition",
    )
    result: dict[str, object] = {
        "contractValid": True,
        "backend": "archiso-cachyos",
        "firmwareLayout": f"{spec['firmware']}/{spec['partitionStyle']}",
        "packageManager": "pacman",
        "initramfsTool": "mkinitcpio",
        "bootloader": "grub",
        "debianHooksDetected": False,
        "pacstrapExecuted": False,
        "installationAuthorized": False,
        "productionReady": False,
    }
    if secure_boot_assessment is not None:
        result["secureBootAssessment"] = secure_boot_assessment
    return result


def _parse_alpm_version(raw: str) -> tuple[int, list[int | str], tuple[int, ...]]:
    """Parse an ALPM/pacman version string into (epoch, segments, pkgrel)."""
    _require(type(raw) is str, "package version must be a string")
    match = _ALPM_VER.fullmatch(raw.strip())
    _require(match is not None, f"malformed ALPM package version: {raw!r}")
    assert match is not None
    epoch = int(match.group(1)) if match.group(1) else 0
    pkgver = match.group(2)
    pkgrel = tuple(int(part) for part in match.group(3).split("."))
    segments: list[int | str] = [
        int(tok) if tok.isascii() and tok.isdigit() else tok
        for tok in _ALPM_SEGMENTS.findall(pkgver)
    ]
    return (epoch, segments, pkgrel)


def _compare_pkgver_segments(left: list[int | str], right: list[int | str]) -> int:
    """Compare ALPM pkgver segments following ``vercmp`` prerelease semantics.

    Numeric segments sort newer than alpha segments; when one version ends early
    after a matching prefix, a remaining alpha segment (e.g. ``rc``, ``beta``,
    ``alpha``, ``pre``) sorts older than the shorter final release.
    """
    for a, b in zip(left, right, strict=False):
        if a == b:
            continue
        a_is_num = type(a) is int
        b_is_num = type(b) is int
        if a_is_num != b_is_num:
            return 1 if a_is_num else -1
        return -1 if a < b else 1  # type: ignore[operator]
    if len(left) == len(right):
        return 0
    if len(left) > len(right):
        return 1 if type(left[len(right)]) is int else -1
    return -1 if type(right[len(left)]) is int else 1


def compare_alpm_versions(before: str, after: str) -> int:
    """Return -1 if before < after (upgrade), 0 if equal, +1 if downgrade."""
    l_epoch, l_segs, l_rel = _parse_alpm_version(before)
    r_epoch, r_segs, r_rel = _parse_alpm_version(after)
    if l_epoch != r_epoch:
        return -1 if l_epoch < r_epoch else 1
    seg_cmp = _compare_pkgver_segments(l_segs, r_segs)
    if seg_cmp != 0:
        return seg_cmp
    if l_rel == r_rel:
        return 0
    return -1 if l_rel < r_rel else 1


def evaluate_package_update_delta(
    *,
    run_id: str,
    root_uuid: str,
    versions_before: dict[str, str],
    versions_after: dict[str, str],
    mkinitcpio_ok: bool,
    grub_script_check_ok: bool,
    clean_shutdown_verified: bool,
    updated_boot_kernel_release: str,
    previous_boot_kernel_release: str,
    pacman_config_sha256: str,
    require_version_change: bool = True,
) -> dict[str, Any]:
    """Validate a CachyOS pacman update using actual kernel/package version deltas.

    Rejects fake no-op passes when ``require_version_change=True`` (the default),
    rejects downgrades, missing kernel/GRUB packages, failed mkinitcpio or
    grub-script-check, and unverified clean shutdown prior to reboot.
    """
    _require(
        type(run_id) is str and _RUN_ID.fullmatch(run_id) is not None, "invalid runId"
    )
    _require(
        type(root_uuid) is str and _UUID.fullmatch(root_uuid) is not None,
        "invalid rootUuid",
    )
    _require(
        type(pacman_config_sha256) is str
        and _HEX64.fullmatch(pacman_config_sha256) is not None,
        "invalid pacman config digest",
    )
    _require(
        type(versions_before) is dict and type(versions_after) is dict,
        "package version maps must be dicts",
    )
    _require(
        bool(set(versions_before) & _KERNEL_PACKAGES)
        and bool(set(versions_after) & _KERNEL_PACKAGES),
        "missing CachyOS kernel package version evidence",
    )
    _require(
        _REQUIRED_UPDATE_PACKAGES.issubset(versions_before)
        and _REQUIRED_UPDATE_PACKAGES.issubset(versions_after),
        "missing required bootloader package version evidence",
    )
    _require(
        set(versions_before) == set(versions_after),
        "package set changed unexpectedly across update",
    )

    upgraded: dict[str, dict[str, str]] = {}
    unchanged: list[str] = []
    downgraded: list[str] = []
    for pkg in sorted(versions_before):
        before_ver = versions_before[pkg]
        after_ver = versions_after[pkg]
        cmp = compare_alpm_versions(before_ver, after_ver)
        if cmp < 0:
            upgraded[pkg] = {"before": before_ver, "after": after_ver}
        elif cmp == 0:
            unchanged.append(pkg)
        else:
            downgraded.append(pkg)

    _require(not downgraded, f"unexpected package downgrade detected: {downgraded}")
    _require(mkinitcpio_ok is True, "mkinitcpio -P did not succeed")
    _require(grub_script_check_ok is True, "grub-script-check did not succeed")
    _require(
        clean_shutdown_verified is True, "updated target did not shut down cleanly"
    )
    _require(
        type(previous_boot_kernel_release) is str
        and bool(previous_boot_kernel_release.strip())
        and type(updated_boot_kernel_release) is str
        and bool(updated_boot_kernel_release.strip()),
        "missing booted kernel release strings",
    )
    kernel_upgraded = bool(set(upgraded) & _KERNEL_PACKAGES)
    kernel_release_changed = updated_boot_kernel_release != previous_boot_kernel_release
    if require_version_change:
        _require(
            bool(upgraded),
            "no-op update rejected: no kernel or bootloader package version changed",
        )
        if kernel_upgraded:
            _require(
                kernel_release_changed,
                "kernel package upgraded but rebooted kernel release did not change",
            )
    return {
        "runId": run_id,
        "rootUuid": root_uuid,
        "pacmanConfigSha256": pacman_config_sha256,
        "upgradedPackages": upgraded,
        "unchangedPackages": unchanged,
        "kernelPackageUpgraded": kernel_upgraded,
        "bootedKernelReleaseChanged": kernel_release_changed,
        "versionDeltaVerified": bool(upgraded),
        "updateContractSatisfied": True,
        "physicalDiskReady": False,
        "releaseEligible": False,
    }
