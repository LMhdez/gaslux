#!/usr/bin/env python3
"""Fail-closed signed-package policy guard for experimental CachyOS pacstrap.

Pacman, NOT a homegrown INI parser, resolves inherited SigLevel and
per-repository overrides. Every query uses the same sealed config snapshot.
Include directives are refused rather than followed to mutable files. Checks
are read-only; no key import, package download, or installer is executed.

This guard is necessary but NOT sufficient for real-disk readiness:
the Windows/Archiso boot transaction and root disk ownership remain unproven.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path

_ALLOWED = {
    "Required",
    "PackageRequired",
    "DatabaseRequired",
    "DatabaseOptional",
    "TrustedOnly",
    "PackageTrustedOnly",
    "DatabaseTrustedOnly",
}
_PACKAGE_REQUIRED = {"Required", "PackageRequired"}
_PACKAGE_TRUSTED = {"TrustedOnly", "PackageTrustedOnly"}
_REPO = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}\Z")
_MINIMUM_REPOS = {"core", "extra", "cachyos"}
_INCLUDE_DIRECTIVE = re.compile(
    rb"(?:^|[\r\n\v\f])[\t\v\f\r ]*Include[\t\v\f\r ]*=", re.IGNORECASE
)


class PolicyError(ValueError):
    """Pacman configuration cannot prove required trusted package signatures."""


def require(ok: bool, reason: str) -> None:
    if not ok:
        raise PolicyError(reason)


def sealed_config_memfd(data: bytes) -> int:
    require(sys.platform.startswith("linux"),
            "immutable pacman policy snapshots require Linux memfd")
    memfd_create = getattr(os, "memfd_create", None)
    require(callable(memfd_create),
            "Linux memfd staging for pacman policy is unavailable")
    try:
        import fcntl
    except ImportError as error:
        raise PolicyError("Linux memfd sealing is unavailable") from error
    memfd_flags = (getattr(os, "MFD_CLOEXEC", None),
                   getattr(os, "MFD_ALLOW_SEALING", None))
    seal_flags = (getattr(fcntl, "F_ADD_SEALS", None),
                  getattr(fcntl, "F_GET_SEALS", None),
                  getattr(fcntl, "F_SEAL_WRITE", None),
                  getattr(fcntl, "F_SEAL_GROW", None),
                  getattr(fcntl, "F_SEAL_SHRINK", None),
                  getattr(fcntl, "F_SEAL_SEAL", None))
    require(all(isinstance(flag, int) for flag in (*memfd_flags, *seal_flags)),
            "required Linux memfd seals are unavailable")
    require(callable(getattr(os, "pread", None)),
            "sealed pacman configuration cannot be read back safely")
    fd = memfd_create("gaslux-pacman-policy", memfd_flags[0] | memfd_flags[1])
    try:
        offset = 0
        while offset < len(data):
            written = os.write(fd, data[offset:])
            require(written > 0, "cannot stage captured pacman configuration")
            offset += written
        seals_required = (fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW |
                          fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL)
        fcntl.fcntl(fd, fcntl.F_ADD_SEALS, seals_required)
        seals = fcntl.fcntl(fd, fcntl.F_GET_SEALS)
        require(seals & seals_required == seals_required,
                "captured pacman configuration could not be sealed")
        require(os.fstat(fd).st_size == len(data) and
                os.pread(fd, len(data), 0) == data,
                "sealed pacman configuration differs from captured bytes")
        os.lseek(fd, 0, os.SEEK_SET)
        return fd
    except BaseException:
        try:
            os.close(fd)
        except OSError:
            pass
        raise


def verify_tokens(value: str, *, label: str) -> list[str]:
    # pacman-conf outputs the effective directives without a label when
    # invoked without --verbose. Refuse duplicate, unknown or weakening
    # tokens; any PackageOptional/Never/TrustAll undermines our contract.
    require(isinstance(value, str) and len(value) < 4096, f"{label}: invalid SigLevel")
    tokens = value.strip().split()
    require(bool(tokens) and len(set(tokens)) == len(tokens),
            f"{label}: missing or duplicated SigLevel tokens")
    require(set(tokens).issubset(_ALLOWED),
            f"{label}: weak or unknown SigLevel token")
    require(bool(set(tokens).intersection(_PACKAGE_REQUIRED)),
            f"{label}: package signatures are not mandatory")
    require(bool(set(tokens).intersection(_PACKAGE_TRUSTED)),
            f"{label}: package signatures are not restricted to trusted keys")
    return tokens


def assess(
    config: Path,
    *,
    run: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> dict[str, object]:
    require(sys.platform.startswith("linux"),
            "pacman policy assessment requires immutable Linux snapshots")
    require(config.is_absolute() and config.is_file() and not config.is_symlink(),
            "pacman configuration must be a regular explicit absolute file")
    require(0 < config.stat().st_size < 2_000_000, "invalid pacman configuration size")
    require(config.resolve() == config, "pacman configuration is not a canonical path")
    try:
        config_bytes = config.read_bytes()
        config_bytes.decode("utf-8")
    except (OSError, UnicodeError) as error:
        raise PolicyError("cannot capture pacman configuration bytes") from error
    require(0 < len(config_bytes) < 2_000_000,
            "invalid captured pacman configuration size")
    require(_INCLUDE_DIRECTIVE.search(config_bytes) is None,
            "pacman Include directives are unsupported by the immutable snapshot")
    config_fd = sealed_config_memfd(config_bytes)
    config_path = f"/proc/self/fd/{config_fd}"

    def query(*args: str) -> str:
        try:
            result = run(
                ["pacman-conf", "--config", config_path, *args],
                capture_output=True, text=True, timeout=12, check=False,
                pass_fds=(config_fd,),
            )
        except (OSError, subprocess.TimeoutExpired) as error:
            raise PolicyError("pacman-conf is unavailable or did not finish") from error
        require(result.returncode == 0 and isinstance(result.stdout, str),
                "pacman-conf rejected configuration or repository")
        require(len(result.stdout) < 24_000, "unexpectedly large pacman configuration response")
        return result.stdout.strip()

    try:
        global_level = verify_tokens(query("SigLevel"), label="global options")
        raw_repos = query("--repo-list").splitlines()
        require(3 <= len(raw_repos) <= 40, "unexpected number of active package repositories")
        repos: dict[str, list[str]] = {}
        for raw in raw_repos:
            repo = raw.strip()
            require(_REPO.fullmatch(repo) is not None and repo not in repos,
                    "invalid or duplicated repository identity")
            repos[repo] = verify_tokens(
                query("--repo", repo, "SigLevel"), label=f"repository {repo}"
            )
        require(_MINIMUM_REPOS.issubset(repos),
                "Arch core/extra and CachyOS signed repositories are required")
        return {
            "ok": True,
            "pacmanConfigSha256": hashlib.sha256(config_bytes).hexdigest(),
            "packageSignaturesMandatory": True,
            "packageSignaturesTrustedOnly": True,
            "configuredRepositories": sorted(repos),
            "globalSigLevel": global_level,
            "repositorySigLevels": repos,
            "windowsInstallerStable": False,
        }
    finally:
        os.close(config_fd)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", required=True, type=Path)
    options = parser.parse_args(argv)
    try:
        result = assess(options.config)
    except (PolicyError, OSError, UnicodeError) as error:
        print(json.dumps({"ok": False, "error": str(error)}))
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
