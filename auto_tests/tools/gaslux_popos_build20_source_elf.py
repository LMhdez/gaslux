"""Metadata classifier with unverified historical references; source-to-ELF unproven."""

from __future__ import annotations

import hashlib
import os
import re
import stat
import struct
from pathlib import Path

ASSERTED_SOURCE_COMMIT = "282dfc441ee608e963930d0ce01f04b672ca4f71"
ASSERTED_SOURCE_COMMITTED_UTC = "2026-09-16T20:49:49Z"
ASSERTED_BUILD20_REFERENCE_UTC = "2025-10-10T03:39:24Z"
ASSERTED_BUILD20_REFERENCE = "https://github.com/pop-os/pop/issues/3612"
ASSERTED_ISO_SHA256 = "a0ef3842ab710db4f4407cf3499560b59dddbbcd59bee17beab7b0e99dc22b4c"
ASSERTED_ISO_BYTES = 2955067392
ASSERTED_ISO_LAST_MODIFIED_UTC = "2025-10-01T22:56:14Z"
ASSERTED_DISTINST_ELF_SHA256 = "8bfedbc2d6921c440449ec1fda8c4e4d1c0078d69db5aa5832d9a7bf8b13e1a5"

# Upstream forensic measurements observed on 2026-12-25 UTC (read-only metadata inspection):
ASSERTED_BUILD20_PRE_ISO_COMMIT = "e395b7cb4d32ab3ca0cb2e9e557bd2ba53973148"
ASSERTED_BUILD20_PRE_ISO_COMMITTED_UTC = "2025-09-25T22:01:26Z"
ASSERTED_CANDIDATE_143114F_COMMIT = "143114f7fffc4060a7586b940863c3be043d9ab9"
ASSERTED_CANDIDATE_143114F_COMMITTED_UTC = "2025-10-02T15:34:44Z"
CURRENT_APT_282DFC4_DEB_SHA256 = "0283c818b4a0dac21896bdacb0f7ea37a46b26bf66a97491a79d74e43155dee6"
CURRENT_APT_282DFC4_ELF_SHA256 = "90e575790e7a4152b32f35883fe74a44647e0e5f971ade4f39cc4513611dd57b"
CURRENT_APT_282DFC4_BUILD_ID = "613748a8a5476391edb783c31ff40983a8589187"
POST_ISO_COMMITS = frozenset({ASSERTED_SOURCE_COMMIT, ASSERTED_CANDIDATE_143114F_COMMIT})

MAX_STATUS_BYTES = 16 * 1024 * 1024
MAX_BINARY_BYTES = 128 * 1024 * 1024
MAX_DEPENDS_BYTES = 8192
MAX_ISO_BYTES = 16 * 1024 * 1024 * 1024
VERSION = re.compile(r"[0-9A-Za-z.+:~_-]{1,160}\Z")
SOURCE = re.compile(r"[0-9A-Za-z.+:~_() -]{1,160}\Z")
GIT_SUFFIX = re.compile(r"[0-9a-f]{7,12}\Z")
SHA256_HEX = re.compile(r"[0-9a-f]{64}\Z")
BUILD_ID_HEX = re.compile(r"[0-9a-f]{8,128}\Z")
COMMIT_HEX = re.compile(r"[0-9a-f]{40}\Z")

_ELF_MAGIC = b"\x7fELF"
_ELFCLASS64 = 2
_ELFDATA2LSB = 1
_EM_X86_64 = 62
_ET_TYPES = {2: "ET_EXEC", 3: "ET_DYN"}
_PT_NOTE = 4
_SHT_NOTE = 7
_NT_GNU_BUILD_ID = 3
_MAX_HEADERS = 4096


class Build20ProvenanceRefusal(ValueError):
    """Invalid or ambiguous package metadata; no execution or writes occur."""


def parse_dpkg_status(status: bytes) -> dict:
    """Parse one distinst stanza without treating metadata as source proof."""
    if type(status) is not bytes or not 0 < len(status) <= MAX_STATUS_BYTES:
        raise Build20ProvenanceRefusal("invalid or unbounded dpkg status")
    try:
        text = status.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise Build20ProvenanceRefusal("invalid UTF-8") from exc

    matches = []
    for paragraph in re.split(r"\n\s*\n", text.replace("\r\n", "\n")):
        fields: dict[str, str] = {}
        last = None
        for line in paragraph.splitlines():
            if not line:
                continue
            if line.startswith((" ", "\t")):
                if last is None:
                    raise Build20ProvenanceRefusal("orphan continuation")
                fields[last] += "\n" + line.strip()
                continue
            if ": " not in line:
                raise Build20ProvenanceRefusal("malformed package field")
            name, value = line.split(": ", 1)
            if not name or name in fields:
                raise Build20ProvenanceRefusal("empty or duplicate package field")
            fields[name] = value
            last = name
        if fields.get("Package") == "distinst":
            matches.append(fields)

    if len(matches) != 1:
        raise Build20ProvenanceRefusal("missing or ambiguous distinst stanza")
    row = matches[0]
    if row.get("Status") != "install ok installed":
        raise Build20ProvenanceRefusal("distinst is not installed")
    if row.get("Architecture") != "amd64":
        raise Build20ProvenanceRefusal("unexpected architecture")

    version = row.get("Version", "")
    if VERSION.fullmatch(version) is None:
        raise Build20ProvenanceRefusal("invalid distinst version")
    source = row.get("Source")
    if source is not None and SOURCE.fullmatch(source) is None:
        raise Build20ProvenanceRefusal("invalid source field")
    depends = row.get("Depends", "")
    if len(depends) > MAX_DEPENDS_BYTES:
        raise Build20ProvenanceRefusal("unbounded dependency metadata")

    final_component = version.removesuffix("~dev").rsplit("~", 1)[-1]
    suffixes = (
        [final_component]
        if GIT_SUFFIX.fullmatch(final_component)
        and any(char in "abcdef" for char in final_component)
        else []
    )
    return {
        "package": "distinst",
        "version": version,
        "architecture": "amd64",
        "sourceField": source,
        "maintainer": row.get("Maintainer"),
        "depends": depends,
        "versionGitSuffixCandidates": suffixes,
        "aptOriginAuthenticated": False,
        "signedBuildinfoVerified": False,
        "sourceBuildEnvironmentReproduced": False,
    }


def inspect_package_status(status: bytes) -> dict:
    """Return historical assertions and a fixed deny-only provenance conclusion."""
    package_metadata = parse_dpkg_status(status)
    raw_sha256 = hashlib.sha256(status).hexdigest()
    return {
        "schemaVersion": 1,
        "scenario": "pop-distinst-build20-package-metadata-readonly",
        "result": "SOURCE_TO_ELF_UNPROVEN",
        "dpkgStatusSha256": raw_sha256,
        "packageMetadata": package_metadata,
        "assertedIsoSha256": ASSERTED_ISO_SHA256,
        "assertedDistinstElfSha256": ASSERTED_DISTINST_ELF_SHA256,
        "assertedUpstreamCommit": ASSERTED_SOURCE_COMMIT,
        "assertedUpstreamCommitDateUtc": ASSERTED_SOURCE_COMMITTED_UTC,
        "assertedBuild20PublicReferenceUtc": ASSERTED_BUILD20_REFERENCE_UTC,
        "assertedBuild20Reference": ASSERTED_BUILD20_REFERENCE,
        "assertedUpstreamCommitPostdatesBuild20Reference": True,
        "historicalReferencesVerifiedAtRuntime": False,
        "isoGpgVerificationPerformed": False,
        "isoOriginBoundToPackageStatus": False,
        "elfOriginBoundToPackageStatus": False,
        "sourceToElfCorrespondenceVerified": False,
        "signedBuildinfoVerified": False,
        "aptRepositorySnapshotVerified": False,
        "distinstExecuted": False,
        "distinstExecutionAuthorized": False,
        "productionInstallationAuthorized": False,
        "sameDiskDualBootVerified": False,
        "stable": False,
    }


def _with_regular_owned_file(
    path: Path,
    max_bytes: int,
    reader,
    expected_size: int | None = None,
):
    """Open an owned, non-symlink, single-link regular file via pinned FD and verify reads."""
    if not isinstance(path, Path) or not path.is_absolute():
        raise Build20ProvenanceRefusal("REFUSE_BUILD20: input path must be absolute")
    if ".." in path.parts:
        raise Build20ProvenanceRefusal("REFUSE_BUILD20: traversal segment rejected")
    if type(max_bytes) is not int or max_bytes <= 0:
        raise Build20ProvenanceRefusal("REFUSE_BUILD20: invalid max_bytes bound")
    if expected_size is not None and (type(expected_size) is not int or expected_size <= 0):
        raise Build20ProvenanceRefusal("REFUSE_BUILD20: invalid expected_size")

    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    uid = os.geteuid()
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise Build20ProvenanceRefusal("REFUSE_BUILD20: cannot open safe regular file") from exc

    try:
        with os.fdopen(fd, "rb") as stream:
            before = os.fstat(stream.fileno())
            if (
                not stat.S_ISREG(before.st_mode)
                or before.st_uid != uid
                or before.st_nlink != 1
                or not 0 < before.st_size <= max_bytes
            ):
                raise Build20ProvenanceRefusal(
                    "REFUSE_BUILD20: foreign, linked, non-regular or unbounded input"
                )
            if expected_size is not None and before.st_size != expected_size:
                raise Build20ProvenanceRefusal("REFUSE_BUILD20: unexpected file length")
            value, bytes_read = reader(stream, before.st_size)
            if bytes_read != before.st_size:
                raise Build20ProvenanceRefusal(
                    "REFUSE_BUILD20: short read or size mismatch during inspection"
                )
            after = os.fstat(stream.fileno())
    except Build20ProvenanceRefusal:
        raise
    except OSError as exc:
        raise Build20ProvenanceRefusal("REFUSE_BUILD20: failed reading file") from exc

    try:
        now = path.lstat()
    except OSError as exc:
        raise Build20ProvenanceRefusal("REFUSE_BUILD20: file removed during inspection") from exc
    if (
        before.st_dev != after.st_dev
        or before.st_ino != after.st_ino
        or before.st_size != after.st_size
        or before.st_mtime_ns != after.st_mtime_ns
        or before.st_ctime_ns != after.st_ctime_ns
        or not stat.S_ISREG(now.st_mode)
        or now.st_dev != before.st_dev
        or now.st_ino != before.st_ino
    ):
        raise Build20ProvenanceRefusal("REFUSE_BUILD20: file replaced during inspection")
    return value, before.st_size


def sha256_regular_owned_file(
    path: Path, max_bytes: int, expected_size: int | None = None
) -> tuple[str, int]:
    """Hash an owned, non-symlink, single-link regular file via pinned FD with D-337-01 check."""

    def _hash_reader(stream, _size: int) -> tuple[str, int]:
        digest = hashlib.sha256()
        bytes_read = 0
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            bytes_read += len(chunk)
            if bytes_read > max_bytes:
                raise Build20ProvenanceRefusal("REFUSE_BUILD20: input grew beyond max_bytes")
            digest.update(chunk)
        return digest.hexdigest(), bytes_read

    return _with_regular_owned_file(path, max_bytes, _hash_reader, expected_size=expected_size)


def _extract_gnu_build_id(note_bytes: bytes) -> str | None:
    """Parse ELF64 note records (4-byte aligned) and return lowercase GNU Build ID hex."""
    offset = 0
    total = len(note_bytes)
    while offset < total:
        if offset + 12 > total:
            raise Build20ProvenanceRefusal("REFUSE_BUILD20: truncated ELF note header")
        namesz, descsz, note_type = struct.unpack_from("<III", note_bytes, offset)
        offset += 12
        name_aligned = (namesz + 3) & ~3
        desc_aligned = (descsz + 3) & ~3
        if offset + name_aligned + desc_aligned > total:
            raise Build20ProvenanceRefusal("REFUSE_BUILD20: truncated ELF note payload")
        name = note_bytes[offset : offset + namesz]
        offset += name_aligned
        desc = note_bytes[offset : offset + descsz]
        offset += desc_aligned
        if note_type == _NT_GNU_BUILD_ID and name == b"GNU\x00":
            if not 4 <= len(desc) <= 64:
                raise Build20ProvenanceRefusal("REFUSE_BUILD20: invalid GNU Build ID length")
            return desc.hex()
    return None


def parse_elf64_metadata(data: bytes) -> dict:
    """Inspect ELF64 x86-64 headers and GNU Build ID without executing the binary."""
    if type(data) is not bytes or not 64 <= len(data) <= MAX_BINARY_BYTES:
        raise Build20ProvenanceRefusal("REFUSE_BUILD20: invalid or unbounded ELF payload")
    if data[:4] != _ELF_MAGIC:
        raise Build20ProvenanceRefusal("REFUSE_BUILD20: missing ELF magic")
    if data[4] != _ELFCLASS64:
        raise Build20ProvenanceRefusal("REFUSE_BUILD20: only ELF64 binaries are accepted")
    if data[5] != _ELFDATA2LSB:
        raise Build20ProvenanceRefusal("REFUSE_BUILD20: only little-endian ELF64 is accepted")

    (
        e_type,
        e_machine,
        e_version,
        _e_entry,
        e_phoff,
        e_shoff,
        _e_flags,
        _e_ehsize,
        e_phentsize,
        e_phnum,
        e_shentsize,
        e_shnum,
        _e_shstrndx,
    ) = struct.unpack_from("<HHIQQQIHHHHHH", data, 16)

    if e_version != 1 or e_machine != _EM_X86_64 or e_type not in _ET_TYPES:
        raise Build20ProvenanceRefusal("REFUSE_BUILD20: unexpected ELF64 type/arch/version")
    if e_phnum > _MAX_HEADERS or e_shnum > _MAX_HEADERS:
        raise Build20ProvenanceRefusal("REFUSE_BUILD20: unbounded ELF header table")

    build_id: str | None = None
    size = len(data)
    if e_phnum > 0:
        if e_phentsize < 56 or e_phoff + e_phnum * e_phentsize > size:
            raise Build20ProvenanceRefusal("REFUSE_BUILD20: invalid ELF program header table")
        for idx in range(e_phnum):
            base = e_phoff + idx * e_phentsize
            p_type, _p_flags, p_offset, _p_vaddr, _p_paddr, p_filesz = struct.unpack_from(
                "<IIQQQQ", data, base
            )
            if p_type == _PT_NOTE:
                if p_offset + p_filesz > size:
                    raise Build20ProvenanceRefusal("REFUSE_BUILD20: truncated PT_NOTE segment")
                candidate = _extract_gnu_build_id(data[p_offset : p_offset + p_filesz])
                if candidate is not None:
                    if build_id is not None and build_id != candidate:
                        raise Build20ProvenanceRefusal("REFUSE_BUILD20: conflicting GNU Build IDs")
                    build_id = candidate

    if e_shnum > 0:
        if e_shentsize < 64 or e_shoff + e_shnum * e_shentsize > size:
            raise Build20ProvenanceRefusal("REFUSE_BUILD20: invalid ELF section header table")
        for idx in range(e_shnum):
            base = e_shoff + idx * e_shentsize
            (_sh_name, sh_type, _sh_flags, _sh_addr, sh_offset, sh_size) = struct.unpack_from(
                "<IIQQQQ", data, base
            )
            if sh_type == _SHT_NOTE:
                if sh_offset + sh_size > size:
                    raise Build20ProvenanceRefusal("REFUSE_BUILD20: truncated SHT_NOTE section")
                candidate = _extract_gnu_build_id(data[sh_offset : sh_offset + sh_size])
                if candidate is not None:
                    if build_id is not None and build_id != candidate:
                        raise Build20ProvenanceRefusal("REFUSE_BUILD20: conflicting GNU Build IDs")
                    build_id = candidate

    return {
        "elfClass": 64,
        "endianness": "little",
        "machine": "EM_X86_64",
        "elfType": _ET_TYPES[e_type],
        "sizeBytes": size,
        "sha256": hashlib.sha256(data).hexdigest(),
        "gnuBuildId": build_id,
    }


def classify_distinst_elf_provenance(
    *,
    elf_bytes: bytes,
    dpkg_status_bytes: bytes | None = None,
    expected_elf_sha256: str = ASSERTED_DISTINST_ELF_SHA256,
    expected_gnu_build_id: str | None = None,
    claimed_source_commit: str | None = None,
    claimed_buildinfo_attested: bool = False,
    claimed_apt_snapshot_verified: bool = False,
) -> dict:
    """Strictly verify declared ELF identity and always fail closed on source provenance."""
    if type(expected_elf_sha256) is not str or SHA256_HEX.fullmatch(expected_elf_sha256) is None:
        raise Build20ProvenanceRefusal("REFUSE_BUILD20: invalid expected_elf_sha256")
    if expected_gnu_build_id is not None and (
        type(expected_gnu_build_id) is not str
        or BUILD_ID_HEX.fullmatch(expected_gnu_build_id) is None
    ):
        raise Build20ProvenanceRefusal("REFUSE_BUILD20: invalid expected_gnu_build_id")
    if claimed_source_commit is not None:
        if (
            type(claimed_source_commit) is not str
            or COMMIT_HEX.fullmatch(claimed_source_commit) is None
        ):
            raise Build20ProvenanceRefusal("REFUSE_BUILD20: invalid claimed_source_commit")
        if claimed_source_commit in POST_ISO_COMMITS:
            raise Build20ProvenanceRefusal(
                "REFUSE_BUILD20: claimed source commit postdates build20 ISO Last-Modified "
                f"({ASSERTED_ISO_LAST_MODIFIED_UTC})"
            )
    if (
        type(claimed_buildinfo_attested) is not bool
        or type(claimed_apt_snapshot_verified) is not bool
    ):
        raise Build20ProvenanceRefusal("REFUSE_BUILD20: attestation flags must be boolean")
    if claimed_buildinfo_attested or claimed_apt_snapshot_verified:
        raise Build20ProvenanceRefusal(
            "REFUSE_BUILD20: offline classifier rejects self-attested buildinfo/APT verification"
        )

    elf_meta = parse_elf64_metadata(elf_bytes)
    if elf_meta["sha256"] == CURRENT_APT_282DFC4_ELF_SHA256 and (
        expected_elf_sha256 != CURRENT_APT_282DFC4_ELF_SHA256
    ):
        raise Build20ProvenanceRefusal(
            "REFUSE_BUILD20: ELF matches 2026 apt.pop-os.org 282dfc4 release binary, "
            "not pinned build20 ELF"
        )
    if elf_meta["sha256"] != expected_elf_sha256:
        raise Build20ProvenanceRefusal("REFUSE_BUILD20: ELF SHA-256 mismatch")
    if expected_gnu_build_id is not None:
        if elf_meta["gnuBuildId"] is None:
            raise Build20ProvenanceRefusal("REFUSE_BUILD20: expected GNU Build ID missing from ELF")
        if elf_meta["gnuBuildId"] != expected_gnu_build_id:
            raise Build20ProvenanceRefusal("REFUSE_BUILD20: ELF GNU Build ID mismatch")

    package_meta = None
    status_sha256 = None
    if dpkg_status_bytes is not None:
        package_meta = parse_dpkg_status(dpkg_status_bytes)
        status_sha256 = hashlib.sha256(dpkg_status_bytes).hexdigest()

    return {
        "schemaVersion": 1,
        "scenario": "pop-distinst-build20-elf-provenance-readonly",
        "result": "SOURCE_TO_ELF_UNPROVEN",
        "elfMetadata": elf_meta,
        "elfSha256Matched": True,
        "gnuBuildIdChecked": expected_gnu_build_id is not None,
        "claimedSourceCommit": claimed_source_commit,
        "dpkgStatusSha256": status_sha256,
        "packageMetadata": package_meta,
        "assertedIsoLastModifiedUtc": ASSERTED_ISO_LAST_MODIFIED_UTC,
        "assertedBuild20PreIsoCommit": ASSERTED_BUILD20_PRE_ISO_COMMIT,
        "isoOriginBoundToElf": False,
        "elfOriginBoundToPackageStatus": False,
        "sourceToElfCorrespondenceVerified": False,
        "signedBuildinfoVerified": False,
        "aptRepositorySnapshotVerified": False,
        "distinstExecuted": False,
        "distinstExecutionAuthorized": False,
        "productionInstallationAuthorized": False,
        "sameDiskDualBootVerified": False,
        "stable": False,
    }


def _read_regular_owned_bytes(path: Path, max_bytes: int) -> bytes:
    """Read an owned, non-symlink, single-link regular file via the shared pinned-FD helper."""

    def _bytes_reader(stream, _size: int) -> tuple[bytes, int]:
        data = stream.read(max_bytes + 1)
        if len(data) > max_bytes:
            raise Build20ProvenanceRefusal("REFUSE_BUILD20: input grew beyond max_bytes")
        return data, len(data)

    data, _ = _with_regular_owned_file(path, max_bytes, _bytes_reader)
    return data


def inspect_build20_extraction(
    iso_path: Path,
    elf_path: Path,
    status_path: Path,
    *,
    expected_iso_sha256: str = ASSERTED_ISO_SHA256,
    expected_iso_bytes: int = ASSERTED_ISO_BYTES,
    expected_elf_sha256: str = ASSERTED_DISTINST_ELF_SHA256,
    expected_gnu_build_id: str | None = None,
) -> dict:
    """Validate an owned read-only ISO/ELF/dpkg.status extraction without claiming provenance.

    ``isoFullSha256Matched`` reflects matching the caller-supplied
    ``expected_iso_sha256`` / ``expected_iso_bytes`` arguments.
    ``isoMatchesPinnedBuild20`` is True only when those exact values also match
    ``ASSERTED_ISO_SHA256`` and ``ASSERTED_ISO_BYTES``.
    """
    if type(expected_iso_sha256) is not str or SHA256_HEX.fullmatch(expected_iso_sha256) is None:
        raise Build20ProvenanceRefusal("REFUSE_BUILD20: invalid expected_iso_sha256")
    iso_sha, iso_size = sha256_regular_owned_file(
        iso_path, MAX_ISO_BYTES, expected_size=expected_iso_bytes
    )
    if iso_sha != expected_iso_sha256:
        raise Build20ProvenanceRefusal("REFUSE_BUILD20: ISO SHA-256 differs from expected pin")

    elf_bytes = _read_regular_owned_bytes(elf_path, MAX_BINARY_BYTES)
    status_bytes = _read_regular_owned_bytes(status_path, MAX_STATUS_BYTES)
    report = classify_distinst_elf_provenance(
        elf_bytes=elf_bytes,
        dpkg_status_bytes=status_bytes,
        expected_elf_sha256=expected_elf_sha256,
        expected_gnu_build_id=expected_gnu_build_id,
    )
    report.update(
        {
            "isoSha256": iso_sha,
            "isoSizeBytes": iso_size,
            "isoFullSha256Matched": True,
            "isoMatchesPinnedBuild20": (
                iso_sha == ASSERTED_ISO_SHA256 and iso_size == ASSERTED_ISO_BYTES
            ),
            "elfOriginBoundToPinnedIso": False,
            "dpkgStatusOriginBoundToPinnedIso": False,
        }
    )
    return report
