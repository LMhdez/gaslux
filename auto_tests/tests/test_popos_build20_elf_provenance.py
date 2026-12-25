"""Pure-Python tests for Pop!_OS build20 distinst ELF64 provenance classifier."""

from __future__ import annotations

import hashlib
import json
import os
import struct
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "auto_tests" / "tools"))

import gaslux_popos_build20_source_elf as audit  # noqa: E402

SCHEMA_PATH = ROOT / "schemas" / "popos-build20-source-elf-deny.schema.json"
STATUS = (
    b"Package: unrelated\nVersion: 1\n\n"
    b"Package: distinst\nStatus: install ok installed\n"
    b"Architecture: amd64\nVersion: 0.3.2~1758837686~24.04~e395b7c\n"
    b"Source: distinst\nMaintainer: Jeremy Soller <jeremy@system76.com>\n"
    b"Depends: libdistinst (= 0.3.2~1758837686~24.04~e395b7c), libc6\n\n"
)


def _make_elf64_x86_64(
    *,
    build_id_hex: str | None = "0123456789abcdef0123456789abcdef01234567",
    ei_class: int = 2,
    ei_data: int = 1,
    e_type: int = 3,
    e_machine: int = 62,
    use_section_note: bool = False,
) -> bytes:
    """Build a minimal synthetic ELF64 header with an optional GNU Build ID note."""
    note = b""
    if build_id_hex is not None:
        name = b"GNU\x00"
        desc = bytes.fromhex(build_id_hex)
        note = struct.pack("<III", len(name), len(desc), 3) + name + desc
        pad = (-len(desc)) & 3
        note += b"\x00" * pad

    phoff = 64 if note and not use_section_note else 0
    shoff = 64 if note and use_section_note else 0
    phnum = 1 if phoff else 0
    shnum = 1 if shoff else 0
    payload_offset = 64 + (56 if phnum else 0) + (64 if shnum else 0)

    e_ident = b"\x7fELF" + bytes([ei_class, ei_data, 1, 0]) + b"\x00" * 8
    header = e_ident + struct.pack(
        "<HHIQQQIHHHHHH",
        e_type,
        e_machine,
        1,  # e_version
        0,  # e_entry
        phoff,
        shoff,
        0,  # e_flags
        64,  # e_ehsize
        56,  # e_phentsize
        phnum,
        64,  # e_shentsize
        shnum,
        0,  # e_shstrndx
    )
    table = b""
    if phnum:
        table = struct.pack(
            "<IIQQQQQQ",
            4,  # PT_NOTE
            4,  # PF_R
            payload_offset,
            0,
            0,
            len(note),
            len(note),
            4,
        )
    elif shnum:
        table = struct.pack(
            "<IIQQQQIIQQ",
            0,  # sh_name
            7,  # SHT_NOTE
            0,  # sh_flags
            0,  # sh_addr
            payload_offset,
            len(note),
            0,  # sh_link
            0,  # sh_info
            4,  # sh_addralign
            0,  # sh_entsize
        )
    return header + table + note


class Build20ElfProvenanceTests(unittest.TestCase):
    def test_valid_elf_matching_hash_and_build_id_remains_unproven(self) -> None:
        bid = "deadbeefcafebabe0123456789abcdef00112233"
        elf = _make_elf64_x86_64(build_id_hex=bid)
        elf_sha = hashlib.sha256(elf).hexdigest()
        report = audit.classify_distinst_elf_provenance(
            elf_bytes=elf,
            dpkg_status_bytes=STATUS,
            expected_elf_sha256=elf_sha,
            expected_gnu_build_id=bid,
            claimed_source_commit=audit.ASSERTED_BUILD20_PRE_ISO_COMMIT,
        )
        self.assertEqual(report["result"], "SOURCE_TO_ELF_UNPROVEN")
        self.assertEqual(report["elfMetadata"]["gnuBuildId"], bid)
        self.assertEqual(report["elfMetadata"]["machine"], "EM_X86_64")
        self.assertTrue(report["elfSha256Matched"])
        self.assertTrue(report["gnuBuildIdChecked"])
        self.assertEqual(report["packageMetadata"]["versionGitSuffixCandidates"], ["e395b7c"])
        for flag in (
            "isoOriginBoundToElf",
            "elfOriginBoundToPackageStatus",
            "sourceToElfCorrespondenceVerified",
            "signedBuildinfoVerified",
            "aptRepositorySnapshotVerified",
            "distinstExecuted",
            "distinstExecutionAuthorized",
            "productionInstallationAuthorized",
            "sameDiskDualBootVerified",
            "stable",
        ):
            with self.subTest(flag=flag):
                self.assertIs(report[flag], False)

    def test_section_note_gnu_build_id_is_parsed(self) -> None:
        bid = "613748a8a5476391edb783c31ff40983a8589187"
        elf = _make_elf64_x86_64(build_id_hex=bid, use_section_note=True)
        meta = audit.parse_elf64_metadata(elf)
        self.assertEqual(meta["gnuBuildId"], bid)

    def test_rejects_mismatched_hash_build_id_and_missing_build_id(self) -> None:
        bid = "0123456789abcdef0123456789abcdef01234567"
        elf = _make_elf64_x86_64(build_id_hex=bid)
        elf_sha = hashlib.sha256(elf).hexdigest()
        with self.assertRaisesRegex(audit.Build20ProvenanceRefusal, "SHA-256 mismatch"):
            audit.classify_distinst_elf_provenance(
                elf_bytes=elf,
                expected_elf_sha256="0" * 64,
            )
        with self.assertRaisesRegex(audit.Build20ProvenanceRefusal, "Build ID mismatch"):
            audit.classify_distinst_elf_provenance(
                elf_bytes=elf,
                expected_elf_sha256=elf_sha,
                expected_gnu_build_id="f" * 40,
            )
        no_note = _make_elf64_x86_64(build_id_hex=None)
        with self.assertRaisesRegex(audit.Build20ProvenanceRefusal, "missing"):
            audit.classify_distinst_elf_provenance(
                elf_bytes=no_note,
                expected_elf_sha256=hashlib.sha256(no_note).hexdigest(),
                expected_gnu_build_id=bid,
            )

    def test_explicitly_refuses_2026_282dfc4_apt_binary(self) -> None:
        elf = _make_elf64_x86_64(build_id_hex=audit.CURRENT_APT_282DFC4_BUILD_ID)
        orig_sha256 = audit.hashlib.sha256

        class _FakeDigest:
            def __init__(self, data: bytes) -> None:
                self._data = data

            def hexdigest(self) -> str:
                if self._data == elf:
                    return audit.CURRENT_APT_282DFC4_ELF_SHA256
                return orig_sha256(self._data).hexdigest()

        audit.hashlib.sha256 = lambda data=b"": _FakeDigest(data)  # type: ignore[assignment]
        try:
            with self.assertRaisesRegex(audit.Build20ProvenanceRefusal, "282dfc4"):
                audit.classify_distinst_elf_provenance(elf_bytes=elf)
        finally:
            audit.hashlib.sha256 = orig_sha256

    def test_rejects_post_iso_commits_and_self_attestation(self) -> None:
        elf = _make_elf64_x86_64()
        elf_sha = hashlib.sha256(elf).hexdigest()
        for commit in (audit.ASSERTED_SOURCE_COMMIT, audit.ASSERTED_CANDIDATE_143114F_COMMIT):
            with (
                self.subTest(commit=commit),
                self.assertRaisesRegex(audit.Build20ProvenanceRefusal, "postdates"),
            ):
                audit.classify_distinst_elf_provenance(
                    elf_bytes=elf,
                    expected_elf_sha256=elf_sha,
                    claimed_source_commit=commit,
                )
        for kwargs in (
            {"claimed_buildinfo_attested": True},
            {"claimed_apt_snapshot_verified": True},
            {"claimed_buildinfo_attested": "true"},
            {"claimed_source_commit": "143114f"},
        ):
            with self.subTest(kwargs=kwargs), self.assertRaises(audit.Build20ProvenanceRefusal):
                audit.classify_distinst_elf_provenance(
                    elf_bytes=elf,
                    expected_elf_sha256=elf_sha,
                    **kwargs,
                )

    def test_rejects_malformed_or_wrong_arch_elf(self) -> None:
        cases = [
            b"",
            b"not an elf binary" * 8,
            _make_elf64_x86_64(ei_class=1),
            _make_elf64_x86_64(ei_data=2),
            _make_elf64_x86_64(e_machine=183),
            _make_elf64_x86_64(e_type=1),
            _make_elf64_x86_64()[:-4],
        ]
        for payload in cases:
            with self.subTest(size=len(payload)), self.assertRaises(audit.Build20ProvenanceRefusal):
                audit.parse_elf64_metadata(payload)

    def test_owned_file_checks_and_extraction_inspector(self) -> None:
        with TemporaryDirectory() as tmp:
            base = Path(tmp)
            iso = base / "build20.iso"
            elf = base / "distinst.elf"
            status = base / "dpkg.status"
            iso_bytes = b"SYNTHETIC-ISO-BYTES"
            elf_bytes = _make_elf64_x86_64(build_id_hex="0123456789abcdef0123456789abcdef")
            iso.write_bytes(iso_bytes)
            elf.write_bytes(elf_bytes)
            status.write_bytes(STATUS)

            report = audit.inspect_build20_extraction(
                iso,
                elf,
                status,
                expected_iso_sha256=hashlib.sha256(iso_bytes).hexdigest(),
                expected_iso_bytes=len(iso_bytes),
                expected_elf_sha256=hashlib.sha256(elf_bytes).hexdigest(),
                expected_gnu_build_id="0123456789abcdef0123456789abcdef",
            )
            self.assertEqual(report["result"], "SOURCE_TO_ELF_UNPROVEN")
            self.assertTrue(report["isoFullSha256Matched"])
            self.assertIs(report["isoMatchesPinnedBuild20"], False)
            self.assertIs(report["elfOriginBoundToPinnedIso"], False)
            self.assertIs(report["dpkgStatusOriginBoundToPinnedIso"], False)
            self.assertIs(report["sourceToElfCorrespondenceVerified"], False)

            link = base / "symlink.elf"
            link.symlink_to(elf)
            with self.assertRaises(audit.Build20ProvenanceRefusal):
                audit.inspect_build20_extraction(
                    iso,
                    link,
                    status,
                    expected_iso_sha256=hashlib.sha256(iso_bytes).hexdigest(),
                    expected_iso_bytes=len(iso_bytes),
                    expected_elf_sha256=hashlib.sha256(elf_bytes).hexdigest(),
                )

            hardlink = base / "hardlink.elf"
            os.link(elf, hardlink)
            with self.assertRaises(audit.Build20ProvenanceRefusal):
                audit.sha256_regular_owned_file(hardlink, audit.MAX_BINARY_BYTES)

            with self.assertRaises(audit.Build20ProvenanceRefusal):
                audit.sha256_regular_owned_file(Path("relative.elf"), audit.MAX_BINARY_BYTES)

            with self.assertRaises(audit.Build20ProvenanceRefusal):
                audit.inspect_build20_extraction(
                    iso,
                    elf,
                    status,
                    expected_iso_sha256="0" * 64,
                    expected_iso_bytes=len(iso_bytes),
                    expected_elf_sha256=hashlib.sha256(elf_bytes).hexdigest(),
                )

    def test_short_read_is_refused_for_hash_and_bytes_readers(self) -> None:
        from unittest.mock import patch

        class _ShortStream:
            def __init__(self, real_fd: int, payload: bytes) -> None:
                self._fd = real_fd
                self._payload = payload
                self._done = False

            def __enter__(self) -> _ShortStream:
                return self

            def __exit__(self, *_args: object) -> None:
                os.close(self._fd)

            def fileno(self) -> int:
                return self._fd

            def read(self, _n: int = -1) -> bytes:
                if self._done:
                    return b""
                self._done = True
                return self._payload

        with TemporaryDirectory() as tmp:
            target = Path(tmp) / "sample.bin"
            target.write_bytes(b"0123456789abcdef")

            for fn in (audit.sha256_regular_owned_file, audit._read_regular_owned_bytes):
                with (
                    self.subTest(fn=fn.__name__),
                    patch.object(
                        audit.os,
                        "fdopen",
                        side_effect=lambda fd, _mode: _ShortStream(fd, b"0123"),
                    ),
                    self.assertRaisesRegex(audit.Build20ProvenanceRefusal, "short read"),
                ):
                    fn(target, 1024)

    def test_inspect_package_status_still_matches_deny_schema_constants(self) -> None:
        schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
        report = audit.inspect_package_status(STATUS)
        self.assertEqual(set(report), set(schema["required"]))
        for key, prop in schema["properties"].items():
            if "const" in prop:
                self.assertEqual(report[key], prop["const"], msg=f"const mismatch for {key}")
        meta_schema = schema["properties"]["packageMetadata"]
        self.assertEqual(set(report["packageMetadata"]), set(meta_schema["required"]))
        for key, prop in meta_schema["properties"].items():
            if "const" in prop:
                self.assertEqual(
                    report["packageMetadata"][key],
                    prop["const"],
                    msg=f"nested const mismatch for {key}",
                )


if __name__ == "__main__":
    unittest.main()
