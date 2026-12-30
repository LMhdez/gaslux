"""Focused tests for the read-only Pop build20 metadata classifier."""

from __future__ import annotations

import copy
import json
import sys
import unittest
from pathlib import Path

from jsonschema import Draft202012Validator

TOOLS = Path(__file__).resolve().parent / "tools"
SCHEMA = (
    Path(__file__).resolve().parents[1] / "schemas" / "popos-build20-source-elf-deny.schema.json"
)
sys.path.insert(0, str(TOOLS))

import gaslux_popos_build20_source_elf as audit  # noqa: E402

STATUS = (
    b"Package: unrelated\nVersion: 1\n\n"
    b"Package: distinst\nStatus: install ok installed\n"
    b"Architecture: amd64\nVersion: 0.3.2~1759348000~24.04~143114f\n"
    b"Source: distinst\nMaintainer: System76\n"
    b"Depends: libdistinst (= 0.3.2~1759348000~24.04~143114f), libc6\n\n"
)


class Build20MetadataTests(unittest.TestCase):
    def test_candidate_git_suffix_is_not_source_authentication(self) -> None:
        report = audit.inspect_package_status(STATUS)
        self.assertEqual(report["packageMetadata"]["versionGitSuffixCandidates"], ["143114f"])
        self.assertEqual(report["result"], "SOURCE_TO_ELF_UNPROVEN")
        self.assertFalse(report["packageMetadata"]["aptOriginAuthenticated"])
        self.assertFalse(report["sourceToElfCorrespondenceVerified"])
        self.assertFalse(report["historicalReferencesVerifiedAtRuntime"])
        self.assertFalse(report["distinstExecutionAuthorized"])
        self.assertFalse(report["stable"])

    def test_numeric_build_epoch_is_not_a_git_candidate(self) -> None:
        status = STATUS.replace(b"~24.04~143114f", b"~24.04~1234567890")
        info = audit.parse_dpkg_status(status)
        self.assertEqual(info["versionGitSuffixCandidates"], [])

    def test_missing_source_field_remains_unproven(self) -> None:
        info = audit.parse_dpkg_status(STATUS.replace(b"Source: distinst\n", b""))
        self.assertIsNone(info["sourceField"])
        self.assertFalse(info["signedBuildinfoVerified"])

    def test_ambiguous_or_invalid_status_refuses(self) -> None:
        invalid = (
            b"",
            STATUS + STATUS,
            STATUS.replace(b"Architecture: amd64", b"Architecture: i386"),
            STATUS.replace(b"Status: install ok installed", b"Status: deinstall ok config-files"),
            STATUS.replace(b"Version: 0.3.2", b"Version: ../0.3.2"),
            STATUS.replace(b"Source: distinst", b"Source: " + b"x" * 161),
            b"\xff",
            b"Package: distinst\nBadField\n",
            b" Bad continuation\n",
        )
        for content in invalid:
            with self.subTest(data=content[:30]), self.assertRaises(audit.Build20ProvenanceRefusal):
                audit.parse_dpkg_status(content)

    def test_duplicate_fields_and_unbounded_input_refuse(self) -> None:
        duplicate = STATUS.replace(
            b"Architecture: amd64\n", b"Architecture: amd64\nArchitecture: amd64\n"
        )
        for content in (duplicate, b"x" * (audit.MAX_STATUS_BYTES + 1)):
            with self.subTest(size=len(content)), self.assertRaises(audit.Build20ProvenanceRefusal):
                audit.parse_dpkg_status(content)

    def test_report_rejects_non_bytes_before_hashing(self) -> None:
        with self.assertRaises(audit.Build20ProvenanceRefusal):
            audit.inspect_package_status(None)

    def test_report_schema_accepts_report_and_rejects_escalation(self) -> None:
        schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
        Draft202012Validator.check_schema(schema)
        validator = Draft202012Validator(schema)
        report = audit.inspect_package_status(STATUS)
        self.assertEqual(list(validator.iter_errors(report)), [])
        for field in (
            "historicalReferencesVerifiedAtRuntime",
            "isoGpgVerificationPerformed",
            "isoOriginBoundToPackageStatus",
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
            mutated = copy.deepcopy(report)
            mutated[field] = True
            with self.subTest(field=field):
                self.assertFalse(validator.is_valid(mutated))
        for field in (
            "aptOriginAuthenticated",
            "signedBuildinfoVerified",
            "sourceBuildEnvironmentReproduced",
        ):
            mutated = copy.deepcopy(report)
            mutated["packageMetadata"][field] = True
            with self.subTest(nested=field):
                self.assertFalse(validator.is_valid(mutated))
        missing = copy.deepcopy(report)
        del missing["historicalReferencesVerifiedAtRuntime"]
        self.assertFalse(validator.is_valid(missing))
        extra = copy.deepcopy(report)
        extra["unexpected"] = True
        self.assertFalse(validator.is_valid(extra))


if __name__ == "__main__":
    unittest.main()
