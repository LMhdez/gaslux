"""Metadata classifier with unverified historical references; source-to-ELF unproven."""

from __future__ import annotations

import hashlib
import re

ASSERTED_SOURCE_COMMIT = "282dfc441ee608e963930d0ce01f04b672ca4f71"
ASSERTED_SOURCE_COMMITTED_UTC = "2026-09-16T20:49:49Z"
ASSERTED_BUILD20_REFERENCE_UTC = "2025-10-10T03:39:24Z"
ASSERTED_BUILD20_REFERENCE = "https://github.com/pop-os/pop/issues/3612"
ASSERTED_ISO_SHA256 = "a0ef3842ab710db4f4407cf3499560b59dddbbcd59bee17beab7b0e99dc22b4c"
ASSERTED_DISTINST_ELF_SHA256 = "8bfedbc2d6921c440449ec1fda8c4e4d1c0078d69db5aa5832d9a7bf8b13e1a5"
MAX_STATUS_BYTES = 16 * 1024 * 1024
MAX_DEPENDS_BYTES = 8192
VERSION = re.compile(r"[0-9A-Za-z.+:~_-]{1,160}\Z")
SOURCE = re.compile(r"[0-9A-Za-z.+:~_() -]{1,160}\Z")
GIT_SUFFIX = re.compile(r"[0-9a-f]{7,12}\Z")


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
