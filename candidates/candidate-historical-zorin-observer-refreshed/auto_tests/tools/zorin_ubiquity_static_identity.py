"""Static Zorin source-map checks extracted from the historical #264 map.

These constants and consistency checks do not authenticate the supplied map,
inspect an ISO, establish execution order, or authorize any write.
"""

ISO_SHA = "44649b97bd307fc4c8529205d098ebbf98575a1e1ba2ee7d7005b697af1721d5"
UBIQUITY_VERSION = "24.04.5+zorin2"
UBIQUITY_EXEC_SHA = "5819ac97c623085d08e55c08afc12e7d70be98795e603b27807bea165fad0b1b"


def _require(condition: bool, reason: str) -> None:
    if not condition:
        raise ValueError(reason)


def validate_consistency(report: dict) -> None:
    """Cross-check code signals against source identities; never grant writes."""
    _require(
        report.get("authorization") == "DENY_NO_WRITER"
        and report.get("stable") is False
        and report.get("nativeInstallerExecuted") is False
        and report.get("partitionLockdownVerified") is False
        and report.get("outsideLinuxTargetWriteSetAuthenticated") is False
        and report.get("efiAndNvramPreservationVerified") is False,
        "read-only policy must remain denied",
    )
    modules = {module["path"]: module for module in report["modules"]}
    _require(len(modules) == len(report["modules"]), "duplicate evidence source")
    _require(
        modules.get("usr/bin/ubiquity", {}).get("sha256") == UBIQUITY_EXEC_SHA,
        "pinned Ubiquity executable lost",
    )
    for name, item in report["capabilities"].items():
        evidence = item["evidence"]
        _require(
            item["runtimeBehaviorVerified"] is False
            and item["status"] == ("SUPPORTED_STATICALLY" if evidence else "UNOBSERVED"),
            "capability classification contradicts source evidence",
        )
        for witness in evidence:
            source = modules.get(witness["path"])
            _require(
                source is not None
                and source["sha256"] == witness["sourceSha256"]
                and source["package"] == witness["package"]
                and witness["capability"] == name
                and type(witness["line"]) is int
                and witness["line"] > 0
                and witness["basis"] == "STATIC_CODE_REFERENCE_ONLY",
                "capability evidence not bound to registered source identity",
            )
    for surface in report["potentialWriteSurfaces"].values():
        _require(
            surface["writeSetLimitedToOwnedLinuxRoot"] is False
            and surface["observedWrites"] is False
            and surface["classification"]
            == ("CONDITIONAL_CODE_REFERENCE" if surface["evidence"] else "UNKNOWN"),
            "write surface overclaims safe or observed writes",
        )
        for witness in surface["evidence"]:
            source = modules.get(witness["path"])
            _require(
                source is not None
                and source["sha256"] == witness["sourceSha256"]
                and source["package"] == witness["package"],
                "write surface witness not bound to source",
            )
