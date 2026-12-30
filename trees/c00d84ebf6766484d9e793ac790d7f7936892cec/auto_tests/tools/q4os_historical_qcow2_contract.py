"""Historical synthetic metadata check; never authorizes disk or QEMU use."""

SIZE = 64 * 1024 * 1024


class LabRefusal(RuntimeError):
    """Fixed machine-readable refusal; never contains a path or stderr."""


def require(value: bool, reason: str) -> None:
    if not value:
        raise LabRefusal(reason)


def verify_qcow2_contract(info: dict) -> None:
    """Check declared fields only, not the identity or contents of any image."""
    require(
        info.get("format") == "qcow2"
        and info.get("virtual-size") == SIZE
        and info.get("cluster-size") == 65536
        and not info.get("backing-filename")
        and not info.get("full-backing-filename"),
        "QCOW2_GEOMETRY_OR_BACKING_INVALID",
    )
