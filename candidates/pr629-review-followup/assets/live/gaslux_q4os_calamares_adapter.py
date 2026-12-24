import re
from gaslux_lab_media_probe import ProbeRefusal


def root_uuid(partitions):
    if not isinstance(partitions, list):
        raise ProbeRefusal("partitions must be a list")

    root = None
    for entry in partitions:
        if not isinstance(entry, dict):
            raise ProbeRefusal("partition entry must be a dict")
        if entry.get("mountPoint") != "/":
            continue
        if root is not None:
            raise ProbeRefusal("duplicate root mountPoint")
        uuid_str = entry.get("uuid")
        if not isinstance(uuid_str, str) or not re.fullmatch(
            r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", uuid_str
        ):
            raise ProbeRefusal("invalid root UUID")
        root = uuid_str.lower()

    if root is None:
        raise ProbeRefusal("missing root entry")
    return root
