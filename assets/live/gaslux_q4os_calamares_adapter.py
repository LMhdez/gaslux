import re
from gaslux_lab_media_probe import ProbeRefusal


def root_uuid(partitions):
    """Return canonical lowercase hex UUID (8-4-4-4-12) for exactly one mountPoint == '/'.
    
    Rejects non-list input, malformed entries, missing/duplicate roots, invalid UUID.
    Pure metadata validation only; no disk or installation actions.
    Only root entry UUID must be canonical; non-root UUIDs may be ABCD-1234.
    """
    if not isinstance(partitions, list):
        raise ProbeRefusal("partitions must be a list")
    
    pattern = re.fullmatch(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}', '')
    root_uuids = []
    
    for entry in partitions:
        if not isinstance(entry, dict) or 'mountPoint' not in entry or 'uuid' not in entry:
            raise ProbeRefusal("malformed partition entry")
        
        if entry['mountPoint'] == '/':
            if root_uuids:
                raise ProbeRefusal("duplicate root mountPoint")
            uuid_str = entry['uuid']
            if not re.fullmatch(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}', uuid_str):
                raise ProbeRefusal("invalid root UUID format")
            root_uuids.append(uuid_str)
    
    if not root_uuids:
        raise ProbeRefusal("no root mountPoint found")
    
    return root_uuids[0].lower()
