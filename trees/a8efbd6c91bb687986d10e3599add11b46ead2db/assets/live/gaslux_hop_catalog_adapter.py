"""Gaslux catalog entry adapter derived from Hop (MIT)."""

from __future__ import annotations

import re

UPSTREAM_SOURCE = ('Arjun-Ingole/hop', 'ac63adc88ce0536edd53fb9b96043eb872ac3588', 'engine/Catalog.ps1', 382)
_SHA256_RE = re.compile(r'^[0-9a-fA-F]{64}\Z')


def validate_hop_catalog_entry(entry: dict) -> dict:
    if not isinstance(entry, dict):
        raise ValueError('Catalog entry must be a dict')
    distro_id = str(entry.get('id') or '').strip()
    sha256 = str(entry.get('sha256') or '').strip()
    min_gib = entry.get('min_disk_gib', 0)
    if not distro_id or not _SHA256_RE.fullmatch(sha256):
        raise ValueError('Missing distro id or valid sha256')
    if type(min_gib) is not int or min_gib < 20:
        raise ValueError('Minimum disk size must be >= 20 GiB')
    return {'id': distro_id, 'sha256': sha256.lower(), 'min_disk_gib': min_gib, 'valid': True}
