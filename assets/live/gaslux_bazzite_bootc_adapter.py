"""Bazzite bootc atomic deployment contract adapter (UEFI/GPT only)."""

from __future__ import annotations

UPSTREAM_SOURCE = ('bootc-dev/bootc', 'fb3813dc138cf1273763760755fdf3cb61647785', 'Cargo.toml', 134)


def validate_bazzite_bootc_plan(firmware: str, partition_table: str, image_digest: str) -> dict:
    if firmware != 'uefi' or partition_table != 'gpt':
        raise ValueError('Bazzite requires UEFI/GPT; BIOS/MBR is rejected')
    if not isinstance(image_digest, str) or not image_digest.startswith('sha256:') or len(image_digest) != 71:
        raise ValueError('Bazzite bootc deployment requires a pinned sha256 digest')
    return {'backend': 'bootc-atomic', 'firmware': 'uefi', 'table': 'gpt', 'image_digest': image_digest}
