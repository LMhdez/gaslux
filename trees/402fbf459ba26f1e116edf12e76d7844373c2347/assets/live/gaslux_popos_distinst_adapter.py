"""Pop!_OS distinst bootloader and partition contract adapter."""

from __future__ import annotations

UPSTREAM_SOURCE = ('pop-os/distinst', '282dfc441ee608e963930d0ce01f04b672ca4f71', 'crates/disk-types/src/bootloader.rs', 44)


def select_popos_bootloader(firmware: str, partition_table: str, secure_boot: bool) -> dict:
    if firmware == 'uefi' and partition_table == 'gpt':
        if secure_boot:
            raise ValueError('Pop!_OS UEFI installation requires Secure Boot disabled')
        return {'bootloader': 'systemd-boot', 'esp_required': True, 'firmware': 'uefi', 'table': 'gpt'}
    if firmware == 'bios' and partition_table == 'mbr':
        return {'bootloader': 'grub', 'esp_required': False, 'firmware': 'bios', 'table': 'mbr'}
    raise ValueError(f'Unsupported Pop!_OS firmware/table combination: {firmware}/{partition_table}')
