import re


def boot_paths(metadata):
    if not isinstance(metadata, dict):
        raise ValueError("metadata must be a dict")
    kernel = metadata.get("kernel")
    initrd = metadata.get("initrd")
    if not isinstance(kernel, str) or not isinstance(initrd, str):
        raise ValueError("kernel and initrd must be strings")
    if not re.fullmatch(r"casper/vmlinuz(?:\.efi)?", kernel):
        raise ValueError("invalid kernel path")
    if not re.fullmatch(r"casper/initrd(?:\.img|\.lz|\.gz|\.zstd)?", initrd):
        raise ValueError("invalid initrd path")
    return (kernel, initrd)
