import re


def boot_paths(metadata):
    if type(metadata) is not dict:
        raise ValueError
    if set(metadata) != {"kernel", "initrd"}:
        raise ValueError
    kernel = metadata["kernel"]
    initrd = metadata["initrd"]
    if type(kernel) is not str or type(initrd) is not str:
        raise ValueError
    allowed_kernels = ("casper/vmlinuz", "casper/vmlinuz.efi")
    allowed_initrds = (
        "casper/initrd",
        "casper/initrd.img",
        "casper/initrd.lz",
        "casper/initrd.gz",
        "casper/initrd.zstd",
    )
    if kernel not in allowed_kernels:
        raise ValueError
    if initrd not in allowed_initrds:
        raise ValueError
    return (kernel, initrd)
