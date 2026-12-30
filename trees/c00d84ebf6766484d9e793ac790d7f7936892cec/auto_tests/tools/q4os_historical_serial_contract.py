"""Historical serial-string classification only; never authorizes guest input."""

PROMPT = b"Press any key to boot from CD or DVD"
SHELL = b"UEFI Interactive Shell"
FAILED = b"failed to start Boot0001"


class WindowsDvdRefusal(RuntimeError):
    """The supplied serial bytes indicate an EFI shell or boot failure."""


def inspect_serial_for_boot_prompt(raw: bytes) -> str:
    """Classify supplied bytes without authenticating their source."""
    if SHELL in raw or FAILED in raw:
        raise WindowsDvdRefusal("OVMF skipped Windows DVD and entered EFI shell")
    if PROMPT in raw:
        return "prompt"
    return "pending"
