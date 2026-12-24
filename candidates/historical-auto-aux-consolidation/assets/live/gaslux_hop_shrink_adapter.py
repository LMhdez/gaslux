import re


def reclaimable_bytes(metadata):
    if type(metadata) is not dict:
        raise ValueError("geometry")
    required_keys = {"currentBytes", "minimumBytes", "targetBytes", "alignmentBytes"}
    if set(metadata) != required_keys:
        raise ValueError("geometry")
    current = metadata["currentBytes"]
    minimum = metadata["minimumBytes"]
    target = metadata["targetBytes"]
    alignment = metadata["alignmentBytes"]
    if not (
        type(current) is int
        and type(minimum) is int
        and type(target) is int
        and type(alignment) is int
    ):
        raise ValueError("geometry")
    if current <= 0 or minimum <= 0 or target <= 0 or alignment <= 0:
        raise ValueError("geometry")
    if current > 2**63 - 1 or minimum > 2**63 - 1 or target > 2**63 - 1 or alignment > 2**63 - 1:
        raise ValueError("geometry")
    if minimum > target:
        raise ValueError("geometry")
    if not (target < current):
        raise ValueError("geometry")
    if not ((alignment & (alignment - 1)) == 0):
        raise ValueError("geometry")
    if alignment < 512 or alignment > 1048576:
        raise ValueError("geometry")
    if target % alignment != 0:
        raise ValueError("geometry")
    return current - target
