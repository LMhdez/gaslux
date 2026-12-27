"""Fresh IMMEDIATE export contracts, ported from #352 into the #272 capture path.

#352 asked for the same two properties inside its own provenance module. Both
live here instead, on the single capture function that #272 owns, so the
repository keeps one implementation. Synthetic fixtures only; no QEMU runs.
"""

from __future__ import annotations

import hashlib
import os
import shutil

import pytest

from auto_tests.tests.test_observer_gpt_readonly_producer import (  # noqa: F401
    capture_fresh_immediate,
    capture_gpt,
    disk,
    refused,
    sample,
)


class FreshLab:
    """Synthetic stand-in for the pinned Safety qemu-img conversion."""

    def __init__(self, mode: str = "normal") -> None:
        self.mode = mode
        self.exported_from = None

    @staticmethod
    def same_file(path, parent, original_stat):
        st = path.stat()
        if (st.st_dev, st.st_ino, st.st_size) != (
            original_stat.st_dev,
            original_stat.st_ino,
            original_stat.st_size,
        ):
            raise ValueError("IMAGE_IDENTITY_CHANGED")

    def verify_chain(self, selected, backing, workspace):
        return {
            "format": "qcow2",
            "backingFormat": "raw",
            "backingFilename": str(backing),
            "overlaySha256": hashlib.sha256(selected.read_bytes()).hexdigest(),
            "backingSha256": hashlib.sha256(backing.read_bytes()).hexdigest(),
        }

    def host_snapshot(self, selected, output, workspace):
        self.exported_from = selected
        if self.mode == "alias-host":
            # Same inode as the earlier HOST copy: the bytes are identical but
            # this is not a new read of the source.
            os.link(workspace / "host.raw", output)
            return
        shutil.copyfile(selected, output)


def make_lab(sample, mode="normal"):
    original, folder = sample
    base = folder / "base.raw"
    overlay = folder / "overlay.qcow2"
    historical = folder / "host.raw"
    for destination in (base, overlay, historical):
        shutil.copyfile(original, destination)
    host = capture_gpt(
        historical, folder, source="host", logical_sector_size=512, safety_disk=disk
    )
    return folder, base, overlay, historical, host, FreshLab(mode)


def export_now(folder, base, overlay, host, lab):
    return capture_fresh_immediate(
        workspace=folder,
        overlay=overlay,
        base=base,
        host=host,
        lab=lab,
        safety_disk=disk,
        expected_overlay=overlay.stat(),
        expected_base=base.stat(),
        expected_chain=lab.verify_chain(overlay, base, folder),
        logical_sector_size=512,
    )


def test_immediate_refuses_host_alias_export(sample):
    """A hardlink to host.raw is not a fresh export, even with equal bytes (#352).

    The pinned Safety disk gate refuses the export as DISK_FILE_UNSAFE because
    the file carries more than one link. The contract is the refusal, not the
    layer that enforces it.
    """
    folder, base, overlay, historical, host, lab = make_lab(sample, mode="alias-host")

    refused("OBSERVATION_INCOMPLETE", lambda: export_now(folder, base, overlay, host, lab))

    assert lab.exported_from == overlay
    assert (folder / "immediate.raw").exists()
    assert os.path.samefile(folder / "immediate.raw", historical)


def test_immediate_export_reads_current_source_not_old_host_copy(sample):
    """After the source changes, replaying host.raw would pass; a fresh export must not (#352)."""
    folder, base, overlay, historical, host, lab = make_lab(sample)
    with overlay.open("r+b") as handle:
        handle.seek(510)
        handle.write(b"\x00\x00")

    refused("OBSERVATION_INCOMPLETE", lambda: export_now(folder, base, overlay, host, lab))

    assert lab.exported_from == overlay
    exported = folder / "immediate.raw"
    assert exported.exists()
    # The old HOST copy still parses; the fresh export carries the current bytes.
    assert (
        capture_gpt(
            historical, folder, source="host", logical_sector_size=512, safety_disk=disk
        ).gpt
        == host.gpt
    )
    assert exported.read_bytes() != historical.read_bytes()
