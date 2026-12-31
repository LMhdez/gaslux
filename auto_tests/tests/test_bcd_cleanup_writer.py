#!/usr/bin/env python3
"""End-to-end test of the actual BCD cleanup writer (cleanup-bcd-main.py).

Uses an in-memory fake hivex implementation so the real main() code path runs
in environments without libhivex, and cross-checks its result against
verify_bcd_cleanup_diff.
"""
import base64
import copy
import importlib.util
import os
import pickle
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from auto_tests.tools import gaslux_vm_lifecycle_runner as runner

CLEANUP_PATH = ROOT / "assets" / "live" / "cleanup-bcd-main.py"


# ---------------------------------------------------------------------------
# Minimal fake hivex implementation backed by a pickled node tree.
# ---------------------------------------------------------------------------

class _FakeHivex:
    def __init__(self, path, write=False):
        self.path = str(path)
        self.write = bool(write)
        if os.path.exists(self.path):
            with open(self.path, "rb") as fh:
                state = pickle.load(fh)
            self.nodes = state["nodes"]
            self.root_id = state["root_id"]
            self._next = state["_next"]
        else:
            # fresh empty hive
            self.nodes = {}
            self.root_id = 1
            self._next = 2
            self.nodes[1] = {"name": "", "values": {}, "children": {}}

    # -- node identity -----------------------------------------------------
    def root(self):
        return self.root_id

    def node_name(self, node):
        return self.nodes[node]["name"]

    def node_children(self, node):
        return list(self.nodes[node]["children"].values())

    def node_get_child(self, parent, name):
        return self.nodes[parent]["children"].get(name)

    def node_add_child(self, parent, name):
        nid = self._next
        self._next += 1
        self.nodes[nid] = {"name": name, "values": {}, "children": {}}
        self.nodes[parent]["children"][name] = nid
        return nid

    def node_delete_child(self, node):
        # find parent
        for pid, info in self.nodes.items():
            for cname, cid in list(info["children"].items()):
                if cid == node:
                    del info["children"][cname]
                    del self.nodes[node]
                    return

    # -- values -----------------------------------------------------------
    def node_values(self, node):
        return [(node, name) for name in self.nodes[node]["values"]]

    def value_key(self, handle):
        return handle[1]

    def value_value(self, handle):
        node, name = handle
        return self.nodes[node]["values"][name]

    def node_get_value(self, node, name):
        if name in self.nodes[node]["values"]:
            return (node, name)
        return None

    def node_set_value(self, node, spec):
        key = spec["key"]
        typ = spec["t"]
        value = spec["value"]
        self.nodes[node]["values"][key] = (typ, bytes(value))

    # -- persistence ------------------------------------------------------
    def commit(self, _arg):
        if self.write:
            with open(self.path, "wb") as fh:
                pickle.dump(
                    {"nodes": self.nodes, "root_id": self.root_id, "_next": self._next},
                    fh,
                )


def _install_fake_hivex():
    mod = type(sys)("fake_hivex")
    mod.Hivex = _FakeHivex
    sys.modules["hivex"] = mod


def _uninstall_fake_hivex():
    sys.modules.pop("hivex", None)


def _tree_to_hive(tree, path):
    """Build a fake hive file from a verifier-style dict tree."""
    import hivex

    hive = hivex.Hivex(path, write=True)
    # root node already exists (id 1); rename not needed.
    root = hive.root()

    def _build(parent_id, subtree):
        for name, child in subtree.get("children", {}).items():
            cid = hive.node_add_child(parent_id, name)
            for vname, (vtype, vbytes) in child.get("values", {}).items():
                hive.node_set_value(cid, {"key": vname, "t": vtype, "value": vbytes})
            _build(cid, child)

    # root values
    for vname, (vtype, vbytes) in tree.get("values", {}).items():
        hive.node_set_value(root, {"key": vname, "t": vtype, "value": vbytes})
    _build(root, tree)
    hive.commit(None)


def _hive_to_tree(path):
    """Read a fake hive file back into a verifier-style dict tree."""
    return runner.load_bcd_hive_tree(Path(path))


# ---------------------------------------------------------------------------
# A realistic base BCD tree with one temporary Libertix entry.
# ---------------------------------------------------------------------------

def _base_tree():
    BOOTMGR = "{9dea862c-5cdd-4e70-acc1-f32b344d4795}"
    FWBOOTMGR = "{a5a30fa2-3d06-4e9f-b5f4-a01df9d1fcba}"
    WIN = "{aaaaaaaa-bbbb-cccc-dddd-000000000001}"
    TEMP = "{aaaaaaaa-bbbb-cccc-dddd-000000000099}"
    OTHER = "{aaaaaaaa-bbbb-cccc-dddd-000000000002}"

    def guid_list(guids):
        return ("".join(g + "\0" for g in guids) + "\0").encode("utf-16le")

    def utf16z(t):
        return (t + "\0").encode("utf-16le")

    def mgr(display, boot):
        children = {
            "24000001": {"values": {"Element": (7, guid_list(display))}, "children": {}},
        }
        if boot:
            children["24000002"] = {"values": {"Element": (7, guid_list(boot))}, "children": {}}
        children["25000004"] = {"values": {"Element": (4, b"\x1e\x00\x00\x00")}, "children": {}}
        return {"values": {}, "children": {"Elements": {"values": {}, "children": children}}}

    return {
        "values": {},
        "children": {
            "Description": {"values": {"KeyName": (1, utf16z("BCD00000000"))}, "children": {}},
            "Objects": {
                "values": {},
                "children": {
                    BOOTMGR: mgr([WIN, TEMP], [TEMP]),
                    FWBOOTMGR: mgr([WIN, TEMP], [TEMP]),
                    WIN: {
                        "values": {},
                        "children": {
                            "Elements": {
                                "values": {},
                                "children": {
                                    "12000004": {"values": {"Element": (1, utf16z("Windows 11"))}, "children": {}},
                                    "12000002": {"values": {"Element": (1, utf16z(r"\Windows\system32\winload.efi"))}, "children": {}},
                                },
                            },
                        },
                    },
                    TEMP: {
                        "values": {},
                        "children": {
                            "Elements": {
                                "values": {},
                                "children": {
                                    "12000004": {"values": {"Element": (1, utf16z("Libertix UEFI Installer " + "0" * 32))}, "children": {}},
                                    "12000002": {"values": {"Element": (1, utf16z(r"\EFI\LibertixInstaller\BOOTX64.EFI"))}, "children": {}},
                                },
                            },
                        },
                    },
                    OTHER: {
                        "values": {},
                        "children": {
                            "Elements": {
                                "values": {},
                                "children": {
                                    "12000004": {"values": {"Element": (1, utf16z("Other Entry"))}, "children": {}},
                                    "12000002": {"values": {"Element": (1, utf16z(r"\other.efi"))}, "children": {}},
                                },
                            },
                        },
                    },
                },
            },
        },
    }


class BcdCleanupWriterEndToEndTests(unittest.TestCase):
    def setUp(self):
        _install_fake_hivex()
        self._tmp = tempfile.mkdtemp()
        self.bcd = Path(self._tmp) / "BCD"
        self.base = _base_tree()
        _tree_to_hive(self.base, self.bcd)
        _install_fake_hivex()
        # backup will be created by writer as BCD.bak-libertix-cleanup

    def tearDown(self):
        _uninstall_fake_hivex()
        import shutil
        shutil.rmtree(self._tmp, ignore_errors=True)

    def test_writer_runs_and_verifier_accepts_result(self):
        import subprocess

        # Run the actual writer in-process so the fake hivex is visible.
        import contextlib
        import io
        spec = importlib.util.spec_from_file_location("cleanup_bcd_main_under_test", CLEANUP_PATH)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        old_argv = sys.argv
        sys.argv = [str(CLEANUP_PATH), str(self.bcd)]
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
            rc = mod.main()
        sys.argv = old_argv
        self.assertEqual(rc, 0, buf.getvalue())

        # Read back trees.
        backup_path = self.bcd.with_name("BCD.bak-libertix-cleanup")
        self.assertTrue(backup_path.exists())
        backup_tree = _hive_to_tree(backup_path)
        active_tree = _hive_to_tree(self.bcd)

        # Cross-check: writer result must pass verifier.
        removed = runner.verify_bcd_cleanup_diff(backup_tree, active_tree)
        self.assertEqual(len(removed), 1)

    def test_writer_no_temp_entry_exits_zero_no_change(self):
        # Rebuild hive with no temp entry by removing TEMP object from base.
        import copy
        base = copy.deepcopy(self.base)
        del base["children"]["Objects"]["children"]["{aaaaaaaa-bbbb-cccc-dddd-000000000099}"]
        _tree_to_hive(base, self.bcd)
        # remove any stale backup
        bp = self.bcd.with_name("BCD.bak-libertix-cleanup")
        if bp.exists():
            bp.unlink()

        import contextlib
        import io
        spec = importlib.util.spec_from_file_location("cleanup_bcd_main_under_test2", CLEANUP_PATH)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        old_argv = sys.argv
        sys.argv = [str(CLEANUP_PATH), str(self.bcd)]
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
            rc = mod.main()
        sys.argv = old_argv
        self.assertEqual(rc, 0, buf.getvalue())
        self.assertIn("no temporary live boot entry found", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
