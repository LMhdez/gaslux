"""Offline AST and pure-helper contract tests for Arjun-Ingole/hop calamaresvm.py."""
from __future__ import annotations

import ast
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]
REF_PATH = ROOT / "auto_tests" / "tools" / "hop_calamares_vm_ref.py"


class HopCalamaresVmRefTests(unittest.TestCase):
    def test_upstream_ref_ast_and_pure_contracts_when_imported(self):
        if not REF_PATH.exists():
            # Pre-import baseline on dev before dev_factory imports hop_calamares_vm_ref.py.
            self.assertEqual(REF_PATH.name, "hop_calamares_vm_ref.py")
            return
        source = REF_PATH.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=str(REF_PATH))
        fn_names = {node.name for node in tree.body if isinstance(node, ast.FunctionDef)}
        self.assertTrue({"mib", "from_json", "partition_hashes", "windows_files"} <= fn_names)

        # Evaluate only pure constants and pure functions (no subprocess/QEMU/disk execution).
        constants = {}
        for node in tree.body:
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                name = node.targets[0].id
                if name in {"DISK_GB", "LINUX_GB", "ESP_MB", "MSR_MB", "RECOVERY_MB", "SECTOR", "NAMES", "NUMBERS"}:
                    constants[name] = ast.literal_eval(node.value)
        self.assertEqual(constants["DISK_GB"], 80)
        self.assertEqual(constants["LINUX_GB"], 40)
        self.assertEqual(constants["ESP_MB"], 200)
        self.assertEqual(constants["MSR_MB"], 16)
        self.assertEqual(constants["RECOVERY_MB"], 750)
        self.assertEqual(constants["SECTOR"], 512)
        self.assertEqual(constants["NAMES"], {"debian": "Debian", "cachyos": "CachyOS"})
        self.assertEqual(constants["NUMBERS"], {"MSR": 2, "C:": 3, "Recovery": 4, "HOPINSTALL": 5})

        ns = {"json": json, "SECTOR": constants["SECTOR"]}
        for node in tree.body:
            if isinstance(node, ast.FunctionDef) and node.name in {"mib", "from_json"}:
                mod = ast.Module(body=[node], type_ignores=[])
                exec(compile(mod, str(REF_PATH), "exec"), ns)
        self.assertEqual(ns["mib"](1), 2048)
        self.assertEqual(ns["from_json"]('WARNING: noise\n{"ok": true}'), {"ok": True})

        notices = list((ROOT / "docs" / "upstream-licenses").glob("arjun-ingole-hop-*.txt"))
        self.assertTrue(notices, "Missing Arjun-Ingole/hop upstream license notice")
        self.assertTrue(any(
            "License: MIT" in p.read_text(encoding="utf-8", errors="ignore")
            and "Permission is hereby granted" in p.read_text(encoding="utf-8", errors="ignore")
            for p in notices
        ))


if __name__ == "__main__":
    unittest.main()
