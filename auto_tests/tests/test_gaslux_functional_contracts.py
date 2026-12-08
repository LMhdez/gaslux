"""Regression tests for the trusted contract registry and its independent oracle."""
import ast
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import gaslux_functional_contracts as contracts


# Trusted examples are test fixtures only; the generator must implement the
# actual candidates independently. The product baseline is pinned in CI.
EXAMPLES = {
    "hop-shrink-integration": """
def reclaimable_bytes(metadata):
    if type(metadata) is not dict or set(metadata) != {"currentBytes", "minimumBytes", "targetBytes", "alignmentBytes"}:
        raise ValueError("geometry")
    current, minimum, target, alignment = (metadata[k] for k in ("currentBytes", "minimumBytes", "targetBytes", "alignmentBytes"))
    if any(type(n) is not int or not 0 < n <= 2**63-1 for n in (current, minimum, target, alignment)):
        raise ValueError("size")
    if not minimum <= target < current or not 512 <= alignment <= 1048576 or alignment & (alignment - 1) or target % alignment:
        raise ValueError("bounds")
    return current - target
""",
    "cachyos-archiso-integration": """
import re
def root_image_path(metadata):
    if type(metadata) is not dict or set(metadata) != {"label", "basedir", "rootImage"}:
        raise ValueError("metadata")
    label, basedir, image = (metadata[k] for k in ("label", "basedir", "rootImage"))
    if any(type(n) is not str for n in (label, basedir, image)):
        raise ValueError("type")
    if not re.fullmatch("[A-Za-z0-9_-]{1,64}", label) or not re.fullmatch("[A-Za-z0-9_-]{1,64}", basedir):
        raise ValueError("path")
    if image not in (basedir + "/x86_64/airootfs.sfs", basedir + "/x86_64/airootfs.erofs"):
        raise ValueError("image")
    return image
""",
    "mint-live-installer-integration": """
def boot_paths(metadata):
    if type(metadata) is not dict or set(metadata) != {"kernel", "initrd"}:
        raise ValueError("metadata")
    kernel, initrd = metadata["kernel"], metadata["initrd"]
    if type(kernel) is not str or type(initrd) is not str:
        raise ValueError("type")
    if kernel not in ("casper/vmlinuz", "casper/vmlinuz.efi") or initrd not in ("casper/initrd", "casper/initrd.img", "casper/initrd.lz", "casper/initrd.gz", "casper/initrd.zstd"):
        raise ValueError("path")
    return (kernel, initrd)
""",
}


class FunctionalContractTests(unittest.TestCase):
    def test_examples_are_pure_and_other_operations_are_rejected(self):
        for task, row in contracts.SPECS.items():
            with self.subTest(task=task):
                self.assertTrue(contracts.pure_adapter(row, EXAMPLES[task]))
                for forbidden in (
                    f"def {row['helper']}(metadata):\n    return open('/dev/sda')\n",
                    f"def {row['helper']}(metadata):\n    return metadata.__class__\n",
                    f"def {row['helper']}(metadata):\n    metadata['writeAuthorized'] = True\n",
                    f"def {row['helper']}(metadata=print('x')):\n    return 0\n",
                    EXAMPLES[task] + "\nimport subprocess\n",
                ):
                    self.assertFalse(contracts.pure_adapter(row, forbidden))

    def test_adapter_diagnoses_common_model_rejections_without_echoing_code(self):
        row = contracts.SPECS["hop-shrink-integration"]
        for source, expected in (
            ('def reclaimable_bytes(metadata):\n    return metadata.keys()\n', "AST_ATTRIBUTE_SCOPE"),
            ('def reclaimable_bytes(metadata: dict):\n    return 0\n', "AST_SIGNATURE"),
            ('"""module doc"""\ndef reclaimable_bytes(metadata):\n    return 0\n', "AST_MODULE_SCOPE"),
            ('def reclaimable_bytes(metadata):\n    return open("private")\n', "AST_CALL_SCOPE"),
            ('def reclaimable_bytes(metadata):\n    metadata["x"] = 1\n    return 0\n', "AST_MUTATION"),
            (EXAMPLES["hop-shrink-integration"], "PASS"),
        ):
            with self.subTest(expected=expected):
                self.assertEqual(contracts.adapter_diagnosis(row, source), expected)
                self.assertEqual(contracts.pure_adapter(row, source), expected == "PASS")
                if expected != "PASS":
                    self.assertIn(expected, contracts.FEEDBACK)

    def test_consumer_exact_scope_and_missing_extra_paths(self):
        for task, row in contracts.SPECS.items():
            with self.subTest(task=task):
                original = (
                    f"def {row['function']}(*, x):\n    return {{'writeAuthorized': False}}\n"
                    if row["direct"] else
                    f"def {row['function']}(*, x):\n    result = {{'writeAuthorized': False}}\n    return result\n"
                )
                consumer = ast.unparse(contracts.expected_consumer(row, original))
                updates = {row["consumer"]: consumer, row["adapter"]: EXAMPLES[task], row["test"]: ""}
                self.assertTrue(contracts.scope(row, updates, original))
                self.assertFalse(contracts.scope(row, dict(updates, extra=""), original))
                self.assertFalse(contracts.scope(row, {**updates, row["consumer"]: consumer.replace("False", "True")}, original))

    def test_exact_dev_examples_against_trusted_oracle(self):
        source = os.environ.get("GASLUX_FUNCTIONAL_TEST_SOURCE")
        if not source:
            self.skipTest("Pinned dev checkout supplied by publisher CI")
        for task, row in contracts.SPECS.items():
            with self.subTest(task=task), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                product = root / "product"
                shutil.copytree(Path(source) / "assets/live", product / "assets/live")
                original = (product / row["consumer"]).read_bytes()
                consumer = ast.unparse(contracts.expected_consumer(row, original))
                updates = {row["consumer"]: consumer, row["adapter"]: EXAMPLES[task], row["test"]: ""}
                self.assertTrue(contracts.scope(row, updates, original))
                for path in (row["adapter"], row["consumer"]):
                    (product / path).write_text(updates[path])
                command = [sys.executable, "-B", "-I", "-c",
                           "import sys; sys.path.insert(0, " + repr(str(product / "assets/live")) + ")\n"
                           + contracts.program(row)]
                verdict = subprocess.run(command, cwd=root, capture_output=True, timeout=30)
                self.assertEqual(verdict.returncode, 0, verdict.stderr.decode())
                self.assertEqual(verdict.stdout, b"GASLUX_FUNCTIONAL_CONTRACT_PASS\n")
                (product / row["adapter"]).write_text(f"def {row['helper']}(metadata):\n    return 0\n")
                verdict = subprocess.run(command, cwd=root, capture_output=True, timeout=30)
                self.assertNotEqual(verdict.returncode, 0)


if __name__ == "__main__":
    unittest.main()
