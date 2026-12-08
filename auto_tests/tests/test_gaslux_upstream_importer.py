"""Tests for deterministic license-verified upstream code importer."""

import base64
import hashlib
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import gaslux_upstream_importer as importer  # noqa: E402


def _blob(data: bytes) -> tuple[str, dict]:
    sha = hashlib.sha1(f"blob {len(data)}\0".encode() + data).hexdigest()
    return sha, {"sha": sha, "content": base64.b64encode(data).decode(), "size": len(data), "encoding": "base64"}


class UpstreamImporterTests(unittest.TestCase):
    def setUp(self):
        self.sha = "a" * 40
        self.lic_sha, self.lic_blob = _blob(b"GNU GENERAL PUBLIC LICENSE v3")
        self.arch_bytes = b"#!/usr/bin/env bash\necho arch-ok\n"
        self.arch_sha, self.arch_blob = _blob(self.arch_bytes)
        self.grub_bytes = b"#!/usr/bin/env bash\necho grub-ok\n"
        self.grub_sha, self.grub_blob = _blob(self.grub_bytes)
        self.repo = "nixopsec/libertix"
        self.routes = {
            "": {"full_name": self.repo, "private": False, "default_branch": "main"},
            f"/license?ref={self.sha}": {
                "path": "LICENSE", "sha": self.lic_sha, "license": {"spdx_id": "GPL-3.0"}, **self.lic_blob
            },
            f"/git/trees/{self.sha}": {
                "truncated": False,
                "tree": [{"path": "LICENSE", "sha": self.lic_sha, "type": "blob", "mode": "100644"}],
            },
            f"/git/trees/{self.sha}?recursive=1": {
                "truncated": False,
                "tree": [
                    {"path": "assets/live/libertix-arch-family.sh", "sha": self.arch_sha, "type": "blob", "mode": "100644"},
                    {"path": "assets/live/libertix-grub-maintenance.sh", "sha": self.grub_sha, "type": "blob", "mode": "100644"},
                ],
            },
            f"/git/blobs/{self.arch_sha}": self.arch_blob,
            f"/git/blobs/{self.grub_sha}": self.grub_blob,
        }

    def _get(self, repo, route):
        self.assertEqual(repo, self.repo)
        return self.routes[route]

    def test_imports_verified_libertix_cachyos_helpers_when_absent_from_dev(self):
        sources = [{"repository": self.repo, "sha": self.sha, "roles": ["cachyos"]}]
        found = importer.discover_imports(set(), sources=sources, get=self._get)
        self.assertEqual(len(found), 1)
        item = found[0]
        self.assertEqual(item["repository"], self.repo)
        self.assertEqual(item["license"]["spdx"], "GPL-3.0")
        self.assertEqual(item["updates"]["assets/live/libertix-arch-family.sh"], self.arch_bytes)
        self.assertEqual(item["updates"]["assets/live/libertix-grub-maintenance.sh"], self.grub_bytes)

    def test_skips_import_when_destination_already_present_or_license_incompatible(self):
        sources = [{"repository": self.repo, "sha": self.sha, "roles": ["cachyos"]}]
        present = {"assets/live/libertix-arch-family.sh", "assets/live/libertix-grub-maintenance.sh"}
        self.assertEqual(importer.discover_imports(present, sources=sources, get=self._get), [])

        self.routes[f"/license?ref={self.sha}"]["license"]["spdx_id"] = "Proprietary"
        self.assertEqual(importer.discover_imports(set(), sources=sources, get=self._get), [])

    def test_rejects_invalid_shell_syntax_in_upstream_artifact(self):
        bad_sha, bad_blob = _blob(b"#!/usr/bin/env bash\nif then fi\n")
        self.routes[f"/git/trees/{self.sha}?recursive=1"]["tree"][0]["sha"] = bad_sha
        self.routes[f"/git/blobs/{bad_sha}"] = bad_blob
        sources = [{"repository": self.repo, "sha": self.sha, "roles": ["cachyos"]}]
        self.assertEqual(importer.discover_imports(set(), sources=sources, get=self._get), [])

    def test_delta_import_handles_safe_paths_and_merges_cleanly(self):
        head = "b" * 40
        mod_bytes = b"#!/usr/bin/env bash\necho delta-ok\n"
        mod_sha, mod_blob = _blob(mod_bytes)
        self.routes[f"/git/trees/{head}?recursive=1"] = {
            "truncated": False,
            "tree": [{"path": "assets/live/libertix-arch-family.sh", "sha": mod_sha, "type": "blob", "mode": "100644"}],
        }
        self.routes[f"/git/blobs/{mod_sha}"] = mod_blob
        scan = {
            "repository": self.repo,
            "baseline": self.sha,
            "head": head,
            "roles": ["cachyos"],
            "state": "delta_discovered",
            "license": {"spdx": "GPL-3.0", "path": "LICENSE", "blob": self.lic_sha},
            "files": [{"path": "assets/live/libertix-arch-family.sh", "status": "modified", "blob": mod_sha}],
        }
        item = importer.build_delta_import(scan, live_bytes={"assets/live/libertix-arch-family.sh": self.arch_bytes}, get=self._get)
        self.assertIsNotNone(item)
        self.assertEqual(item["updates"]["assets/live/libertix-arch-family.sh"], mod_bytes)
        with self.assertRaisesRegex(ValueError, "Unverified regular file"):
            importer.build_delta_import(
                {**scan, "files": [{**scan["files"][0], "blob": "c" * 40}]},
                live_bytes={}, get=self._get,
            )
        self.assertIsNone(importer.build_delta_import(
            {**scan, "files": [*scan["files"], {"path": "pyproject.toml", "status": "modified", "blob": mod_sha}]},
            live_bytes={}, get=self._get,
        ))
        self.routes[f"/git/trees/{self.sha}?recursive=1"]["tree"][0]["mode"] = "120000"
        with self.assertRaisesRegex(ValueError, "Unverified regular file"):
            importer.build_delta_import(scan, live_bytes={}, get=self._get)

    def test_curated_arch_target_and_license_notice_rules(self):
        target_bytes = b"#!/bin/bash\necho target-arch\n"
        target_sha, target_blob = _blob(target_bytes)
        self.routes[f"/git/trees/{self.sha}?recursive=1"]["tree"].append(
            {"path": "assets/live/configure-target-arch.sh", "sha": target_sha, "type": "blob", "mode": "100644"}
        )
        self.routes[f"/git/blobs/{target_sha}"] = target_blob
        self.routes[f"/git/blobs/{self.lic_sha}"] = self.lic_blob
        sources = [{"repository": self.repo, "sha": self.sha, "roles": ["cachyos"]}]
        present = {"assets/live/libertix-arch-family.sh", "assets/live/libertix-grub-maintenance.sh"}
        found = importer.discover_imports(present, sources=sources, get=self._get)
        self.assertEqual([item["source_id"] for item in found], ["libertix-arch-target"])
        item = found[0]
        self.assertTrue(item["curated"])
        self.assertIsNone(importer.license_notice(self.repo, self.sha, item["license"], item["updates"], get=self._get))
        notice = importer.license_notice(
            self.repo, self.sha, item["license"], item["updates"], get=self._get, require_file_spdx=False
        )
        self.assertIsNotNone(notice)
        self.assertTrue(notice[0].startswith("docs/upstream-licenses/nixopsec-libertix-"))

    def test_product_adapter_adapts_hop_and_forbids_manual_installer(self):
        self.assertIsNotNone(importer.HOP_FORBIDDEN_RE.search("engine/Steps.ps1"))
        self.assertIsNotNone(importer.HOP_FORBIDDEN_RE.search("engine/Install.ps1"))
        self.assertIsNotNone(importer.HOP_FORBIDDEN_RE.search("engine/OtherLinux.ps1"))
        self.assertIsNotNone(importer.HOP_FORBIDDEN_RE.search("src/MainForm.Choose.cs"))

        hop_sha = "d" * 40
        hop_lic_sha, hop_lic_blob = _blob(b"MIT License")
        cat_sha, cat_blob = _blob(b"# Hop Catalog\n$Catalog = @()\n")
        hop_routes = {
            "": {"full_name": "Arjun-Ingole/hop", "private": False, "default_branch": "main"},
            f"/license?ref={hop_sha}": {
                "path": "LICENSE", "sha": hop_lic_sha, "license": {"spdx_id": "MIT"}, **hop_lic_blob
            },
            f"/git/trees/{hop_sha}": {
                "truncated": False,
                "tree": [{"path": "LICENSE", "sha": hop_lic_sha, "type": "blob", "mode": "100644"}],
            },
            f"/git/trees/{hop_sha}?recursive=1": {
                "truncated": False,
                "tree": [{"path": "engine/Catalog.ps1", "sha": cat_sha, "type": "blob", "mode": "100644"}],
            },
            f"/git/blobs/{cat_sha}": cat_blob,
        }
        sources = [{"repository": "Arjun-Ingole/hop", "sha": hop_sha, "roles": ["mint", "zorin"]}]
        found = importer.discover_imports(set(), sources=sources, get=lambda r, route: hop_routes[route])
        self.assertEqual([item["source_id"] for item in found], ["hop-catalog-adapter"])
        updates = found[0]["updates"]
        self.assertIn("Scripts/modules/Gaslux.HopCatalogAdapter.psm1", updates)
        self.assertIn("PowerShell.Tests/Gaslux.HopCatalogAdapter.Tests.ps1", updates)
        self.assertIn("assets/live/gaslux_hop_catalog_adapter.py", updates)
        self.assertIn("auto_tests/tests/test_hop_catalog_adapter.py", updates)


if __name__ == "__main__":
    unittest.main()
