import base64
import hashlib
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import gaslux_public_reuse_sources as reuse  # noqa: E402


class PublicReuseTests(unittest.TestCase):
    def setUp(self):
        self.baseline = "a" * 40
        self.head = "b" * 40
        self.repo = "owner/project"
        self.source = {"repository": self.repo, "sha": self.baseline, "roles": ["q4os"]}
        data = b"License test bytes"
        self.license_blob = hashlib.sha1(f"blob {len(data)}\0".encode() + data).hexdigest()
        self.routes = {
            "": {"full_name": self.repo, "private": False, "default_branch": "main"},
            "/git/ref/heads/main": {"ref": "refs/heads/main", "object": {"type": "commit", "sha": self.head}},
            f"/compare/{self.baseline}...{self.head}?per_page=25": {
                "merge_base_commit": {"sha": self.baseline},
                "ahead_by": 1,
                "commits": [{"sha": self.head}],
                "files": [{"filename": "driver.py", "status": "modified", "sha": "c" * 40}],
            },
            f"/license?ref={self.head}": {
                "path": "LICENSE", "sha": self.license_blob, "license": {"spdx_id": "MIT"},
                "content": base64.b64encode(data).decode(), "size": len(data), "encoding": "base64",
            },
            f"/git/trees/{self.head}": {
                "truncated": False, "tree": [{"path": "LICENSE", "sha": self.license_blob,
                                              "type": "blob", "mode": "100644"}],
            },
        }

    def read(self, repo, route):
        self.assertEqual(repo, self.repo)
        return self.routes[route]

    def test_exact_delta_and_license_have_stable_identity(self):
        result = reuse.scan_source(self.source, self.read)
        self.assertEqual(result["state"], "delta_discovered")
        self.assertEqual(result["license"], {"spdx": "MIT", "path": "LICENSE", "blob": self.license_blob})
        self.assertEqual(result["commits"], [self.head])
        self.assertEqual(result["delta_identity"], reuse.scan_source(self.source, self.read)["delta_identity"])

    def test_license_must_be_present_at_the_exact_head(self):
        self.routes[f"/git/trees/{self.head}"]["tree"][0]["sha"] = "d" * 40
        self.assertEqual(reuse.scan_source(self.source, self.read)["state"], "license_unverified")

    def test_diverged_source_stops_before_reading_license(self):
        self.routes[f"/compare/{self.baseline}...{self.head}?per_page=25"]["merge_base_commit"]["sha"] = "d" * 40
        api = Mock(side_effect=self.read)
        self.assertEqual(reuse.scan_source(self.source, api)["state"], "baseline_diverged")
        self.assertEqual(api.call_count, 3)

    def test_noassertion_dual_license_verified_via_tree_blob(self):
        self.routes[f"/license?ref={self.head}"] = {
            "path": "LICENSE-MIT", "sha": self.license_blob, "license": {"spdx_id": "NOASSERTION"},
        }
        self.routes[f"/git/trees/{self.head}"] = {
            "truncated": False, "tree": [{"path": "LICENSE-MIT", "sha": self.license_blob,
                                          "type": "blob", "mode": "100644"}],
        }
        result = reuse.scan_source(self.source, self.read)
        self.assertEqual(result["state"], "delta_discovered")
        self.assertEqual(result["license"]["spdx"], "MIT")


if __name__ == "__main__":
    unittest.main()
