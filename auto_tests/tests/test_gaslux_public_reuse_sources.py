import base64
import hashlib
import os
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import gaslux_public_reuse_sources as reuse  # noqa: E402


class PublicReuseTests(unittest.TestCase):
    def setUp(self):
        reuse.clear_public_cache()
        self.baseline = "a" * 40
        self.head = "b" * 40
        self.repo = "owner/project"
        self.source = {"repository": self.repo, "sha": self.baseline, "roles": ["q4os"]}
        data = b"Permission is hereby granted, free of charge, without restriction."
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
        self.routes[f"/git/blobs/{self.license_blob}"] = self.routes[f"/license?ref={self.head}"].copy()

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

    def test_public_requests_do_not_use_repository_tokens(self):
        with (
            patch.dict(os.environ, {"GH_TOKEN": "synthetic-publisher-secret", "GITHUB_TOKEN": "synthetic-actions-secret"}),
            patch.object(reuse, "build_opener") as build,
        ):
            opener = build.return_value
            opener.open.return_value.__enter__.return_value.read.return_value = b"{}"
            self.assertEqual(reuse.public_get(self.repo, ""), {})
            headers = dict(opener.open.call_args.args[0].header_items())
            self.assertNotIn("Authorization", headers)

    def test_public_get_caches_and_retries_rate_limit(self):
        import io
        from urllib.error import HTTPError
        reuse.clear_public_cache()
        blob_route = f"/git/blobs/{'a' * 40}"
        err = HTTPError("https://api.github.com/repos/owner/project", 429, "Too Many Requests", {"Retry-After": "1"}, io.BytesIO(b""))
        with patch.object(reuse, "build_opener") as build, patch.object(reuse.time, "sleep") as sleep:
            opener = build.return_value
            ok_resp = opener.open.return_value
            cm = ok_resp.__enter__.return_value
            cm.read.return_value = b'{"ok": true}'
            opener.open.side_effect = [err, ok_resp, ok_resp, ok_resp]
            self.assertEqual(reuse.public_get(self.repo, blob_route), {"ok": True})
            self.assertEqual(reuse.public_get(self.repo, blob_route), {"ok": True})
            sleep.assert_called_once_with(1.0)
            self.assertEqual(opener.open.call_count, 2)
            # Mutable routes must never be cached
            self.assertEqual(reuse.public_get(self.repo, ""), {"ok": True})
            self.assertEqual(reuse.public_get(self.repo, ""), {"ok": True})
            self.assertEqual(opener.open.call_count, 4)


if __name__ == "__main__":
    unittest.main()
