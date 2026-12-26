#!/usr/bin/env python3
"""Offline contract tests for .github/workflows/gaslux-vm-matrix.yml."""
from __future__ import annotations

from pathlib import Path
import unittest

WORKFLOW = Path(__file__).resolve().parents[2] / ".github/workflows/gaslux-vm-matrix.yml"


class VmMatrixWorkflowTests(unittest.TestCase):
    def setUp(self):
        self.text = WORKFLOW.read_text(encoding="utf-8")

    def test_opt_in_dispatch_only(self):
        self.assertIn("workflow_dispatch:", self.text)
        self.assertNotIn("schedule:", self.text)
        self.assertNotIn("pull_request:", self.text)
        self.assertNotIn("\n  push:", self.text)

    def test_synthetic_chain_job_cannot_access_private_matrix(self):
        chain_job = self.text.split("\n  owned_qcow2_contracts:\n", 1)[1].split(
            "\n  plan_matrix:\n", 1
        )[0]
        plan = self.text.split("\n  plan_matrix:\n", 1)[1].split(
            "\n  vm_preflight:\n", 1
        )[0]
        self.assertIn("github.event_name == 'workflow_dispatch'", chain_job)
        self.assertIn("github.ref == 'refs/heads/fix/611-lifecycle-complete'", chain_job)
        self.assertIn("github.ref == 'refs/heads/main'", plan)
        self.assertIn("needs: plan_matrix", self.text)
        self.assertIn("ref: ${{ github.sha }}", chain_job)
        self.assertIn("persist-credentials: false", chain_job)
        self.assertIn('export TMPDIR="$scratch"', chain_job)
        self.assertIn("test_owned_chain_accepts_fresh_qemu_images", chain_job)
        self.assertIn("test_monitor_real_unix_peer_pid_and_uid", chain_job)
        self.assertIn("test_monitor_requires_launched_qemu_peer_before_qmp_handshake", chain_job)
        self.assertIn("test_monitor_fails_closed_without_peer_credentials", chain_job)
        self.assertNotIn("secrets.", chain_job)
        self.assertNotIn("environment:", chain_job)
        self.assertNotIn("qemu-system", chain_job)
        self.assertNotIn("/dev/", chain_job)

    def test_safety_and_tailscale_contracts(self):
        self.assertIn("environment: gaslux-private-windows-media", self.text)
        self.assertIn(
            "tailscale/github-action@6cae46e2d796f265265cfcf628b72a32b4d7cade", self.text
        )
        self.assertNotIn("tailscale/github-action@v3", self.text)
        self.assertIn("steps.probe.outputs.use_tailscale == 'true'", self.text)
        self.assertIn("args: --accept-dns=false", self.text)
        self.assertIn("timeout-minutes: 120", self.text)
        self.assertIn("--max-time 2400", self.text)
        self.assertNotIn("--max-time 6600", self.text)
        self.assertIn("sha256sum -c -", self.text)
        self.assertIn("qemu-img create -f qcow2 -b", self.text)
        self.assertIn('"physical_disk_touched": False', self.text)
        self.assertIn('"boot_verified": False', self.text)
        self.assertIn('"release_eligible": False', self.text)

    def test_r2_s3_and_zst_contracts(self):
        self.assertIn("media_transport=r2-s3", self.text)
        self.assertIn("media_transport=http-direct", self.text)
        self.assertIn("media_transport=tailscale-http", self.text)
        self.assertIn("r2.cloudflarestorage.com", self.text)
        self.assertIn("aws s3 cp", self.text)
        self.assertIn("zstd -d -T0 --rm", self.text)
        # Ensure SHA-256 check runs before decompression.
        sha_pos = self.text.index("sha256sum -c -")
        zstd_pos = self.text.index("zstd -d -T0 --rm")
        self.assertLess(sha_pos, zstd_pos)
        self.assertIn('"media_transport": os.environ["MEDIA_TRANSPORT"]', self.text)
        self.assertIn('"compressed_zst": os.environ["IS_ZST"] == "true"', self.text)

    def test_product_build_is_bound_to_the_exact_sha(self):
        job = self.text.split("\n  product_windows_acceptance:\n", 1)[1]
        self.assertIn("msbuild Libertix.sln /restore /m /p:Configuration=Release", job)
        self.assertIn("dotnet test Libertix.Tests/Libertix.Tests.csproj", job)
        self.assertIn("gaslux-product-build-v1", job)
        self.assertIn("candidate_sha = $candidate", job)
        self.assertIn("exe_sha256 = $hash", job)
        self.assertIn("Get-FileHash -Algorithm SHA256", job)
        self.assertIn("if ($LASTEXITCODE -ne 0 -or $actual -ne $candidate)", job)
        self.assertIn("name: gaslux-product-build", job)
        self.assertIn(
            "actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02", job
        )

    def test_secret_free_powershell_and_contract_jobs(self):
        job = self.text.split("\n  product_windows_acceptance:\n", 1)[1].split(
            "\n  lifecycle_contract:\n", 1
        )[0]
        self.assertIn("test_windows_integrity_collector", job)
        self.assertIn("Invoke-Pester -Path './PowerShell.Tests'", job)
        self.assertIn("FailedCount -ne 0", job)
        self.assertNotIn("continue-on-error", job)
        # The safety suite needs .NET Framework: CodeDom fixture compilation
        # and Add-Type of the native helper fail on a pwsh host.
        self.assertIn("shell: powershell", job)
        self.assertIn("Install-Module Pester -RequiredVersion 5.7.1", job)
        contract = self.text.split("\n  lifecycle_contract:\n", 1)[1]
        self.assertIn("github.event_name == 'workflow_dispatch'", contract)
        self.assertIn("startsWith(github.ref, 'refs/heads/fix/611-lifecycle-final-r6')", contract)
        self.assertIn("test_gaslux_vm_*.py", contract)
        self.assertIn("gaslux-agent-lifecycle-research.yml", contract)
        self.assertNotIn("secrets.", contract)
        self.assertNotIn("environment:", contract)

    def test_rejects_bazzite_bios_mbr(self):
        self.assertIn('if [[ "$DISTRO" == "bazzite" && "$FIRMWARE" == "bios-mbr" ]]; then', self.text)
        self.assertIn("REJECTED_UNSUPPORTED_COMBINATION", self.text)

    def test_boot_probe_harness_contracts(self):
        self.assertIn("boot_probe_seconds:", self.text)
        self.assertIn("auto_tests/tools/gaslux_vm_boot_harness.py", self.text)
        self.assertIn("--screendump evidence/boot-screen.ppm", self.text)
        self.assertIn("--receipt evidence/boot-receipt.json", self.text)
        self.assertIn("trap 'rm -rf \"$workdir\"' EXIT", self.text)
        self.assertIn("path: evidence/", self.text)

    def test_runner_profile_selector_contracts(self):
        self.assertIn("runner_profile:", self.text)
        self.assertIn("options: [ubuntu-24.04, self-hosted-kvm]", self.text)
        self.assertIn('runs_on = ["self-hosted", "linux", "x64", "kvm"]', self.text)
        self.assertIn("runs-on: ${{ fromJSON(needs.plan_matrix.outputs.runs_on) }}", self.text)

    def test_kvm_probe_and_dynamic_sizing_contracts(self):
        self.assertIn("ls -la /dev/kvm", self.text)
        self.assertIn("sudo chmod 666 /dev/kvm || true", self.text)
        self.assertIn("vm_cpus=$(( host_cpus > 4 ? 4 : host_cpus ))", self.text)
        self.assertIn("vm_mem_mb=$(( host_mem_mb >= 12000 ? 8192 : 4096 ))", self.text)
        self.assertIn('--memory-mb "$vm_mem_mb"', self.text)
        self.assertIn('--cpus "$vm_cpus"', self.text)


    def test_protected_workflow_runs_the_real_product_and_requires_it(self):
        text = Path(__file__).resolve().parents[2].joinpath(
            ".github/workflows/gaslux-agent-lifecycle-research.yml"
        ).read_text(encoding="utf-8")
        lifecycle = text.split("\n  full-installed-lifecycle:\n", 1)[1]
        self.assertIn("--run-product", lifecycle)
        self.assertIn("run_product=True", lifecycle)
        self.assertIn("linux_password=os.environ[\"UNATTENDED_PASSWORD\"]", lifecycle)
        self.assertIn(".product.executed == true", lifecycle)
        self.assertIn(".product.plan_geometry_verified == true", lifecycle)
        self.assertIn(".windows_plan_geometry_verified == true", lifecycle)
        self.assertIn(".checkpoint_chain.verified == true", lifecycle)
        self.assertIn('(.product.accepted_ack | has("checkpointId") | not)', lifecycle)
        self.assertIn("controller_checkpoint_ack.accepted_product_ack.sha256", lifecycle)
        self.assertIn(
            "(.product.controller_checkpoint_id == .pre_linux_checkpoint.checkpoint_id)",
            lifecycle,
        )
        # The product must be launched only after the clean Windows cut that
        # the harness verifies, never before the host-owned checkpoint.
        self.assertLess(
            lifecycle.index("lifecycle.prepare_owned_windows_collector("),
            lifecycle.index("--run-product"),
        )


if __name__ == "__main__":
    unittest.main()
