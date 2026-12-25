import json
import stat
from pathlib import Path, PurePosixPath
from subprocess import CompletedProcess
from types import SimpleNamespace

import pytest
import tools.ntfs3g_loopback_integration as probe
import yaml


@pytest.mark.parametrize("unsafe_state", ["none", "remount", "source", "source_error", "ownership"])
def test_failed_mount_detaches_only_when_cleanup_is_proven_safe(
    monkeypatch, tmp_path, capsys, unsafe_state
):
    workspace = tmp_path / ".gaslux-ntfs-loopback-lab"
    events = []
    cleanup_started = False
    find_calls = 0
    real_lstat = Path.lstat
    real_ftruncate = probe.os.ftruncate
    real_find_source_mounts = probe.find_source_mounts

    def lstat(path, *args, **kwargs):
        value = real_lstat(path, *args, **kwargs)
        if path == workspace:
            return SimpleNamespace(st_mode=stat.S_IFDIR | 0o700, st_uid=0)
        return value

    def baseline(_image, snapshot):
        snapshot.write_bytes(b"baseline")
        return snapshot.stat(), "digest"

    def command(arguments, **kwargs):
        events.append(tuple(arguments))
        if arguments[:3] == ["losetup", "--find", "--show"]:
            return CompletedProcess(arguments, 0, "/dev/loop7\n", "")
        if arguments[:3] == ["findmnt", "--json", "--source"]:
            return CompletedProcess(arguments, 1, "", "mount table unavailable")
        return CompletedProcess(arguments, 0, "", "")

    def prove(*args):
        events.append("prove")
        if cleanup_started and unsafe_state == "ownership":
            raise RuntimeError("ownership lost")

    def find_mounts(_mountpoint):
        nonlocal find_calls
        find_calls += 1
        events.append("findmnt")
        if unsafe_state == "remount" and find_calls == 4:
            return [{"target": "unexpected"}]
        return []

    def find_source_mounts(_loop_device):
        events.append("findsource")
        if unsafe_state == "source_error":
            return real_find_source_mounts(_loop_device)
        return [{"target": "other mount"}] if unsafe_state == "source" else []

    class FailedProcess:
        returncode = 1

        def poll(self):
            nonlocal cleanup_started
            cleanup_started = True
            return 1

        def communicate(self, timeout=None):
            return "", "simulated mount failure"

    monkeypatch.setattr(probe.os, "geteuid", lambda: 0, raising=False)
    monkeypatch.setattr(probe, "require_disposable_vm", lambda: None)
    monkeypatch.setattr(Path, "cwd", staticmethod(lambda: tmp_path))
    monkeypatch.setattr(Path, "lstat", lstat)
    monkeypatch.setattr(probe.os, "ftruncate", lambda fd, size: real_ftruncate(fd, 16))
    monkeypatch.setattr(probe, "create_verified_baseline", baseline)
    monkeypatch.setattr(probe, "verify_baseline", lambda *args: None)
    monkeypatch.setattr(probe, "sha256_file", lambda *args: "digest")
    monkeypatch.setattr(probe, "prove_owned_loop", prove)
    monkeypatch.setattr(probe, "command", command)
    monkeypatch.setattr(probe, "find_mounts", find_mounts)
    monkeypatch.setattr(probe, "find_source_mounts", find_source_mounts)
    monkeypatch.setattr(probe.shutil, "which", lambda name: "/usr/sbin/mkfs.ntfs")
    monkeypatch.setattr(probe, "production_mount_command", lambda *args: ("mount",))
    monkeypatch.setattr(probe.subprocess, "Popen", lambda *args, **kwargs: FailedProcess())
    monkeypatch.setattr(probe, "verify_loop_detached", lambda device: events.append("detached"))

    assert probe.main() == 1
    result = json.loads(capsys.readouterr().out)
    assert "strace/mount exited without creating the expected mount" in result["error"]
    assert "simulated mount failure" in result["mountProcessError"]
    detach = ("losetup", "--detach", "/dev/loop7")
    if unsafe_state == "none":
        assert detach in events
        assert events.index("findsource") < events.index(detach)
        assert events.index(detach) > max(i for i, event in enumerate(events) if event == "prove")
        assert result["loopDetached"] is True
        assert result["temporaryResourcesRemoved"] is True
        assert not workspace.exists()
    else:
        assert detach not in events
        assert result["loopDetached"] is False
        assert result["cleanupErrors"]
        if unsafe_state == "source_error":
            assert "mount table unavailable" in result["cleanupErrors"][0]
        assert (workspace / "ntfs-baseline.img").read_bytes() == b"baseline"


@pytest.mark.parametrize(
    ("returncode", "output", "stderr"),
    [
        (1, "", "mount table unavailable"),
        (0, '{"filesystems":[]}', "mount table unavailable"),
        (1, "unexpected output", ""),
        (2, "", ""),
        (0, "{}", ""),
        (0, '{"filesystems":null}', ""),
    ],
)
@pytest.mark.parametrize("query", ["source", "target"])
def test_unverifiable_mount_state_is_rejected(monkeypatch, returncode, output, stderr, query):
    monkeypatch.setattr(
        probe,
        "command",
        lambda *args, **kwargs: CompletedProcess([], returncode, output, stderr),
    )
    with pytest.raises(RuntimeError):
        if query == "source":
            probe.find_source_mounts("/dev/loop7")
        else:
            probe.find_mounts(Path("mount"))


@pytest.mark.parametrize("query", ["source", "target"])
def test_clean_findmnt_no_match_is_not_an_error(monkeypatch, query):
    monkeypatch.setattr(probe, "command", lambda *args, **kwargs: CompletedProcess([], 1, "", ""))
    if query == "source":
        assert probe.find_source_mounts("/dev/loop7") == []
    else:
        assert probe.find_mounts(Path("mount")) == []


def test_workflow_requires_explicit_dispatch_opt_in_and_disables_dev_push():
    root = Path(__file__).resolve().parents[2]
    workflow = yaml.load(
        (root / ".github" / "workflows" / "ntfs261-hosted-disposable-lab.yml").read_text(
            encoding="utf-8"
        ),
        Loader=yaml.BaseLoader,
    )
    assert workflow["on"]["push"]["branches"] == ["safety/ntfs-261-hosted-lab-v3-20261225"]
    opt_in = workflow["on"]["workflow_dispatch"]["inputs"]["guest_destructive_opt_in"]
    assert opt_in["type"] == "boolean"
    assert opt_in["default"] == "false"
    assert opt_in["required"] == "true"
    lab = workflow["jobs"]["ntfs261-hosted-lab"]
    assert lab["needs"] == "ntfs261-contract"
    assert "inputs.guest_destructive_opt_in == true" in lab["if"]
    assert workflow["permissions"] == {"contents": "read"}


@pytest.mark.parametrize(
    ("opt_in", "message"),
    [(None, "opt-in"), ("true", "opt-in"), ("1", "not authorized")],
)
def test_mutation_refused_before_workspace_creation_without_verified_vm(
    monkeypatch, tmp_path, opt_in, message
):
    monkeypatch.setattr(probe.os, "geteuid", lambda: 0, raising=False)
    monkeypatch.setenv("RUNNER_TEMP", str(tmp_path))
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setenv("RUNNER_ENVIRONMENT", "github-hosted")
    monkeypatch.setenv("GITHUB_REPOSITORY", "LMhdez/gaslux")
    monkeypatch.setenv("RUNNER_OS", "Linux")
    if opt_in is None:
        monkeypatch.delenv("GASLUX_NTFS_LOOPBACK_DISPOSABLE_VM", raising=False)
    else:
        monkeypatch.setenv("GASLUX_NTFS_LOOPBACK_DISPOSABLE_VM", opt_in)
    monkeypatch.delenv("GITHUB_REF", raising=False)
    monkeypatch.setattr(Path, "mkdir", lambda *args, **kwargs: pytest.fail("workspace reached"))
    monkeypatch.setattr(probe, "command", lambda *args, **kwargs: pytest.fail("command reached"))
    with pytest.raises(RuntimeError, match=message):
        probe.main()
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("GITHUB_ACTIONS", "false"),
        ("RUNNER_ENVIRONMENT", "self-hosted"),
        ("GITHUB_EVENT_NAME", "pull_request"),
        ("GITHUB_REF", "refs/heads/dev"),
        ("GITHUB_REPOSITORY", "other/repo"),
    ],
)
def test_hosted_lab_context_rejects_mismatches_before_commands(monkeypatch, key, value):
    variables = {
        "GASLUX_NTFS_LOOPBACK_DISPOSABLE_VM": "1",
        "GITHUB_ACTIONS": "true",
        "GITHUB_REPOSITORY": "LMhdez/gaslux",
        "GITHUB_EVENT_NAME": "push",
        "GITHUB_REF": "refs/heads/safety/ntfs-261-hosted-lab-v3-20261225",
        "RUNNER_ENVIRONMENT": "github-hosted",
        "RUNNER_OS": "Linux",
    }
    for name, setting in variables.items():
        monkeypatch.setenv(name, setting)
    monkeypatch.setenv(key, value)
    monkeypatch.setattr(probe, "command", lambda *args, **kwargs: pytest.fail("command reached"))
    with pytest.raises(RuntimeError, match="GitHub-hosted Linux lab|not authorized"):
        probe.require_disposable_vm()


@pytest.mark.parametrize(
    ("event", "ref"),
    [
        ("push", "refs/heads/dev"),
        ("workflow_dispatch", "refs/heads/main"),
        ("workflow_dispatch", "refs/heads/safety/ntfs-261-hosted-lab-v3-20261225"),
        ("pull_request", "refs/heads/dev"),
    ],
)
def test_hosted_lab_refuses_unauthorized_event_ref_pairs(monkeypatch, event, ref):
    variables = {
        "GASLUX_NTFS_LOOPBACK_DISPOSABLE_VM": "1",
        "GITHUB_ACTIONS": "true",
        "GITHUB_REPOSITORY": "LMhdez/gaslux",
        "GITHUB_EVENT_NAME": event,
        "GITHUB_REF": ref,
        "RUNNER_ENVIRONMENT": "github-hosted",
        "RUNNER_OS": "Linux",
    }
    for name, setting in variables.items():
        monkeypatch.setenv(name, setting)
    monkeypatch.setattr(probe, "command", lambda *args, **kwargs: pytest.fail("command reached"))
    with pytest.raises(RuntimeError, match="not authorized"):
        probe.require_disposable_vm()


def test_baseline_is_independent_and_tampering_is_refused(tmp_path):
    image = tmp_path / "image"
    baseline = tmp_path / "baseline"
    image.write_bytes(b"fresh disposable image")
    snapshot, digest = probe.create_verified_baseline(image, baseline)
    probe.verify_baseline(baseline, snapshot, digest)
    assert baseline.stat().st_ino != image.stat().st_ino
    assert not (tmp_path / "ntfs-restore-check.img").exists()
    baseline.write_bytes(b"tampered")
    with pytest.raises(RuntimeError, match="Baseline snapshot"):
        probe.verify_baseline(baseline, snapshot, digest)


def test_baseline_refuses_to_replace_unowned_restore_file(tmp_path):
    image = tmp_path / "image"
    image.write_bytes(b"fresh disposable image")
    unowned = tmp_path / "ntfs-restore-check.img"
    unowned.write_bytes(b"preserve")
    with pytest.raises(FileExistsError):
        probe.create_verified_baseline(image, tmp_path / "baseline")
    assert unowned.read_bytes() == b"preserve"


def test_baseline_refuses_corrupt_restore(tmp_path, monkeypatch):
    image = tmp_path / "image"
    image.write_bytes(b"fresh disposable image")
    copy = probe.shutil.copyfileobj
    calls = 0

    def corrupt_restored_copy(source, target, length):
        nonlocal calls
        calls += 1
        if calls == 2:
            target.write(b"corrupt")
        else:
            copy(source, target, length)

    monkeypatch.setattr(probe.shutil, "copyfileobj", corrupt_restored_copy)
    with pytest.raises(RuntimeError, match="restore verification"):
        probe.create_verified_baseline(image, tmp_path / "baseline")
    assert not (tmp_path / "ntfs-restore-check.img").exists()


@pytest.mark.parametrize(
    ("exit_code", "output", "container_code", "container_output", "accepted"),
    [
        (0, "microsoft\n", 1, "none\n", True),
        (1, "", 1, "none\n", False),
        (0, "kvm\n", 0, "docker\n", False),
    ],
)
@pytest.mark.parametrize(
    ("event", "ref"),
    [
        ("push", "refs/heads/safety/ntfs-261-hosted-lab-v3-20261225"),
        ("workflow_dispatch", "refs/heads/dev"),
    ],
)
def test_hosted_claim_requires_vm_detection(
    monkeypatch, exit_code, output, container_code, container_output, accepted, event, ref
):
    variables = {
        "GASLUX_NTFS_LOOPBACK_DISPOSABLE_VM": "1",
        "GITHUB_ACTIONS": "true",
        "GITHUB_REPOSITORY": "LMhdez/gaslux",
        "GITHUB_EVENT_NAME": event,
        "GITHUB_REF": ref,
        "RUNNER_ENVIRONMENT": "github-hosted",
        "RUNNER_OS": "Linux",
        "GITHUB_WORKSPACE": str(Path.cwd()),
    }
    for name, setting in variables.items():
        monkeypatch.setenv(name, setting)
    monkeypatch.setattr(probe.platform, "system", lambda: "Linux")
    monkeypatch.setattr(probe.platform, "machine", lambda: "x86_64")

    def detect(arguments, **kwargs):
        if arguments[-1] == "--container":
            return CompletedProcess([], container_code, container_output, "")
        return CompletedProcess([], exit_code, output, "")

    monkeypatch.setattr(probe, "command", detect)
    if accepted:
        probe.require_disposable_vm()
    else:
        with pytest.raises(RuntimeError, match="virtual machine|Container"):
            probe.require_disposable_vm()


def write_trace(tmp_path: Path, line: str) -> Path:
    trace = tmp_path / "execve.trace"
    trace.write_text(line, encoding="utf-8")
    return trace


def test_mount_frontend_execve_does_not_prove_helper_received_options(tmp_path):
    device = "/dev/loop7"
    mountpoint = PurePosixPath("/tmp/gaslux-ntfs-test/mount")
    trace = write_trace(
        tmp_path,
        (
            '100 execve("/usr/bin/mount", ["/usr/bin/mount", "-t", "ntfs-3g", '
            f'"-o", "ro,norecover", "{device}", "{mountpoint}"], 0x1 /* env */) = 0\n'
        ),
    )

    with pytest.raises(RuntimeError, match="NTFS-3G helper"):
        probe.verify_ntfs3g_execve(trace, device, mountpoint)


def test_successful_helper_execve_proves_exact_device_target_and_options(tmp_path):
    device = "/dev/loop7"
    mountpoint = PurePosixPath("/tmp/gaslux-ntfs-test/mount")
    helper = (
        '101 execve("/sbin/mount.ntfs-3g", ["/sbin/mount.ntfs-3g", '
        f'"{device}", "{mountpoint}", "-o", "ro,norecover"], 0x1 /* env */) = 0'
    )
    trace = write_trace(tmp_path, helper + "\n")

    assert probe.verify_ntfs3g_execve(trace, device, mountpoint) == helper


def test_failed_helper_execve_does_not_prove_options_reached_helper(tmp_path):
    device = "/dev/loop7"
    mountpoint = PurePosixPath("/tmp/gaslux-ntfs-test/mount")
    trace = write_trace(
        tmp_path,
        (
            '101 execve("/sbin/mount.ntfs-3g", ["/sbin/mount.ntfs-3g", '
            f'"{device}", "{mountpoint}", "-o", "ro,norecover"], 0x1 /* env */) '
            "= -1 EACCES (Permission denied)\n"
        ),
    )

    with pytest.raises(RuntimeError, match="NTFS-3G helper"):
        probe.verify_ntfs3g_execve(trace, device, mountpoint)


def test_helper_execve_must_include_both_readonly_and_norecover_options(tmp_path):
    device = "/dev/loop7"
    mountpoint = PurePosixPath("/tmp/gaslux-ntfs-test/mount")
    trace = write_trace(
        tmp_path,
        (
            '101 execve("/sbin/mount.ntfs-3g", ["/sbin/mount.ntfs-3g", '
            f'"{device}", "{mountpoint}", "-o", "ro"], 0x1 /* env */) = 0\n'
        ),
    )

    with pytest.raises(RuntimeError, match="NTFS-3G helper"):
        probe.verify_ntfs3g_execve(trace, device, mountpoint)
