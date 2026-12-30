"""Real QEMU host, private RAW/QCOW2 and procfs/QMP adversarial witnesses.

Only test-owned regular files in pytest tmp_path; guest execution is unmeasured.
Safety #267 and canonical GPT FD #286 are imported from exact pinned trees.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import select
import shutil
import socket
import subprocess
import sys
import time
import uuid
from dataclasses import replace
from io import BytesIO
from pathlib import Path
from types import SimpleNamespace

import pytest

from auto_tests.installer_observer import host_qemu_fd_evidence, qemu_local_disk_witness
from auto_tests.installer_observer.guest_transport_peer_boundary import (
    LocalSessionPins,
    LocalTransportWitness,
    TransportBoundaryRefused,
)
from auto_tests.installer_observer.host_fd_boundary import (
    HostBoundaryRefused,
    _read_response,
    process_seal,
)
from auto_tests.installer_observer.host_qemu_fd_evidence import (
    HostPins,
    borrowed_readonly_proc_fd,
    correlate_qmp_fd,
)
from auto_tests.installer_observer.qemu_local_disk_witness import (
    QemuDiskPins,
    QemuDiskRefused,
    QemuLocalDiskWitness,
)

PIN286 = "9aed36cfdb8c09a461dc38811c326c54180273de"
PIN267 = "0be04192acd542646a5b6cd952e01620379edf5d"
SIZE = 64 * 1024 * 1024
QEMU = "/usr/bin/qemu-system-x86_64"
EXE_QEMU_IMG = "/usr/bin/qemu-img"
TX = "lab-owned-transaction-not-attested"


def load(name: str, path: Path):
    assert path.is_file(), path
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    value = importlib.util.module_from_spec(spec)
    sys.modules[name] = value
    spec.loader.exec_module(value)
    return value


@pytest.fixture(scope="module")
def pinned():
    root267 = Path(os.environ["GASLUX_QEMU_PIN267_ROOT"]).resolve(strict=True)
    root286 = Path(os.environ["GASLUX_QEMU_PIN286_ROOT"]).resolve(strict=True)
    for root, sha in ((root267, PIN267), (root286, PIN286)):
        observed = subprocess.check_output(
            ["git", "-C", str(root), "rev-parse", "HEAD"], text=True
        ).strip()
        assert observed == sha
        assert not subprocess.check_output(
            ["git", "-C", str(root), "status", "--porcelain"], text=True
        )
    gate = load(
        "libertix_disk_identity_gate",
        root286 / "assets/live/libertix_disk_identity_gate.py",
    )
    sys.path.insert(0, str(root267 / "assets/live"))
    try:
        lab = load(
            "safety_qemu_gpt_host_guest_local_test",
            root267 / "auto_tests/tools/safety_qemu_gpt_host_guest.py",
        )
    finally:
        sys.path.remove(str(root267 / "assets/live"))
    return gate, lab


@pytest.fixture
def workspace(tmp_path):
    folder = tmp_path.resolve(strict=True)
    folder.chmod(0o700)
    assert folder.parent.is_dir()
    assert folder.stat().st_uid == os.getuid()
    return folder


class _QmpLifetimeFixture:
    def __init__(self, monkeypatch, query, socket_module=socket):
        self.monkeypatch = monkeypatch
        self.query_original = query
        self.socket_module = socket_module
        self.held = []
        self.queries = {}

    def query(self, pins, socket_path):
        pid = pins.process.pid
        if len(self.held) >= 16:
            raise QemuDiskRefused("QMP_FIXTURE_CLIENT_LIMIT")
        if socket_path == pins.media_path.parent / "monitor.sock":
            count = self.queries.get(pid, 0)
            if count:
                spare = socket_path.parent / "m2.sock"
                if count != 1 or not spare.is_socket() or spare.is_symlink():
                    raise QemuDiskRefused("QMP_FIXTURE_ENDPOINT_UNAVAILABLE")
                os.replace(spare, socket_path)
            self.queries[pid] = count + 1
        fixture = self

        class Client:
            def __init__(self, *args, **kwargs):
                self.sock = fixture.socket_module.socket(*args, **kwargs)

            def __getattr__(self, name):
                return getattr(self.sock, name)

            def __enter__(self):
                self.sock.__enter__()
                return self

            def __exit__(self, *args):
                return self.sock.__exit__(*args)

            def connect(self, address):
                self.sock.connect(address)
                fixture.held.append(self.sock.dup())

        class SocketModule:
            socket = Client

            def __getattr__(self, name):
                return getattr(fixture.socket_module, name)

        with self.monkeypatch.context() as patch:
            patch.setattr(host_qemu_fd_evidence, "socket", SocketModule())
            return self.query_original(pins, socket_path)

    def close(self):
        for sock in self.held:
            sock.close()
        self.held.clear()


@pytest.fixture(autouse=True)
def hold_qmp_clients(monkeypatch):
    fixture = _QmpLifetimeFixture(monkeypatch, qemu_local_disk_witness.query_qemu_block_readonly)
    monkeypatch.setattr(qemu_local_disk_witness, "query_qemu_block_readonly", fixture.query)
    yield
    fixture.close()


def test_qmp_fixture_holds_both_management_connections_until_cleanup(monkeypatch):
    clients = []
    duplicates = []
    replacements = []

    class FakeSocket:
        closed = False

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            self.closed = True

        def connect(self, _path):
            pass

        def dup(self):
            duplicate = SimpleNamespace(closed=False)
            duplicate.close = lambda: setattr(duplicate, "closed", True)
            duplicates.append(duplicate)
            return duplicate

    def create_socket(*_args):
        client = FakeSocket()
        clients.append(client)
        return client

    def query(_pins, path):
        with host_qemu_fd_evidence.socket.socket(1, 1) as conn:
            conn.connect(str(path))
            return ["original-result"]

    pins = SimpleNamespace(process=SimpleNamespace(pid=123), media_path=Path("fixture/disk.raw"))
    path = pins.media_path.parent / "monitor.sock"
    monkeypatch.setattr(Path, "is_socket", lambda _path: True)
    monkeypatch.setattr(Path, "is_symlink", lambda _path: False)
    monkeypatch.setattr(os, "replace", lambda old, new: replacements.append((old, new)))
    fixture = _QmpLifetimeFixture(monkeypatch, query, SimpleNamespace(socket=create_socket))
    try:
        assert fixture.query(pins, path) == ["original-result"]
        assert clients[0].closed and not duplicates[0].closed
        assert fixture.query(pins, path) == ["original-result"]
        assert all(client.closed for client in clients)
        assert all(not duplicate.closed for duplicate in duplicates)
        assert replacements == [(path.parent / "m2.sock", path)]
        with pytest.raises(QemuDiskRefused, match="QMP_FIXTURE_ENDPOINT_UNAVAILABLE"):
            fixture.query(pins, path)
    finally:
        fixture.close()
    assert all(duplicate.closed for duplicate in duplicates)


def test_qmp_fixture_keeps_kernel_connection_open_on_refusal(monkeypatch):
    client, peer = socket.socketpair()

    class SocketPairClient:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            client.close()

        def connect(self, _path):
            pass

        def dup(self):
            return client.dup()

    def query(_pins, path):
        with host_qemu_fd_evidence.socket.socket(1, 1) as conn:
            conn.connect(str(path))
            raise ValueError("QMP refusal")

    pins = SimpleNamespace(process=SimpleNamespace(pid=123), media_path=Path("fixture/disk.raw"))
    fixture = _QmpLifetimeFixture(
        monkeypatch, query, SimpleNamespace(socket=lambda *_args: SocketPairClient())
    )
    try:
        with pytest.raises(ValueError, match="QMP refusal"):
            fixture.query(pins, pins.media_path.parent / "monitor.sock")
        assert not select.select([peer], [], [], 0)[0]
        fixture.close()
        assert select.select([peer], [], [], 1)[0] == [peer]
        assert peer.recv(1) == b""
    finally:
        fixture.close()
        client.close()
        peer.close()


@pytest.mark.parametrize("vanished", ["disk-link", "other-link", "disk-flags", "disk-stat", None])
def test_witness_fd_disappearance_remains_fail_closed(monkeypatch, vanished):
    media = Path("synthetic-image")
    expected = SimpleNamespace(st_dev=1, st_ino=2, st_size=4096, st_mtime_ns=3, st_ctime_ns=4)
    subject = SimpleNamespace(
        _pins=SimpleNamespace(process=SimpleNamespace(pid=123), media_path=media)
    )

    def readlink(path):
        if (path.name, vanished) in (("9", "disk-link"), ("10", "other-link")):
            raise FileNotFoundError("synthetic descriptor disappeared")
        return str(media) if path.name == "9" else "socket:[12345]"

    def stat(path):
        if path.name == "9" and vanished == "disk-stat":
            raise FileNotFoundError("synthetic disk descriptor disappeared")
        return expected

    def flags(_proc, _fd):
        if vanished == "disk-flags":
            raise FileNotFoundError("synthetic disk fdinfo disappeared")
        return 0

    with monkeypatch.context() as patch:
        patch.setattr(Path, "iterdir", lambda _path: iter((Path("9"), Path("10"))))
        patch.setattr(Path, "stat", stat)
        patch.setattr(os, "readlink", readlink)
        patch.setattr(os, "O_ACCMODE", 3, raising=False)
        patch.setattr(qemu_local_disk_witness, "_remote_fd_flags", flags)
        if vanished is None:
            assert QemuLocalDiskWitness._remote_file_fd(subject, expected) == 9
        else:
            with pytest.raises(QemuDiskRefused, match="REMOTE_FD_DISAPPEARED"):
                QemuLocalDiskWitness._remote_file_fd(subject, expected)


def make_raw(folder: Path, lab) -> Path:
    path = folder / "disk.raw"
    lab.make_raw(
        path,
        folder,
        disk_guid=str(uuid.uuid4()),
        part_guid=str(uuid.uuid4()),
    )
    assert path.stat().st_size == SIZE
    return path


def make_qcow(folder: Path, lab, raw: Path) -> Path:
    overlay = folder / "overlay.qcow2"
    lab.make_qcow(overlay, raw, folder)
    # The inherited HOST reference uses logical-sector-aligned file sizes;
    # QCOW2 host length need not naturally be aligned. All padding is PRIVATE.
    trailing = (-overlay.stat().st_size) % 512
    if trailing:
        with overlay.open("ab") as fd:
            fd.write(bytes(trailing))
    assert overlay.stat().st_size % 512 == 0
    lab.verify_chain(overlay, raw, folder)
    return overlay


def wait_qmp(path: Path, child: subprocess.Popen, timeout=12):
    until = time.monotonic() + timeout
    while time.monotonic() < until:
        if child.poll() is not None:
            raise AssertionError(f"QEMU EXITED BEFORE QMP: {child.returncode}")
        if path.is_socket():
            return
        time.sleep(0.05)
    raise AssertionError("REAL_QEMU_QMP_SOCKET_NOT_READY")


def start_qemu(
    folder: Path, media: Path, disk_format: str, *, guest_peer_endpoint: bool = False
) -> subprocess.Popen:
    assert os.environ["GASLUX_QEMU_NO_GUEST"] == "1"
    assert os.environ["GITHUB_ACTIONS"] == "true"
    assert os.environ["RUNNER_ENVIRONMENT"] == "github-hosted"
    assert str(media.parent) == str(folder)
    assert media.is_file() and media.stat().st_nlink == 1
    assert Path(QEMU).is_file()
    assert Path(EXE_QEMU_IMG).is_file()
    qmp = folder / "monitor.sock"
    qmp_second = folder / "m2.sock"
    assert not qmp.exists()
    assert not qmp_second.exists()
    args = [
        QEMU,
        "-machine",
        "q35,accel=tcg",
        "-S",
        "-m",
        "64",
        "-nodefaults",
        "-no-user-config",
        "-display",
        "none",
        "-monitor",
        "none",
        "-serial",
        "none",
        "-parallel",
        "none",
        "-nic",
        "none",
        "-qmp",
        f"unix:{qmp},server=on,wait=off",
        "-qmp",
        f"unix:{qmp_second},server=on,wait=off",
        "-drive",
        f"file={media},format={disk_format},if=none,id=disk0,readonly=on",
        "-device",
        "virtio-blk-pci,drive=disk0",
    ]
    if guest_peer_endpoint:
        # QEMU-owned host endpoint; guest provenance is not measured.
        endpoint = folder / "guest-peer.sock"
        assert not endpoint.exists()
        args.extend(
            [
                "-chardev",
                f"socket,id=gp0,path={endpoint},server=on,wait=off",
                "-device",
                "virtio-serial-pci",
                "-device",
                "virtserialport,chardev=gp0,name=gaslux.observer",
            ]
        )
    previous = os.umask(0o077)
    try:
        child = subprocess.Popen(
            args,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            cwd=folder,
            start_new_session=True,
        )
    finally:
        os.umask(previous)
    try:
        wait_qmp(qmp, child)
        wait_qmp(qmp_second, child)
        if guest_peer_endpoint:
            wait_qmp(folder / "guest-peer.sock", child)
        return child
    except BaseException:
        shutdown(child)
        raise


def shutdown(child: subprocess.Popen) -> None:
    if child.poll() is None:
        child.terminate()
    try:
        child.communicate(timeout=6)
    except subprocess.TimeoutExpired:
        child.kill()
        child.communicate(timeout=5)


def pins_for(child: subprocess.Popen, folder: Path, media: Path, kind: str) -> QemuDiskPins:
    st = media.stat()
    return QemuDiskPins(
        process=process_seal(child.pid),
        media_path=media,
        workspace=folder,
        qmp_socket=folder / "monitor.sock",
        media_dev=st.st_dev,
        media_inode=st.st_ino,
        media_size=st.st_size,
        disk_format=kind,
        qmp_device="disk0",
        transaction_id=TX,
        vm_label="synthetic-qemu-host-test",
    )


def validate_never_auth(report: dict) -> None:
    assert report["status"] == "BLOCKED_TRUST_ROOT"
    assert report["classification"] == "NOT_INDEPENDENT"
    assert report["safetyAssessment"] == "DIAGNOSTIC_ONLY"
    assert report["localQemuReadonlyDiskFdOpenProven"] is True
    assert report["localQmpPeerProcessMatched"] is True
    assert report["qmpReply"]["payload"]["assurance"] == "CLAIMED"
    assert report["transactionId"]["assurance"] == "CLAIMED"
    assert report["vmLabel"]["assurance"] == "CLAIMED"
    for key in (
        "qemuBackendToFdBindingIndependentlyProven",
        "qcow2BackingChainAuthenticated",
        "guestEffectiveGptAuthenticated",
        "guestChannelAuthenticated",
        "anacondaProcessVerified",
        "diskWriteAuthorized",
        "inputAuthorized",
        "productionInstallationAuthorized",
        "productionWriteAuthorized",
        "rollbackProven",
        "stable",
        "externallyAttested",
        "freshnessAuthenticated",
        "replayProtected",
    ):
        assert report[key] is False, key


@pytest.mark.parametrize("format", ["raw", "qcow2"])
def test_real_qemu_opens_exact_regular_image_and_reports_qmp(workspace, pinned, format):
    gate, lab = pinned
    raw = make_raw(workspace, lab)
    expected = gate.inspect_gpt_image(raw, logical_sector_size=512)
    image = raw if format == "raw" else make_qcow(workspace, lab, raw)
    if format == "qcow2":
        chain = lab.verify_chain(image, raw, workspace)
        assert chain["backingSha256"] == lab.sha256(raw)
        # Valid effective virtual disk is read into a DIFFERENT disposable
        # regular file by pinned #267, not interpreted from QCOW2 as raw.
        effective = workspace / "effective.raw"
        actual = lab.host_snapshot(image, effective, workspace)
        gate.assert_snapshot_matches(expected, actual)
    child = start_qemu(workspace, image, format)
    try:
        pins = pins_for(child, workspace, image, format)
        with QemuLocalDiskWitness(pins) as witness:
            report = witness.finish()
            validate_never_auth(report)
            if format == "raw":
                with borrowed_readonly_proc_fd(
                    child.pid,
                    report["disk"]["fdNumber"],
                    image,
                    expected_dev=pins.media_dev,
                    expected_inode=pins.media_inode,
                    expected_size=pins.media_size,
                    expected_start_ticks=pins.process.start_ticks,
                ) as fd:
                    gate.assert_snapshot_matches(
                        expected, gate.inspect_gpt_fd(fd, logical_sector_size=512)
                    )
            else:
                # The QEMU overlay and actual backing are checked as separate
                # host files; no claim of authenticated guest effective GPT.
                assert report["disk"]["format"]["value"] == "qcow2"
            with pytest.raises(QemuDiskRefused, match="LOCAL_OBSERVATION_ALREADY_USED"):
                witness.finish()
            with pytest.raises(QemuDiskRefused, match="QEMU_CLEANUP_NOT_CONFIRMED"):
                witness.assert_stopped()
            shutdown(child)
            completed = witness.assert_stopped()
            assert completed == {
                "qemuPidfdExited": True,
                "qemuProcessReaped": True,
                "guestAuthenticated": False,
                "windowsRollbackProven": False,
            }
            evidence = {
                "case": format,
                "classification": "NOT_INDEPENDENT",
                "status": report["status"],
                "qemuPid": pins.process.pid,
                "startTicks": pins.process.start_ticks,
                "diskDev": pins.media_dev,
                "diskInode": pins.media_inode,
                "diskSizeBytes": pins.media_size,
                "gptDiskGuid": expected["partitionTableId"],
                "partitionUuid": expected["partitions"][0]["partGuid"],
                "qmpDevice": report["qmpReply"]["payload"]["device"],
                "qemuProcessReaped": completed["qemuProcessReaped"],
                "guestAuthenticated": False,
                "diskWriteAuthorized": False,
            }
            print("GASLUX_QEMU_HOST_READONLY_EVIDENCE " + json.dumps(evidence, sort_keys=True))
    finally:
        shutdown(child)
    assert image.stat().st_ino == pins.media_inode
    gate.assert_snapshot_matches(expected, gate.inspect_gpt_image(raw, logical_sector_size=512))
    if format == "qcow2":
        assert lab.verify_chain(image, raw, workspace) == chain


@pytest.mark.parametrize(
    "case",
    ["start_ticks", "pid", "exe", "media_inode", "media_size", "device", "format"],
)
def test_real_qemu_wrong_process_disk_or_block_graph_refuses(workspace, pinned, case):
    _, lab = pinned
    raw = make_raw(workspace, lab)
    child = start_qemu(workspace, raw, "raw")
    try:
        pins = pins_for(child, workspace, raw, "raw")
        if case == "start_ticks":
            pins = replace(
                pins, process=replace(pins.process, start_ticks=pins.process.start_ticks + 1)
            )
        elif case == "pid":
            pins = replace(pins, process=replace(pins.process, pid=child.pid + 100000))
        elif case == "exe":
            pins = replace(
                pins,
                process=replace(pins.process, executable_ino=pins.process.executable_ino + 1),
            )
        elif case == "media_inode":
            pins = replace(pins, media_inode=pins.media_inode + 1)
        elif case == "media_size":
            pins = replace(pins, media_size=pins.media_size + 512)
        elif case == "device":
            pins = replace(pins, qmp_device="foreign-disk0")
        else:
            pins = replace(pins, disk_format="qcow2")
        with pytest.raises(QemuDiskRefused):
            QemuLocalDiskWitness(pins)
    finally:
        shutdown(child)


def test_two_real_qemu_concurrent_wrong_qmp_socket_and_same_disk_basename(tmp_path, pinned):
    _, lab = pinned
    one, two = tmp_path / "one", tmp_path / "two"
    one.mkdir(mode=0o700)
    two.mkdir(mode=0o700)
    make_raw(one, lab)
    make_raw(two, lab)
    a = start_qemu(one, one / "disk.raw", "raw")
    b = start_qemu(two, two / "disk.raw", "raw")
    try:
        pins_a = pins_for(a, one, one / "disk.raw", "raw")
        pins_b = pins_for(b, two, two / "disk.raw", "raw")
        with QemuLocalDiskWitness(pins_a) as x:
            validate_never_auth(x.finish())
        with QemuLocalDiskWitness(pins_b) as x:
            validate_never_auth(x.finish())
        with pytest.raises(QemuDiskRefused):
            QemuLocalDiskWitness(replace(pins_a, qmp_socket=two / "monitor.sock"))
        with pytest.raises(QemuDiskRefused):
            QemuLocalDiskWitness(replace(pins_a, media_path=two / "disk.raw", workspace=two))
    finally:
        shutdown(a)
        shutdown(b)


def test_real_qemu_media_path_swap_between_samples_refused(workspace, pinned):
    _, lab = pinned
    raw = make_raw(workspace, lab)
    child = start_qemu(workspace, raw, "raw")
    try:
        pins = pins_for(child, workspace, raw, "raw")
        with QemuLocalDiskWitness(pins) as witness:
            removed = workspace / "previous.raw"
            os.replace(raw, removed)
            shutil.copyfile(removed, raw)
            with pytest.raises(QemuDiskRefused):
                witness.finish()
    finally:
        shutdown(child)


def test_real_qemu_died_between_samples_refused(workspace, pinned):
    _, lab = pinned
    raw = make_raw(workspace, lab)
    child = start_qemu(workspace, raw, "raw")
    try:
        pins = pins_for(child, workspace, raw, "raw")
        with QemuLocalDiskWitness(pins) as witness:
            shutdown(child)
            with pytest.raises(QemuDiskRefused):
                witness.finish()
    finally:
        shutdown(child)


def test_qcow2_wrong_backing_fails_pinned_safety_verifier(workspace, pinned):
    _, lab = pinned
    raw = make_raw(workspace, lab)
    overlay = make_qcow(workspace, lab, raw)
    wrong = workspace / "wrong.raw"
    shutil.copyfile(raw, wrong)
    with pytest.raises(lab.PrewriteDenied):
        lab.verify_chain(overlay, wrong, workspace)


def test_fabricated_qmp_reply_is_never_kernel_authenticated(workspace, pinned):
    _, lab = pinned
    raw = make_raw(workspace, lab)
    st = raw.stat()
    from auto_tests.installer_observer.host_fd_boundary import ProcessSeal

    pins = HostPins(
        ProcessSeal(3333, 1000, 45, "a" * 64, 1, 1),
        "b" * 64,
        TX,
        "fake-vm",
        "untrusted",
        "disk0",
        "serial",
        12,
        raw,
        st.st_dev,
        st.st_ino,
        st.st_size,
    )
    reply = [
        {
            "device": "disk0",
            "inserted": {
                "file": str(raw),
                "ro": True,
                "image": {"filename": str(raw), "format": "raw"},
            },
        }
    ]
    relation = correlate_qmp_fd(
        pins,
        {"fileDev": st.st_dev, "fileInode": st.st_ino, "fileSizeBytes": st.st_size},
        reply,
    )
    assert relation["claimedQmpFdConsistency"] is True
    assert relation["localQmpFdConsistency"] is False
    assert relation["deviceFdAssociationProven"] is False


def test_rogue_qmp_peer_refused(workspace, pinned):
    _, lab = pinned
    raw = make_raw(workspace, lab)
    child = start_qemu(workspace, raw, "raw")
    try:
        pins = pins_for(child, workspace, raw, "raw")
        foreign = workspace / "foreign.sock"
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
            server.bind(str(foreign))
            server.listen(1)
            with pytest.raises(QemuDiskRefused):
                QemuLocalDiskWitness(replace(pins, qmp_socket=foreign))
    finally:
        shutdown(child)


def test_qemu_cleanup_unconfirmed_is_explicit_refusal(workspace, pinned):
    _, lab = pinned
    raw = make_raw(workspace, lab)
    child = start_qemu(workspace, raw, "raw")
    try:
        pins = pins_for(child, workspace, raw, "raw")
        with QemuLocalDiskWitness(pins) as witness:
            validate_never_auth(witness.finish())
            with pytest.raises(QemuDiskRefused, match="QEMU_CLEANUP_NOT_CONFIRMED"):
                witness.assert_stopped()
            shutdown(child)
            assert witness.assert_stopped()["qemuProcessReaped"] is True
    finally:
        shutdown(child)


@pytest.mark.parametrize("payload", [b'{"return":', b"", b"x" * 262145])
def test_truncated_or_oversized_qmp_response_refused(payload):
    """Untrusted framed QMP cannot bypass the inherited bounded real parser."""
    with pytest.raises(HostBoundaryRefused):
        _read_response(BytesIO(payload))


def _peer_pins(conn: socket.socket, qemu: QemuDiskPins, image_sha: str) -> LocalSessionPins:
    fd = os.fstat(conn.fileno())
    return LocalSessionPins(
        process=qemu.process,
        transport_dev=fd.st_dev,
        transport_inode=fd.st_ino,
        session_id=str(uuid.uuid4()),
        transaction_id=str(uuid.uuid4()),
        host_vm_id=qemu.vm_label,
        disk_identity_sha256=image_sha,
        collector_sha256="a" * 64,
        challenge=os.urandom(32).hex(),
    )


def _peer_claims(pins: LocalSessionPins) -> dict[str, str]:
    return {
        "sessionId": pins.session_id,
        "transactionId": pins.transaction_id,
        "hostVmId": pins.host_vm_id,
        "diskIdentitySha256": pins.disk_identity_sha256,
        "collectorSha256": pins.collector_sha256,
        "challenge": pins.challenge,
        "provenance": "CLAIMED",
    }


def _guest_peer_denied(host: dict, peer: dict) -> None:
    assert host["localQemuReadonlyDiskFdOpenProven"] is True
    assert host["process"]["pid"]["value"] == peer["peer"]["pid"]
    assert host["process"]["startTicks"]["value"] == peer["peer"]["startTicks"]
    assert peer["localKernelPeerObserved"] is True
    assert host["status"] == peer["status"] == "BLOCKED_TRUST_ROOT"
    assert host["classification"] == peer["classification"] == "NOT_INDEPENDENT"
    for key in (
        "guestChannelAuthenticated",
        "guestProcessAuthenticated",
        "collectorAuthenticated",
        "anacondaProcessVerified",
        "persistentLedgerVerified",
        "replayProtected",
        "externallyAttested",
        "freshnessAuthenticated",
        "inputAuthorized",
        "diskWritesAuthorized",
        "productionInstallationAuthorized",
        "productionWriteAuthorized",
    ):
        assert peer[key] is False, key
    for key in (
        "qemuBackendToFdBindingIndependentlyProven",
        "guestChannelAuthenticated",
        "diskWriteAuthorized",
        "productionInstallationAuthorized",
        "rollbackProven",
        "stable",
    ):
        assert host[key] is False, key


def test_workflow_labels_manifest_as_host_asserted():
    workflow = (
        Path(__file__).resolve().parents[2]
        / ".github/workflows/observer-qemu-real-disk-readonly.yml"
    ).read_text(encoding="utf-8")
    assert (
        "host-asserted manifest and SHA-256 — guest execution and messages unmeasured" in workflow
    )
    assert "GUEST DENIED" not in workflow
    assert 'data["hostAssertedGuestBooted"]' in workflow
    assert 'data["hostAssertedGuestObservationsReceived"]' in workflow


def _guest_peer_manifest(
    qemu: QemuDiskPins, host: dict, peer: dict, chain: dict, gpt: dict, reaped: bool
) -> None:
    """Emit bounded, unsigned host evidence and explicitly unmeasured claims."""
    root = Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    output = root / "gaslux-observer-guest-peer"
    output.mkdir(mode=0o700, exist_ok=True)
    assert output.resolve(strict=True) == output
    assert output.stat().st_uid == os.getuid()
    assert output.stat().st_mode & 0o077 == 0
    manifest = {
        "schema": "gaslux-observer-qemu-host-peer-v1",
        "status": "BLOCKED_TRUST_ROOT",
        "classification": "NOT_INDEPENDENT",
        "scope": "QEMU_HOST_VIRTIO_SERIAL_ENDPOINT_GUEST_UNVERIFIED",
        "qemuPid": host["process"]["pid"]["value"],
        "qemuStartTicks": host["process"]["startTicks"]["value"],
        "diskDev": host["disk"]["dev"]["value"],
        "diskInode": host["disk"]["inode"]["value"],
        "diskFormat": qemu.disk_format,
        "backingSha256": chain["backingSha256"],
        "diskGuid": gpt["partitionTableId"],
        "partUuid": gpt["partitions"][0]["partGuid"],
        "peerPid": peer["peer"]["pid"],
        "peerInode": peer["transportDescriptor"]["inode"],
        "peerProvenance": "CLAIMED",
        "qmpPayloadProvenance": "CLAIMED",
        "hostAssertedGuestBooted": False,
        "hostAssertedGuestObservationsReceived": 0,
        "guestChannelAuthenticated": False,
        "collectorAuthenticated": False,
        "replayProtected": False,
        "diskWriteAuthorized": False,
        "productionInstallationAuthorized": False,
        "rollbackProven": False,
        "stable": False,
        "qemuProcessReaped": reaped,
    }
    content = (json.dumps(manifest, sort_keys=True, separators=(",", ":")) + "\n").encode()
    assert len(content) < 4096
    with (output / "manifest.json").open("xb") as stream:
        stream.write(content)
    (output / "manifest.sha256").write_text(
        f"{hashlib.sha256(content).hexdigest()}  manifest.json\n", encoding="ascii"
    )
    print("GASLUX_QEMU_GUEST_PEER_DENY " + content.decode().strip(), flush=True)


def test_real_qemu_host_peer_does_not_authenticate_guest(workspace, pinned):
    gate, lab = pinned
    raw = make_raw(workspace, lab)
    overlay = make_qcow(workspace, lab, raw)
    chain = lab.verify_chain(overlay, raw, workspace)
    gpt = gate.inspect_gpt_image(raw, logical_sector_size=512)
    child = start_qemu(workspace, overlay, "qcow2", guest_peer_endpoint=True)
    try:
        qemu = pins_for(child, workspace, overlay, "qcow2")
        with QemuLocalDiskWitness(qemu) as disk:
            host = disk.finish()
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
                conn.settimeout(3)
                conn.connect(str(workspace / "guest-peer.sock"))
                pins = _peer_pins(conn, qemu, chain["overlaySha256"])
                witness = LocalTransportWitness(conn, pins)
                peer = witness.finish(_peer_claims(pins))
                _guest_peer_denied(host, peer)
                assert peer["peer"]["pid"] == child.pid
                assert peer["sessionContext"]["collectorSha256"]["assurance"] == "CLAIMED"
                with pytest.raises(
                    TransportBoundaryRefused, match="SESSION_ALREADY_USED_LOCAL_ONLY"
                ):
                    witness.finish(_peer_claims(pins))
                # Replayed claims can be remeasured by a fresh object: no durable ledger.
                repeated = LocalTransportWitness(conn, pins).finish(_peer_claims(pins))
                assert repeated["replayProtected"] is False
            shutdown(child)
            closed = disk.assert_stopped()
            assert closed["qemuProcessReaped"] is True
            _guest_peer_manifest(qemu, host, peer, chain, gpt, True)
    finally:
        shutdown(child)


def test_qemu_without_guest_peer_does_not_claim_guest(workspace, pinned):
    _, lab = pinned
    raw = make_raw(workspace, lab)
    overlay = make_qcow(workspace, lab, raw)
    child = start_qemu(workspace, overlay, "qcow2")
    try:
        qemu = pins_for(child, workspace, overlay, "qcow2")
        with QemuLocalDiskWitness(qemu) as witness:
            assert witness.finish()["guestChannelAuthenticated"] is False
        with (
            socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn,
            pytest.raises(FileNotFoundError),
        ):
            conn.connect(str(workspace / "guest-peer.sock"))
    finally:
        shutdown(child)


def test_host_proxy_forged_guest_peer_is_denied(workspace, pinned):
    _, lab = pinned
    raw = make_raw(workspace, lab)
    overlay = make_qcow(workspace, lab, raw)
    child = start_qemu(workspace, overlay, "qcow2")
    try:
        qemu = pins_for(child, workspace, overlay, "qcow2")
        fake = workspace / "fake-guest.sock"
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
            server.bind(str(fake))
            server.listen(1)
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
                conn.connect(str(fake))
                pins = _peer_pins(conn, qemu, lab.sha256(overlay))
                with pytest.raises(
                    TransportBoundaryRefused, match="REMOTE_PROCESS_IDENTITY_MISMATCH"
                ):
                    LocalTransportWitness(conn, pins)
    finally:
        shutdown(child)


def test_interrupted_real_qemu_guest_channel_is_denied(workspace, pinned):
    _, lab = pinned
    raw = make_raw(workspace, lab)
    overlay = make_qcow(workspace, lab, raw)
    child = start_qemu(workspace, overlay, "qcow2", guest_peer_endpoint=True)
    try:
        qemu = pins_for(child, workspace, overlay, "qcow2")
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
            conn.connect(str(workspace / "guest-peer.sock"))
            pins = _peer_pins(conn, qemu, lab.sha256(overlay))
            witness = LocalTransportWitness(conn, pins)
            shutdown(child)
            with pytest.raises(TransportBoundaryRefused):
                witness.finish(_peer_claims(pins))
    finally:
        shutdown(child)


def test_different_real_qemu_process_cannot_claim_peer(tmp_path, pinned):
    _, lab = pinned
    left, right = tmp_path / "left", tmp_path / "right"
    left.mkdir(mode=0o700)
    right.mkdir(mode=0o700)
    raw_left, raw_right = make_raw(left, lab), make_raw(right, lab)
    a, b = make_qcow(left, lab, raw_left), make_qcow(right, lab, raw_right)
    first = start_qemu(left, a, "qcow2")
    try:
        second = start_qemu(right, b, "qcow2", guest_peer_endpoint=True)
        try:
            p_first = pins_for(first, left, a, "qcow2")
            with QemuLocalDiskWitness(p_first) as witness:
                assert witness.finish()["localQemuReadonlyDiskFdOpenProven"] is True
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
                conn.connect(str(right / "guest-peer.sock"))
                pins = _peer_pins(conn, p_first, lab.sha256(a))
                with pytest.raises(
                    TransportBoundaryRefused, match="REMOTE_PROCESS_IDENTITY_MISMATCH"
                ):
                    LocalTransportWitness(conn, pins)
        finally:
            shutdown(second)
    finally:
        shutdown(first)


def test_first_qemu_is_reaped_if_second_start_fails(tmp_path, monkeypatch):
    module = sys.modules[__name__]
    first = object()
    reaped = []

    def start(folder, *_args, **_kwargs):
        if folder.name == "left":
            return first
        raise RuntimeError("second QEMU failed")

    monkeypatch.setattr(module, "make_raw", lambda folder, _lab: folder / "disk.raw")
    monkeypatch.setattr(module, "make_qcow", lambda folder, _lab, _raw: folder / "overlay.qcow2")
    monkeypatch.setattr(module, "start_qemu", start)
    monkeypatch.setattr(module, "shutdown", reaped.append)
    with pytest.raises(RuntimeError, match="second QEMU failed"):
        test_different_real_qemu_process_cannot_claim_peer(tmp_path, (None, object()))
    assert reaped == [first]


@pytest.mark.parametrize(
    "field", ["provenance", "collectorSha256", "transactionId", "guestChannelAuthenticated"]
)
def test_real_qemu_guest_claim_forgery_is_denied(workspace, pinned, field):
    _, lab = pinned
    raw = make_raw(workspace, lab)
    overlay = make_qcow(workspace, lab, raw)
    child = start_qemu(workspace, overlay, "qcow2", guest_peer_endpoint=True)
    try:
        qemu = pins_for(child, workspace, overlay, "qcow2")
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
            conn.connect(str(workspace / "guest-peer.sock"))
            pins = _peer_pins(conn, qemu, lab.sha256(overlay))
            forged = _peer_claims(pins)
            if field == "guestChannelAuthenticated":
                forged[field] = True
            elif field == "provenance":
                forged[field] = "AUTHENTICATED_GUEST"
            elif field == "collectorSha256":
                forged[field] = "f" * 64
            else:
                forged[field] = str(uuid.uuid4())
            with pytest.raises(TransportBoundaryRefused):
                LocalTransportWitness(conn, pins).finish(forged)
    finally:
        shutdown(child)
