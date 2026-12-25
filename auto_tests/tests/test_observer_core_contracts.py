"""Fail-closed contracts for the recovered observer core.

Offline and synthetic: no QEMU, no guest, no disk, no network and no Pillow.
Screenshots are in-memory stubs, and `Screenshot.decode` is replaced per test.
"""

from __future__ import annotations

from dataclasses import replace

import pytest

from auto_tests.installer_observer.evidence import Refusal, digest
from auto_tests.installer_observer.locators import (
    Availability,
    Candidate,
    Method,
    Surface,
    Target,
    resolve,
)
from auto_tests.installer_observer.models import (
    Action,
    DistributionIdentity,
    InstallerIdentity,
    InterfaceMap,
    Locator,
    Postconditions,
    Preconditions,
    ScreenState,
    Transition,
    UIControl,
)
from auto_tests.installer_observer.screenshot import Box, Screenshot
from auto_tests.installer_observer.state_machine import (
    Frame,
    Grant,
    LabAuthority,
    SafetyPolicy,
    StateMachine,
)

SIZE = (200, 120)
BOX: Box = (20, 20, 80, 60)
DOCUMENT = b'{"schema":1,"note":"synthetic map"}'


class StubCrop:
    def __init__(self, pixels: bytes) -> None:
        self.pixels = pixels

    def tobytes(self) -> bytes:
        return self.pixels


class StubImage:
    """Minimal stand-in for a decoded frame; never a real screenshot."""

    def __init__(self, pixels: bytes) -> None:
        self.size = SIZE
        self.pixels = pixels

    def crop(self, box: Box) -> StubCrop:
        return StubCrop(self.pixels)


def make_screenshot(pixels: bytes = b"pixels-1") -> Screenshot:
    png = b"png-" + pixels
    return Screenshot(png, digest(png), StubImage(pixels))


def identity() -> DistributionIdentity:
    return DistributionIdentity("linuxmint", "22.3", "a" * 64, 8)


def authority(**overrides) -> LabAuthority:
    base = LabAuthority("run-1", identity(), "commit-1", "snap-1", True, False)
    return replace(base, **overrides)


def target(pixel_sha256: str, **overrides) -> Target:
    base = Target("Next", "button", BOX, pixel_sha256, (50, 40))
    return replace(base, **overrides)


def make_mapping(**overrides) -> InterfaceMap:
    control = UIControl("Next", "button", "next-id", BOX, "primary")
    welcome = ScreenState("welcome", "welcome.png", "welcome-gate", (control,))
    finished = ScreenState("finished", "finished.png", "finished-gate", ())
    edge = Transition(
        "e1", "welcome", "finished", Action.NEXT, Locator("text", (50, 40), BOX),
        Preconditions(("pre",)), Postconditions(("post",)), 30, True,
    )
    base = InterfaceMap(
        identity(), InstallerIdentity("ubiquity", "2.22"), (welcome, finished), (edge,),
        "finished", SIZE, 1.0, "commit-1", DOCUMENT,
    )
    return replace(base, **overrides)


def make_policy(mapping: InterfaceMap, **overrides) -> SafetyPolicy:
    base = SafetyPolicy(
        digest(mapping.document), authority(), (Grant("welcome", "finished", target("0" * 64)),),
        (0, 0, 20, 20), (Method.TEXT,),
    )
    return replace(base, **overrides)


def make_frame(screenshot: Screenshot, surface: Surface, **overrides) -> Frame:
    base = Frame(
        screenshot.png, 1.0, authority(), surface, frozenset({"pre", "post"}),
    )
    return replace(base, **overrides)


def surface_with(**overrides) -> Surface:
    base = Surface(
        (Candidate("Next", "button", BOX, structured_id="next-id", accessible_id="ax-next"),),
        frozenset({Method.TEXT, Method.STRUCTURED}),
        frozenset(),
    )
    return replace(base, **overrides)


class Transport:
    """Synthetic transport: replays local frames and records authorized clicks."""

    def __init__(self, frames: list[Frame]) -> None:
        self.frames = frames
        self.clicked: list[tuple[int, int]] = []

    def capture(self, deadline: float) -> Frame:
        return self.frames.pop(0)

    def click_if_current(self, run_id, png_sha256, point, deadline) -> None:
        self.clicked.append(point)


# ---- models -------------------------------------------------------------


def test_distribution_identity_refuses_wrong_iso_bytes(tmp_path):
    image = tmp_path / "media.iso"
    image.write_bytes(b"x" * 8)
    with pytest.raises(Refusal, match="ISO SHA-256 or size mismatch"):
        identity().verify_iso(image)


def test_distribution_identity_refuses_truncated_iso(tmp_path):
    image = tmp_path / "media.iso"
    image.write_bytes(b"x" * 4)
    with pytest.raises(Refusal):
        identity().verify_iso(image)


# ---- locators -----------------------------------------------------------


def test_surface_unproven_beats_supported():
    surface = Surface((), frozenset({Method.TEXT}), frozenset({Method.TEXT}))
    assert surface.status(Method.TEXT) is Availability.UNPROVEN
    assert surface.status(Method.OCR) is Availability.UNAVAILABLE


def test_resolve_refuses_changed_target_pixels():
    shot = make_screenshot()
    with pytest.raises(Refusal, match="pixels differ"):
        resolve(shot, surface_with(), target("b" * 64), (Method.TEXT,), 5.0)


def test_resolve_refuses_ambiguous_text():
    duplicate = Candidate("Next", "button", BOX)
    surface = Surface((Candidate("Next", "button", BOX), duplicate), frozenset({Method.TEXT}))
    shot = make_screenshot()
    with pytest.raises(Refusal, match="expected one control"):
        resolve(shot, surface, target(shot.roi(BOX)), (Method.TEXT,), 5.0)


def test_resolve_refuses_control_outside_authorized_box():
    outside = Candidate("Next", "button", (120, 80, 160, 100))
    surface = Surface((outside,), frozenset({Method.TEXT}))
    shot = make_screenshot()
    with pytest.raises(Refusal, match="escapes authorized region"):
        resolve(shot, surface, target(shot.roi(BOX)), (Method.TEXT,), 5.0)


def test_resolve_refuses_when_no_method_is_proven():
    shot = make_screenshot()
    surface = Surface((Candidate("Next", "button", BOX),), frozenset())
    with pytest.raises(Refusal, match="No supported and proven locator"):
        resolve(shot, surface, target(shot.roi(BOX)), (Method.TEXT,), 5.0)


def test_resolve_refuses_unknown_method():
    shot = make_screenshot()
    with pytest.raises(Refusal, match="Unknown locator method"):
        resolve(shot, surface_with(), target(shot.roi(BOX)), ("magic",), 5.0)


def test_resolve_refuses_point_outside_control():
    shot = make_screenshot()
    surface = surface_with(supported=frozenset({Method.POINT}))
    with pytest.raises(Refusal, match="Point outside authorized control"):
        resolve(shot, surface, target(shot.roi(BOX), point=(199, 119)), (Method.POINT,), 5.0)


def test_resolve_returns_point_for_reviewed_control():
    shot = make_screenshot()
    surface = Surface((Candidate("Next", "button", BOX),), frozenset({Method.TEXT}))
    method, point = resolve(shot, surface, target(shot.roi(BOX)), (Method.TEXT,), 5.0)
    assert method is Method.TEXT
    assert point == (50, 40)


# ---- safety policy ------------------------------------------------------


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"physical_disk_attached": True}, "Missing disposable lab"),
        ({"synthetic_cow_only": False}, "Missing disposable lab"),
        ({"source_commit": "other"}, "Missing disposable lab"),
        ({"run_id": ""}, "Missing disposable lab"),
    ],
)
def test_policy_refuses_untrusted_lab_authority(change, message):
    mapping = make_mapping()
    policy = make_policy(mapping, authority=authority(**change))
    shot = make_screenshot()
    with pytest.raises(Refusal, match=message):
        policy.authorize(mapping, mapping.transitions[0], make_frame(shot, surface_with()))


def test_policy_refuses_divergent_scale():
    mapping = make_mapping()
    shot = make_screenshot()
    frame = make_frame(shot, surface_with(), scale=2.0)
    with pytest.raises(Refusal, match="display scale"):
        make_policy(mapping).authorize(mapping, mapping.transitions[0], frame)


def test_policy_refuses_non_next_action():
    mapping = make_mapping()
    edge = replace(mapping.transitions[0], action=Action.PREVIEW)
    shot = make_screenshot()
    with pytest.raises(Refusal, match="Only reviewed forward navigation"):
        make_policy(mapping).authorize(mapping, edge, make_frame(shot, surface_with()))


def test_policy_refuses_missing_grant():
    mapping = make_mapping()
    shot = make_screenshot()
    with pytest.raises(Refusal, match="Missing or ambiguous transition authorization"):
        make_policy(mapping, grants=()).authorize(
            mapping, mapping.transitions[0], make_frame(shot, surface_with())
        )


def test_policy_refuses_other_button_label():
    mapping = make_mapping()
    shot = make_screenshot()
    policy = make_policy(
        mapping, grants=(Grant("welcome", "finished", target("0" * 64, label="Install")),)
    )
    with pytest.raises(Refusal, match="Only the Next button is authorized"):
        policy.authorize(mapping, mapping.transitions[0], make_frame(shot, surface_with()))


def test_policy_refuses_unproven_preconditions():
    mapping = make_mapping()
    shot = make_screenshot()
    frame = make_frame(shot, surface_with(), passed_checks=frozenset({"post"}))
    with pytest.raises(Refusal, match="Unproven preconditions"):
        make_policy(mapping).authorize(mapping, mapping.transitions[0], frame)


def test_policy_refuses_map_document_change():
    mapping = make_mapping()
    shot = make_screenshot()
    policy = replace(make_policy(mapping), map_sha256="b" * 64)
    with pytest.raises(Refusal, match="Missing disposable lab"):
        policy.authorize(mapping, mapping.transitions[0], make_frame(shot, surface_with()))


# ---- state machine ------------------------------------------------------


def test_state_machine_refuses_unknown_initial_state():
    mapping = make_mapping()
    with pytest.raises(Refusal, match="Unknown initial state"):
        StateMachine(
            mapping, make_policy(mapping), Transport([]), lambda shot: (), "nowhere",
        )


def test_state_machine_halts_on_transition_outside_current_state():
    mapping = make_mapping()
    shot = make_screenshot()
    transport = Transport([make_frame(shot, surface_with())])
    machine = StateMachine(mapping, make_policy(mapping), transport, lambda shot: (), "finished")
    result = machine.step("e1")
    assert result.passed is False
    assert result.errors == ("Transition outside current state",)
    assert machine.halted is True
    halted = machine.step("e1")
    assert halted.passed is False
    assert halted.errors == ("Session has halted",)
    assert transport.clicked == []


def test_state_machine_halts_on_unknown_edge():
    mapping = make_mapping()
    shot = make_screenshot()
    transport = Transport([make_frame(shot, surface_with())])
    machine = StateMachine(mapping, make_policy(mapping), transport, lambda _shot: (), "welcome")
    result = machine.step("missing-edge")
    assert result.passed is False
    assert result.errors == ("Transition outside current state",)
    assert machine.halted is True


def test_state_machine_completes_one_guarded_transition_and_refuses_replay(monkeypatch):
    mapping = make_mapping()
    first = make_screenshot(b"pixels-1")
    second = make_screenshot(b"pixels-2")
    frames = {first.png: first, second.png: second}
    monkeypatch.setattr(
        Screenshot, "decode",
        classmethod(lambda cls, png, size, expected=None: frames[png]),
    )
    surface = Surface((Candidate("Next", "button", BOX),), frozenset({Method.TEXT}))
    transport = Transport([make_frame(first, surface), make_frame(second, surface)])
    policy = make_policy(
        mapping, grants=(Grant("welcome", "finished", target(first.roi(BOX))),)
    )
    machine = StateMachine(
        mapping, policy, transport,
        lambda shot: ("finished",) if shot.png == second.png else ("welcome",),
        "welcome",
    )
    result = machine.step("e1")
    assert result.passed is True, result.errors
    assert machine.current == "finished"
    assert transport.clicked == [(50, 40)]
    replay = machine.step("e1")
    assert replay.passed is False
    assert replay.errors == ("Transition outside current state",)
