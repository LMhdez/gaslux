from auto_tests.tools.neg_control_probe import probe


def test_neg_control_deliberate_failure() -> None:
    assert probe() is True, "deliberate negative-control failure"
