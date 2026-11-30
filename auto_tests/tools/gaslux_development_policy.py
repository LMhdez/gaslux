"""Explicit separated development, Draft and dev-test lane switches.

The legacy pause blocks legacy production writers. Separate opt-ins are
necessary but never sufficient for bounded dev actions. Actual native rules,
exact evidence and distinct roles must be verified by each trusted caller.
Do not pass a fabricated unpaused value to a writer.
"""
from __future__ import annotations
import os

def development_allowed(env=None):
    e = os.environ if env is None else env
    flag = e.get("GASLUX_DEVELOPMENT_ENABLED", "")
    pause = e.get("GASLUX_AUTONOMY_PAUSED", "")
    if flag not in ("", "true"):
        return False
    if pause == "false":
        return True
    return (pause == "true" and flag == "true"
            and e.get("GASLUX_PRODUCTION_MERGE_ENABLED") == "false")

def draft_lane_enabled(env=None):
    e = os.environ if env is None else env
    return (e.get("GASLUX_AUTONOMY_PAUSED") == "true"
            and development_allowed(e)
            and e.get("GASLUX_DEV_DRAFT_ENABLED") == "true")

def dev_merge_enabled(env=None):
    e = os.environ if env is None else env
    return (draft_lane_enabled(e)
            and e.get("GASLUX_DEV_MERGE_ENABLED") == "true"
            and e.get("GASLUX_APP_STATUS_GATES_ENABLED") == "true")
