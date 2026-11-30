"""Deterministic environment admission for the isolated Ollama pilot.

No model/network access, no raw environment values or credentials in logs.
Locale is explicitly set by the trusted launcher to avoid CPython PEP 538
coercion injecting LC_CTYPE into an otherwise empty environment.
"""
import os

ALLOWED = frozenset({
    "PATH", "HOME", "LC_ALL", "OLLAMA_HOST", "OLLAMA_NUM_PARALLEL",
    "OLLAMA_CONTEXT_LENGTH", "OLLAMA_MODELS", "GASLUX_PILOT_BIN",
    "GASLUX_PILOT_DEPS", "GASLUX_OLLAMA_BIN", "GASLUX_OLLAMA_SHA_FILE",
    "WORK", "PWD", "SHLVL", "_",
})


def main():
    extra = set(os.environ) - ALLOWED
    if extra:
        # Never echo arbitrary variable names or values.
        raise SystemExit(f"PILOT_ENV_UNEXPECTED_COUNT:{len(extra)}")
    if os.environ.get("LC_ALL") != "C.UTF-8":
        raise SystemExit("PILOT_ENV_LOCALE")
    if os.getresuid() != (os.getuid(),) * 3 or os.getuid() <= 0:
        raise SystemExit("PILOT_ENV_UID")
    with open("/proc/self/status", encoding="ascii") as status_file:
        status = dict(line.split(":", 1) for line in status_file if ":" in line)
    if int(status["CapEff"], 16) != 0 or int(status["NoNewPrivs"]) != 1:
        raise SystemExit("PILOT_ENV_PRIVILEGE")
    print("PILOT_ENVIRONMENT_PASS: fixed locale, unprivileged UID, no unexpected variables or capabilities")


if __name__ == "__main__":
    main()
