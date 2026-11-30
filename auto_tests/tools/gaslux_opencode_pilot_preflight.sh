#!/usr/bin/env bash
# Run on disposable Linux runners only. No model, credentials or network access.
set -euo pipefail
test "$(id -u)" != 0
if id gaslux-pilot >/dev/null 2>&1; then
  echo "PILOT_PREFLIGHT_USER_ALREADY_EXISTS"; exit 1
fi
sudo useradd -r -m -s /usr/sbin/nologin gaslux-pilot
work=$(mktemp -d /tmp/gaslux-pilot-preflight.XXXXXXXX)
trap 'rm -rf -- "$work"' EXIT
chmod 0755 "$work"
install -m 0644 auto_tests/tools/gaslux_opencode_pilot_environment.py "$work/environment.py"
# Same env-i/setpriv/Bash/Python chain as runtime; namespace has no uplink.
# Dummy paths only: this does not stage or invoke any executable/model.
sudo unshare --net -- sudo -u gaslux-pilot env -i \
  PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/home/gaslux-pilot LC_ALL=C.UTF-8 \
  OLLAMA_HOST=127.0.0.1:11434 OLLAMA_NUM_PARALLEL=1 OLLAMA_CONTEXT_LENGTH=16384 \
  OLLAMA_MODELS=/tmp/gaslux-pilot-models \
  GASLUX_PILOT_BIN=/tmp/pilot/opencode GASLUX_PILOT_DEPS=/tmp/gaslux-pilot-deps \
  GASLUX_OLLAMA_BIN=/tmp/pilot/ollama/bin/ollama GASLUX_OLLAMA_SHA_FILE=/tmp/pilot/ollama-binary.sha256 \
  WORK="$work" setpriv --no-new-privs bash --noprofile --norc -s <<'PREFLIGHT'
set -euo pipefail
python3 - < "$WORK/environment.py"
# Negative controls must fail for the intended fixed diagnostic, not
# because the interpreter or test file is missing.
if result=$(env GITHUB_TOKEN=fixture-only python3 - < "$WORK/environment.py" 2>&1); then
  echo "PILOT_PREFLIGHT_UNEXPECTED_ENV_ACCEPTED"; exit 1
fi
test "$result" = "PILOT_ENV_UNEXPECTED_COUNT:1"
if result=$(env LC_ALL=C python3 - < "$WORK/environment.py" 2>&1); then
  echo "PILOT_PREFLIGHT_WRONG_LOCALE_ACCEPTED"; exit 1
fi
test "$result" = "PILOT_ENV_LOCALE"
echo "PILOT_ENV_NEGATIVE_CONTROLS_PASS"
PREFLIGHT
