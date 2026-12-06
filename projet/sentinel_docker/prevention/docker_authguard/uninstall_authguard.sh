#!/bin/bash
# Call only after Docker has been restarted without the authguard registration.
set -euo pipefail
[[ $EUID == 0 ]] || { echo 'Run as root.' >&2; exit 1; }
UNIT=/etc/systemd/system/docker-authguard.service
[[ -f "$UNIT" ]] || exit 0
if ! grep -Fq 'WorkingDirectory=/opt/sentinel/prevention/docker_authguard' "$UNIT"; then
    echo 'Refusing to stop an unrelated standalone DockerAuthGuard deployment.' >&2
    exit 1
fi
python3 - <<'PY'
import json
from pathlib import Path
p = Path('/etc/docker/daemon.json')
if p.exists() and 'authguard' in json.loads(p.read_text()).get('authorization-plugins', []):
    raise SystemExit('Remove the plugin registration and restart Docker before stopping AuthGuard')
PY
systemctl is-active --quiet docker.service || { echo 'Docker must be active with the new configuration.' >&2; exit 1; }
# Inspect the active plugin list, not just the on-disk configuration.
python3 - <<'PY'
import json, subprocess
raw = subprocess.check_output(['docker','info','--format','{{json .Plugins.Authorization}}'], text=True)
if 'authguard' in (json.loads(raw) or []):
    raise SystemExit('AuthGuard remains attached to the running daemon')
PY
systemctl disable --now docker-authguard.service
# Retain code and SQLite history for audit/reinstallation.
