#!/bin/bash
# Install the independent enhanced prevention service; does not edit Docker config.
set -euo pipefail
[[ $EUID == 0 ]] || { echo 'Run as root in the isolated lab VM.' >&2; exit 1; }
HERE=$(cd -- "$(dirname -- "$0")" && pwd)
DEST=/opt/sentinel/prevention/docker_authguard
UNIT=/etc/systemd/system/docker-authguard.service
# Never overwrite the previously verified standalone deployment.
if [[ -f "$UNIT" ]] && ! grep -Fq "WorkingDirectory=$DEST" "$UNIT"; then
    echo 'Existing non-Sentinel docker-authguard.service; use a separate integration VM.' >&2
    exit 1
fi
install -d -m 0755 "$DEST"
for f in authz_plugin.py authguard_engine.py policy.py registry.py sentinel_profile.py; do
    install -m 0644 "$HERE/$f" "$DEST/$f"
done
install -m 0644 "$HERE/docker-authguard.service" "$UNIT"
systemctl daemon-reload
systemctl enable docker-authguard.service
systemctl restart docker-authguard.service
# Wait for an actual socket connection rather than merely a service start notification.
python3 - <<'PY'
import socket, time
for _ in range(50):
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(0.5)
            s.connect('/run/docker/plugins/authguard.sock')
        break
    except OSError:
        time.sleep(.1)
else:
    raise SystemExit('DockerAuthGuard socket not ready; inspect its journal')
PY
systemctl is-active --quiet docker-authguard.service
