#!/bin/bash
# Sentinel_Docker installer — same documented configuration and ordering.
# Run as root, in an ISOLATED dedicated lab VM only. Dependencies must be preinstalled.
set -euo pipefail
cd -- "$(dirname -- "$0")"
CONF=sentinel.conf
GUARD=prevention/docker_authguard
[[ $EUID == 0 ]] || { echo 'Run with sudo.' >&2; exit 1; }
CONFIG=$(python3 "$GUARD/sentinel_config.py" "$CONF")
read -r PREV_ENABLED PREV_MODE DET_ENABLED DET_MODE <<< "$CONFIG"

# Preflight before changing any service or daemon configuration.
if [[ -f /etc/systemd/system/docker-authguard.service ]] && ! grep -Fq 'WorkingDirectory=/opt/sentinel/prevention/docker_authguard' /etc/systemd/system/docker-authguard.service; then
    echo 'Standalone DockerAuthGuard detected. Use a dedicated integration VM.' >&2; exit 1
fi
missing=()
if [[ $PREV_ENABLED == true ]]; then
    for f in prevention/policy.json prevention/authz_plugin.py prevention/docker-authz.service; do
        [[ -f $f ]] || missing+=("$f")
    done
fi
if [[ $DET_ENABLED == true ]]; then
    for f in detection/rules_detection_falco.yaml detection/sentinel_webhook.py falco/config.d/configfalco.yaml; do
        [[ -f $f ]] || missing+=("$f")
    done
fi
if ((${#missing[@]})); then
    printf 'Missing team source file: %s\n' "${missing[@]}" >&2
    echo 'Nothing deployed. Obtain the final team files before installing.' >&2; exit 1
fi

echo '[1/6] Dependencies...'
command -v docker >/dev/null
if [[ $DET_ENABLED == true ]]; then
    /usr/bin/python3 -c 'import flask, docker'
    command -v falco >/dev/null
    systemctl cat falco-modern-bpf.service >/dev/null
fi
# No package downloads in an isolated VM; provision dependencies beforehand.
mkdir -p /opt/sentinel/prevention /opt/sentinel/detection /var/log/sentinel

echo '[2/6] Prevention module (AuthZ plugin)...'
SELECTION=off
if [[ $PREV_ENABLED == true ]]; then
    install -m 644 prevention/policy.json          /opt/sentinel/prevention/
    install -m 644 prevention/authz_plugin.py      /opt/sentinel/prevention/
    install -m 644 prevention/docker-authz.service /etc/systemd/system/
    EXTRA=''
    if [[ $PREV_MODE == fail-closed ]]; then
        EXTRA='--fail-closed'
        SELECTION=secure
    else
        SELECTION=baseline
    fi
    sed -i "s|ExecStart=.*|ExecStart=/usr/bin/python3 /opt/sentinel/prevention/authz_plugin.py $EXTRA|" \
        /etc/systemd/system/docker-authz.service
    systemctl daemon-reload
    systemctl enable docker-authz.service
    systemctl restart docker-authz.service
    # Team plugin must publish the authz socket before Docker attaches it.
    python3 - <<'PY'
import socket, time
for _ in range(50):
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(.5)
            s.connect('/run/docker/plugins/authz.sock')
        break
    except OSError:
        time.sleep(.1)
else:
    raise SystemExit('Original authz socket not ready; inspect its journal')
PY
    if [[ $SELECTION == secure ]]; then
        bash "$GUARD/install_authguard.sh"
    fi
fi

echo '[3/6] Wiring the daemon to the plugin(s)...'
# Preserve all other daemon settings; no duplicate managed plugins.
python3 "$GUARD/daemon_plugins.py" /etc/docker/daemon.json "$SELECTION"
if ! systemctl restart docker.service; then
    if [[ $(systemctl show docker.service -p Result --value) == start-limit-hit ]]; then
        systemctl reset-failed docker.service
        systemctl start docker.service
    else
        echo 'Docker failed to start. Stop and inspect journal; do not run the demonstration.' >&2
        exit 1
    fi
fi
systemctl is-active --quiet docker.service
if [[ $SELECTION != secure ]]; then
    bash "$GUARD/uninstall_authguard.sh"
fi
if [[ $SELECTION == off ]]; then
    systemctl disable --now docker-authz.service 2>/dev/null || true
fi

echo '[4/6] Detection module (Falco rules + outputs)...'
# Preserve the team's detector code and command line; honor the existing enabled flag.
pkill -f '^python3 /opt/sentinel/detection/sentinel_webhook.py( |$)' 2>/dev/null || true
if [[ $DET_ENABLED == true ]]; then
    install -m 644 detection/rules_detection_falco.yaml /etc/falco/rules.d/
    install -m 644 falco/config.d/configfalco.yaml      /etc/falco/config.d/sentinel.yaml
    systemctl restart falco-modern-bpf
else
    rm -f /etc/falco/rules.d/rules_detection_falco.yaml /etc/falco/config.d/sentinel.yaml
    systemctl stop falco-modern-bpf.service 2>/dev/null || true
fi

echo '[5/6] Policy engine + responder...'
if [[ $DET_ENABLED == true ]]; then
    install -m 644 detection/sentinel_webhook.py /opt/sentinel/detection/
    if [[ -f detection/responder.py ]]; then
        install -m 644 detection/responder.py /opt/sentinel/detection/
    fi
    ENF=()
    if [[ $DET_MODE == enforce ]]; then ENF=(--enforce); fi
    nohup python3 /opt/sentinel/detection/sentinel_webhook.py "${ENF[@]}" \
        > /var/log/sentinel/webhook.log 2>&1 &
    WEBHOOK_PID=$!
fi

echo '[6/6] Sanity checks...'
# Check live registration instead of assuming the file change took effect.
LIVE=$(docker info --format '{{json .Plugins.Authorization}}')
python3 - "$SELECTION" "$LIVE" <<'PY'
import json, sys
expected = {'secure': {'authz','authguard'}, 'baseline': {'authz'}, 'off': set()}[sys.argv[1]]
actual = set(json.loads(sys.argv[2]) or []) & {'authz','authguard'}
if actual != expected:
    raise SystemExit(f'Plugin registration mismatch: {actual} != {expected}')
print('Active Sentinel authorization plugins:', sorted(actual))
PY
if [[ $DET_ENABLED == true ]]; then
    systemctl is-active falco-modern-bpf
    # Do not post a fabricated security event. Check process and TCP listener only.
    python3 - "$WEBHOOK_PID" <<'PY'
import os, socket, sys, time
for _ in range(50):
    os.kill(int(sys.argv[1]), 0)
    try:
        with socket.create_connection(('127.0.0.1', 5000), timeout=.5):
            break
    except OSError:
        time.sleep(.1)
else:
    raise SystemExit('Webhook did not start listening; inspect webhook.log')
print('Webhook listener reachable (not an event/containment test)')
PY
fi
echo 'Sentinel_Docker deployed. Run the team validation procedure separately.'
