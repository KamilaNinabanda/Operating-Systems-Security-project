#!/bin/bash
# Sentinel_Docker uninstaller — remove only the managed plugin registrations.
set -euo pipefail
cd -- "$(dirname -- "$0")"
GUARD=prevention/docker_authguard
[[ $EUID == 0 ]] || { echo 'Run with sudo.' >&2; exit 1; }
if [[ -f /etc/systemd/system/docker-authguard.service ]] && ! grep -Fq 'WorkingDirectory=/opt/sentinel/prevention/docker_authguard' /etc/systemd/system/docker-authguard.service; then
    echo 'Standalone DockerAuthGuard detected; refusing to modify its VM.' >&2; exit 1
fi
echo 'Stopping responder...'
pkill -f '^python3 /opt/sentinel/detection/sentinel_webhook.py( |$)' 2>/dev/null || true
echo 'Removing Sentinel plugins from the daemon...'
python3 "$GUARD/daemon_plugins.py" /etc/docker/daemon.json off
# Keep services up until Docker no longer needs them.
if ! systemctl restart docker.service; then
    if [[ $(systemctl show docker.service -p Result --value) == start-limit-hit ]]; then
        systemctl reset-failed docker.service
        systemctl start docker.service
    else
        exit 1
    fi
fi
bash "$GUARD/uninstall_authguard.sh"
systemctl disable --now docker-authz.service 2>/dev/null || true
echo 'Restoring Falco defaults...'
rm -f /etc/falco/rules.d/rules_detection_falco.yaml /etc/falco/config.d/sentinel.yaml
systemctl restart falco-modern-bpf 2>/dev/null || true
echo 'Sentinel_Docker removed (audit logs and registry retained).'
