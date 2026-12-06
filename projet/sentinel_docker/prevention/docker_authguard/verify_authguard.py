#!/usr/bin/env python3
"""Non-disruptive live verification of the installed Sentinel-compatible defense.
No plugin reconfiguration, service restart, attack execution, or image download.
"""
import argparse
import json
import os
from pathlib import Path
import re
import sqlite3
import subprocess
import time
import uuid

STATE = '/var/lib/sentinel/authguard/approved.sqlite'


def run(*args):
    return subprocess.check_output(args, text=True, timeout=30).strip()


def require(ok, message):
    if not ok:
        raise RuntimeError(message)
    print('[PASS]', message, flush=True)


def trusted(cid):
    with sqlite3.connect(f'file:{STATE}?mode=ro', uri=True) as db:
        return db.execute('SELECT 1 FROM approved WHERE container_id=?', (cid,)).fetchone() is not None


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--i-confirm-isolated', action='store_true', required=True)
    p.add_argument('--expect-detection', action='store_true', help='also check Falco and the existing responder process')
    args = p.parse_args()
    if os.geteuid() != 0:
        p.error('Run with sudo in the isolated lab VM')
    require(Path(STATE).is_file(), 'Integrated SQLite registry exists')
    for svc in ('docker', 'docker-authz', 'docker-authguard'):
        require(run('systemctl', 'is-active', svc) == 'active', svc + ' is active')
    plugins = json.loads(run('docker', 'info', '--format', '{{json .Plugins.Authorization}}')) or []
    require({'authz', 'authguard'}.issubset(plugins), 'Both authorization plugins attached to live Docker')
    unit = run('systemctl', 'show', 'docker-authguard', '-p', 'Environment', '--value')
    require('AUTHGUARD_PROFILE=sentinel-compatible' in unit.split(), 'Sentinel-compatible profile selected')
    if args.expect_detection:
        require(run('systemctl', 'is-active', 'falco-modern-bpf') == 'active', 'Falco service active')
        # Process presence is not proof of successful event detection or isolation.
        require(bool(run('pgrep', '-f', '^python3 /opt/sentinel/detection/sentinel_webhook.py( |$)')), 'Team webhook process present')
    run('docker', 'image', 'inspect', 'alpine:3.20')
    name = 'authguard-verify-' + uuid.uuid4().hex[:12]
    cid = None
    try:
        cid = run('docker', 'create', '--pull=never', '--name', name, 'alpine:3.20', '/bin/true')
        require(bool(re.fullmatch(r'[0-9a-f]{64}', cid)), 'Legitimate container created')
        require(trusted(cid), 'Successful creation recorded in SQLite')
        run('docker', 'start', cid)
        require(True, 'Legitimate start permitted')
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            status = run('docker', 'inspect', '--format', '{{.State.Status}}', cid)
            if status == 'exited':
                break
            time.sleep(.2)
        else:
            raise RuntimeError('Safe container did not exit in time')
        require(run('docker', 'inspect', '--format', '{{.State.ExitCode}}', cid) == '0', 'Safe workload exits normally')
        run('docker', 'rm', cid)
        require(not trusted(cid), 'SQLite approval revoked after successful full-ID deletion')
        cid = None
        print('PASS: live compatible-profile lifecycle verification. No Docker configuration changed.')
        print('Runtime detection/containment and attack replay require separate team validation.')
    finally:
        if cid:
            print('If cleanup is needed, inspect the safe test container:', name, cid)
            print('Do not switch off authorization plugins for cleanup.')


if __name__ == '__main__':
    main()
