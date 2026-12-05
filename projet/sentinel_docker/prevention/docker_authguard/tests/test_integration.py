import base64
import json
import os
from pathlib import Path
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest

from authguard_engine import AuthGuardEngine
from daemon_plugins import desired_config, update
from registry import Registry
from sentinel_config import read_config
from sentinel_profile import authorize_compatible, audit_lifecycle

CID = 'a' * 64
ROOT = Path(__file__).resolve().parents[1]


def req(method, path, body=None):
    d = {'RequestMethod': method, 'RequestUri': '/v1.41' + path}
    if body is not None:
        d['RequestBody'] = base64.b64encode(json.dumps(body).encode()).decode()
    return d


def conf(p='fail-closed', d='enforce', pe='true', de='true'):
    return f'prevention:\n  enabled: {pe}\n  mode: {p} # comment\ndetection:\n  enabled: {de}\n  mode: {d}\n  webhook_port: 5000\n  audit_log: /var/log/sentinel/audit.jsonl\n'


class CompatibleTests(unittest.TestCase):
    def test_missing_body_denied(self):
        self.assertFalse(authorize_compatible(req('POST', '/containers/create'))['Allow'])

    def test_creation_still_restrictive(self):
        for cfg in ({'Privileged': True}, {'NetworkMode': 'host'}, {'Binds': ['/test:/test']},
                    {'CapAdd': ['SYS_ADMIN']}, {'Devices': [{}]}, {'PidMode': 'host'}):
            with self.subTest(cfg=cfg):
                self.assertFalse(authorize_compatible(req('POST', '/containers/create', {'Image': 'alpine:3.20', 'HostConfig': cfg}))['Allow'])

    def test_safe_create(self):
        self.assertTrue(authorize_compatible(req('POST', '/containers/create', {'Image':'alpine:3.20', 'HostConfig': {}}))['Allow'])

    def test_ambiguous_body(self):
        r = req('POST', '/containers/create')
        r['RequestBody'] = base64.b64encode(b'{"Image":"alpine","HostConfig":{},"hostconfig":{}}').decode()
        self.assertFalse(authorize_compatible(r)['Allow'])

    def test_ambiguous_paths_denied(self):
        for path in ('/containers/create/', '/containers/../containers/create', '/containers/%63reate', '/Containers/Create'):
            with self.subTest(path=path):
                self.assertFalse(authorize_compatible(req('POST', path))['Allow'])

    def test_responder_operations_delegated(self):
        for method, path in [('GET', '/info'), ('GET', '/containers/abc/json'), ('GET', '/containers/abc/changes'),
                             ('GET','/containers/abc/top'), ('GET','/containers/abc/logs?tail=200'),
                             ('GET','/networks/bridge'), ('POST','/networks/bridge/disconnect'),
                             ('POST','/containers/abc/pause'), ('POST','/containers/abc/stop'),
                             ('POST','/containers/abc/unpause'), ('POST','/networks/bridge/connect')]:
            with self.subTest(path=path):
                self.assertTrue(authorize_compatible(req(method,path), lambda _: False)['Allow'])

    def test_cli_lifecycle_delegated(self):
        for method, path in [('POST','/containers/abc/start'), ('POST','/containers/abc/wait'),
                             ('POST','/containers/abc/attach'), ('DELETE','/containers/abc')]:
            self.assertTrue(authorize_compatible(req(method,path))['Allow'])

    def test_audit_is_not_enforcement(self):
        r = req('POST', f'/containers/{CID}/start')
        self.assertTrue(authorize_compatible(r, lambda _: False)['Allow'])
        self.assertFalse(audit_lifecycle(r, lambda _: False)['registry_approved'])
        self.assertIsNone(audit_lifecycle(req('POST','/containers/name/start'), lambda _: True)['registry_approved'])

    def test_audit_lookup_failure_does_not_block_containment(self):
        def error(_):
            raise sqlite3.OperationalError('database locked')
        r = req('POST', f'/containers/{CID}/pause')
        self.assertTrue(authorize_compatible(r,error)['Allow'])
        self.assertTrue(audit_lifecycle(r,error)['registry_lookup_error'])

    def test_compatible_registry_lifecycle(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'db' / 'approved.sqlite'
            engine = AuthGuardEngine(Registry(path), authorize=authorize_compatible)
            r = req('POST','/containers/create', {'Image':'alpine','HostConfig':{}})
            self.assertTrue(engine.request(r)['Allow'])
            _, event = engine.response({**r,'ResponseStatusCode':201,'ResponseBody':base64.b64encode(json.dumps({'Id':CID}).encode()).decode()})
            self.assertTrue(event['tracked'])
            self.assertTrue(Registry(path).approved(CID))
            engine.response({**req('DELETE', f'/containers/{CID}'), 'ResponseStatusCode':204})
            self.assertFalse(Registry(path).approved(CID))


class WiringTests(unittest.TestCase):
    def test_four_team_modes(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / 'sentinel.conf'
            for pm in ('fail-open','fail-closed'):
                for de in ('true','false'):
                    p.write_text(conf(p=pm,de=de))
                    c = read_config(p)
                    self.assertEqual(c['prevention']['mode'],pm)
                    self.assertEqual(c['detection']['enabled'],de)
                    self.assertEqual(desired_config({}, 'secure' if pm=='fail-closed' else 'baseline')['authorization-plugins'], ['authz','authguard'] if pm=='fail-closed' else ['authz'])

    def test_unknown_mode_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / 'sentinel.conf'; p.write_text(conf(p='typo'))
            with self.assertRaises(ValueError): read_config(p)

    def test_duplicate_mode_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / 'sentinel.conf'; p.write_text(conf().replace('detection:', '  mode: fail-open\ndetection:'))
            with self.assertRaises(ValueError): read_config(p)

    def test_config_update_preserves_unrelated_settings(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / 'daemon.json'
            p.write_text(json.dumps({'storage-driver':'overlay2','authorization-plugins':['custom','authz']}))
            update(p, 'secure'); c=json.loads(p.read_text())
            self.assertEqual(c, {'storage-driver':'overlay2','authorization-plugins':['custom','authz','authguard']})
            update(p, 'secure'); self.assertEqual(json.loads(p.read_text()), c)
            update(p, 'off'); self.assertEqual(json.loads(p.read_text()), {'storage-driver':'overlay2','authorization-plugins':['custom']})

    def test_invalid_plugin_config_rejected(self):
        with self.assertRaises(ValueError): desired_config({'authorization-plugins':'authz'},'secure')


@unittest.skipUnless(hasattr(socket, 'AF_UNIX') and os.name == 'posix', 'Unix socket test requires Linux/POSIX')
class SocketTests(unittest.TestCase):
    def test_actual_plugin_callback_interface(self):
        with tempfile.TemporaryDirectory() as tmp:
            sock = str(Path(tmp)/'guard.sock')
            env = dict(os.environ, AUTHGUARD_SOCKET=sock, AUTHGUARD_STATE=str(Path(tmp)/'state'/'approved.sqlite'), AUTHGUARD_PROFILE='sentinel-compatible')
            proc = subprocess.Popen([sys.executable,str(ROOT/'authz_plugin.py')], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            def call(path,data):
                body=json.dumps(data).encode()
                with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as s:
                    s.settimeout(2); s.connect(sock)
                    s.sendall(f'POST {path} HTTP/1.0\r\nContent-Length: {len(body)}\r\n\r\n'.encode()+body)
                    chunks=[]
                    while True:
                        chunk=s.recv(8192)
                        if not chunk: break
                        chunks.append(chunk)
                return json.loads(b''.join(chunks).split(b'\r\n\r\n',1)[1])
            try:
                for _ in range(50):
                    if Path(sock).exists(): break
                    time.sleep(.05)
                self.assertEqual(call('/Plugin.Activate',{})['Implements'],['authz'])
                self.assertFalse(call('/AuthZPlugin.AuthZReq',req('POST','/containers/create'))['Allow'])
                self.assertTrue(call('/AuthZPlugin.AuthZReq',req('POST','/containers/abc/pause'))['Allow'])
            finally:
                proc.terminate(); proc.wait(timeout=5)
