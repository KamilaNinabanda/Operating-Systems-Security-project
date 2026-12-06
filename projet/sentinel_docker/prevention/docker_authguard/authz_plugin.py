"""Minimal Docker AuthZ plugin over a root-owned Unix-domain socket (lab use only)."""
from __future__ import annotations
from http.server import BaseHTTPRequestHandler
from socketserver import UnixStreamServer
from pathlib import Path
import json
import os
import stat
import traceback
from authguard_engine import AuthGuardEngine
from registry import Registry
from policy import request_uri, authorize_request
from sentinel_profile import authorize_compatible, audit_lifecycle

SOCKET = Path(os.environ.get('AUTHGUARD_SOCKET', '/run/docker/plugins/authguard.sock'))
STATE = Path(os.environ.get('AUTHGUARD_STATE', '/var/lib/docker-authguard/approved.sqlite'))
ENGINE = None
PROFILE = os.environ.get("AUTHGUARD_PROFILE", "standalone")
if PROFILE not in ("standalone", "sentinel-compatible"):
    raise SystemExit("Unknown AUTHGUARD_PROFILE")


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        try:
            size = int(self.headers.get('Content-Length', '-1'))
            if size < 0 or size > 1024 * 1024:
                self._reply(400, {'Err': 'Invalid plugin message length'})
                return
            data = json.loads(self.rfile.read(size) or b'{}')
            if not isinstance(data, dict):
                raise ValueError('Plugin message must be an object')
            if self.path == '/Plugin.Activate':
                result = {'Implements': ['authz']}
            elif self.path == '/AuthZPlugin.AuthZReq':
                result = ENGINE.request(data)
                event = {'layer': 'prevention', 'component': 'authguard', 'profile': PROFILE,
                         'stage': 'request', 'operation': data.get('RequestMethod'),
                         'uri': request_uri(data), 'allow': result['Allow'],
                         'decision': 'allow' if result['Allow'] else 'deny', 'reason': result['Msg']}
                if PROFILE == 'sentinel-compatible':
                    event.update(audit_lifecycle(data, ENGINE.registry.approved))
                print(json.dumps(event), flush=True)
            elif self.path == '/AuthZPlugin.AuthZRes':
                result, event = ENGINE.response(data)
                event.update({'layer': 'prevention', 'component': 'authguard', 'profile': PROFILE})
                print(json.dumps(event), flush=True)
            else:
                self._reply(404, {'Err': 'Unknown plugin endpoint'})
                return
            self._reply(200, result)
        except Exception as exc:
            # Explicitly fail closed if persistence/decision logic breaks.
            print(json.dumps({'stage': 'error', 'detail': type(exc).__name__}), flush=True)
            self._reply(200, {'Allow': False, 'Msg': 'AuthGuard internal error', 'Err': ''})

    def _reply(self, status, obj):
        raw = json.dumps(obj).encode('utf-8')
        self.send_response(status)
        self.send_header('Content-Type', 'application/vnd.docker.plugins.v1+json')
        self.send_header('Content-Length', str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, fmt, *args):
        pass


class Server(UnixStreamServer):
    allow_reuse_address = True


if __name__ == '__main__':
    ENGINE = AuthGuardEngine(Registry(STATE), authorize=(
        authorize_compatible if PROFILE == "sentinel-compatible" else authorize_request))
    SOCKET.parent.mkdir(parents=True, exist_ok=True)
    if SOCKET.exists():
        if not stat.S_ISSOCK(SOCKET.stat().st_mode):
            raise SystemExit('Refusing to replace non-socket path')
        SOCKET.unlink()
    with Server(str(SOCKET), Handler) as server:
        os.chmod(SOCKET, 0o600)
        print(f'AuthGuard listening on {SOCKET}', flush=True)
        try:
            server.serve_forever()
        finally:
            SOCKET.unlink(missing_ok=True)
