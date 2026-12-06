"""Track a successful authorized container creation and enforce lifecycle gating.

The Docker plugin runs single-threaded; pending requests are in-memory and short-lived.
If the plugin crashes between create and response, creation is not registered, so start
remains denied. Response-to-request matching is best-effort, not a cryptographic proof.
"""
from __future__ import annotations
import base64
import binascii
import hashlib
import json
import re
import time

from policy import authorize_request, request_path, request_uri, decision, unique_pairs

CONTAINER_DELETE = re.compile(r'^/containers/([0-9a-f]{64})$')
FULL_ID = re.compile(r'^[0-9a-f]{64}$')
PENDING_TTL_SECONDS = 300


class AuthGuardEngine:
    def __init__(self, registry, authorize=authorize_request):
        self.registry = registry
        self.authorize = authorize
        self.pending = {}  # SHA256(method, URI, user, body) -> [timestamp, ...]

    def _key(self, data):
        # Docker's response callback includes the request's method, URI, and JSON body.
        method = data.get('RequestMethod')
        uri = request_uri(data)
        raw = data.get('RequestBody')
        if not isinstance(method, str) or not isinstance(uri, str) or not isinstance(raw, str):
            return None
        user = data.get('User') or ''
        authn = data.get('UserAuthNMethod') or ''
        if not isinstance(user, str) or not isinstance(authn, str):
            return None
        wire = json.dumps([method, uri, user, authn, raw], separators=(',', ':')).encode()
        return hashlib.sha256(wire).hexdigest()

    def _gc_pending(self):
        now = time.monotonic()
        for key, timestamps in list(self.pending.items()):
            fresh = [t for t in timestamps if now - t < PENDING_TTL_SECONDS]
            if fresh:
                self.pending[key] = fresh
            else:
                self.pending.pop(key, None)

    def request(self, data):
        result = self.authorize(data, self.registry.approved)
        if result['Allow'] and data.get('RequestMethod') == 'POST' and request_path(data) == '/containers/create':
            key = self._key(data)
            if key is None:
                return decision(False, 'Cannot correlate container creation request')
            self._gc_pending()
            self.pending.setdefault(key, []).append(time.monotonic())
        return result

    def response(self, data):
        """Never trust a response alone. Require a matching approved request first.

        Response denial cannot undo the daemon's operation; failures to register are logged,
        and affected containers stay unapproved.
        """
        path = request_path(data)
        method = data.get('RequestMethod')
        status = data.get('ResponseStatusCode')
        self._gc_pending()
        event = {'stage': 'response', 'operation': method, 'uri': request_uri(data),
                 'status': status, 'tracked': False}
        if method == 'POST' and path == '/containers/create':
            key = self._key(data)
            if key is None or not self.pending.get(key):
                event['note'] = 'Creation response has no matching approved request'
                return decision(True), event
            self.pending[key].pop(0)
            if not self.pending[key]:
                del self.pending[key]
            if status != 201:
                event['note'] = 'Creation did not return HTTP 201'
                return decision(True), event
            try:
                raw = data.get('ResponseBody')
                if not isinstance(raw, str) or len(raw) > 65536:
                    raise ValueError('Missing or oversized response body')
                decoded = base64.b64decode(raw, validate=True)
                if len(decoded) > 8192:
                    raise ValueError('Oversized decoded response body')
                obj = json.loads(decoded.decode('utf-8'), object_pairs_hook=unique_pairs)
                cid = obj['Id']
                if not isinstance(cid, str) or not FULL_ID.fullmatch(cid):
                    raise ValueError('Missing or malformed Docker ID')
                self.registry.add(cid)
                event['tracked'] = True
                event['id'] = cid
            except (ValueError, TypeError, KeyError, binascii.Error, UnicodeError, json.JSONDecodeError) as exc:
                event['note'] = 'Uninspectable creation response; container not approved'
            return decision(True), event
        if method == 'DELETE' and status in (200, 204):
            match = CONTAINER_DELETE.fullmatch(path or '')
            if match:
                self.registry.remove(match.group(1))
                event['note'] = 'Deleted container removed from trusted registry'
        return decision(True), event
