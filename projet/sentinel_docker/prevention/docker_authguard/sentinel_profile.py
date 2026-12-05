"""Sentinel_Docker compatibility policy: enforce creation, audit lifecycle.

Non-creation operations remain delegated to the existing Docker security layer.
This is NOT authenticated responder access or standalone lifecycle enforcement.
"""
import re
import sqlite3
from policy import decision, request_path, request_uri, validate_create_request

LIFECYCLE = re.compile(r'^/containers/([^/]+)(?:/(start|stop|restart|pause|unpause|json))?$')


def authorize_compatible(req, is_approved=None):
    if not isinstance(req, dict):
        return decision(False, 'Invalid plugin request')
    method, path = req.get('RequestMethod'), request_path(req)
    if not isinstance(method, str) or not path or not isinstance(request_uri(req), str):
        return decision(False, 'Missing or ambiguous request method or URI')
    # Reject alternate/ambiguous path spellings instead of delegating them.
    if any(x in ('.', '..') for x in path.split('/')) or path.endswith('/') and path != '/':
        return decision(False, 'Noncanonical API path')
    if path.casefold() == '/containers/create':
        if method != 'POST' or path != '/containers/create':
            return decision(False, 'Noncanonical container creation request')
        return validate_create_request(req)
    return decision(True)


def audit_lifecycle(req, is_approved):
    path = request_path(req)
    m = LIFECYCLE.fullmatch(path or '')
    if not m:
        return {}
    cid, action = m.groups()
    if not action and req.get('RequestMethod') != 'DELETE':
        return {}
    # Short IDs and names cannot safely be resolved inside an AuthZ callback.
    try:
        approved = is_approved(cid) if re.fullmatch(r'[0-9a-f]{64}', cid) else None
    except sqlite3.Error:
        # Audit lookup must not deny an otherwise delegated containment operation.
        return {'registry_enforcement': 'audit-only', 'registry_approved': None, 'registry_lookup_error': True}
    return {'registry_enforcement': 'audit-only', 'registry_approved': approved}
