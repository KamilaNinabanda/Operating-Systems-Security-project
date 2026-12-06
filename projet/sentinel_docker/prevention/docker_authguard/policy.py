"""Restrictive Docker HTTP AuthZ policy for an isolated INSE 6130 lab.

Not a complete Docker security solution; never use as the only Docker security boundary.
"""
from __future__ import annotations
import base64
import binascii
import json
import re
from urllib.parse import urlsplit

MAX_BODY_BYTES = 65536
API_PREFIX = re.compile(r'^/v\d+\.\d+(?=/|$)')
FULL_ID = re.compile(r'^[0-9a-f]{64}$')
CONTAINER_ACTION = re.compile(r'^/containers/([0-9a-f]{64})/(start|stop|json)$')
CONTAINER_DELETE = re.compile(r'^/containers/([0-9a-f]{64})$')
SAFE_READ_PATHS = frozenset({'/_ping', '/version', '/containers/json'})
SENSITIVE_CONFIG = frozenset({
    'Privileged', 'Binds', 'Mounts', 'Devices', 'DeviceRequests',
    'CapAdd', 'SecurityOpt', 'VolumesFrom', 'DeviceCgroupRules',
    'PidMode', 'IpcMode', 'UsernsMode', 'CgroupnsMode', 'NetworkMode',
})


def unique_pairs(pairs):
    obj = {}
    folded = set()
    for k, v in pairs:
        folded_key = k.casefold()
        if folded_key in folded:
            raise ValueError('duplicate or case-ambiguous JSON property')
        folded.add(folded_key)
        obj[k] = v
    return obj


def decision(allow: bool, reason: str = ''):
    return {'Allow': bool(allow), 'Msg': '' if allow else reason, 'Err': ''}


def request_uri(req):
    a, b = req.get('RequestUri'), req.get('RequestURI')
    if a is not None and b is not None and a != b:
        return None
    return a if a is not None else b


def request_path(req):
    uri = request_uri(req)
    if not isinstance(uri, str) or not uri.startswith('/') or uri.startswith('//'):
        return None
    parts = urlsplit(uri)
    if parts.fragment or parts.scheme or parts.netloc:
        return None
    path = API_PREFIX.sub('', parts.path, count=1) or '/'
    if any(c in path for c in ('%', '\\', '\x00')) or '//' in path:
        return None
    return path


def decode_json_body(raw):
    if not isinstance(raw, str) or not raw:
        raise ValueError('Missing body')
    if len(raw) > ((MAX_BODY_BYTES + 2) // 3) * 4 + 8:
        raise ValueError('Oversized base64 body')
    payload = base64.b64decode(raw, validate=True)
    if not payload or len(payload) > MAX_BODY_BYTES:
        raise ValueError('Invalid body length')
    return json.loads(payload.decode('utf-8'), object_pairs_hook=unique_pairs)


def validate_create_request(req):
    try:
        body = decode_json_body(req.get('RequestBody'))
    except (binascii.Error, ValueError, UnicodeError, json.JSONDecodeError):
        return decision(False, 'Container create requires inspectable, unambiguous JSON body')
    if not isinstance(body, dict):
        return decision(False, 'Container configuration must be a JSON object')
    for k in body:
        if k.casefold() in ('image', 'hostconfig', 'mounts') and k not in ('Image', 'HostConfig', 'Mounts'):
            return decision(False, 'Noncanonical sensitive JSON field')
    if not isinstance(body.get('Image'), str) or not body['Image']:
        return decision(False, 'Image is required')
    config = body.get('HostConfig')
    if not isinstance(config, dict):
        return decision(False, 'HostConfig must be present and inspectable')
    for k in config:
        if k.casefold() in {x.casefold() for x in SENSITIVE_CONFIG} and k not in SENSITIVE_CONFIG:
            return decision(False, 'Noncanonical sensitive HostConfig field')
    if 'Privileged' in config and config['Privileged'] is not False and config['Privileged'] is not None:
        return decision(False, 'Privileged containers are forbidden')
    for key in ('Binds', 'Mounts', 'Devices', 'DeviceRequests', 'CapAdd',
                'SecurityOpt', 'VolumesFrom', 'DeviceCgroupRules'):
        if config.get(key) not in (None, []):
            return decision(False, f'{key} requests are forbidden by the demo policy')
    if body.get('Mounts') not in (None, []):
        return decision(False, 'Mount requests are forbidden')
    for key in ('PidMode', 'IpcMode', 'UsernsMode', 'CgroupnsMode'):
        if config.get(key) not in (None, '', 'private'):
            return decision(False, f'{key} must be private')
    if config.get('NetworkMode') not in (None, '', 'default', 'bridge', 'none'):
        return decision(False, 'Only default, bridge, or none network modes are allowed')
    return decision(True)


def authorize_request(request: dict, is_approved=None) -> dict:
    """Fail closed on unknown paths and unknown/unapproved container identities.

    is_approved(full_64_character_id) must consult a trusted registry.
    Names and shortened IDs are intentionally not accepted for lifecycle operations.
    """
    if not isinstance(request, dict):
        return decision(False, 'Invalid plugin request')
    method = request.get('RequestMethod')
    path = request_path(request)
    if not isinstance(method, str) or not path:
        return decision(False, 'Missing or ambiguous request method or URI')
    if method in ('GET', 'HEAD') and path in SAFE_READ_PATHS:
        return decision(True)
    if method == 'POST' and path == '/containers/create':
        return validate_create_request(request)
    match = CONTAINER_ACTION.fullmatch(path)
    if match:
        cid, action = match.groups()
        permitted_method = 'GET' if action == 'json' else 'POST'
        if method != permitted_method:
            return decision(False, 'Unsupported lifecycle method')
        if is_approved is not None and is_approved(cid):
            return decision(True)
        return decision(False, 'Container ID is not in the trusted registry')
    match = CONTAINER_DELETE.fullmatch(path)
    if method == 'DELETE' and match:
        if is_approved is not None and is_approved(match.group(1)):
            return decision(True)
        return decision(False, 'Container ID is not in the trusted registry')
    return decision(False, 'Operation not in explicit allowlist')
