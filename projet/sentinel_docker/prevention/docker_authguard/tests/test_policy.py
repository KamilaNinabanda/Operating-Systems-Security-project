import base64
import json
import unittest
from policy import authorize_request


def request(method, uri, body=None, spelling='RequestUri'):
    r = {'RequestMethod': method, spelling: uri}
    if body is not None:
        r['RequestBody'] = base64.b64encode(json.dumps(body).encode()).decode()
    return r


class PolicyTests(unittest.TestCase):
    def setUp(self):
        self.safe = {'Image': 'hello-world:latest', 'HostConfig': {'NetworkMode': 'default', 'Privileged': False}}

    def test_ping_allowed(self):
        self.assertTrue(authorize_request(request('HEAD', '/_ping'))['Allow'])

    def test_container_list_allowed(self):
        self.assertTrue(authorize_request(request('GET', '/v1.41/containers/json?all=1'))['Allow'])

    def test_legacy_uri_field_allowed(self):
        self.assertTrue(authorize_request(request('GET', '/_ping', spelling='RequestURI'))['Allow'])

    def test_conflicting_uri_fields_denied(self):
        req = request('GET', '/_ping')
        req['RequestURI'] = '/containers/create'
        self.assertFalse(authorize_request(req)['Allow'])

    def test_safe_create_allowed(self):
        self.assertTrue(authorize_request(request('POST', '/v1.41/containers/create', self.safe))['Allow'])

    def test_privileged_create_denied(self):
        body = {**self.safe, 'HostConfig': {'Privileged': True}}
        self.assertFalse(authorize_request(request('POST', '/containers/create', body))['Allow'])

    def test_nonboolean_privileged_denied(self):
        body = {**self.safe, 'HostConfig': {'Privileged': 0}}
        self.assertFalse(authorize_request(request('POST', '/containers/create', body))['Allow'])

    def test_host_mount_denied(self):
        body = {**self.safe, 'HostConfig': {'Binds': ['/host:/host']}}
        self.assertFalse(authorize_request(request('POST', '/containers/create', body))['Allow'])

    def test_empty_body_denied(self):
        self.assertFalse(authorize_request(request('POST', '/containers/create'))['Allow'])

    def test_empty_json_denied(self):
        self.assertFalse(authorize_request(request('POST', '/containers/create', {}))['Allow'])

    def test_unrelated_endpoint_denied(self):
        self.assertFalse(authorize_request(request('POST', '/containers/abc/exec'))['Allow'])

    def test_malformed_b64_denied(self):
        req = request('POST', '/containers/create')
        req['RequestBody'] = '$$$'
        self.assertFalse(authorize_request(req)['Allow'])

    def test_duplicate_json_property_denied(self):
        raw = b'{"Image":"busybox","Image":"evil","HostConfig":{}}'
        req = request('POST', '/containers/create')
        req['RequestBody'] = base64.b64encode(raw).decode()
        self.assertFalse(authorize_request(req)['Allow'])

    def test_case_variant_privileged_denied(self):
        body = {**self.safe, 'HostConfig': {'pRIVILEGED': True}}
        self.assertFalse(authorize_request(request('POST', '/containers/create', body))['Allow'])

    def test_case_ambiguous_json_denied(self):
        raw = b'{"Image":"busybox","HostConfig":{"Privileged":false,"pRIVILEGED":true}}'
        req = request('POST', '/containers/create')
        req['RequestBody'] = base64.b64encode(raw).decode()
        self.assertFalse(authorize_request(req)['Allow'])

    def test_untrusted_start_denied(self):
        cid = 'a'*64
        self.assertFalse(authorize_request(request('POST', f'/containers/{cid}/start'), lambda c: False)['Allow'])

    def test_trusted_start_allowed(self):
        cid = 'a'*64
        self.assertTrue(authorize_request(request('POST', f'/containers/{cid}/start'), lambda c: c == cid)['Allow'])

    def test_trusted_stop_allowed(self):
        cid = 'a'*64
        self.assertTrue(authorize_request(request('POST', f'/containers/{cid}/stop'), lambda c: c == cid)['Allow'])

    def test_trusted_inspect_allowed(self):
        cid = 'a'*64
        self.assertTrue(authorize_request(request('GET', f'/containers/{cid}/json'), lambda c: c == cid)['Allow'])

    def test_trusted_remove_allowed(self):
        cid = 'a'*64
        self.assertTrue(authorize_request(request('DELETE', f'/containers/{cid}?force=0'), lambda c: c == cid)['Allow'])

    def test_name_only_start_denied(self):
        self.assertFalse(authorize_request(request('POST', '/containers/safe/start'), lambda c: True)['Allow'])

    def test_short_id_start_denied(self):
        self.assertFalse(authorize_request(request('POST', '/containers/'+'a'*12+'/start'), lambda c: True)['Allow'])

    def test_unknown_method_denied(self):
        cid = 'a'*64
        self.assertFalse(authorize_request(request('PUT', f'/containers/{cid}/start'), lambda c: True)['Allow'])


if __name__ == '__main__':
    unittest.main()
