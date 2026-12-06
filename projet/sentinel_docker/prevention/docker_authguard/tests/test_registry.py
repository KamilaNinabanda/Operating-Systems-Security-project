import base64
import json
from pathlib import Path
import tempfile
import unittest
from authguard_engine import AuthGuardEngine
from registry import Registry

CID = '1' * 64
CID2 = '2' * 64


def b64(obj):
    return base64.b64encode(json.dumps(obj).encode('utf-8')).decode('ascii')


def request():
    return {
        'RequestMethod': 'POST',
        'RequestUri': '/v1.41/containers/create?name=authguard-safe3',
        'RequestBody': b64({'Image': 'hello-world:latest',
                            'HostConfig': {'Privileged': False, 'NetworkMode': 'default'}}),
    }


def response(req, id=CID, status=201):
    return {**req, 'ResponseStatusCode': status,
            'ResponseBody': b64({'Id': id, 'Warnings': []})}


class RegistryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name) / 'registry' / 'approved.sqlite'
        self.db = Registry(self.path)
        self.engine = AuthGuardEngine(self.db)

    def tearDown(self):
        self.temp.cleanup()

    def test_approved_create_is_persisted(self):
        req = request()
        self.assertTrue(self.engine.request(req)['Allow'])
        result, event = self.engine.response(response(req))
        self.assertTrue(result['Allow'])
        self.assertTrue(event['tracked'])
        self.assertTrue(self.db.approved(CID))
        self.assertTrue(Registry(self.path).approved(CID))

    def test_existing_container_remains_unapproved(self):
        self.assertFalse(self.db.approved(CID))
        self.assertFalse(self.engine.request({'RequestMethod': 'POST',
            'RequestUri': '/v1.41/containers/' + CID + '/start'})['Allow'])

    def test_successful_start_after_approved_create(self):
        req = request()
        self.engine.request(req)
        self.engine.response(response(req))
        self.assertTrue(self.engine.request({'RequestMethod': 'POST',
            'RequestUri': '/v1.41/containers/' + CID + '/start'})['Allow'])

    def test_unmatched_creation_response_not_tracked(self):
        result, event = self.engine.response(response(request()))
        self.assertTrue(result['Allow'])
        self.assertFalse(event['tracked'])
        self.assertFalse(self.db.approved(CID))

    def test_wrong_status_not_tracked(self):
        req = request()
        self.engine.request(req)
        _, event = self.engine.response(response(req, status=500))
        self.assertFalse(event['tracked'])
        self.assertFalse(self.db.approved(CID))

    def test_wrong_body_not_tracked(self):
        req = request()
        self.engine.request(req)
        altered = response(req)
        altered['RequestBody'] = b64({'Image': 'evil', 'HostConfig': {'Privileged': True}})
        _, event = self.engine.response(altered)
        self.assertFalse(event['tracked'])
        self.assertFalse(self.db.approved(CID))

    def test_missing_response_body_not_tracked(self):
        req = request()
        self.engine.request(req)
        result = {**req, 'ResponseStatusCode': 201}
        _, event = self.engine.response(result)
        self.assertFalse(event['tracked'])
        self.assertFalse(self.db.approved(CID))

    def test_malformed_id_not_tracked(self):
        req = request()
        self.engine.request(req)
        _, event = self.engine.response(response(req, id='not-an-id'))
        self.assertFalse(event['tracked'])
        self.assertFalse(self.db.approved(CID))

    def test_delete_removes_trust(self):
        req = request()
        self.engine.request(req)
        self.engine.response(response(req))
        delete_req = {'RequestMethod': 'DELETE', 'RequestUri': '/v1.41/containers/' + CID + '?force=0'}
        self.assertTrue(self.engine.request(delete_req)['Allow'])
        _, event = self.engine.response({**delete_req, 'ResponseStatusCode': 204})
        self.assertFalse(self.db.approved(CID))

    def test_failed_delete_does_not_remove_trust(self):
        self.db.add(CID)
        delete_req = {'RequestMethod': 'DELETE', 'RequestUri': '/v1.41/containers/' + CID}
        _, event = self.engine.response({**delete_req, 'ResponseStatusCode': 409})
        self.assertTrue(self.db.approved(CID))


if __name__ == '__main__':
    unittest.main()
