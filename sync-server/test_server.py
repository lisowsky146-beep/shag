import json
import os
import tempfile
import threading
import unittest
import urllib.error
import urllib.request

import server


class SyncServerTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = server.Store(self.tmp.name)
        self.vault, self.token = self.store.create_vault()
        handler = type(
            "TestHandler",
            (server.Handler,),
            {"store": self.store, "max_blob": 5 * 1024 * 1024, "log_message": lambda *a, **k: None},
        )
        self.httpd = server.Server(("127.0.0.1", 0), handler)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.store.close()
        self.tmp.cleanup()

    def req(self, path, method="GET", data=None, headers=None, auth=True):
        h = dict(headers or {})
        if auth:
            h["Authorization"] = "Bearer " + self.token
        r = urllib.request.Request(
            f"http://127.0.0.1:{self.port}{path}", data=data, method=method, headers=h
        )
        try:
            with urllib.request.urlopen(r, timeout=5) as resp:
                return resp.status, dict(resp.headers), resp.read()
        except urllib.error.HTTPError as e:
            return e.code, dict(e.headers), e.read()

    def test_health_and_auth(self):
        self.assertEqual(len(self.token), 6)
        self.assertRegex(self.token, "^[ABCDEFGHJKMNPQRSTUVWXYZ23456789]{6}$")
        code, _, body = self.req("/healthz", auth=False)
        self.assertEqual(code, 200)
        self.assertTrue(json.loads(body)["ok"])
        code, _, _ = self.req("/v1/status", auth=False)
        self.assertEqual(code, 401)
        code, _, _ = self.req("/v1/status", data=None)
        self.assertEqual(code, 200)

    def test_short_code_guessing_is_rate_limited(self):
        ip = "203.0.113.77"
        for _ in range(8):
            code, _, _ = self.req(
                "/v1/status", auth=False, headers={"Authorization": "Bearer ZZZZZZ", "X-Real-IP": ip}
            )
            self.assertEqual(code, 401)
        code, headers, _ = self.req(
            "/v1/status", auth=False, headers={"Authorization": "Bearer ZZZZZZ", "X-Real-IP": ip}
        )
        self.assertEqual(code, 429)
        self.assertGreater(int(headers.get("Retry-After", "0")), 0)

    def test_state_conflict_and_history(self):
        code, _, body = self.req("/v1/status")
        self.assertEqual(json.loads(body)["version"], 0)
        code, _, body = self.req("/v1/state")
        self.assertEqual(code, 200)
        self.assertEqual(body, b"")
        snap1 = b"SGS1" + bytes(40)
        code, _, body = self.req(
            "/v1/state", method="PUT", data=snap1, headers={"X-Shag-Version": "0"}
        )
        self.assertEqual(code, 200, body)
        self.assertEqual(json.loads(body)["version"], 1)
        code, headers, body = self.req("/v1/state")
        self.assertEqual(code, 200)
        self.assertEqual(body, snap1)
        self.assertEqual(headers["X-Shag-Version"], "1")
        # Stale writer is rejected and told the actual version.
        code, _, body = self.req(
            "/v1/state", method="PUT", data=b"SGS1" + bytes(40), headers={"X-Shag-Version": "0"}
        )
        self.assertEqual(code, 409)
        self.assertEqual(json.loads(body)["version"], 1)
        # Next write succeeds.
        snap2 = b"SGS1" + bytes([1]) * 40
        code, _, body = self.req(
            "/v1/state", method="PUT", data=snap2, headers={"X-Shag-Version": "1"}
        )
        self.assertEqual(code, 200)
        self.assertEqual(json.loads(body)["version"], 2)
        # Invalid envelopes are not accepted.
        code, _, _ = self.req(
            "/v1/state", method="PUT", data=b"nope", headers={"X-Shag-Version": "2"}
        )
        self.assertEqual(code, 422)

    def test_blobs_idempotent_and_range(self):
        blob_id = "a" * 64
        data = b"SGB1" + os.urandom(1024)
        code, _, _ = self.req(f"/v1/blobs/{blob_id}", method="HEAD")
        self.assertEqual(code, 404)
        code, _, body = self.req(f"/v1/blobs/{blob_id}", method="PUT", data=data)
        self.assertEqual(code, 200, body)
        code, _, body = self.req(f"/v1/blobs/{blob_id}", method="GET")
        self.assertEqual(code, 200)
        self.assertEqual(body, data)
        code, headers, _ = self.req(f"/v1/blobs/{blob_id}", method="HEAD")
        self.assertEqual(code, 200)
        self.assertEqual(int(headers["Content-Length"]), len(data))
        code, _, body = self.req(
            f"/v1/blobs/{blob_id}", method="GET", headers={"Range": "bytes=10-19"}
        )
        self.assertEqual(code, 206)
        self.assertEqual(body, data[10:20])
        # Retry with a different body is a no-op (first uploaded bytes win).
        code, _, _ = self.req(f"/v1/blobs/{blob_id}", method="PUT", data=b"SGB1changed")
        self.assertEqual(code, 200)
        code, _, body = self.req(f"/v1/blobs/{blob_id}", method="GET")
        self.assertEqual(body, data)
        code, _, _ = self.req("/v1/blobs/xyz", method="GET")
        self.assertEqual(code, 404)

    def test_backup_archive(self):
        import tarfile

        out = os.path.join(self.tmp.name, "backups")
        archive = self.store.backup(out)
        with tarfile.open(archive) as tar:
            names = tar.getnames()
        self.assertIn("shag-sync.sqlite3", names)
        self.assertIn("blobs", names)


if __name__ == "__main__":
    unittest.main(verbosity=2)
