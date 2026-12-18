import os, sys, tempfile, time, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from securewatch import core
from securewatch.app import create_app


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        os.environ.update(SW_DB=f"{self.tmp.name}/t.db", SW_VAULT=f"{self.tmp.name}/vault", SW_DEMO="1", SW_MTLS="0")
        core.init()
        self.creds, _ = core.seed(f"{self.tmp.name}/creds.json")
        self.app = create_app()

    def tearDown(self):
        self.tmp.cleanup()

    def client(self, user, ua="test"):
        c = self.app.test_client()
        r = c.post("/api/login", json={"username": user, "password": self.creds[user]["password"],
                                        "otp": core.totp(self.creds[user]["totp_secret"])}, headers=self.H(ua))
        self.assertEqual(r.status_code, 200)
        return c

    @staticmethod
    def H(ua="test"):
        return {"X-Requested-With": "SecureWatch", "User-Agent": ua}

    def uid(self, name):
        return core.one("SELECT * FROM users WHERE username=?", (name,))


class CoreTests(Base):
    def test_totp_rfc6238_vector(self):
        import base64
        sec = base64.b32encode(b"12345678901234567890").decode()
        self.assertEqual(core.totp(sec, 59), "287082")

    def test_password_hash_roundtrip(self):
        h = core.hash_pw("s3cret")
        self.assertTrue(core.check_pw("s3cret", h)); self.assertFalse(core.check_pw("x", h))

    def test_scan_detects_modify_replace_delete_add(self):
        v = core.CFG["vault"]
        self.assertEqual(core.scan(), [])
        (v / "payroll.csv").write_text("evil")
        self.assertEqual(core.scan()[0]["kind"], "modified")
        core.restore_file("admin", "payroll.csv")
        os.replace(self._tmpfile("x"), v / "payroll.csv")
        self.assertEqual([f["kind"] for f in core.scan()], ["replaced"])
        core.restore_file("admin", "payroll.csv")
        (v / "policy_new.txt").write_text("hi"); (v / "firewall_rules.conf").unlink()
        self.assertEqual(sorted(f["kind"] for f in core.scan()), ["added", "deleted"])

    def _tmpfile(self, text):
        p = Path(self.tmp.name) / "swap"; p.write_text(text); return p

    def test_scan_alerts_are_deduplicated(self):
        (core.CFG["vault"] / "payroll.csv").write_text("evil")
        core.scan(); core.scan()
        self.assertEqual(len(core.rows("SELECT id FROM alerts WHERE kind='fim_modified'")), 1)

    def test_path_traversal_blocked(self):
        for bad in ("../etc/passwd", "a/b", "", ".hidden", "x" * 80):
            with self.assertRaises(core.SWError): core.safe_path(bad)

    def test_login_lockout_and_cert_spoofing(self):
        for _ in range(5):
            with self.assertRaises(core.SWError): core.login("alice", "bad", "000000", "1.1.1.1", "ua")
        with self.assertRaises(core.SWError) as cm: core.login("alice", "bad", "000000", "1.1.1.1", "ua")
        self.assertEqual(cm.exception.code, 429)
        with self.assertRaises(core.SWError):
            core.login("bob", self.creds["bob"]["password"], core.totp(self.creds["bob"]["totp_secret"]), "2.2.2.2", "ua", cert_cn="alice")
        self.assertTrue(core.one("SELECT id FROM alerts WHERE kind='spoofing' AND severity='critical'"))


class WorkflowTests(Base):
    def test_full_approval_flow_and_expiry(self):
        admin, alice = self.client("admin"), self.client("alice")
        H = self.H()
        denied = alice.post("/api/changes", json={"file": "payroll.csv", "content": "x", "reason": "no grant"}, headers=H)
        self.assertEqual(denied.status_code, 403)
        self.assertEqual(admin.post("/api/grants", json={"username": "alice", "file": "payroll.csv", "minutes": 5}, headers=H).status_code, 201)
        r = alice.post("/api/changes", json={"file": "payroll.csv", "content": "id,name\n1,Z\n", "reason": "fix record"}, headers=H)
        cid = r.get_json()["id"]
        self.assertIn("employee_id", (core.CFG["vault"] / "payroll.csv").read_text())  # not applied yet
        self.assertEqual(alice.post(f"/api/changes/{cid}/decide", json={"approve": True}, headers=H).status_code, 403)
        self.assertEqual(admin.post(f"/api/changes/{cid}/decide", json={"approve": True}, headers=H).status_code, 200)
        self.assertEqual((core.CFG["vault"] / "payroll.csv").read_text(), "id,name\n1,Z\n")
        self.assertEqual(core.scan(), [])  # approved change becomes the new baseline
        core.run("UPDATE grants SET expires=?", (time.time() - 1,))
        r = alice.post("/api/changes", json={"file": "payroll.csv", "content": "y", "reason": "after expiry"}, headers=H)
        self.assertEqual(r.status_code, 403)
        core.tick()
        self.assertTrue(core.one("SELECT id FROM alerts WHERE kind='permission_expired'"))

    def test_reject_keeps_original(self):
        admin, alice, H = self.client("admin"), self.client("alice"), self.H()
        admin.post("/api/grants", json={"username": "alice", "file": "payroll.csv", "minutes": 5}, headers=H)
        cid = alice.post("/api/changes", json={"file": "payroll.csv", "content": "bad", "reason": "oops"}, headers=H).get_json()["id"]
        admin.post(f"/api/changes/{cid}/decide", json={"approve": False}, headers=H)
        self.assertIn("employee_id", (core.CFG["vault"] / "payroll.csv").read_text())

    def test_extension_flow(self):
        admin, alice, H = self.client("admin"), self.client("alice"), self.H()
        gid = admin.post("/api/grants", json={"username": "alice", "file": "payroll.csv", "minutes": 1}, headers=H).get_json()["id"]
        before = core.one("SELECT expires FROM grants WHERE id=?", (gid,))["expires"]
        eid = alice.post("/api/extensions", json={"grant_id": gid, "minutes": 10, "reason": "need more time"}, headers=H).get_json()["id"]
        admin.post(f"/api/extensions/{eid}/decide", json={"approve": True}, headers=H)
        self.assertGreater(core.one("SELECT expires FROM grants WHERE id=?", (gid,))["expires"], before + 500)

    def test_approval_blocked_if_disk_changed(self):
        admin, alice, H = self.client("admin"), self.client("alice"), self.H()
        admin.post("/api/grants", json={"username": "alice", "file": "payroll.csv", "minutes": 5}, headers=H)
        cid = alice.post("/api/changes", json={"file": "payroll.csv", "content": "new", "reason": "edit"}, headers=H).get_json()["id"]
        (core.CFG["vault"] / "payroll.csv").write_text("tampered")
        self.assertEqual(admin.post(f"/api/changes/{cid}/decide", json={"approve": True}, headers=H).status_code, 409)

    def test_session_hijack_detected(self):
        admin = self.client("admin", ua="UA-1")
        self.assertEqual(admin.get("/api/stats", headers=self.H("UA-1")).status_code, 200)
        self.assertEqual(admin.get("/api/stats", headers=self.H("UA-attacker")).status_code, 401)
        self.assertTrue(core.one("SELECT id FROM alerts WHERE kind='session_hijack'"))


class ResilienceTests(Base):
    def test_csrf_header_required_and_malformed_input(self):
        c = self.client("admin")
        self.assertEqual(c.post("/api/fim/scan", json={}).status_code, 400)
        self.assertEqual(c.post("/api/grants", data="notjson", headers=self.H()).status_code, 400)
        for minutes in ("abc", None, [1], True):
            r = c.post("/api/grants", json={"username": "alice", "file": "payroll.csv", "minutes": minutes}, headers=self.H())
            self.assertEqual(r.status_code, 400)
        r = c.post("/api/grants", json={"username": "alice", "file": "../x", "minutes": 5}, headers=self.H())
        self.assertEqual(r.status_code, 404)

    def test_unauthenticated_and_bad_login(self):
        c = self.app.test_client()
        self.assertEqual(c.get("/api/files").status_code, 401)
        self.assertEqual(c.post("/api/login", json={"username": "x" * 500, "password": None, "otp": []}, headers=self.H()).status_code, 401)
        self.assertEqual(c.get("/api/files", headers={"X-Requested-With": "SecureWatch"}).status_code, 401)

    def test_security_headers(self):
        # M-3 fix: explicitly close the response after checking headers so that
        # Werkzeug's send_from_directory file handle is released and no ResourceWarning
        # is emitted in test mode.
        with self.app.test_client() as c:
            with c.get("/") as r:
                self.assertIn("default-src 'self'", r.headers["Content-Security-Policy"])

    def test_alerts_requires_admin(self):
        # H-1/L-4 fix: non-admin users should now receive 403, not an empty 200.
        alice = self.client("alice")
        self.assertEqual(alice.get("/api/alerts", headers=self.H()).status_code, 403)

    def test_users_endpoint(self):
        # H-2 fix: verify the new /api/users endpoint works for admins and is blocked for users.
        admin = self.client("admin")
        r = admin.get("/api/users", headers=self.H())
        self.assertEqual(r.status_code, 200)
        names = [u["username"] for u in r.get_json()["users"]]
        self.assertIn("alice", names)
        self.assertIn("bob", names)
        self.assertNotIn("admin", names)  # admins excluded from user list
        alice = self.client("alice")
        self.assertEqual(alice.get("/api/users", headers=self.H()).status_code, 403)


class SecurityTests(Base):
    def test_content_not_exposed_without_grant(self):
        # C-2 fix: users without a grant must not receive file content.
        alice = self.client("alice")
        H = self.H()
        files = alice.get("/api/files", headers=H).get_json()["files"]
        for f in files:
            self.assertNotIn("content", f, f"File {f['name']!r} leaked content without a grant")

    def test_content_exposed_with_grant(self):
        # C-2 fix: users with an active grant should receive content (needed by the editor).
        admin, alice, H = self.client("admin"), self.client("alice"), self.H()
        admin.post("/api/grants", json={"username": "alice", "file": "payroll.csv", "minutes": 5}, headers=H)
        files = alice.get("/api/files", headers=H).get_json()["files"]
        granted = next(f for f in files if f["name"] == "payroll.csv")
        self.assertIn("content", granted)

    def test_decide_change_on_deleted_file(self):
        # C-3 fix: approval of a change submitted against a non-existent file should work.
        admin, alice, H = self.client("admin"), self.client("alice"), self.H()
        vault = core.CFG["vault"]
        fname = "payroll.csv"
        p = vault / fname
        # Give alice a grant, then remove the file from disk
        admin.post("/api/grants", json={"username": "alice", "file": fname, "minutes": 5}, headers=H)
        p.unlink()
        # Submit a change to the now-missing file (old_hash will be '')
        cid = alice.post("/api/changes", json={"file": fname, "content": "restored\n", "reason": "restore missing file"}, headers=H).get_json()["id"]
        # Approving while file is still missing should succeed (C-3 fix)
        r = admin.post(f"/api/changes/{cid}/decide", json={"approve": True}, headers=H)
        self.assertEqual(r.status_code, 200)
        self.assertEqual(p.read_text(), "restored\n")

    def test_decide_change_blocked_if_file_appears_after_submission(self):
        # C-3 fix: if file appears on disk AFTER the change was submitted against a missing file,
        # approval must be blocked (conflict).
        admin, alice, H = self.client("admin"), self.client("alice"), self.H()
        vault = core.CFG["vault"]
        fname = "payroll.csv"
        p = vault / fname
        # Remove file, give grant, submit change
        p.unlink()
        admin.post("/api/grants", json={"username": "alice", "file": fname, "minutes": 5}, headers=H)
        cid = alice.post("/api/changes", json={"file": fname, "content": "new\n", "reason": "restore"}, headers=H).get_json()["id"]
        # File re-appears on disk before admin approves
        p.write_text("unexpected content\n")
        r = admin.post(f"/api/changes/{cid}/decide", json={"approve": True}, headers=H)
        self.assertEqual(r.status_code, 409)


if __name__ == "__main__":
    unittest.main()
