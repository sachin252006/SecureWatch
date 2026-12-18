"""Safe local attack simulator. Usage: python scripts/demo_simulator.py [brute|tamper|hijack|workflow|all]
Targets only SW_URL (default http://127.0.0.1:5000) started with SW_DEMO=1."""
import http.cookiejar, json, os, sys, time, urllib.error, urllib.request
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from securewatch.core import totp

URL = os.environ.get("SW_URL", "http://127.0.0.1:5000")
CREDS = json.loads(Path(os.environ.get("SW_CREDS", Path(__file__).resolve().parents[1] / ".demo_credentials.json")).read_text())


class Client:
    def __init__(self, ua="SecureWatch-Sim/1.0"):
        self.jar = http.cookiejar.CookieJar()
        self.op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar))
        self.ua = ua

    def call(self, path, body=None):
        req = urllib.request.Request(URL + "/api/" + path, data=json.dumps(body).encode() if body is not None else None,
                                     headers={"Content-Type": "application/json", "X-Requested-With": "SecureWatch", "User-Agent": self.ua})
        try:
            with self.op.open(req) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read() or b"{}")

    def login(self, u):
        return self.call("login", {"username": u, "password": CREDS[u]["password"], "otp": totp(CREDS[u]["totp_secret"])})


def brute():
    print("[1] Brute-force against bob")
    c = Client()
    for i in range(7):
        print("   attempt", i + 1, c.call("login", {"username": "bob", "password": f"guess{i}", "otp": "000000"})[0])


def tamper():
    print("[2] Out-of-band tamper of payroll.csv, then FIM scan")
    a = Client(); a.login("admin")
    print("   tamper:", a.call("demo/tamper", {"file": "payroll.csv", "mode": "modify"})[0])
    print("   scan findings:", a.call("fim/scan", {})[1])


def hijack():
    print("[3] Stolen session cookie replayed from another client")
    a = Client(); a.login("admin")
    thief = Client(ua="Mozilla/5.0 (attacker)"); thief.jar = a.jar
    thief.op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(a.jar))
    print("   replay status:", thief.call("stats")[0], "(401 = rejected, alert raised)")


def workflow():
    print("[4] Grant -> user edit -> pending approval (approve it in the admin UI)")
    a, u = Client(), Client()
    a.login("admin"); u.login("alice")
    print("   grant:", a.call("grants", {"username": "alice", "file": "firewall_rules.conf", "minutes": 10})[0])
    new = "# Perimeter policy (synthetic)\nallow tcp 443 any -> dmz-web\nallow tcp 8443 any -> dmz-web\ndeny  any any any -> internal-db\n"
    print("   change:", u.call("changes", {"file": "firewall_rules.conf", "content": new, "reason": "Open 8443 for new portal"}))


if __name__ == "__main__":
    which = sys.argv[1] if len(sys.argv) > 1 else "all"
    steps = {"brute": brute, "tamper": tamper, "hijack": hijack, "workflow": workflow}
    for name, fn in steps.items():
        if which in ("all", name):
            fn(); time.sleep(1)
