"""SecureWatch core: storage, authentication, FIM, approval workflow, time-bound grants.

Design notes (why):
- Protected files are only ever written by decide_change() after admin approval, so
  the app itself cannot become a bypass of its own policy.
- Every FIM verdict compares SHA-256 of bytes on disk with the last *approved* baseline.
- Login errors are generic to prevent account enumeration; details go to audit/alerts.
"""
import base64, hashlib, hmac, json, os, re, secrets, shutil, sqlite3, struct, time
from contextlib import contextmanager
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CFG = {}
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,255}$")
MOBILE_RE = re.compile(r"^\+?[0-9]{7,15}$")
SEV = ("critical", "high", "medium", "low")
MAX_CONTENT = 100_000

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, pw TEXT NOT NULL,
  role TEXT NOT NULL CHECK(role IN ('admin','user')), totp TEXT NOT NULL, last_ip TEXT,
  full_name TEXT, email TEXT, mobile TEXT, active INTEGER NOT NULL DEFAULT 1);
CREATE TABLE IF NOT EXISTS admin_setup(id INTEGER PRIMARY KEY, token TEXT NOT NULL, used INTEGER DEFAULT 0, created REAL NOT NULL);
CREATE TABLE IF NOT EXISTS files(id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL, baseline_hash TEXT NOT NULL,
  baseline_content TEXT NOT NULL, inode INTEGER NOT NULL, last_alert TEXT);
CREATE TABLE IF NOT EXISTS changes(id INTEGER PRIMARY KEY, file_id INTEGER NOT NULL, user_id INTEGER NOT NULL,
  reason TEXT NOT NULL, old_content TEXT NOT NULL, new_content TEXT NOT NULL, old_hash TEXT NOT NULL,
  new_hash TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending', created REAL NOT NULL,
  decided_by TEXT, decided_at REAL, note TEXT);
CREATE TABLE IF NOT EXISTS grants(id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, file_id INTEGER NOT NULL,
  created_by TEXT NOT NULL, created REAL NOT NULL, expires REAL NOT NULL, revoked INTEGER DEFAULT 0,
  expiry_notified INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS extensions(id INTEGER PRIMARY KEY, grant_id INTEGER NOT NULL, user_id INTEGER NOT NULL,
  minutes INTEGER NOT NULL, reason TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending', created REAL NOT NULL,
  decided_by TEXT, decided_at REAL);
CREATE TABLE IF NOT EXISTS alerts(id INTEGER PRIMARY KEY, ts REAL NOT NULL, severity TEXT NOT NULL, kind TEXT NOT NULL,
  message TEXT NOT NULL, ack INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, ts REAL NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL, detail TEXT);
CREATE TABLE IF NOT EXISTS attempts(id INTEGER PRIMARY KEY, ts REAL NOT NULL, username TEXT, ok INTEGER, ip TEXT, reason TEXT);
"""


def to_int(v, what="value"):
    """Strict integer parsing so malformed JSON types yield 400, not 500."""
    if isinstance(v, bool) or not isinstance(v, (int, str)):
        raise SWError(f"{what} must be a whole number.")
    try:
        return int(v)
    except ValueError:
        raise SWError(f"{what} must be a whole number.")


class SWError(Exception):
    def __init__(self, msg, code=400):
        super().__init__(msg)
        self.code = code


def init(db=None, vault=None):
    CFG["db"] = Path(db or os.environ.get("SW_DB") or ROOT / "data" / "securewatch.db")
    CFG["vault"] = Path(vault or os.environ.get("SW_VAULT") or ROOT / "data" / "vault")
    CFG["db"].parent.mkdir(parents=True, exist_ok=True)
    CFG["vault"].mkdir(parents=True, exist_ok=True)
    with db_() as c:
        c.executescript(SCHEMA)
        # Migrate existing databases: add new columns if they don't exist yet.
        existing = {row[1] for row in c.execute("PRAGMA table_info(users)").fetchall()}
        for col, ddl in (("full_name", "TEXT"), ("email", "TEXT"), ("mobile", "TEXT"),
                         ("active", "INTEGER NOT NULL DEFAULT 1")):
            if col not in existing:
                c.execute(f"ALTER TABLE users ADD COLUMN {col} {ddl}")
        # Backfill active=1 for any rows that got NULL from migration
        c.execute("UPDATE users SET active=1 WHERE active IS NULL")


@contextmanager
def db_():
    c = sqlite3.connect(CFG["db"])
    c.row_factory = sqlite3.Row
    try:
        yield c
        c.commit()
    finally:
        c.close()


def rows(sql, args=()):
    with db_() as c:
        return [dict(r) for r in c.execute(sql, args).fetchall()]


def one(sql, args=()):
    r = rows(sql, args)
    return r[0] if r else None


def run(sql, args=()):
    with db_() as c:
        return c.execute(sql, args).lastrowid


# ---------- crypto helpers ----------
def hash_pw(pw, salt=None):
    salt = salt or secrets.token_bytes(16)
    h = hashlib.scrypt(pw.encode(), salt=salt, n=2**14, r=8, p=1, dklen=32)
    return salt.hex() + "$" + h.hex()


def check_pw(pw, stored):
    salt, h = stored.split("$")
    cand = hashlib.scrypt(pw.encode(), salt=bytes.fromhex(salt), n=2**14, r=8, p=1, dklen=32)
    return hmac.compare_digest(cand.hex(), h)


_DUMMY = None


def totp(secret, t=None, step=30):
    """RFC 6238 TOTP (SHA-1, 6 digits) using only the stdlib."""
    key = base64.b32decode(secret)
    ctr = struct.pack(">Q", int((t if t is not None else time.time()) // step))
    d = hmac.new(key, ctr, hashlib.sha1).digest()
    o = d[-1] & 15
    return f"{(struct.unpack('>I', d[o:o + 4])[0] & 0x7fffffff) % 10**6:06d}"


def verify_totp(secret, code):
    code = str(code or "")
    return any(hmac.compare_digest(totp(secret, time.time() + k * 30), code) for k in (-1, 0, 1))


def sha256_bytes(b):
    return hashlib.sha256(b).hexdigest()


def sha256_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for blk in iter(lambda: f.read(65536), b""):
            h.update(blk)
    return h.hexdigest()


# ---------- audit / alerts ----------
def audit(actor, action, detail=""):
    run("INSERT INTO audit(ts,actor,action,detail) VALUES(?,?,?,?)", (time.time(), actor, action, str(detail)[:500]))


def alert(severity, kind, message):
    assert severity in SEV
    run("INSERT INTO alerts(ts,severity,kind,message) VALUES(?,?,?,?)", (time.time(), severity, kind, message[:500]))


# ---------- vault ----------
def safe_path(name):
    if not NAME_RE.match(name or ""):
        raise SWError("Invalid file name.", 400)
    p = (CFG["vault"] / name).resolve()
    if p.parent != CFG["vault"].resolve():
        raise SWError("Invalid file path.", 400)
    return p


def atomic_write(name, text):
    p = safe_path(name)
    tmp = p.parent / (".tmp-" + secrets.token_hex(6))
    tmp.write_text(text, encoding="utf-8", newline="")
    os.replace(tmp, p)
    return p


def register_file(name):
    p = safe_path(name)
    data = p.read_bytes()
    run("INSERT OR REPLACE INTO files(name,baseline_hash,baseline_content,inode,last_alert) VALUES(?,?,?,?,NULL)",
        (name, sha256_bytes(data), data.decode("utf-8", "replace"), p.stat().st_ino))


def file_status(f):
    p = safe_path(f["name"])
    if not p.exists():
        return "deleted", None
    h = sha256_file(p)
    if h == f["baseline_hash"]:
        return "intact", h
    return ("replaced" if p.stat().st_ino != f["inode"] else "modified"), h


def list_files(user):
    now = time.time()
    out = []
    for f in rows("SELECT * FROM files ORDER BY name"):
        st, h = file_status(f)
        g = one("SELECT id,expires FROM grants WHERE user_id=? AND file_id=? AND revoked=0 AND expires>? ORDER BY expires DESC",
                (user["id"], f["id"], now))
        # Only expose file content to admins or users with an active edit grant (C-2 fix:
        # prevents any authenticated user from reading protected file contents without a grant).
        has_grant = g is not None
        include_content = user["role"] == "admin" or has_grant
        entry = {"id": f["id"], "name": f["name"], "status": st, "baseline_hash": f["baseline_hash"],
                 "current_hash": h, "grant_id": g and g["id"], "grant_expires": g and g["expires"]}
        if include_content:
            entry["content"] = f["baseline_content"]
        out.append(entry)
    return out


def scan(actor="system"):
    """Compare disk to approved baselines. Alerts are de-duplicated per (kind, hash)."""
    findings, known = [], set()
    for f in rows("SELECT * FROM files"):
        known.add(f["name"])
        st, h = file_status(f)
        if st == "intact":
            continue
        findings.append({"file": f["name"], "kind": st, "expected": f["baseline_hash"], "found": h})
        key = f"{st}:{h}"
        if key != f["last_alert"]:
            sev = "critical" if st in ("replaced", "deleted") else "high"
            alert(sev, f"fim_{st}", f"{f['name']} {st} outside approval workflow (expected {f['baseline_hash'][:12]}, found {(h or 'none')[:12]})")
            run("UPDATE files SET last_alert=? WHERE id=?", (key, f["id"]))
    for p in CFG["vault"].iterdir():
        if p.is_file() and NAME_RE.match(p.name) and p.name not in known:
            findings.append({"file": p.name, "kind": "added", "expected": None, "found": sha256_file(p)})
            if not one("SELECT id FROM alerts WHERE kind='fim_added' AND ack=0 AND message LIKE ?", (p.name + " %",)):
                alert("high", "fim_added", f"{p.name} appeared in the protected folder without registration")
    audit(actor, "fim_scan", f"{len(findings)} finding(s)")
    return findings


def restore_file(admin, name):
    f = one("SELECT * FROM files WHERE name=?", (name,))
    if not f:
        raise SWError("Unknown file.", 404)
    p = atomic_write(name, f["baseline_content"])
    run("UPDATE files SET inode=?, last_alert=NULL WHERE id=?", (p.stat().st_ino, f["id"]))
    audit(admin, "restore_file", name)


# ---------- authentication ----------
def login(username, password, otp, ip, ua, cert_cn=None):
    """Password + TOTP (+ client-certificate identity binding when mTLS is on)."""
    global _DUMMY
    _DUMMY = _DUMMY or hash_pw("dummy-password")
    username = str(username or "")[:64]
    now = time.time()
    fails = one("SELECT COUNT(*) n FROM attempts WHERE username=? AND ok=0 AND ts>?", (username, now - 300))["n"]
    if fails >= 5:
        if fails == 5:
            alert("high", "brute_force", f"Account '{username}' locked for 5 min after repeated failures from {ip}")
            run("INSERT INTO attempts(ts,username,ok,ip,reason) VALUES(?,?,0,?,?)", (now, username, ip, "locked"))
        raise SWError("Too many failed attempts. Try again in 5 minutes.", 429)
    u = one("SELECT * FROM users WHERE username=?", (username,))

    def fail(reason, sev=None, kind=None, msg=None):
        run("INSERT INTO attempts(ts,username,ok,ip,reason) VALUES(?,?,0,?,?)", (now, username, ip, reason))
        audit(username or "?", "login_failed", f"{reason} from {ip}")
        if sev:
            alert(sev, kind, msg)
        raise SWError("Invalid credentials.", 401)

    if cert_cn is not None:
        if not cert_cn:
            fail("no_client_cert", "high", "invalid_cert", f"Login without a client certificate from {ip}")
        if u and cert_cn != u["username"]:
            fail("cert_mismatch", "critical", "spoofing",
                 f"Identity spoofing: certificate CN '{cert_cn}' presented for account '{username}' from {ip}")
    ok_pw = check_pw(password or "", u["pw"] if u else _DUMMY)
    if not u or not ok_pw:
        fail("bad_password", "medium" if u else None, "failed_login", f"Failed login for '{username}' from {ip}")
    # Block deactivated accounts after password check (don't leak whether account exists)
    if u and not u["active"]:
        fail("account_inactive", "medium", "inactive_login", f"Login attempt on inactive account '{username}' from {ip}")
    otp_str = str(otp or "")
    if not verify_totp(u["totp"], otp_str):
        fail("bad_mfa", "medium", "mfa_failure", f"Valid password but wrong MFA code for '{username}' from {ip}")
    run("INSERT INTO attempts(ts,username,ok,ip,reason) VALUES(?,?,1,?,?)", (now, username, ip, "ok"))
    if u["last_ip"] and u["last_ip"] != ip:
        alert("medium", "new_source", f"'{username}' signed in from new address {ip} (previously {u['last_ip']})")
    run("UPDATE users SET last_ip=? WHERE id=?", (ip, u["id"]))
    audit(username, "login", ip)
    return {"id": u["id"], "username": u["username"], "role": u["role"]}


def register(full_name, username, email, mobile, password, confirm_password):
    """Create a new user account with role='user'. Returns the TOTP secret for QR setup."""
    # --- input validation ---
    full_name = str(full_name or "").strip()
    username = str(username or "").strip()
    email = str(email or "").strip().lower()
    mobile = str(mobile or "").strip()
    password = str(password or "")
    confirm_password = str(confirm_password or "")

    if not full_name or len(full_name) > 100:
        raise SWError("Full name must be 1–100 characters.")
    if not NAME_RE.match(username):
        raise SWError("Username must be 1–64 characters: letters, digits, '.', '-', '_'. Must start with a letter or digit.")
    if not EMAIL_RE.match(email):
        raise SWError("Invalid email address.")
    if not MOBILE_RE.match(mobile):
        raise SWError("Mobile number must be 7–15 digits, optionally starting with '+'.")
    if len(password) < 10:
        raise SWError("Password must be at least 10 characters.")
    if not any(c.isupper() for c in password):
        raise SWError("Password must contain at least one uppercase letter.")
    if not any(c.islower() for c in password):
        raise SWError("Password must contain at least one lowercase letter.")
    if not any(c.isdigit() for c in password):
        raise SWError("Password must contain at least one digit.")
    if not any(c in "!@#$%^&*()_+-=[]{}|;':\",./<>?" for c in password):
        raise SWError("Password must contain at least one special character.")
    if password != confirm_password:
        raise SWError("Passwords do not match.")

    # --- uniqueness checks ---
    if one("SELECT id FROM users WHERE username=?", (username,)):
        raise SWError("Username is already taken.")
    if one("SELECT id FROM users WHERE email=?", (email,)):
        raise SWError("An account with this email already exists.")

    totp_secret = base64.b32encode(secrets.token_bytes(10)).decode()
    run("INSERT INTO users(username, pw, role, totp, full_name, email, mobile) VALUES(?,?,?,?,?,?,?)",
        (username, hash_pw(password), "user", totp_secret, full_name, email, mobile))
    audit(username, "register", f"new user registered (email={email})")
    return {"totp_secret": totp_secret}


# ---------- admin setup ----------
def generate_admin_setup_token():
    """Generate a one-time setup token for creating the first admin account.
    Returns the token (show it once to the operator). Invalidates any previous unused token."""
    run("DELETE FROM admin_setup")
    token = secrets.token_urlsafe(32)
    run("INSERT INTO admin_setup(token, used, created) VALUES(?,0,?)", (token, time.time()))
    audit("system", "admin_setup_token_generated", "new admin setup token issued")
    return token


def consume_admin_setup_token(token):
    """Validate and consume the setup token. Returns True if valid, raises SWError otherwise."""
    row = one("SELECT id, used, created FROM admin_setup WHERE token=?", (token,))
    if not row:
        raise SWError("Invalid setup token.", 403)
    if row["used"]:
        raise SWError("Setup token has already been used.", 403)
    # Token expires after 15 minutes
    if time.time() - row["created"] > 900:
        raise SWError("Setup token has expired. Generate a new one.", 403)
    run("UPDATE admin_setup SET used=1 WHERE id=?", (row["id"],))
    return True


def admin_setup(token, full_name, username, password, confirm_password):
    """One-time admin account creation using a setup token."""
    consume_admin_setup_token(token)
    full_name = str(full_name or "").strip()
    username = str(username or "").strip()
    password = str(password or "")
    confirm_password = str(confirm_password or "")
    if not full_name or len(full_name) > 100:
        raise SWError("Full name must be 1–100 characters.")
    if not NAME_RE.match(username):
        raise SWError("Username must be 1–64 characters: letters, digits, '.', '-', '_'.")
    if len(password) < 10:
        raise SWError("Password must be at least 10 characters.")
    if not any(c.isupper() for c in password):
        raise SWError("Password must contain at least one uppercase letter.")
    if not any(c.islower() for c in password):
        raise SWError("Password must contain at least one lowercase letter.")
    if not any(c.isdigit() for c in password):
        raise SWError("Password must contain at least one digit.")
    if not any(c in "!@#$%^&*()_+-=[]{}|;':\",./<>?" for c in password):
        raise SWError("Password must contain at least one special character.")
    if password != confirm_password:
        raise SWError("Passwords do not match.")
    if one("SELECT id FROM users WHERE username=?", (username,)):
        raise SWError("Username is already taken.")
    totp_secret = base64.b32encode(secrets.token_bytes(10)).decode()
    run("INSERT INTO users(username, pw, role, totp, full_name, active) VALUES(?,?,?,?,?,1)",
        (username, hash_pw(password), "admin", totp_secret, full_name))
    audit(username, "admin_created", f"admin account created via setup token")
    return {"totp_secret": totp_secret}


# ---------- user management ----------
def set_user_active(admin, user_id, active):
    """Activate or deactivate a user account. Admins cannot deactivate themselves."""
    user_id = to_int(user_id, "user_id")
    u = one("SELECT id, username, role FROM users WHERE id=?", (user_id,))
    if not u:
        raise SWError("User not found.", 404)
    if u["username"] == admin:
        raise SWError("You cannot deactivate your own account.")
    state = 1 if active else 0
    run("UPDATE users SET active=? WHERE id=?", (state, user_id))
    action = "user_activated" if active else "user_deactivated"
    audit(admin, action, f"{'activated' if active else 'deactivated'} account '{u['username']}'")


def list_users_admin():
    """Return all users with full details for admin user management."""
    return rows(
        "SELECT id, username, role, full_name, email, mobile, active, last_ip "
        "FROM users ORDER BY role DESC, username ASC"
    )


# ---------- grants ----------
def tick():
    """Expire grants lazily and raise one alert per expiry."""
    now = time.time()
    for g in rows("SELECT g.id,u.username,f.name FROM grants g JOIN users u ON u.id=g.user_id JOIN files f ON f.id=g.file_id "
                  "WHERE g.expires<=? AND g.revoked=0 AND g.expiry_notified=0", (now,)):
        alert("low", "permission_expired", f"Edit permission for {g['username']} on {g['name']} expired")
        audit("system", "grant_expired", f"grant {g['id']}")
        run("UPDATE grants SET expiry_notified=1 WHERE id=?", (g["id"],))


def create_grant(admin, username, fname, minutes):
    minutes = to_int(minutes, "Duration")
    if not 1 <= minutes <= 1440:
        raise SWError("Duration must be 1 to 1440 minutes.")
    u = one("SELECT id FROM users WHERE username=? AND role='user'", (username,))
    f = one("SELECT id FROM files WHERE name=?", (fname,))
    if not u or not f:
        raise SWError("Unknown user or file.", 404)
    gid = run("INSERT INTO grants(user_id,file_id,created_by,created,expires) VALUES(?,?,?,?,?)",
              (u["id"], f["id"], admin, time.time(), time.time() + minutes * 60))
    audit(admin, "grant_created", f"{username} -> {fname} for {minutes} min")
    return gid


def revoke_grant(admin, gid):
    run("UPDATE grants SET revoked=1 WHERE id=?", (gid,))
    audit(admin, "grant_revoked", gid)


def list_grants(user):
    sql = ("SELECT g.*,u.username,f.name file FROM grants g JOIN users u ON u.id=g.user_id JOIN files f ON f.id=g.file_id")
    r = rows(sql + (" WHERE g.user_id=?" if user["role"] != "admin" else "") + " ORDER BY g.id DESC",
             (user["id"],) if user["role"] != "admin" else ())
    now = time.time()
    for g in r:
        g["active"] = bool(not g["revoked"] and g["expires"] > now)
    return r


def request_extension(user, gid, minutes, reason):
    g = one("SELECT * FROM grants WHERE id=? AND user_id=? AND revoked=0", (to_int(gid, "Grant id"), user["id"]))
    if not g:
        raise SWError("Grant not found.", 404)
    minutes, reason = to_int(minutes, "Minutes"), str(reason or "").strip()
    if not 1 <= minutes <= 1440 or not 3 <= len(reason) <= 300:
        raise SWError("Provide 1-1440 minutes and a reason of 3-300 characters.")
    eid = run("INSERT INTO extensions(grant_id,user_id,minutes,reason,created) VALUES(?,?,?,?,?)",
              (gid, user["id"], minutes, reason, time.time()))
    audit(user["username"], "extension_requested", f"grant {gid} +{minutes}m")
    alert("low", "pending_extension", f"{user['username']} requested +{minutes} min on grant {gid}")
    return eid


def decide_extension(admin, eid, approve):
    e = one("SELECT * FROM extensions WHERE id=? AND status='pending'", (eid,))
    if not e:
        raise SWError("Request not found or already decided.", 404)
    if approve:
        g = one("SELECT * FROM grants WHERE id=?", (e["grant_id"],))
        base = max(g["expires"], time.time())
        run("UPDATE grants SET expires=?, expiry_notified=0, revoked=0 WHERE id=?", (base + e["minutes"] * 60, g["id"]))
    run("UPDATE extensions SET status=?, decided_by=?, decided_at=? WHERE id=?",
        ("approved" if approve else "rejected", admin, time.time(), eid))
    audit(admin, "extension_" + ("approved" if approve else "rejected"), eid)


def list_extensions(user):
    sql = ("SELECT e.*,u.username FROM extensions e JOIN users u ON u.id=e.user_id")
    return rows(sql + (" WHERE e.user_id=?" if user["role"] != "admin" else "") + " ORDER BY e.id DESC",
                (user["id"],) if user["role"] != "admin" else ())


# ---------- change approval ----------
def submit_change(user, fname, content, reason):
    reason = str(reason or "").strip()
    if not isinstance(content, str) or "\x00" in content or len(content) > MAX_CONTENT:
        raise SWError("Content must be text up to 100,000 characters.")
    if not 3 <= len(reason) <= 300:
        raise SWError("Reason must be 3-300 characters.")
    f = one("SELECT * FROM files WHERE name=?", (fname,))
    if not f:
        raise SWError("Unknown file.", 404)
    if not one("SELECT id FROM grants WHERE user_id=? AND file_id=? AND revoked=0 AND expires>?", (user["id"], f["id"], time.time())):
        audit(user["username"], "change_denied", f"no active grant for {fname}")
        alert("medium", "unauthorized_edit", f"{user['username']} tried to edit {fname} without an active grant")
        raise SWError("You have no active edit permission for this file.", 403)
    p = safe_path(fname)
    old = p.read_text(encoding="utf-8", errors="replace") if p.exists() else ""
    old_h = sha256_file(p) if p.exists() else ""
    cid = run("INSERT INTO changes(file_id,user_id,reason,old_content,new_content,old_hash,new_hash,created) VALUES(?,?,?,?,?,?,?,?)",
              (f["id"], user["id"], reason, old, content, old_h, sha256_bytes(content.encode()), time.time()))
    audit(user["username"], "change_requested", f"{fname} #{cid}")
    alert("low", "pending_approval", f"Change #{cid} to {fname} by {user['username']} awaits approval")
    return cid


def decide_change(admin, cid, approve, note=""):
    ch = one("SELECT c.*,f.name fname FROM changes c JOIN files f ON f.id=c.file_id WHERE c.id=?", (cid,))
    if not ch or ch["status"] != "pending":
        raise SWError("Request not found or already decided.", 404)
    if approve:
        p = safe_path(ch["fname"])
        # C-3 fix: handle both normal edits and changes submitted against a missing file.
        # old_hash == '' means the file did not exist when the change was submitted.
        # In that case we expect the file to still be absent; if it exists now, block.
        if ch["old_hash"] == "":
            # Change was submitted against a non-existent file; approve only if still absent.
            if p.exists():
                alert("high", "approval_conflict",
                      f"{ch['fname']} appeared on disk after request #{cid} was submitted; approval blocked")
                raise SWError("A file appeared on disk after the change was submitted. "
                               "Review and restore before approving.", 409)
        else:
            # Normal edit: file must still exist and match the hash captured at submit time.
            if not p.exists() or sha256_file(p) != ch["old_hash"]:
                alert("high", "approval_conflict",
                      f"{ch['fname']} changed on disk after request #{cid}; approval blocked")
                raise SWError("File changed on disk since the request was made. Scan and restore before approving.", 409)
        p = atomic_write(ch["fname"], ch["new_content"])
        run("UPDATE files SET baseline_hash=?, baseline_content=?, inode=?, last_alert=NULL WHERE id=?",
            (sha256_file(p), ch["new_content"], p.stat().st_ino, ch["file_id"]))
    run("UPDATE changes SET status=?, decided_by=?, decided_at=?, note=? WHERE id=?",
        ("approved" if approve else "rejected", admin, time.time(), str(note or "")[:300], cid))
    audit(admin, "change_" + ("approved" if approve else "rejected"), f"#{cid} {ch['fname']}")


def list_changes(user):
    sql = ("SELECT c.*,u.username,f.name file FROM changes c JOIN users u ON u.id=c.user_id JOIN files f ON f.id=c.file_id")
    return rows(sql + (" WHERE c.user_id=?" if user["role"] != "admin" else "") + " ORDER BY c.id DESC LIMIT 100",
                (user["id"],) if user["role"] != "admin" else ())


def stats():
    now = time.time()
    sev = {s: one("SELECT COUNT(*) n FROM alerts WHERE ack=0 AND severity=?", (s,))["n"] for s in SEV}
    files = [file_status(f)[0] for f in rows("SELECT * FROM files")]
    return {"alerts_by_severity": sev,
            "pending_changes": one("SELECT COUNT(*) n FROM changes WHERE status='pending'")["n"],
            "pending_extensions": one("SELECT COUNT(*) n FROM extensions WHERE status='pending'")["n"],
            "active_grants": one("SELECT COUNT(*) n FROM grants WHERE revoked=0 AND expires>?", (now,))["n"],
            "files_total": len(files), "files_tampered": sum(1 for s in files if s != "intact"),
            "failed_logins_24h": one("SELECT COUNT(*) n FROM attempts WHERE ok=0 AND ts>?", (now - 86400,))["n"],
            "total_users": one("SELECT COUNT(*) n FROM users WHERE role='user'")["n"],
            "active_users": one("SELECT COUNT(*) n FROM users WHERE role='user' AND active=1")["n"],
            "unacked_alerts": one("SELECT COUNT(*) n FROM alerts WHERE ack=0")["n"]}


def get_user_audit(user_id, limit=50):
    """Return audit events for a specific user (for the Activity History tab)."""
    u = one("SELECT username FROM users WHERE id=?", (user_id,))
    if not u:
        return []
    return rows("SELECT ts, action, detail FROM audit WHERE actor=? ORDER BY id DESC LIMIT ?",
                (u["username"], limit))


# ---------- seed / reset ----------
def seed_vault():
    for p in sorted((ROOT / "data" / "samples").glob("*")):
        if p.is_file() and NAME_RE.match(p.name):
            shutil.copyfile(p, CFG["vault"] / p.name)
            register_file(p.name)


def seed(creds_path=None):
    """Create admin + two users with random passwords/TOTP secrets; written to a 0600 file, never to git."""
    creds = {}
    for name, role in (("admin", "admin"), ("alice", "user"), ("bob", "user")):
        pw, sec = secrets.token_urlsafe(12), base64.b32encode(secrets.token_bytes(10)).decode()
        run("INSERT OR REPLACE INTO users(username,pw,role,totp) VALUES(?,?,?,?)", (name, hash_pw(pw), role, sec))
        creds[name] = {"password": pw, "totp_secret": sec, "role": role}
    seed_vault()
    path = Path(creds_path or os.environ.get("SW_CREDS") or ROOT / ".demo_credentials.json")
    path.write_text(json.dumps(creds, indent=2))
    os.chmod(path, 0o600)
    audit("system", "seed", "demo data created")
    return creds, path


def reset_state():
    """Demo reset: clear workflow/telemetry tables, restore pristine vault; users stay."""
    # M-2 fix: avoid f-string table interpolation; use an explicit allowlist tuple.
    for tbl in ("changes", "grants", "extensions", "alerts", "audit", "attempts", "files"):
        run("DELETE FROM " + tbl)
    for p in CFG["vault"].iterdir():
        if p.is_file():
            p.unlink()
    seed_vault()
    audit("system", "reset", "demo state restored")
