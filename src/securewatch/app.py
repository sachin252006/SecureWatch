"""Flask API + static UI. Defense notes inline."""
import hashlib, os, secrets
from functools import wraps
from flask import Flask, request, session, jsonify, send_from_directory
from . import core

WEB = core.ROOT / "web"


def cert_cn():
    """Client-certificate CN when mTLS is enforced by the TLS socket, else None (feature off)."""
    if os.environ.get("SW_MTLS") != "1":
        return None
    sock = request.environ.get("werkzeug.socket")
    try:
        for rdn in sock.getpeercert().get("subject", ()):
            for k, v in rdn:
                if k == "commonName":
                    return v
    except Exception:
        pass
    return ""


def create_app():
    core.init()
    if not core.rows("SELECT id FROM users LIMIT 1"):
        _, path = core.seed()
        print(f"[SecureWatch] demo credentials written to {path}")
    app = Flask(__name__, static_folder=None)
    app.config.update(SECRET_KEY=os.environ.get("SW_SECRET") or secrets.token_hex(32), SESSION_COOKIE_HTTPONLY=True,
                      SESSION_COOKIE_SAMESITE="Strict", SESSION_COOKIE_SECURE=os.environ.get("SW_MTLS") == "1",
                      PERMANENT_SESSION_LIFETIME=1800, MAX_CONTENT_LENGTH=256 * 1024)
    demo = os.environ.get("SW_DEMO", "0") == "1"

    def fp():
        # M-4 fix: include more stable headers in the session fingerprint to make
        # cookie-replay hijacking harder. User-Agent alone is trivially spoofable.
        parts = "|".join([
            request.headers.get("User-Agent", ""),
            request.headers.get("Accept-Language", ""),
            request.headers.get("Accept-Encoding", ""),
        ])
        return hashlib.sha256(parts.encode()).hexdigest()

    @app.before_request
    def guard():
        if not request.path.startswith("/api/"):
            return
        # CSRF defense in depth on top of SameSite=Strict: state-changing calls need a custom header.
        if request.method != "GET" and request.headers.get("X-Requested-With") != "SecureWatch":
            return jsonify(error="Missing X-Requested-With header."), 400
        core.tick()
        # Session-hijack / spoofing check: cookie replayed from a different client fingerprint.
        if "u" in session and session.get("fp") != fp():
            core.alert("critical", "session_hijack", f"Session for '{session['u']['username']}' replayed from a different client ({request.remote_addr})")
            core.audit(session["u"]["username"], "session_rejected", "fingerprint mismatch")
            session.clear()

    @app.after_request
    def headers(r):
        r.headers["Content-Security-Policy"] = "default-src 'self'; frame-ancestors 'none'"
        r.headers["X-Content-Type-Options"] = "nosniff"
        r.headers["Referrer-Policy"] = "no-referrer"
        r.headers["Cache-Control"] = "no-store"
        return r

    @app.errorhandler(core.SWError)
    def swerr(e):
        return jsonify(error=str(e)), e.code

    @app.errorhandler(413)
    def too_big(e):
        return jsonify(error="Request too large."), 413

    @app.errorhandler(500)
    def boom(e):
        app.logger.exception("unhandled")
        return jsonify(error="Internal error."), 500

    def need(role=None):
        def deco(fn):
            @wraps(fn)
            def inner(*a, **kw):
                u = session.get("u")
                if not u:
                    return jsonify(error="Sign in required."), 401
                if role and u["role"] != role:
                    core.audit(u["username"], "forbidden", request.path)
                    return jsonify(error="Administrator access required."), 403
                return fn(*a, **kw)
            return inner
        return deco

    def body():
        d = request.get_json(silent=True)
        if not isinstance(d, dict):
            raise core.SWError("Expected a JSON object.")
        return d

    @app.get("/")
    def index():
        return send_from_directory(WEB, "index.html")

    @app.get("/<path:name>")
    def static_files(name):
        if name in ("app.js", "style.css"):
            return send_from_directory(WEB, name)
        return jsonify(error="Not found."), 404

    @app.post("/api/register")
    def register():
        d = body()
        result = core.register(
            d.get("full_name"), d.get("username"), d.get("email"),
            d.get("mobile"), d.get("password"), d.get("confirm_password")
        )
        return jsonify(totp_secret=result["totp_secret"]), 201

    @app.get("/api/admin/setup-token")
    @need("admin")
    def get_setup_token():
        """Authenticated admins can generate a new setup token to onboard another admin."""
        token = core.generate_admin_setup_token()
        return jsonify(token=token)

    @app.post("/api/admin/setup")
    def admin_setup():
        """One-time protected endpoint: create an admin account using a setup token."""
        d = body()
        result = core.admin_setup(
            d.get("token"), d.get("full_name"), d.get("username"),
            d.get("password"), d.get("confirm_password")
        )
        return jsonify(totp_secret=result["totp_secret"]), 201

    @app.post("/api/login")
    def login():
        d = body()
        u = core.login(d.get("username"), d.get("password"), d.get("otp"), request.remote_addr,
                       request.headers.get("User-Agent", ""), cert_cn())
        session.clear()
        session.permanent = True
        session["u"], session["fp"] = u, fp()
        return jsonify(user=u)

    @app.post("/api/logout")
    def logout():
        session.clear()
        return jsonify(ok=True)

    @app.get("/api/me")
    @need()
    def me():
        return jsonify(user=session["u"], demo=demo)

    @app.get("/api/stats")
    @need("admin")
    def stats():
        return jsonify(core.stats())

    @app.get("/api/files")
    @need()
    def files():
        return jsonify(files=core.list_files(session["u"]))

    @app.post("/api/fim/scan")
    @need("admin")
    def scan():
        return jsonify(findings=core.scan(session["u"]["username"]))

    @app.post("/api/files/<name>/restore")
    @need("admin")
    def restore(name):
        core.restore_file(session["u"]["username"], name)
        return jsonify(ok=True)

    @app.get("/api/changes")
    @need()
    def changes():
        return jsonify(changes=core.list_changes(session["u"]))

    @app.post("/api/changes")
    @need("user")
    def submit():
        d = body()
        return jsonify(id=core.submit_change(session["u"], d.get("file"), d.get("content"), d.get("reason"))), 201

    @app.post("/api/changes/<int:cid>/decide")
    @need("admin")
    def decide(cid):
        d = body()
        core.decide_change(session["u"]["username"], cid, bool(d.get("approve")), d.get("note"))
        return jsonify(ok=True)

    @app.get("/api/grants")
    @need()
    def grants():
        return jsonify(grants=core.list_grants(session["u"]))

    @app.post("/api/grants")
    @need("admin")
    def grant():
        d = body()
        return jsonify(id=core.create_grant(session["u"]["username"], d.get("username"), d.get("file"), d.get("minutes"))), 201

    @app.post("/api/grants/<int:gid>/revoke")
    @need("admin")
    def revoke(gid):
        core.revoke_grant(session["u"]["username"], gid)
        return jsonify(ok=True)

    @app.get("/api/extensions")
    @need()
    def exts():
        return jsonify(extensions=core.list_extensions(session["u"]))

    @app.post("/api/extensions")
    @need("user")
    def ext_req():
        d = body()
        return jsonify(id=core.request_extension(session["u"], d.get("grant_id"), d.get("minutes"), d.get("reason"))), 201

    @app.post("/api/extensions/<int:eid>/decide")
    @need("admin")
    def ext_decide(eid):
        core.decide_extension(session["u"]["username"], eid, bool(body().get("approve")))
        return jsonify(ok=True)

    @app.get("/api/alerts")
    @need("admin")
    def alerts():
        # H-1/L-4 fix: use @need("admin") instead of manual role check; non-admins
        # correctly receive 403 rather than an empty 200 that leaks the endpoint.
        return jsonify(alerts=core.rows("SELECT * FROM alerts ORDER BY id DESC LIMIT 100"))

    @app.get("/api/users")
    @need("admin")
    def users():
        # H-2 fix: provide a real user list so the admin grant UI is not hardcoded.
        return jsonify(users=core.rows("SELECT username, role FROM users WHERE role='user' ORDER BY username"))

    @app.get("/api/users/all")
    @need("admin")
    def users_all():
        """Full user list with active/inactive status for admin user-management panel."""
        return jsonify(users=core.list_users_admin())

    @app.post("/api/users/<int:uid>/activate")
    @need("admin")
    def activate_user(uid):
        core.set_user_active(session["u"]["username"], uid, True)
        return jsonify(ok=True)

    @app.post("/api/users/<int:uid>/deactivate")
    @need("admin")
    def deactivate_user(uid):
        core.set_user_active(session["u"]["username"], uid, False)
        return jsonify(ok=True)

    @app.post("/api/alerts/<int:aid>/ack")
    @need("admin")
    def ack(aid):
        core.run("UPDATE alerts SET ack=1 WHERE id=?", (aid,))
        return jsonify(ok=True)

    @app.get("/api/audit")
    @need("admin")
    def audit_log():
        return jsonify(audit=core.rows("SELECT * FROM audit ORDER BY id DESC LIMIT 200"))

    @app.get("/api/audit/me")
    @need()
    def audit_me():
        """User's own activity history."""
        return jsonify(audit=core.get_user_audit(session["u"]["id"]))

    @app.post("/api/demo/tamper")
    @need("admin")
    def tamper():
        """Demo only: simulates an attacker editing the vault directly on disk."""
        if not demo:
            return jsonify(error="Demo mode is disabled (set SW_DEMO=1)."), 403
        d = body()
        p = core.safe_path(d.get("file"))
        mode = d.get("mode")
        if mode == "delete":
            p.unlink()
        elif mode == "replace":
            tmp = p.parent / (".tmp-" + secrets.token_hex(4))
            tmp.write_text("# replaced by attacker\n")
            os.replace(tmp, p)
        else:
            with open(p, "a") as f:
                f.write("\n1999,Mallory,Finance,9999999\n")
        return jsonify(ok=True)

    @app.post("/api/demo/reset")
    @need("admin")
    def reset():
        if not demo:
            return jsonify(error="Demo mode is disabled (set SW_DEMO=1)."), 403
        core.reset_state()
        return jsonify(ok=True)

    return app
