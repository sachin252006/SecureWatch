"use strict";
const $ = s => document.querySelector(s);
const h = (t, a = {}, ...k) => {
  const e = document.createElement(t);
  for (const [x, v] of Object.entries(a)) x.startsWith("on") ? e.addEventListener(x.slice(2), v) : x === "class" ? e.className = v : e.setAttribute(x, v);
  for (const c of k.flat()) if (c != null && c !== false) e.append(c.nodeType ? c : document.createTextNode(c));
  return e;
};
const t = ts => new Date(ts * 1000).toLocaleString();
const pill = s => h("span", { class: "pill " + s }, s);
const short = x => x ? x.slice(0, 12) + "…" : "none";
async function api(path, body) {
  const r = await fetch("/api/" + path, { method: body ? "POST" : "GET", credentials: "same-origin",
    headers: { "Content-Type": "application/json", "X-Requested-With": "SecureWatch" }, body: body ? JSON.stringify(body) : undefined });
  const d = await r.json().catch(() => ({}));
  if (!r.ok) { const e = new Error(d.error || "Request failed"); e.status = r.status; throw e; }
  return d;
}
let me = null, demo = false, tab = "overview", timer = null, drawing = false;
function toast(m) { const e = $("#toast"); e.textContent = m; e.style.display = "block"; setTimeout(() => e.style.display = "none", 3200); }
async function act(fn, ok) { try { await fn(); if (ok) toast(ok); await draw(); } catch (e) { toast(e.message); if (e.status === 401) boot(); } }
function table(cols, data, row) {
  if (!data.length) return h("div", { class: "empty" }, "Nothing here yet.");
  return h("table", {}, h("thead", {}, h("tr", {}, cols.map(c => h("th", {}, c)))), h("tbody", {}, data.map(row)));
}
function left(ts) {
  const s = Math.floor(ts - Date.now() / 1000);
  // L-2 fix: show "expired" rather than "0m 0s left" when the grant has already elapsed.
  if (s <= 0) return "expired";
  return Math.floor(s / 60) + "m " + (s % 60) + "s left";
}

function loginView(msg = "") {
  const f = h("form", { onsubmit: async ev => {
    ev.preventDefault();
    try { await api("login", { username: f.u.value, password: f.p.value, otp: f.o.value }); boot(); }
    catch (e) { $(".err").textContent = e.message; }
  } },
    h("label", {}, "Username"), h("input", { name: "u", autocomplete: "username", required: "" }),
    h("label", {}, "Password"), h("input", { name: "p", type: "password", autocomplete: "current-password", required: "" }),
    h("label", {}, "6-digit MFA code"), h("input", { name: "o", inputmode: "numeric", pattern: "[0-9]{6}", required: "", placeholder: "123456" }),
    h("p", { class: "err" }, msg), h("button", { class: "primary", type: "submit" }, "Sign in"));
  $("#app").replaceChildren(h("div", { class: "login" },
    h("h1", {}, "SecureWatch"),
    h("p", {}, "Protected files change only after an administrator approves them."),
    f,
    h("p", { class: "signup-link" }, "Don't have an account? ",
      h("a", { href: "#", onclick: ev => { ev.preventDefault(); signupView(); } }, "Create account")),
    h("p", { class: "signup-link" }, "Administrator? ",
      h("a", { href: "#", onclick: ev => { ev.preventDefault(); adminSetupView(); } }, "Create admin account"))));
}

function signupView(msg = "") {
  const pwInput = h("input", { name: "pw", type: "password", autocomplete: "new-password", required: "", minlength: "10" });
  const cpInput = h("input", { name: "cp", type: "password", autocomplete: "new-password", required: "" });
  const errEl = h("p", { class: "err" }, msg);

  // Live password strength indicator
  const strengthBar = h("div", { class: "pw-strength-bar" });
  const strengthLabel = h("span", { class: "pw-strength-label" });
  pwInput.addEventListener("input", () => {
    const v = pwInput.value;
    let score = 0;
    if (v.length >= 10) score++;
    if (/[A-Z]/.test(v)) score++;
    if (/[a-z]/.test(v)) score++;
    if (/[0-9]/.test(v)) score++;
    if (/[!@#$%^&*()\-_+=\[\]{}|;':",.<>?\/\\]/.test(v)) score++;
    const labels = ["", "Weak", "Fair", "Good", "Strong", "Very strong"];
    const cls = ["", "pw-weak", "pw-fair", "pw-good", "pw-strong", "pw-vstrong"];
    strengthBar.className = "pw-strength-bar " + (cls[score] || "");
    strengthBar.style.setProperty("--pw-w", (score / 5 * 100) + "%");
    strengthLabel.textContent = score > 0 ? labels[score] : "";
  });

  // After success show TOTP secret + instructions before redirecting to login
  function showTotpStep(secret) {
    const otpUri = `otpauth://totp/SecureWatch?secret=${secret}&issuer=SecureWatch`;
    // Build a simple text-based TOTP display (no external QR library needed)
    const copied = h("span", { class: "totp-copied" });
    $("#app").replaceChildren(h("div", { class: "login" },
      h("h1", {}, "SecureWatch"),
      h("h2", { style: "margin:16px 0 8px;font-size:18px" }, "Account created!"),
      h("p", {}, "Set up your authenticator app to generate 6-digit MFA codes."),
      h("div", { class: "totp-box" },
        h("p", { class: "totp-label" }, "TOTP Secret"),
        h("code", { class: "totp-secret", id: "totp-secret-val" }, secret),
        h("div", { class: "row", style: "margin-top:10px;gap:8px" },
          h("button", { onclick: () => {
            navigator.clipboard.writeText(secret).then(() => { copied.textContent = "Copied!"; setTimeout(() => { copied.textContent = ""; }, 2000); });
          } }, "Copy secret"), copied),
        h("p", { style: "margin-top:12px;color:var(--muted);font-size:13px" },
          "Open Google Authenticator, Authy, or any TOTP app. Add a new entry manually with the secret above. Store it safely — it will not be shown again."),
        h("p", { style: "font-size:13px;margin:0" },
          h("a", { href: otpUri, style: "color:var(--amber)" }, "Open in authenticator app (mobile only)"))),
      h("button", { class: "primary", style: "margin-top:18px;width:100%", onclick: () => loginView("Account ready. Sign in with your new credentials.") }, "Continue to sign in")));
  }

  const f = h("form", { onsubmit: async ev => {
    ev.preventDefault();
    errEl.textContent = "";
    // Client-side confirm-password check before hitting the server
    if (pwInput.value !== cpInput.value) { errEl.textContent = "Passwords do not match."; return; }
    try {
      const res = await api("register", {
        full_name: f.fn.value.trim(),
        username: f.un.value.trim(),
        email: f.em.value.trim(),
        mobile: f.mb.value.trim(),
        password: pwInput.value,
        confirm_password: cpInput.value
      });
      showTotpStep(res.totp_secret);
    } catch (e) { errEl.textContent = e.message; }
  } },
    h("label", {}, "Full Name"),
    h("input", { name: "fn", autocomplete: "name", required: "", placeholder: "Jane Smith" }),
    h("label", {}, "Username"),
    h("input", { name: "un", autocomplete: "username", required: "", pattern: "[A-Za-z0-9][A-Za-z0-9._\\-]{0,63}", placeholder: "jane.smith" }),
    h("label", {}, "Email"),
    h("input", { name: "em", type: "email", autocomplete: "email", required: "", placeholder: "jane@example.com" }),
    h("label", {}, "Mobile Number"),
    h("input", { name: "mb", type: "tel", autocomplete: "tel", required: "", placeholder: "+1234567890" }),
    h("label", {}, "Password"),
    pwInput,
    h("div", { class: "pw-strength-wrap" }, strengthBar, strengthLabel),
    h("p", { class: "pw-hint" }, "Min 10 chars · uppercase · lowercase · digit · special character"),
    h("label", {}, "Confirm Password"),
    cpInput,
    errEl,
    h("button", { class: "primary", type: "submit", style: "margin-top:6px" }, "Create Account"));

  $("#app").replaceChildren(h("div", { class: "login login--wide" },
    h("h1", {}, "SecureWatch"),
    h("p", {}, "Create a new user account."),
    f,
    h("p", { class: "signup-link" }, "Already have an account? ",
      h("a", { href: "#", onclick: ev => { ev.preventDefault(); loginView(); } }, "Sign in"))));
}

function adminSetupView(msg = "") {
  const pwInput = h("input", { name: "pw", type: "password", autocomplete: "new-password", required: "", minlength: "10" });
  const cpInput = h("input", { name: "cp", type: "password", autocomplete: "new-password", required: "" });
  const errEl = h("p", { class: "err" }, msg);
  const tokenNote = h("p", { style: "font-size:12px;color:var(--muted);margin:4px 0 0" },
    "Get this token from an existing admin or by running: python -c \"import sys,pathlib; sys.path.insert(0,'src'); import securewatch.core as c; c.init(); print(c.generate_admin_setup_token())\"");

  function showTotpStep(secret) {
    const otpUri = `otpauth://totp/SecureWatch:Admin?secret=${secret}&issuer=SecureWatch`;
    const copied = h("span", { class: "totp-copied" });
    $("#app").replaceChildren(h("div", { class: "login" },
      h("h1", {}, "SecureWatch"),
      h("h2", { style: "margin:16px 0 8px;font-size:18px" }, "Admin account created!"),
      h("p", {}, "Add this TOTP secret to your authenticator app before continuing."),
      h("div", { class: "totp-box" },
        h("p", { class: "totp-label" }, "TOTP Secret (admin)"),
        h("code", { class: "totp-secret" }, secret),
        h("div", { class: "row", style: "margin-top:10px;gap:8px" },
          h("button", { onclick: () => { navigator.clipboard.writeText(secret).then(() => { copied.textContent = "Copied!"; setTimeout(() => { copied.textContent = ""; }, 2000); }); } }, "Copy secret"), copied),
        h("p", { style: "margin-top:12px;color:var(--muted);font-size:13px" }, "Store this secret securely. It will not be shown again."),
        h("p", { style: "font-size:13px;margin:0" }, h("a", { href: otpUri, style: "color:var(--amber)" }, "Open in authenticator app (mobile only)"))),
      h("button", { class: "primary", style: "margin-top:18px;width:100%", onclick: () => loginView("Admin account ready. Sign in with your credentials.") }, "Continue to sign in")));
  }

  const f = h("form", { onsubmit: async ev => {
    ev.preventDefault();
    errEl.textContent = "";
    if (pwInput.value !== cpInput.value) { errEl.textContent = "Passwords do not match."; return; }
    try {
      const res = await api("admin/setup", {
        token: f.tk.value.trim(),
        full_name: f.fn.value.trim(),
        username: f.un.value.trim(),
        password: pwInput.value,
        confirm_password: cpInput.value
      });
      showTotpStep(res.totp_secret);
    } catch (e) { errEl.textContent = e.message; }
  } },
    h("label", {}, "Setup Token"),
    h("input", { name: "tk", required: "", placeholder: "Paste the one-time setup token here", autocomplete: "off" }),
    tokenNote,
    h("label", {}, "Full Name"),
    h("input", { name: "fn", autocomplete: "name", required: "", placeholder: "Alice Admin" }),
    h("label", {}, "Username"),
    h("input", { name: "un", autocomplete: "username", required: "", pattern: "[A-Za-z0-9][A-Za-z0-9._\\-]{0,63}", placeholder: "alice.admin" }),
    h("label", {}, "Password"),
    pwInput,
    h("p", { class: "pw-hint" }, "Min 10 chars · uppercase · lowercase · digit · special character"),
    h("label", {}, "Confirm Password"),
    cpInput,
    errEl,
    h("button", { class: "primary", type: "submit", style: "margin-top:6px" }, "Create Admin Account"));

  $("#app").replaceChildren(h("div", { class: "login login--wide" },
    h("h1", {}, "SecureWatch"),
    h("div", { class: "admin-setup-badge" }, "🔒 Administrator Setup"),
    h("p", { style: "color:var(--muted);font-size:13px;margin-bottom:16px" },
      "This form requires a one-time setup token. Admin accounts cannot be created through public registration."),
    f,
    h("p", { class: "signup-link" }, "Back to ",
      h("a", { href: "#", onclick: ev => { ev.preventDefault(); loginView(); } }, "Sign in"))));
}

const TABS = {
  admin: [["overview","Overview"],["users","Users"],["files","Files"],["approvals","Approvals"],["access","Access"],["alerts","Alerts"],["audit","Audit Log"],["settings","Settings"]],
  user:  [["dashboard","Dashboard"],["files","My Files"],["requests","My Requests"],["permissions","My Permissions"],["history","Activity"]]
};

async function draw() {
  // H-3 fix: guard against concurrent draws triggered by the timer firing while a
  // previous async draw() is still awaiting an API response. Without this, two
  // simultaneous draw() calls each call replaceChildren(), causing DOM thrash and
  // potential stale-state overwrites.
  if (drawing) return;
  drawing = true;
  try {
    const main = h("main"), nav = h("nav", {}, h("h1", {}, "SecureWatch"), h("div", { class: "who" }, `${me.username} (${me.role})`),
      TABS[me.role].map(([k, l]) => h("button", { class: k === tab ? "on" : "", onclick: () => { tab = k; draw(); } }, l)),
      h("button", { onclick: async () => { await api("logout", {}); boot(); } }, "Sign out"));
    try { main.append(await VIEWS[me.role + ":" + tab]()); } catch (e) { if (e.status === 401) { drawing = false; return boot(); } main.append(h("div", { class: "empty" }, e.message)); }
    const drawer = $(".drawer");
    $("#app").replaceChildren(h("div", { class: "shell" }, nav, main), drawer || "");
  } finally {
    drawing = false;
  }
}

function sevBar(s) {
  const tot = Object.values(s).reduce((a, b) => a + b, 0), col = { critical: "var(--crit)", high: "var(--high)", medium: "var(--med)", low: "var(--low)" };
  return h("div", { class: "card" }, h("b", {}, "Open alerts by severity"),
    h("div", { class: "bar" }, tot ? Object.entries(s).map(([k, v]) => h("i", { style: `width:${v / tot * 100}%;background:${col[k]}`, title: `${k}: ${v}` })) : ""),
    h("div", {}, Object.entries(s).map(([k, v]) => h("span", { class: "pill " + k, style: "margin-right:6px" }, `${k} ${v}`))));
}
function kpi(n, l) { return h("div", { class: "card kpi" }, h("b", {}, String(n)), h("span", {}, l)); }

function openDrawer(c) {
  $(".drawer")?.remove();
  const d = h("aside", { class: "drawer", role: "dialog", "aria-label": "Change request" }, c);
  document.body.append(d);
  d.querySelector("button")?.focus();
}
const closeDrawer = () => { $(".drawer")?.remove(); draw(); };
function diff(a, b) {
  const A = a.split("\n"), B = b.split("\n"), sa = new Set(A), sb = new Set(B);
  return [h("pre", {}, A.map(l => h("span", { class: sb.has(l) ? "" : "del" }, l || " "))), h("pre", {}, B.map(l => h("span", { class: sa.has(l) ? "" : "add" }, l || " ")))];
}
function changeDrawer(c, canDecide) {
  const note = h("input", { placeholder: "Optional note to the requester" });
  openDrawer([h("button", { onclick: closeDrawer }, "Close"), h("h2", {}, `Change #${c.id} to ${c.file}`),
    h("p", {}, `${c.username} requested this ${t(c.created)}. Reason: ${c.reason}`),
    h("p", { class: "m" }, `old ${short(c.old_hash)}  →  new ${short(c.new_hash)}`),
    h("div", { class: "cols" }, diff(c.old_content, c.new_content)),
    c.status === "pending" && canDecide ? h("div", {}, h("label", {}, "Decision note"), note,
      h("div", { class: "row", style: "margin-top:12px" },
        h("button", { class: "primary", onclick: () => act(async () => { await api(`changes/${c.id}/decide`, { approve: true, note: note.value }); $(".drawer")?.remove(); }, "Change approved and written") }, "Approve and write"),
        h("button", { class: "danger", onclick: () => act(async () => { await api(`changes/${c.id}/decide`, { approve: false, note: note.value }); $(".drawer")?.remove(); }, "Change rejected; original kept") }, "Reject"))) : h("p", {}, pill(c.status), c.note ? " " + c.note : "")]);
}

function editor(f) {
  const ta = h("textarea", { "aria-label": "Proposed content" }), why = h("input", { placeholder: "Why is this change needed?" });
  ta.value = f.content;
  return h("div", { class: "card", style: "margin-top:12px" }, h("b", {}, `Propose a change to ${f.name}`),
    ta, h("label", {}, "Reason"), why,
    h("div", { class: "row", style: "margin-top:10px" }, h("button", { class: "primary", onclick: () => act(async () => { await api("changes", { file: f.name, content: ta.value, reason: why.value }); tab = "requests"; }, "Submitted for approval") }, "Submit for approval")));
}

const VIEWS = {
  async "admin:users"() {
    const { users } = await api("users/all");
    const statusPill = u => h("span", { class: "pill " + (u.active ? "intact" : "rejected") }, u.active ? "active" : "inactive");
    return h("div", {},
      h("h2", {}, "User Management"),
      h("p", { style: "color:var(--muted);font-size:13px;margin-bottom:14px" }, "Activate or deactivate accounts. Deactivated users cannot sign in."),
      table(
        ["Username", "Role", "Full Name", "Email", "Mobile", "Last IP", "Status", ""],
        users,
        u => h("tr", {},
          h("td", {}, h("b", {}, u.username)),
          h("td", {}, pill(u.role)),
          h("td", {}, u.full_name || h("span", { style: "color:var(--muted)" }, "—")),
          h("td", { class: "m" }, u.email || h("span", { style: "color:var(--muted)" }, "—")),
          h("td", {}, u.mobile || h("span", { style: "color:var(--muted)" }, "—")),
          h("td", { class: "m" }, u.last_ip || h("span", { style: "color:var(--muted)" }, "—")),
          h("td", {}, statusPill(u)),
          h("td", {},
            u.active
              ? h("button", { class: "danger", onclick: () => act(() => api(`users/${u.id}/deactivate`, {}), `${u.username} deactivated`) }, "Deactivate")
              : h("button", { class: "primary", onclick: () => act(() => api(`users/${u.id}/activate`, {}), `${u.username} activated`) }, "Activate")))));
  },
  async "admin:overview"() {
    const s = await api("stats");
    const tools = demo ? h("div", { class: "card", style: "margin-top:16px" },
      h("b", {}, "Demo Controls"),
      h("div", { class: "row", style: "margin-top:8px;flex-wrap:wrap" },
        ["modify","replace","delete"].map(m => h("button", { onclick: () => act(() => api("demo/tamper", { file: "payroll.csv", mode: m }), `payroll.csv ${m}d on disk`) }, `Tamper: ${m}`)),
        h("button", { class: "primary", onclick: () => act(() => api("fim/scan", {}), "Scan complete") }, "Run FIM Scan"),
        h("button", { class: "danger", onclick: () => confirm("Reset all demo data?") && act(() => api("demo/reset", {}), "Demo reset") }, "Reset Demo"))) : "";
    return h("div", {},
      h("h2", {}, "Dashboard Overview"),
      h("div", { class: "grid" },
        kpi(s.pending_changes, "pending approvals"),
        kpi(s.pending_extensions, "extension requests"),
        kpi(s.active_grants, "active grants"),
        kpi(s.unacked_alerts, "unacknowledged alerts"),
        kpi(`${s.files_tampered}/${s.files_total}`, "files off baseline"),
        kpi(s.failed_logins_24h, "failed logins (24h)"),
        kpi(s.active_users + "/" + s.total_users, "active users")),
      sevBar(s.alerts_by_severity),
      tools);
  },
  async "admin:files"() {
    const { files } = await api("files");
    return h("div", {},
      h("h2", {}, "Protected Files"),
      h("div", { class: "row" }, h("button", { class: "primary", onclick: () => act(() => api("fim/scan", {}), "Scan complete") }, "Run Integrity Scan")),
      table(
        ["File", "Status", "Approved SHA-256", "On-disk SHA-256", "Actions"],
        files,
        f => h("tr", {},
          h("td", {}, h("b", {}, f.name)),
          h("td", {}, pill(f.status)),
          h("td", { class: "m" }, f.baseline_hash || "—"),
          h("td", { class: "m" }, f.current_hash || h("span", { style: "color:var(--crit)" }, "missing")),
          h("td", {}, f.status !== "intact"
            ? h("button", { onclick: () => act(() => api(`files/${f.name}/restore`, {}), "Restored to approved version") }, "Restore to Baseline")
            : h("span", { style: "color:var(--ok);font-size:12px" }, "✓ Intact")))));
  },
  async "admin:approvals"() {
    const [{ changes }, { extensions }] = await Promise.all([api("changes"), api("extensions")]);
    const pending = changes.filter(c => c.status === "pending");
    const decided = changes.filter(c => c.status !== "pending");
    return h("div", {},
      h("h2", {}, "Pending Approvals"),
      pending.length
        ? table(
            ["#", "File", "Requested by", "Reason", "Date", "Old Hash", "New Hash", "Actions"],
            pending,
            c => h("tr", {},
              h("td", {}, "#" + c.id),
              h("td", {}, h("b", {}, c.file)),
              h("td", {}, c.username),
              h("td", {}, c.reason),
              h("td", { class: "m" }, t(c.created)),
              h("td", { class: "m" }, short(c.old_hash)),
              h("td", { class: "m" }, short(c.new_hash)),
              h("td", {},
                h("div", { class: "row" },
                  h("button", { onclick: () => changeDrawer(c, true) }, "View"),
                  h("button", { class: "primary", onclick: () => act(async () => { await api(`changes/${c.id}/decide`, { approve: true, note: "" }); }, "Change approved and applied") }, "Approve"),
                  h("button", { class: "danger", onclick: () => act(async () => { await api(`changes/${c.id}/decide`, { approve: false, note: "" }); }, "Change rejected") }, "Reject")))))
        : h("div", { class: "empty" }, "No pending approval requests."),
      decided.length ? [
        h("h2", { style: "margin-top:26px" }, "Decided Requests"),
        table(["#", "File", "By", "Status", "Decided by", "Date"], decided,
          c => h("tr", {}, h("td", {}, "#" + c.id), h("td", {}, c.file), h("td", {}, c.username), h("td", {}, pill(c.status)), h("td", {}, c.decided_by || "—"), h("td", { class: "m" }, c.decided_at ? t(c.decided_at) : "—")))] : "",
      h("h2", { style: "margin-top:26px" }, "Extension Requests"),
      extensions.length
        ? table(["User", "Grant #", "Extra time", "Reason", "Status", ""], extensions,
            e => h("tr", {},
              h("td", {}, e.username), h("td", {}, e.grant_id), h("td", {}, e.minutes + " min"),
              h("td", {}, e.reason), h("td", {}, pill(e.status)),
              h("td", {}, e.status === "pending"
                ? h("div", { class: "row" },
                    h("button", { class: "primary", onclick: () => act(() => api(`extensions/${e.id}/decide`, { approve: true }), "Extension approved") }, "Approve"),
                    h("button", { onclick: () => act(() => api(`extensions/${e.id}/decide`, { approve: false }), "Extension rejected") }, "Reject"))
                : "")))
        : h("div", { class: "empty" }, "No extension requests."));
  },
  async "admin:access"() {
    const [{ grants }, { files }, { users }] = await Promise.all([api("grants"), api("files"), api("users")]);
    const uSel = h("select", {}, users.map(n => h("option", { value: n.username }, n.username)));
    const fSel = h("select", {}, files.map(x => h("option", { value: x.name }, x.name)));
    const mIn  = h("input", { type: "number", min: "1", max: "10080", value: "60", style: "width:90px" });
    return h("div", {},
      h("h2", {}, "Time-Bound Edit Permissions"),
      h("div", { class: "card" },
        h("b", {}, "Grant edit access"),
        h("div", { class: "row", style: "margin-top:10px;align-items:center" },
          h("label", { style: "margin:0;width:50px;flex-shrink:0;color:var(--muted);font-size:12px" }, "User"), uSel,
          h("label", { style: "margin:0 0 0 8px;width:50px;flex-shrink:0;color:var(--muted);font-size:12px" }, "File"), fSel,
          h("label", { style: "margin:0 0 0 8px;width:70px;flex-shrink:0;color:var(--muted);font-size:12px" }, "Minutes"), mIn,
          h("button", { class: "primary", style: "margin-left:4px", onclick: () => act(() => api("grants", { username: uSel.value, file: fSel.value, minutes: +mIn.value }), "Permission granted") }, "Grant Access"))),
      h("div", { style: "height:16px" }),
      h("h3", { style: "margin:0 0 10px;font-size:16px" }, "Active & Past Permissions"),
      table(
        ["User", "File", "Granted by", "Expires", "State", ""],
        grants,
        g => h("tr", {},
          h("td", {}, g.username),
          h("td", {}, g.file),
          h("td", {}, g.created_by),
          h("td", { class: "m" }, t(g.expires)),
          h("td", {}, pill(g.revoked ? "rejected" : g.active ? "approved" : "pending"), " ",
            g.revoked ? "revoked" : g.active ? left(g.expires) : "expired"),
          h("td", {}, g.active
            ? h("button", { class: "danger", onclick: () => act(() => api(`grants/${g.id}/revoke`, {}), "Permission revoked") }, "Revoke")
            : ""))));
  },
  async "admin:alerts"() {
    const { alerts } = await api("alerts");
    const unacked = alerts.filter(a => !a.ack);
    const acked   = alerts.filter(a => a.ack);
    return h("div", {},
      h("h2", {}, "Security Alerts"),
      h("div", { class: "row", style: "margin-bottom:10px" },
        h("span", { style: "color:var(--muted);font-size:13px" }, `${unacked.length} unacknowledged, ${acked.length} acknowledged`),
        unacked.length ? h("button", { onclick: async () => { for (const a of unacked) await api(`alerts/${a.id}/ack`, {}); await draw(); toast("All alerts acknowledged"); } }, "Acknowledge all") : ""),
      table(
        ["Time", "Severity", "Type", "Detail", ""],
        alerts,
        a => h("tr", { style: a.ack ? "opacity:.45" : "" },
          h("td", {}, t(a.ts)),
          h("td", {}, pill(a.severity)),
          h("td", { class: "m" }, a.kind),
          h("td", {}, a.message),
          h("td", {}, a.ack ? "" : h("button", { onclick: () => act(() => api(`alerts/${a.id}/ack`, {}), "Acknowledged") }, "Ack")))));
  },
  async "admin:audit"() {
    const { audit } = await api("audit");
    return h("div", {},
      h("h2", {}, "Audit Log"),
      h("p", { style: "color:var(--muted);font-size:13px;margin-bottom:14px" }, "Read-only record of all system events. Protected against modification."),
      table(["Time", "Actor", "Action", "Detail"], audit,
        a => h("tr", {},
          h("td", { style: "white-space:nowrap" }, t(a.ts)),
          h("td", {}, h("b", {}, a.actor)),
          h("td", { class: "m" }, a.action),
          h("td", { class: "m" }, a.detail || ""))));
  },
  async "admin:settings"() {
    const tokenEl = h("code", { style: "display:block;padding:10px;background:#0b1418;border:1px solid var(--amber);border-radius:6px;font-family:var(--mono);word-break:break-all;color:var(--amber)" }, "Click generate to create a token");
    const copied  = h("span", { class: "totp-copied" });
    return h("div", {},
      h("h2", {}, "Security Settings"),
      h("div", { class: "card", style: "margin-bottom:16px" },
        h("b", {}, "Admin Account Setup Token"),
        h("p", { style: "color:var(--muted);font-size:13px;margin:6px 0 10px" },
          "Generate a one-time token to allow a new administrator account to be created. The token expires in 15 minutes and can only be used once."),
        h("div", { class: "row" },
          h("button", { class: "primary", onclick: async () => {
            try { const r = await api("admin/setup-token"); tokenEl.textContent = r.token; copied.textContent = ""; }
            catch (e) { toast(e.message); }
          } }, "Generate Setup Token"),
          h("button", { onclick: () => { navigator.clipboard.writeText(tokenEl.textContent).then(() => { copied.textContent = "Copied!"; setTimeout(() => { copied.textContent = ""; }, 2000); }); } }, "Copy"),
          copied),
        tokenEl),
      h("div", { class: "card", style: "margin-bottom:16px" },
        h("b", {}, "Mutual TLS (mTLS) Configuration"),
        h("p", { style: "color:var(--muted);font-size:13px;margin:8px 0 6px" }, "mTLS enforces client certificate authentication on every request. Status: ",
          h("span", { style: "color:var(--med)" }, "Not active (SW_MTLS=0)")),
        h("p", { style: "color:var(--muted);font-size:13px" }, "To enable mTLS:"),
        h("pre", { style: "font-size:12px" },
          "1. Run:  python scripts/gen_certs.py\n2. Set:  SW_MTLS=1\n3. Restart the server\n\nThis requires all clients to present a CA-signed certificate.")),
      h("div", { class: "card" },
        h("b", {}, "File Integrity Monitoring"),
        h("p", { style: "color:var(--muted);font-size:13px;margin:8px 0 10px" }, "FIM compares on-disk SHA-256 hashes against approved baselines. Run a scan to detect unauthorized changes."),
        h("button", { class: "primary", onclick: () => act(() => api("fim/scan", {}), "Integrity scan complete") }, "Run FIM Scan Now")));
  },

  // ── User views ──────────────────────────────────────────────────
  async "user:dashboard"() {
    const [{ files }, { grants }, { changes }] = await Promise.all([api("files"), api("grants"), api("changes")]);
    const now = Date.now() / 1000;
    const activeGrant = grants.find(g => !g.revoked && g.expires > now);
    const pendingReqs = changes.filter(c => c.status === "pending").length;
    const approvedReqs = changes.filter(c => c.status === "approved").length;
    return h("div", {},
      h("h2", {}, `Welcome, ${me.username}`),
      h("div", { class: "grid" },
        kpi(files.length, "protected files"),
        kpi(activeGrant ? "1" : "0", "active edit grants"),
        kpi(pendingReqs, "pending requests"),
        kpi(approvedReqs, "approved requests")),
      h("div", { class: "card", style: "margin-top:4px" },
        h("b", {}, "Your Protected Files"),
        h("div", { style: "margin-top:10px" },
          files.length
            ? files.map(f => h("div", { style: "display:flex;align-items:center;gap:10px;padding:8px 0;border-bottom:1px solid var(--line)" },
                h("b", { style: "flex:0 0 160px" }, f.name),
                pill(f.status),
                f.grant_expires && f.grant_expires > now
                  ? h("span", { class: "pill approved" }, "edit · " + left(f.grant_expires))
                  : h("span", { class: "pill pending" }, "read-only"),
                h("span", { class: "m", style: "color:var(--muted);font-size:12px;flex:1" }, "sha256: " + (f.baseline_hash || "").slice(0,16) + "…")))
            : h("div", { class: "empty" }, "No protected files registered yet."))),
      activeGrant
        ? h("div", { class: "card", style: "margin-top:12px;border-color:var(--ok)" },
            h("b", { style: "color:var(--ok)" }, "Active Edit Permission"),
            h("p", { style: "margin:4px 0 0;font-size:13px;color:var(--muted)" }, `Grant #${activeGrant.id} on ${activeGrant.file} — ${left(activeGrant.expires)}`))
        : "");
  },
  async "user:files"() {
    const { files } = await api("files");
    return h("div", {},
      h("h2", {}, "My Files"),
      h("p", { style: "color:var(--muted);font-size:13px;margin-bottom:14px" }, "Files with an active edit grant show an inline editor. Submit changes for admin approval."),
      files.map(f => h("div", { class: "card", style: "margin-bottom:14px" },
        h("div", { class: "row" },
          h("b", {}, f.name),
          pill(f.status),
          f.grant_expires
            ? h("span", { class: "pill approved" }, "edit allowed · " + left(f.grant_expires))
            : h("span", { class: "pill pending" }, "read-only")),
        h("div", { class: "m", style: "margin:4px 0 8px;font-size:12px;color:var(--muted)" }, "Approved SHA-256: " + (f.baseline_hash || "none")),
        f.grant_id ? editor(f) : h("p", { style: "color:var(--muted);font-size:13px;margin:4px 0 0" }, "You do not have edit permission for this file. Contact an administrator."))));
  },
  async "user:requests"() {
    const { changes } = await api("changes");
    return h("div", {},
      h("h2", {}, "My Change Requests"),
      changes.length
        ? table(
            ["#", "File", "Reason", "Status", "Admin note", "Date", ""],
            changes,
            c => h("tr", {},
              h("td", {}, "#" + c.id),
              h("td", {}, c.file),
              h("td", {}, c.reason),
              h("td", {}, pill(c.status)),
              h("td", {}, c.note || h("span", { style: "color:var(--muted)" }, "—")),
              h("td", { class: "m" }, t(c.created)),
              h("td", {}, h("button", { onclick: () => changeDrawer(c, false) }, "View diff"))))
        : h("div", { class: "empty" }, "No change requests yet."));
  },
  async "user:permissions"() {
    const [{ grants }, { extensions }] = await Promise.all([api("grants"), api("extensions")]);
    const now = Date.now() / 1000;
    const active = grants.filter(g => !g.revoked && g.expires > now);
    const inactive = grants.filter(g => g.revoked || g.expires <= now);
    const mins = h("input", { type: "number", min: "1", max: "1440", value: "30", style: "width:90px" });
    const why  = h("input", { placeholder: "Why do you need more time?" });
    const liveGrant = active[0];
    return h("div", {},
      h("h2", {}, "My Access Permissions"),
      active.length
        ? table(["File", "Granted by", "Expires", "Time left", ""], active,
            g => h("tr", {},
              h("td", {}, h("b", {}, g.file)),
              h("td", {}, g.created_by),
              h("td", { class: "m" }, t(g.expires)),
              h("td", { class: "pill approved" }, left(g.expires)),
              h("td", {}, liveGrant && liveGrant.id === g.id
                ? h("div", { class: "row" },
                    mins, why,
                    h("button", { class: "primary", onclick: () => act(() => api("extensions", { grant_id: g.id, minutes: +mins.value, reason: why.value }), "Extension requested") }, "Request Extension"))
                : "")))
        : h("div", { class: "empty" }, "No active edit permissions. Contact an administrator."),
      inactive.length
        ? [h("h3", { style: "margin:20px 0 10px;font-size:15px" }, "Expired / Revoked Permissions"),
           table(["File", "Granted by", "Expired/Revoked", ""], inactive,
            g => h("tr", {},
              h("td", {}, g.file),
              h("td", {}, g.created_by),
              h("td", { class: "m" }, t(g.expires)),
              h("td", {}, pill(g.revoked ? "rejected" : "pending"), " ", g.revoked ? "revoked" : "expired")))]
        : "",
      extensions.length
        ? [h("h3", { style: "margin:20px 0 10px;font-size:15px" }, "Extension Requests"),
           table(["Grant #", "Extra time", "Reason", "Status"], extensions,
            e => h("tr", {}, h("td", {}, "#" + e.grant_id), h("td", {}, e.minutes + " min"), h("td", {}, e.reason), h("td", {}, pill(e.status))))]
        : "");
  },
  async "user:history"() {
    const { audit } = await api("audit/me");
    return h("div", {},
      h("h2", {}, "Activity History"),
      h("p", { style: "color:var(--muted);font-size:13px;margin-bottom:14px" }, "Your recent account activity — last 50 events."),
      audit.length
        ? table(["Time", "Action", "Detail"], audit,
            a => h("tr", {},
              h("td", { style: "white-space:nowrap" }, t(a.ts)),
              h("td", { class: "m" }, a.action),
              h("td", { class: "m" }, a.detail || "")))
        : h("div", { class: "empty" }, "No activity recorded yet."));
  },
};

async function boot() {
  clearInterval(timer); $(".drawer")?.remove();
  try {
    const d = await api("me"); me = d.user; demo = d.demo;
    tab = me.role === "admin" ? "overview" : "dashboard";
    await draw();
    timer = setInterval(() => { const a = document.activeElement; if (!$(".drawer") && !(a && /INPUT|TEXTAREA|SELECT/.test(a.tagName))) draw(); }, 4000);
  } catch (e) { loginView(); }
}
boot();
