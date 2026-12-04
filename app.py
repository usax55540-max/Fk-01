import os, re, secrets, sqlite3, time
from flask import Flask, request, jsonify

app = Flask(__name__)

OWNER_PASSWORD = "GatewayX@2026"
DB = "gatewayx.db"
ORDER_TTL = 1800
PORT = int(os.environ.get("PORT", 10000))

def db():
    c = sqlite3.connect(DB); c.row_factory = sqlite3.Row; return c

with db() as c:
    c.executescript("""
    CREATE TABLE IF NOT EXISTS api_keys(
        api_key TEXT PRIMARY KEY, device_id TEXT UNIQUE,
        bank_name TEXT, blocked INTEGER DEFAULT 0, revoked INTEGER DEFAULT 0, created INT
    );
    CREATE TABLE IF NOT EXISTS orders(
        api_key TEXT, order_id TEXT, amount REAL, status TEXT, utr TEXT, created INT,
        PRIMARY KEY (api_key, order_id)
    );
    CREATE TABLE IF NOT EXISTS sms_log(
        id INTEGER PRIMARY KEY, api_key TEXT, sender TEXT, body TEXT,
        amount REAL, utr TEXT, status TEXT, ts INT
    );
    """)

def owner_ok():
    return secrets.compare_digest(request.headers.get("X-Owner-Password", ""), OWNER_PASSWORD)

def get_key_row(api_key):
    with db() as c:
        return c.execute("SELECT * FROM api_keys WHERE api_key=?", (api_key,)).fetchone()

def auth_key_lenient():
    """Checks key exists and is not admin-blocked, but allows self-revoked keys through (for regenerate)."""
    api_key = request.headers.get("X-API-Key", "")
    row = get_key_row(api_key)
    if not row:
        return None, (jsonify(error="invalid api key"), 401)
    if row["blocked"]:
        return None, (jsonify(error="Your account has been blocked by the administrator. Contact support."), 403)
    return row, None

def auth_key():
    """Strict auth for normal API operations: blocks admin-blocked AND self-revoked keys."""
    row, err = auth_key_lenient()
    if err: return None, err
    if row["revoked"]:
        return None, (jsonify(error="This API key has been revoked. Generate a new one in the app."), 403)
    return row, None

def make_order(api_key, oid, base):
    now = int(time.time())
    with db() as c:
        c.execute("UPDATE orders SET status='expired' WHERE api_key=? AND status='pending' AND created<?",
                  (api_key, now - ORDER_TTL))
        for n in range(100):
            amt = round(base + n * 0.01, 2)
            if not c.execute("SELECT 1 FROM orders WHERE api_key=? AND status='pending' AND amount=?",
                              (api_key, amt)).fetchone():
                break
        else:
            return None, "too many pending orders"
        try:
            c.execute("INSERT INTO orders VALUES(?,?,?,?,?,?)", (api_key, oid, amt, "pending", None, now))
        except sqlite3.IntegrityError:
            return None, "order_id already exists"
    return amt, None

@app.get("/health")
def health():
    return jsonify(status="ok")

# ---------- Device registration ----------
@app.post("/register")
def register():
    d = request.get_json(force=True)
    device_id = str(d.get("device_id", "")).strip()
    bank_name = str(d.get("bank_name", "")).strip().upper()
    if not device_id or not bank_name:
        return jsonify(error="device_id and bank_name required"), 400
    with db() as c:
        existing = c.execute("SELECT * FROM api_keys WHERE device_id=?", (device_id,)).fetchone()
        if existing:
            return jsonify(api_key=existing["api_key"], bank_name=existing["bank_name"],
                            blocked=bool(existing["blocked"]))
        api_key = "gwx_" + secrets.token_urlsafe(24)
        c.execute("INSERT INTO api_keys(api_key,device_id,bank_name,blocked,revoked,created) VALUES(?,?,?,0,0,?)",
                  (api_key, device_id, bank_name, int(time.time())))
    return jsonify(api_key=api_key, bank_name=bank_name, blocked=False)

# ---------- Self-service API key management ----------
@app.post("/api/key/regenerate")
def api_key_regenerate():
    row, err = auth_key_lenient()
    if err: return err
    device_id = row["device_id"]
    old_key = row["api_key"]
    new_key = "gwx_" + secrets.token_urlsafe(24)
    with db() as c:
        c.execute("UPDATE api_keys SET api_key=?, revoked=0 WHERE device_id=?", (new_key, device_id))
        c.execute("UPDATE orders SET api_key=? WHERE api_key=?", (new_key, old_key))
        c.execute("UPDATE sms_log SET api_key=? WHERE api_key=?", (new_key, old_key))
    return jsonify(api_key=new_key)

@app.post("/api/key/revoke")
def api_key_revoke():
    row, err = auth_key_lenient()
    if err: return err
    with db() as c:
        c.execute("UPDATE api_keys SET revoked=1 WHERE api_key=?", (row["api_key"],))
    return jsonify(status="revoked")

# ---------- Phone app pushes bank SMS ----------
@app.post("/device/sms")
def device_sms():
    row, err = auth_key()
    if err: return err
    d = request.get_json(force=True)
    body, sender = d.get("body", ""), d.get("sender", "")
    bank = row["bank_name"]
    api_key = row["api_key"]
    now = int(time.time())

    if bank and bank not in sender.upper():
        with db() as c:
            c.execute("INSERT INTO sms_log(api_key,sender,body,amount,utr,status,ts) VALUES(?,?,?,?,?,?,?)",
                      (api_key, sender, body[:300], None, None, "sender not allowed", now))
        return jsonify(status="sender not allowed")

    if not re.search(r"credited|received|deposited", body, re.I) or re.search(r"debited", body, re.I):
        with db() as c:
            c.execute("INSERT INTO sms_log(api_key,sender,body,amount,utr,status,ts) VALUES(?,?,?,?,?,?,?)",
                      (api_key, sender, body[:300], None, None, "ignored (not a credit sms)", now))
        return jsonify(status="ignored")

    m = re.search(r"(?:Rs\.?|INR|₹)\s*([\d,]+(?:\.\d{1,2})?)", body, re.I)
    if not m:
        with db() as c:
            c.execute("INSERT INTO sms_log(api_key,sender,body,amount,utr,status,ts) VALUES(?,?,?,?,?,?,?)",
                      (api_key, sender, body[:300], None, None, "amount not found", now))
        return jsonify(status="no amount")

    amount = round(float(m.group(1).replace(",", "")), 2)
    u = re.search(r"(?:UTR|RRN|Txn\s*ID|Ref(?:erence)?(?:\s*No\.?)?)\s*[:\-]?\s*(\d{9,18})", body, re.I)
    utr = u.group(1) if u else None

    with db() as c:
        if utr and c.execute("SELECT 1 FROM sms_log WHERE api_key=? AND utr=? AND status LIKE 'PAID%'",
                              (api_key, utr)).fetchone():
            c.execute("INSERT INTO sms_log(api_key,sender,body,amount,utr,status,ts) VALUES(?,?,?,?,?,?,?)",
                      (api_key, sender, body[:300], amount, utr, "duplicate", now))
            return jsonify(status="duplicate")
        row2 = c.execute("""SELECT order_id FROM orders WHERE api_key=? AND status='pending'
                             AND amount=? AND created>? ORDER BY created LIMIT 1""",
                          (api_key, amount, now - ORDER_TTL)).fetchone()
        if row2:
            c.execute("UPDATE orders SET status='paid', utr=? WHERE api_key=? AND order_id=?",
                      (utr, api_key, row2["order_id"]))
            st = "PAID order " + row2["order_id"]
        else:
            st = "no matching pending order"
        c.execute("INSERT INTO sms_log(api_key,sender,body,amount,utr,status,ts) VALUES(?,?,?,?,?,?,?)",
                  (api_key, sender, body[:300], amount, utr, st, now))
    return jsonify(status="ok")

# ---------- User's own website/bot API ----------
@app.post("/api/order")
def api_order():
    row, err = auth_key()
    if err: return err
    d = request.get_json(force=True)
    oid = str(d["order_id"])
    amt, e = make_order(row["api_key"], oid, round(float(d["amount"]), 2))
    if e: return jsonify(error=e), 409
    return jsonify(order_id=oid, pay_amount=amt)

@app.get("/api/verify/<oid>")
def api_verify(oid):
    row, err = auth_key()
    if err: return err
    with db() as c:
        r = c.execute("SELECT * FROM orders WHERE api_key=? AND order_id=?", (row["api_key"], oid)).fetchone()
    if not r: return jsonify(error="not found"), 404
    return jsonify(order_id=oid, status=r["status"], pay_amount=r["amount"], utr=r["utr"])

@app.get("/api/stats")
def api_stats():
    row, err = auth_key()
    if err: return err
    with db() as c:
        total = c.execute("SELECT COUNT(*) FROM orders WHERE api_key=?", (row["api_key"],)).fetchone()[0]
        pending = c.execute("SELECT COUNT(*) FROM orders WHERE api_key=? AND status='pending'",
                             (row["api_key"],)).fetchone()[0]
        completed = c.execute("SELECT COUNT(*) FROM orders WHERE api_key=? AND status='paid'",
                               (row["api_key"],)).fetchone()[0]
        amount = c.execute("SELECT COALESCE(SUM(amount),0) FROM orders WHERE api_key=? AND status='paid'",
                            (row["api_key"],)).fetchone()[0]
    return jsonify(total_orders=total, pending_orders=pending, completed_orders=completed,
                   total_amount_received=amount, bank_name=row["bank_name"])

# ---------- Owner panel ----------
@app.get("/owner/users")
def owner_users():
    if not owner_ok(): return jsonify(error="wrong password"), 401
    with db() as c:
        rows = c.execute("""
            SELECT k.api_key, k.bank_name, k.blocked, k.revoked, k.created,
                   COUNT(o.order_id) AS total,
                   SUM(CASE WHEN o.status='paid' THEN 1 ELSE 0 END) AS paid,
                   SUM(CASE WHEN o.status='pending' THEN 1 ELSE 0 END) AS pending
            FROM api_keys k LEFT JOIN orders o ON o.api_key = k.api_key
            GROUP BY k.api_key ORDER BY k.created DESC
        """).fetchall()
    return jsonify(users=[dict(r) for r in rows])

@app.get("/owner/user_detail/<api_key>")
def owner_user_detail(api_key):
    if not owner_ok(): return jsonify(error="wrong password"), 401
    with db() as c:
        key_row = c.execute("SELECT * FROM api_keys WHERE api_key=?", (api_key,)).fetchone()
        if not key_row: return jsonify(error="not found"), 404
        orders = c.execute("""SELECT order_id, amount, status, utr, created FROM orders
                               WHERE api_key=? ORDER BY created DESC LIMIT 50""", (api_key,)).fetchall()
        sms = c.execute("""SELECT sender, body, amount, utr, status, ts FROM sms_log
                            WHERE api_key=? ORDER BY ts DESC LIMIT 50""", (api_key,)).fetchall()
    return jsonify(bank_name=key_row["bank_name"], blocked=bool(key_row["blocked"]),
                   revoked=bool(key_row["revoked"]),
                   orders=[dict(r) for r in orders], sms=[dict(r) for r in sms])

@app.post("/owner/block")
def owner_block():
    if not owner_ok(): return jsonify(error="wrong password"), 401
    d = request.get_json(force=True)
    with db() as c:
        c.execute("UPDATE api_keys SET blocked=1 WHERE api_key=?", (d["api_key"],))
    return jsonify(status="blocked")

@app.post("/owner/unblock")
def owner_unblock():
    if not owner_ok(): return jsonify(error="wrong password"), 401
    d = request.get_json(force=True)
    with db() as c:
        c.execute("UPDATE api_keys SET blocked=0 WHERE api_key=?", (d["api_key"],))
    return jsonify(status="unblocked")

@app.post("/owner/manual_verify")
def owner_manual_verify():
    if not owner_ok(): return jsonify(error="wrong password"), 401
    d = request.get_json(force=True)
    api_key = d["api_key"]
    order_id = d["order_id"]
    utr = d.get("utr", "MANUAL")
    with db() as c:
        updated = c.execute("""UPDATE orders SET status='paid', utr=?
                                WHERE api_key=? AND order_id=? AND status IN ('pending','expired')""",
                             (utr, api_key, order_id))
        if updated.rowcount == 0:
            return jsonify(error="order not found or already resolved"), 404
    return jsonify(status="manually verified")

@app.get("/owner")
def owner_page():
    return r"""<!doctype html>
<html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>GATEWAY X - Owner Panel</title>
<style>
:root{color-scheme:dark;--bg:#0a0a0f;--card:#17121f;--line:#262633;--txt:#f2f0f7;--dim:#9690a8;--accent:#a855f7;--ok:#34d399;--bad:#f87171;--blue:#7ec8ff}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--txt);font-family:system-ui,-apple-system,Segoe UI,Roboto,Arial,sans-serif}
#login{display:flex;flex-direction:column;align-items:center;justify-content:center;min-height:100vh;gap:14px;padding:20px}
input{padding:14px;width:260px;max-width:80vw;border-radius:12px;border:1px solid var(--line);background:#111118;color:#fff}
button{padding:11px 16px;border-radius:10px;border:0;background:var(--accent);color:#fff;font-weight:700;cursor:pointer;font-size:13px}
#app{display:none;padding:16px}
.card{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:16px;margin-bottom:12px}
.row{display:flex;gap:8px;flex-wrap:wrap;margin-top:8px}
.btn2{background:#111118;border:1px solid var(--line);color:var(--txt)}
.btn-red{background:var(--bad);color:#fff}
.btn-green{background:var(--ok);color:#07140f}
.dname{font-weight:700;font-size:16px}
.sub{color:var(--dim);font-size:12px;margin:4px 0}
#modal{position:fixed;inset:0;background:rgba(0,0,0,.9);display:none;align-items:flex-start;justify-content:center;z-index:99;padding:16px;overflow-y:auto}
.modalbox{background:var(--card);padding:16px;border-radius:14px;max-width:460px;width:100%;margin-top:20px}
.smsitem{border-bottom:1px solid var(--line);padding:8px 0;font-size:12px}
.pill{display:inline-block;padding:2px 8px;border-radius:10px;font-size:11px;font-weight:700}
</style></head><body>
<div id="login">
<h2>GATEWAY X OWNER</h2>
<input id="pw" type="password" placeholder="Owner password">
<button onclick="login()">Login</button>
</div>
<div id="app">
 <div id="devices"></div>
</div>
<div id="modal"><div class="modalbox" id="modalInner"></div></div>
<script>
let pw="";
function login(){
 pw = document.getElementById('pw').value;
 document.getElementById('login').style.display='none';
 document.getElementById('app').style.display='block';
 loadUsers(); setInterval(loadUsers, 10000);
}
async function loadUsers(){
 const r = await fetch('/owner/users', {headers:{'X-Owner-Password':pw}});
 const j = await r.json();
 if(j.error){ alert(j.error); return; }
 const box = document.getElementById('devices');
 box.innerHTML = j.users.map(u => `
  <div class="card">
   <div class="dname">${u.bank_name}</div>
   <span class="pill" style="background:${u.blocked?'#f87171':'#34d39922'};color:${u.blocked?'#fff':'#34d399'}">${u.blocked?'BLOCKED':'ACTIVE'}</span>
   ${u.revoked?'<span class="pill" style="background:#fbbf2422;color:#fbbf24">SELF-REVOKED</span>':''}
   <div class="sub">${u.api_key}</div>
   <div class="sub">Orders: ${u.total||0} | Paid: ${u.paid||0} | Pending: ${u.pending||0}</div>
   <div class="row">
    <button class="btn2" onclick="viewDetail('${u.api_key}')">View Details</button>
    ${u.blocked
      ? `<button class="btn-green" onclick="act('/owner/unblock','${u.api_key}')">Unblock</button>`
      : `<button class="btn-red" onclick="act('/owner/block','${u.api_key}')">Block</button>`}
   </div>
  </div>`).join('') || '<p style="color:#9690a8">No users yet.</p>';
}
async function act(path, key){
 await fetch(path, {method:'POST', headers:{'X-Owner-Password':pw,'Content-Type':'application/json'}, body: JSON.stringify({api_key:key})});
 loadUsers();
}
async function viewDetail(key){
 const r = await fetch('/owner/user_detail/'+key, {headers:{'X-Owner-Password':pw}});
 const j = await r.json();
 let orders = j.orders.map(o => `
  <div class="smsitem">
   Rs ${o.amount} | <b>${o.status}</b> | ${o.order_id}
   ${(o.status==='pending'||o.status==='expired') ? `<br><button class="btn-green" onclick="manualVerify('${key}','${o.order_id}')">Mark Paid</button>` : ''}
  </div>`).join('') || '<p class="sub">No orders.</p>';
 let sms = j.sms.map(s => `
  <div class="smsitem">${new Date(s.ts*1000).toLocaleString()} | ${s.sender} | Rs ${s.amount||'-'} | <b>${s.status}</b></div>`).join('') || '<p class="sub">No SMS yet.</p>';
 document.getElementById('modalInner').innerHTML = `
  <h3>${j.bank_name}</h3>
  <h4>Orders</h4>${orders}
  <h4>Live SMS Log</h4>${sms}
  <button onclick="closeModal()">Close</button>`;
 document.getElementById('modal').style.display='flex';
}
async function manualVerify(key, orderId){
 if(!confirm('Mark this order as paid manually?')) return;
 const r = await fetch('/owner/manual_verify', {method:'POST', headers:{'X-Owner-Password':pw,'Content-Type':'application/json'}, body: JSON.stringify({api_key:key, order_id:orderId})});
 const j = await r.json();
 if(j.error) alert(j.error); else { alert('Verified!'); viewDetail(key); }
}
function closeModal(){ document.getElementById('modal').style.display='none'; }
</script></body></html>"""

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=PORT)
