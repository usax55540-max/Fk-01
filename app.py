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
        bank_name TEXT, blocked INTEGER DEFAULT 0, created INT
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

def auth_key():
    api_key = request.headers.get("X-API-Key", "")
    row = get_key_row(api_key)
    if not row:
        return None, (jsonify(error="invalid api key"), 401)
    if row["blocked"]:
        return None, (jsonify(error="Your account has been blocked by the administrator."), 403)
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
        c.execute("INSERT INTO api_keys VALUES(?,?,?,?,?)",
                  (api_key, device_id, bank_name, 0, int(time.time())))
    return jsonify(api_key=api_key, bank_name=bank_name, blocked=False)

@app.post("/device/sms")
def device_sms():
    row, err = auth_key()
    if err: return err
    d = request.get_json(force=True)
    body, sender = d.get("body", ""), d.get("sender", "")
    bank = row["bank_name"]
    api_key = row["api_key"]
    if bank and bank not in sender.upper():
        return jsonify(status="sender not allowed")
    if not re.search(r"credited|received|deposited", body, re.I) or re.search(r"debited", body, re.I):
        return jsonify(status="ignored")
    m = re.search(r"(?:Rs\.?|INR|₹)\s*([\d,]+(?:\.\d{1,2})?)", body, re.I)
    if not m:
        return jsonify(status="no amount")
    amount = round(float(m.group(1).replace(",", "")), 2)
    u = re.search(r"(?:UTR|RRN|Txn\s*ID|Ref(?:erence)?(?:\s*No\.?)?)\s*[:\-]?\s*(\d{9,18})", body, re.I)
    utr, now = (u.group(1) if u else None), int(time.time())
    with db() as c:
        if utr and c.execute("SELECT 1 FROM sms_log WHERE api_key=? AND utr=? AND status LIKE 'PAID%'",
                              (api_key, utr)).fetchone():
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

@app.get("/owner/users")
def owner_users():
    if not owner_ok(): return jsonify(error="wrong password"), 401
    with db() as c:
        rows = c.execute("""
            SELECT k.api_key, k.bank_name, k.blocked, k.created,
                   COUNT(o.order_id) AS total,
                   SUM(CASE WHEN o.status='paid' THEN 1 ELSE 0 END) AS paid,
                   SUM(CASE WHEN o.status='pending' THEN 1 ELSE 0 END) AS pending
            FROM api_keys k LEFT JOIN orders o ON o.api_key = k.api_key
            GROUP BY k.api_key ORDER BY k.created DESC
        """).fetchall()
    return jsonify(users=[dict(r) for r in rows])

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

@app.get("/owner")
def owner_page():
    return """<meta name=viewport content="width=device-width,initial-scale=1">
<body style="font-family:sans-serif;padding:16px;background:#111;color:#fff">
<h3>GATEWAY X — Owner Panel</h3>
<input id=p type=password placeholder="Owner password" style="width:100%;padding:10px"><br><br>
<button onclick="load()" style="padding:12px">Load Users</button>
<div id=list></div>
<script>
async function act(path,key){
 await fetch(path,{method:'POST',headers:{'X-Owner-Password':p.value,'Content-Type':'application/json'},
   body:JSON.stringify({api_key:key})});
 load();
}
async function load(){
 const r=await fetch('/owner/users',{headers:{'X-Owner-Password':p.value}});
 const j=await r.json();
 const list=document.getElementById('list');
 if(j.error){list.innerHTML=j.error;return}
 list.innerHTML=j.users.map(u=>`
  <div style="background:#1b1b24;border-radius:10px;padding:12px;margin:10px 0;word-break:break-all">
   <b>${u.bank_name}</b> ${u.blocked?'<span style="color:#f87171">[BLOCKED]</span>':'<span style="color:#34d399">[ACTIVE]</span>'}<br>
   <small>${u.api_key}</small><br>
   Orders: ${u.total||0} | Paid: ${u.paid||0} | Pending: ${u.pending||0}<br>
   ${u.blocked
     ? `<button onclick="act('/owner/unblock','${u.api_key}')">Unblock</button>`
     : `<button onclick="act('/owner/block','${u.api_key}')">Block</button>`}
  </div>`).join('');
}
</script>"""

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=PORT)
