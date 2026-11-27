"""llave-temporal: concesiones temporales de acceso a datos personales, con registro auditable.

Un dueño guarda registros (peso, pasos, comidas), crea una llave que da acceso a una parte de
ellos por un tiempo limitado, y cada acción queda en un registro encadenado por hash: quien
edite o borre una línea rompe la cadena y `verify` lo detecta. Solo biblioteca estándar.
"""
import argparse, hashlib, html, http.server, json, os, secrets, sqlite3, sys, time

SCHEMA = """
CREATE TABLE IF NOT EXISTS records(id INTEGER PRIMARY KEY, kind TEXT NOT NULL, day TEXT NOT NULL, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS grants(id TEXT PRIMARY KEY, token_hash TEXT NOT NULL, kinds TEXT NOT NULL,
  day_from TEXT, day_to TEXT, label TEXT, expires REAL NOT NULL, revoked INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS audit(seq INTEGER PRIMARY KEY, ts REAL NOT NULL, event TEXT NOT NULL,
  grant_id TEXT, detail TEXT, prev TEXT NOT NULL, hash TEXT NOT NULL);
"""

def connect(path):
    db = sqlite3.connect(path)
    db.row_factory = sqlite3.Row
    db.executescript(SCHEMA)
    return db

def _digest(prev, ts, event, grant_id, detail):
    return hashlib.sha256(json.dumps([prev, float(ts), event, grant_id, detail]).encode()).hexdigest()

def log(db, event, grant_id=None, detail="", now=None):
    ts = now if now is not None else time.time()
    row = db.execute("SELECT hash FROM audit ORDER BY seq DESC LIMIT 1").fetchone()
    prev = row["hash"] if row else "0" * 64
    db.execute("INSERT INTO audit(ts,event,grant_id,detail,prev,hash) VALUES(?,?,?,?,?,?)",
               (ts, event, grant_id, detail, prev, _digest(prev, ts, event, grant_id, detail)))
    db.commit()

def verify(db):
    """Devuelve (True, n) si la cadena está íntegra, o (False, seq_roto)."""
    prev, n = "0" * 64, 0
    for r in db.execute("SELECT * FROM audit ORDER BY seq"):
        if r["prev"] != prev or r["hash"] != _digest(prev, r["ts"], r["event"], r["grant_id"], r["detail"]):
            return False, r["seq"]
        prev, n = r["hash"], n + 1
    return True, n

def add_record(db, kind, day, value):
    db.execute("INSERT INTO records(kind,day,value) VALUES(?,?,?)", (kind, day, str(value)))
    db.commit()

def create_grant(db, kinds, hours=1.0, day_from=None, day_to=None, label="", now=None):
    now = now if now is not None else time.time()
    token, gid = secrets.token_urlsafe(24), secrets.token_hex(4)
    db.execute("INSERT INTO grants VALUES(?,?,?,?,?,?,?,0)",
               (gid, hashlib.sha256(token.encode()).hexdigest(), ",".join(kinds), day_from, day_to, label, now + hours * 3600))
    log(db, "grant_created", gid, json.dumps({"kinds": kinds, "hours": hours, "from": day_from, "to": day_to, "label": label}), now)
    return gid, token

def revoke(db, gid, now=None):
    db.execute("UPDATE grants SET revoked=1 WHERE id=?", (gid,))
    log(db, "grant_revoked", gid, "", now)

def view(db, token, who="", now=None):
    """Devuelve los registros que la llave permite, o None. Todo intento queda en el registro."""
    now = now if now is not None else time.time()
    g = db.execute("SELECT * FROM grants WHERE token_hash=?", (hashlib.sha256(token.encode()).hexdigest(),)).fetchone()
    if g is None:
        log(db, "view_denied_unknown", None, who, now)
        return None
    if g["revoked"] or now > g["expires"]:
        log(db, "view_denied_revoked" if g["revoked"] else "view_denied_expired", g["id"], who, now)
        return None
    kinds = g["kinds"].split(",")
    q = "SELECT kind,day,value FROM records WHERE kind IN (%s)" % ",".join("?" * len(kinds))
    args = list(kinds)
    if g["day_from"]: q += " AND day>=?"; args.append(g["day_from"])
    if g["day_to"]: q += " AND day<=?"; args.append(g["day_to"])
    rows = [dict(r) for r in db.execute(q + " ORDER BY day,kind", args)]
    log(db, "viewed", g["id"], json.dumps({"who": who, "records": len(rows)}), now)
    return {"label": g["label"], "expires": g["expires"], "records": rows}

def render(data):
    rows = "".join("<tr><td>%s</td><td>%s</td><td>%s</td></tr>" % (html.escape(r["day"]), html.escape(r["kind"]), html.escape(r["value"])) for r in data["records"])
    left = max(0, int(data["expires"] - time.time()) // 60)
    return ("<!doctype html><meta charset=utf-8><title>Acceso temporal</title><h1>%s</h1>"
            "<p>Este acceso vence en %d minutos y queda registrado.</p>"
            "<table border=1 cellpadding=4><tr><th>Día</th><th>Tipo</th><th>Valor</th></tr>%s</table>") % (html.escape(data["label"] or "Datos compartidos"), left, rows)

def make_handler(db_path):
    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            parts = self.path.strip("/").split("/")
            data = view(connect(db_path), parts[1], self.client_address[0]) if len(parts) == 2 and parts[0] == "v" else None
            body = render(data).encode() if data else b"<!doctype html><meta charset=utf-8><p>Acceso no valido o vencido."
            self.send_response(200 if data else 403)
            self.send_header("Content-Type", "text/html; charset=utf-8"); self.send_header("Cache-Control", "no-store")
            self.end_headers(); self.wfile.write(body)
        def log_message(self, *a): pass
    return H

def main(argv=None):
    ap = argparse.ArgumentParser(prog="llave")
    ap.add_argument("--db", default=os.environ.get("LLAVE_DB", "llave.db"))
    sub = ap.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("add"); a.add_argument("kind"); a.add_argument("day"); a.add_argument("value")
    g = sub.add_parser("grant"); g.add_argument("--kinds", required=True); g.add_argument("--hours", type=float, default=1.0)
    g.add_argument("--from", dest="day_from"); g.add_argument("--to", dest="day_to"); g.add_argument("--label", default=""); g.add_argument("--base", default="http://localhost:8808")
    r = sub.add_parser("revoke"); r.add_argument("id")
    sub.add_parser("audit"); sub.add_parser("verify")
    s = sub.add_parser("serve"); s.add_argument("--port", type=int, default=8808); s.add_argument("--host", default="127.0.0.1")
    n = ap.parse_args(argv); db = connect(n.db)
    if n.cmd == "add": add_record(db, n.kind, n.day, n.value)
    elif n.cmd == "grant":
        gid, tok = create_grant(db, n.kinds.split(","), n.hours, n.day_from, n.day_to, n.label)
        print("id %s\n%s/v/%s" % (gid, n.base, tok))
    elif n.cmd == "revoke": revoke(db, n.id)
    elif n.cmd == "audit":
        for e in db.execute("SELECT * FROM audit ORDER BY seq"):
            print(time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(e["ts"])), e["event"], e["grant_id"] or "-", e["detail"])
    elif n.cmd == "verify":
        ok, x = verify(db); print("cadena íntegra, %d eventos" % x if ok else "CADENA ROTA en el evento %d" % x); return 0 if ok else 1
    elif n.cmd == "serve":
        print("sirviendo en http://%s:%d" % (n.host, n.port)); http.server.ThreadingHTTPServer((n.host, n.port), make_handler(n.db)).serve_forever()
    return 0

if __name__ == "__main__":
    sys.exit(main())
