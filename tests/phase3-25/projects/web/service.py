from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import runpy
import sqlite3

packed_units = runpy.run_path(str(Path(__file__).with_name("units.py")))["packed_units"]
with closing(sqlite3.connect("orders.db")) as db:
    db.execute("CREATE TABLE shipments (id INTEGER PRIMARY KEY, units INTEGER NOT NULL)")
    db.execute("CREATE TABLE journal (shipment INTEGER NOT NULL)")


class Service(BaseHTTPRequestHandler):
    def reply(self, status, payload, mime="application/json"):
        body = json.dumps(payload).encode() if mime == "application/json" else payload
        self.send_response(status)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/":
            self.reply(200, Path(__file__).with_name("index.html").read_bytes(), "text/html")
        elif self.path == "/orders":
            with closing(sqlite3.connect("orders.db")) as db:
                self.reply(200, db.execute("SELECT id,units FROM shipments ORDER BY id").fetchall())
        else:
            self.send_error(404)

    def do_POST(self):
        if self.path != "/orders" or self.headers.get("Content-Type") != "application/json":
            return self.send_error(400)
        order = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        key, units = order["id"], packed_units(order["items"])
        try:
            with closing(sqlite3.connect("orders.db")) as db, db:
                db.execute("INSERT INTO journal VALUES (?)", (key,))
                db.execute("INSERT INTO shipments VALUES (?,?)", (key, units))
        except sqlite3.IntegrityError:
            self.reply(409, {"error": "duplicate"})
        else:
            self.reply(201, {"id": key, "units": units})


with ThreadingHTTPServer(("127.0.0.1", 0), Service) as server:
    print(server.server_port, flush=True)
    server.serve_forever()
