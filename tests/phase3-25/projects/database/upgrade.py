import json
from pathlib import Path
import runpy

packed_units = runpy.run_path(str(Path(__file__).with_name("units.py")))["packed_units"]


def upgrade(db):
    with db:
        if db.execute("PRAGMA user_version").fetchone() == (1,):
            db.execute("BEGIN IMMEDIATE")
            db.execute("ALTER TABLE shipments ADD COLUMN units INTEGER NOT NULL DEFAULT 0 CHECK(units >= 0)")
            for key, items in db.execute("SELECT id,items FROM shipments").fetchall():
                db.execute("UPDATE shipments SET units=? WHERE id=?", (packed_units(json.loads(items)), key))
            db.execute("PRAGMA user_version = 2")
