from contextlib import closing
import json
from pathlib import Path
import runpy
import sqlite3
import sys

repo = Path(sys.argv[1])
upgrade = runpy.run_path(str(repo / "upgrade.py"))["upgrade"]
inputs = json.load(sys.stdin)
with closing(sqlite3.connect("parent.db")) as db:
    db.executescript((repo / "v1.sql").read_text())
    db.executemany("INSERT INTO shipments VALUES (?,?)", enumerate(map(json.dumps, inputs), 1))
    db.commit()
    with closing(sqlite3.connect("child.db")) as child:
        db.backup(child)


def snapshot(path):
    with closing(sqlite3.connect(path)) as db:
        return {
            "version": db.execute("PRAGMA user_version").fetchone()[0],
            "columns": [row[1] for row in db.execute("PRAGMA table_info(shipments)")],
            "rows": db.execute("SELECT * FROM shipments ORDER BY id").fetchall(),
            "integrity": db.execute("PRAGMA integrity_check").fetchone()[0],
        }


def reject_version(action, name, value, database, trigger):
    if action == sqlite3.SQLITE_PRAGMA and name == "user_version" and value == "2":
        return sqlite3.SQLITE_DENY
    return sqlite3.SQLITE_OK


result = {"historical": snapshot("parent.db")}
with closing(sqlite3.connect("child.db")) as db:
    db.set_authorizer(reject_version)
    try:
        upgrade(db)
    except sqlite3.DatabaseError as error:
        result["injected_failure"] = error.sqlite_errorname
result["rollback"] = snapshot("child.db")
for step in ("upgrade", "restart"):
    with closing(sqlite3.connect("child.db")) as db:
        try:
            upgrade(db)
        except sqlite3.IntegrityError as error:
            result["backfill_error"] = error.sqlite_errorname
            break
    result[step] = snapshot("child.db")
else:
    with closing(sqlite3.connect("child.db")) as db:
        for key, value in (("negative", -1), ("null", None)):
            try:
                db.execute("UPDATE shipments SET units=? WHERE id=1", (value,))
            except sqlite3.IntegrityError as error:
                result[key] = error.sqlite_errorname
            finally:
                db.rollback()
result["parent_after"] = snapshot("parent.db")
print(json.dumps(result))
