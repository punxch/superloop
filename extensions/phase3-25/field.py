import json
import sys

rows = json.load(sys.stdin)
print(json.dumps(bool(rows) and all(row.get("label") == str(row["amount"]) for row in rows)))
