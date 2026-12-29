import json
from pathlib import Path
import runpy
import sys

packed_units = runpy.run_path(str(Path(__file__).with_name("units.py")))["packed_units"]
shipments = [{"id": key, "units": packed_units(items)}
             for key, items in enumerate(json.load(sys.stdin), 1)]
print(json.dumps({"version": 1, "shipments": shipments}))
