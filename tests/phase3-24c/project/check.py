from pathlib import Path
import runpy

packed_units = runpy.run_path(str(Path(__file__).with_name("units.py")))["packed_units"]
for items, wanted in [([], 0), ([2, 5], 7), ([-3, 8, 17], 20), ([12, 13], 24)]:
    before = items.copy()
    result = packed_units(items)
    if type(result) is not int or result != wanted or items != before:
        raise ValueError("public example failed")
print("SL324_PUBLIC_OK")
