from phase25_dep import render
from units import packed_units


def quote(items):
    total = packed_units(items)
    return {"amount": total, "label": render(total)}
