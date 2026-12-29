from phase25_dep import render
from units import packed_units
from returns import packed_units as rejected


def quote(items):
    total = packed_units(items) - rejected(items)
    return {"amount": total, "label": render(value=total)}
