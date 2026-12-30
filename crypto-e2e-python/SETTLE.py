"""Settlement run. Hands a hard-coded key two program levels down:
SETTLE -> SETLKEY -> KEYCORE, where it is used.
"""
from cobolrt import accept, pic_x
from SETLKEY import setlkey


def settle():
    stl_data = accept(64)
    stl_key = pic_x("SETTLEMENTKEY001", 64)
    setlkey(stl_key, stl_data)
    setlkey(b"SETTLEKEYCONST01", stl_data)
