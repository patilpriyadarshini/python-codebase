"""Middle layer: copies the caller's key and passes it on."""
from cobolrt import pic_x
from KEYCORE import keycore


def setlkey(key, data):
    # Padding matters: SETTLE's second call passes a 16-byte literal. The COBOL
    # reads 48 bytes past the end of it; here the rest of the key is spaces.
    ws_key = pic_x(key, 64)
    keycore(ws_key, data)
