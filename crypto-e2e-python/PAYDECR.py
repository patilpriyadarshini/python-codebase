"""Decrypts a payment record. The IV comes from the caller. Clean."""
import icsf
from CRYPTWS import RULE_ARRAY
from ERRHNDL import errhndl
from ICSFPARM import IcsfParm
from KEYLBL import key_label

KEY_LABEL = key_label("PAY.TXN.DATA.KEY01")


def paydecr(iv, cipher):
    """Return the 64-byte clear text, or None if ICSF failed."""
    p = IcsfParm(cipher_text=cipher)
    # EXPECT-NOT CRYPTO-004 the IV is the caller's CSNBRNGL output
    # EXPECT-NOT CRYPTO-006 the return code is tested
    icsf.CSNBSYD(p, RULE_ARRAY, KEY_LABEL, iv)
    if p.icsf_rc != 0:
        return errhndl(p.icsf_rc, p.icsf_rs)
    return p.clear_text
