"""Encrypts a payment record with AES-CBC under a CKDS key label and a fresh
IV, and tests every return code. Clean.
"""
import icsf
from CRYPTWS import RULE_ARRAY
from ERRHNDL import errhndl
from ICSFPARM import IcsfParm
from KEYLBL import key_label

KEY_LABEL = key_label("PAY.TXN.DATA.KEY01")


def payencr(text):
    """Return the 64-byte ciphertext, or None if ICSF failed.

    As in the COBOL, the IV is not returned, so the caller cannot decrypt.
    """
    p = IcsfParm(clear_text=text)
    iv_area = icsf.CSNBRNGL(p)
    if p.icsf_rc != 0:
        return errhndl(p.icsf_rc, p.icsf_rs)
    # EXPECT-NOT CRYPTO-003 the key is a CKDS label
    # EXPECT-NOT CRYPTO-004 the IV comes from CSNBRNGL
    icsf.CSNBSYE(p, RULE_ARRAY, KEY_LABEL, iv_area)
    if p.icsf_rc != 0:
        return errhndl(p.icsf_rc, p.icsf_rs)
    return p.cipher_text
