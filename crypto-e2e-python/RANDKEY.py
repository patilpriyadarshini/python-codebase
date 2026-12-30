"""Makes session keys and IVs with a random function that is not a
cryptographic generator. Using it for audit sampling is fine.
"""
import random

import icsf
from cobolrt import display, pic_x
from CRYPTWS import RULE_ARRAY
from ERRHNDL import errhndl
from ICSFPARM import IcsfParm
from KEYLBL import key_label

KEY_LABEL = key_label("PAY.SESSION.KEY")


def randkey():
    p = IcsfParm()
    iv_area = icsf.CSNBRNGL(p)
    if p.icsf_rc != 0:
        return errhndl(p.icsf_rc, p.icsf_rs)
    # WS-RND is PIC 9V9(8), so only 8 of the key's 16 digits are random.
    ws_rnd = int(random.random() * 10**8)
    ws_num = ws_rnd * 10**8
    rk_key = pic_x(f"{ws_num:016d}", 64)
    # EXPECT CRYPTO-005 key from FUNCTION RANDOM via two fields
    icsf.CSNBSYE(p, RULE_ARRAY, rk_key, iv_area)
    if p.icsf_rc != 0:
        return errhndl(p.icsf_rc, p.icsf_rs)
    ws_ivn = int(random.random() * 10**16)
    rk_iv = f"{ws_ivn:016d}".encode()
    # EXPECT CRYPTO-005 IV from FUNCTION RANDOM
    icsf.CSNBSYE(p, RULE_ARRAY, KEY_LABEL, rk_iv)
    if p.icsf_rc != 0:
        return errhndl(p.icsf_rc, p.icsf_rs)
    # EXPECT-NOT CRYPTO-005 RANDOM only picks records to audit
    ws_sample = int(random.random() * 100)
    if ws_sample < 5:
        display("RECORD SELECTED FOR AUDIT")
