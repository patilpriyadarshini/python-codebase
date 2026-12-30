"""Builds IVs for the statement files. Three of them are fixed or
predictable; the last comes from the random number generator.
"""
from datetime import datetime

import icsf
from CRYPTWS import RULE_ARRAY
from ERRHNDL import errhndl
from ICSFPARM import IcsfParm
from KEYLBL import key_label

KEY_LABEL = key_label("PAY.STMT.DATA.KEY")


def current_date():
    """FUNCTION CURRENT-DATE(1:16): YYYYMMDDhhmmss and hundredths."""
    now = datetime.now()
    return f"{now:%Y%m%d%H%M%S}{now.microsecond // 10000:02d}".encode()


def ivgen():
    p = IcsfParm()
    iv_z = b"0" * 16  # MOVE ZEROS to PIC X gives the character zero
    # EXPECT CRYPTO-004 IV of ZEROS
    icsf.CSNBSYE(p, RULE_ARRAY, KEY_LABEL, iv_z)
    if p.icsf_rc != 0:
        return errhndl(p.icsf_rc, p.icsf_rs)
    iv_n = b"1234567890123456"
    # EXPECT CRYPTO-004 IV from a numeric literal
    icsf.CSNBSYE(p, RULE_ARRAY, KEY_LABEL, iv_n)
    if p.icsf_rc != 0:
        return errhndl(p.icsf_rc, p.icsf_rs)
    iv_d = current_date()
    # EXPECT CRYPTO-004 IV from the clock
    icsf.CSNBSYE(p, RULE_ARRAY, KEY_LABEL, iv_d)
    if p.icsf_rc != 0:
        return errhndl(p.icsf_rc, p.icsf_rs)
    iv_r = icsf.CSNBRNGL(p)
    if p.icsf_rc != 0:
        return errhndl(p.icsf_rc, p.icsf_rs)
    # EXPECT-NOT CRYPTO-004 IV from CSNBRNGL
    icsf.CSNBSYE(p, RULE_ARRAY, KEY_LABEL, iv_r)
    if p.icsf_rc != 0:
        return errhndl(p.icsf_rc, p.icsf_rs)
