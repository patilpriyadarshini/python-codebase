"""Token vault. Asks KEYLOAD for its key, and KEYLOAD fills it from a
literal: the key is hard-coded one call away.
"""
import icsf
from CRYPTWS import RULE_ARRAY
from ERRHNDL import errhndl
from ICSFPARM import IcsfParm
from KEYLOAD import keyload


def tokvault():
    p = IcsfParm()
    tv_key = keyload()
    iv_area = icsf.CSNBRNGL(p)
    if p.icsf_rc != 0:
        return errhndl(p.icsf_rc, p.icsf_rs)
    # EXPECT CRYPTO-003 KEYLOAD writes a literal into the key
    icsf.CSNBSYE(p, RULE_ARRAY, tv_key, iv_area)
    if p.icsf_rc != 0:
        return errhndl(p.icsf_rc, p.icsf_rs)
