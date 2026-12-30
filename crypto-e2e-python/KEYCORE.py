"""Encrypts with whatever key its caller passes."""
import icsf
from CRYPTWS import RULE_ARRAY
from ERRHNDL import errhndl
from ICSFPARM import IcsfParm


def keycore(key, data):
    p = IcsfParm(clear_text=data)
    iv_area = icsf.CSNBRNGL(p)
    if p.icsf_rc != 0:
        return errhndl(p.icsf_rc, p.icsf_rs)
    # EXPECT CRYPTO-003 literal key set two programs up (SETTLE)
    icsf.CSNBSYE(p, RULE_ARRAY, key, iv_area)
    if p.icsf_rc != 0:
        return errhndl(p.icsf_rc, p.icsf_rs)
