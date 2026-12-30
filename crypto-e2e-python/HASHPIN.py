"""Hashes PIN blocks with CSNBOWH."""
import icsf
from cobolrt import accept, pic_x
from ERRHNDL import errhndl
from ICSFPARM import IcsfParm

HASH_RULE = b"SHA-1   "
SHA2_RULE = b"SHA-256 "
HG_METHOD = b"SHA-1   "
HG_CHAIN = b"ONLY    "
HASH_GRP = HG_METHOD + HG_CHAIN
TEXT_LEN = 16
PIN_NOTE = pic_x("PIN BLOCK, NOT MD5", 32)


def hashpin():
    p = IcsfParm()
    pin_block = accept(16)
    # EXPECT CRYPTO-001 SHA-1 from a VALUE clause
    icsf.CSNBOWH(p, HASH_RULE, pin_block)
    if p.icsf_rc != 0:
        return errhndl(p.icsf_rc, p.icsf_rs)
    md5_rule = b"MD5     "
    # EXPECT CRYPTO-001 MD5 set by MOVE
    icsf.CSNBOWH(p, md5_rule, pin_block)
    if p.icsf_rc != 0:
        return errhndl(p.icsf_rc, p.icsf_rs)
    # EXPECT-NOT CRYPTO-001 SHA-256
    icsf.CSNBOWH(p, SHA2_RULE, pin_block)
    if p.icsf_rc != 0:
        return errhndl(p.icsf_rc, p.icsf_rs)
    # EXPECT-NOT CRYPTO-001 MD5 is only in the hashed text
    icsf.CSNBOWH(p, SHA2_RULE, PIN_NOTE[:TEXT_LEN])
    if p.icsf_rc != 0:
        return errhndl(p.icsf_rc, p.icsf_rs)
    hash_rule2 = HASH_GRP
    # EXPECT CRYPTO-001 SHA-1 in a two-keyword rule array (group MOVE)
    icsf.CSNBOWH(p, hash_rule2, pin_block)
    if p.icsf_rc != 0:
        return errhndl(p.icsf_rc, p.icsf_rs)
