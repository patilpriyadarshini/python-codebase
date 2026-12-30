"""Card number tokenisation. Weak algorithm and ECB mode reach the rule array
through a branch, a concatenation and a group; AES-GCM and the word DES in
data or text must not count.
"""
import icsf
from cobolrt import display, pic_x
from CRYPTWS import RA_ALG, RA_MODE
from ERRHNDL import errhndl
from ICSFPARM import IcsfParm
from KEYLBL import key_label

KEY_LABEL = key_label("PAY.CARD.TOKEN.KEY")
RGE_ALG = b"AES     "
RGE_MODE = b"ECB     "
RULE_GRP_ECB = RGE_ALG + RGE_MODE
RULE_GCM = b"AES     GCM     "
DESC_FIELD = pic_x("DES CARD MIGRATION", 64)


def cardtok(card_type):
    p = IcsfParm()
    iv_area = icsf.CSNBRNGL(p)
    if p.icsf_rc != 0:
        return errhndl(p.icsf_rc, p.icsf_rs)
    ra_alg = RA_ALG
    if card_type == b"L":
        # old card ranges are still tokenised with triple DES
        ra_alg = b"TDES    "
    # EXPECT CRYPTO-001 TDES set on the legacy branch only
    icsf.CSNBSYE(p, ra_alg + RA_MODE, KEY_LABEL, iv_area)
    if p.icsf_rc != 0:
        return errhndl(p.icsf_rc, p.icsf_rs)
    rule_str = b"AES     " + b"ECB     "
    # EXPECT CRYPTO-002 ECB built by STRING
    icsf.CSNBSYE(p, rule_str, KEY_LABEL, iv_area)
    if p.icsf_rc != 0:
        return errhndl(p.icsf_rc, p.icsf_rs)
    rule_moved = RULE_GRP_ECB
    # EXPECT CRYPTO-002 ECB from a group item's VALUE clauses
    icsf.CSNBSYE(p, rule_moved, KEY_LABEL, iv_area)
    if p.icsf_rc != 0:
        return errhndl(p.icsf_rc, p.icsf_rs)
    # EXPECT-NOT CRYPTO-001 AES-GCM
    # EXPECT-NOT CRYPTO-002 AES-GCM
    icsf.CSNBSYE(p, RULE_GCM, KEY_LABEL, iv_area)
    if p.icsf_rc != 0:
        return errhndl(p.icsf_rc, p.icsf_rs)
    # EXPECT-NOT CRYPTO-001 DES only in the clear-text argument
    icsf.CSNBSYE(p, RULE_GCM, KEY_LABEL, iv_area, text=DESC_FIELD)
    if p.icsf_rc != 0:
        return errhndl(p.icsf_rc, p.icsf_rs)
    # EXPECT-NOT CRYPTO-001 DES only in a message
    display("DES TOKENS ARE BEING RETIRED")
