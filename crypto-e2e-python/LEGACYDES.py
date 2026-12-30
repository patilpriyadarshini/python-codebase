"""Old interface file encryption: the DES-only CSNBENC / CSNBDEC services,
the first one with an all-zero IV.
"""
import icsf
from cobolrt import LOW_VALUE
from ERRHNDL import errhndl
from ICSFPARM import IcsfParm
from KEYLBL import key_label

KEY_LABEL = key_label("PAY.LEGACY.DES.KEY")
LD_IV = LOW_VALUE * 8
LD_RULE = b"CBC     "


def legacydes():
    p = IcsfParm()
    # EXPECT CRYPTO-001 CSNBENC is DES-only
    # EXPECT CRYPTO-004 IV of LOW-VALUES
    icsf.CSNBENC(p, LD_RULE, KEY_LABEL, LD_IV)
    if p.icsf_rc != 0:
        return errhndl(p.icsf_rc, p.icsf_rs)
    random_bytes = icsf.CSNBRNGL(p)
    if p.icsf_rc != 0:
        return errhndl(p.icsf_rc, p.icsf_rs)
    # The COBOL has CSNBRNGL write 16 bytes into this 8-byte field, which
    # overwrites other storage. Here the extra 8 bytes are dropped.
    ld_iv2 = random_bytes[:8]
    # EXPECT CRYPTO-001 CSNBDEC is DES-only
    # EXPECT-NOT CRYPTO-004 the IV comes from CSNBRNGL
    icsf.CSNBDEC(p, LD_RULE, KEY_LABEL, ld_iv2)
    if p.icsf_rc != 0:
        return errhndl(p.icsf_rc, p.icsf_rs)
