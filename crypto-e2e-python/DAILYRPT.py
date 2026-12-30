"""Daily report. Keeps a retired export function that nothing calls, and a
nested program that nothing calls.
"""
import icsf
from cobolrt import call_program, display
from ICSFPARM import IcsfParm
from KEYLBL import key_label

KEY_LABEL = key_label("PAY.EXPORT.DES.KEY")
RP_RULE = b"CBC     "


def dailyrpt():
    display("DAILY CRYPTO REPORT")


def _old_export_para():
    p = IcsfParm()
    rp_iv = b" " * 8
    # EXPECT-UNREACHABLE CRYPTO-001 DES export nobody performs
    icsf.CSNBENC(p, RP_RULE, KEY_LABEL, rp_iv)
    if p.icsf_rc != 0:
        display("EXPORT FAILED")


def _rptnest():
    """RPTNEST: old helper, no longer called."""
    # EXPECT-UNREACHABLE CRYPTO-008 routine in uncalled nested program
    call_program("DECRYPTX")
