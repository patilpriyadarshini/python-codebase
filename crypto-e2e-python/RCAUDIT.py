"""Return-code handling, good and bad."""
import icsf
from cobolrt import display
from ERRHNDL import errhndl
from ICSFPARM import IcsfParm

RNG_FORM = b"RANDOM  "


def rcaudit():
    p = IcsfParm()
    # EXPECT CRYPTO-006 the next call overwrites the return code
    icsf.CSNBRNGL(p)
    # EXPECT CRYPTO-006 return code reset before it is tested
    icsf.CSNBRNGL(p)
    p.icsf_rc = 0
    if p.icsf_rc != 0:
        display("NEVER")
    # EXPECT-NOT CRYPTO-006 tested by IF
    icsf.CSNBRNGL(p)
    if p.icsf_rc != 0:
        display("RNG FAILED")
    # EXPECT-NOT CRYPTO-006 tested by match (COBOL EVALUATE)
    icsf.CSNBRNGL(p)
    match p.icsf_rc:
        case 0:
            pass
        case 4:
            display("RNG WARNING")
        case _:
            display("RNG FAILED")
    # EXPECT-NOT CRYPTO-006 passed to the error handler
    icsf.CSNBRNGL(p)
    errhndl(p.icsf_rc, p.icsf_rs)
    # EXPECT-NOT CRYPTO-006 copied, then the copy is tested
    icsf.CSNBRNGL(p)
    last_rc = p.icsf_rc
    if last_rc > 4:
        display("RNG FAILED")
    # EXPECT-NOT CRYPTO-006 CSNBRNG return code is tested
    icsf.CSNBRNG(p, RNG_FORM)
    if p.icsf_rc != 0:
        display("RNG FAILED")
    # EXPECT CRYPTO-006 CSNBRNG return code is never tested
    icsf.CSNBRNG(p, RNG_FORM)
