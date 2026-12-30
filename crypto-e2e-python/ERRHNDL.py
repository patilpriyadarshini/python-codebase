"""Common error handler: callers pass the ICSF return and reason codes."""
from cobolrt import binary, display


def errhndl(rc, rs):
    if rc != 0:
        display("ICSF ERROR RC=", binary(rc), " RS=", binary(rs))
