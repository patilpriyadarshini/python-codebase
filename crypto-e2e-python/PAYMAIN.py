"""Payments driver: routes one transaction to a crypto service, then runs the
nightly batch steps. No findings of its own.

Run it with:  python PAYMAIN.py
"""
import sys

import icsf
from AUDITLOG import auditlog
from BATCHKEY import batchkey
from CARDTOK import cardtok
from cobolrt import Abend, accept, call_program
from DAILYRPT import dailyrpt
from ERRHNDL import errhndl
from HASHPIN import hashpin
from ICSFPARM import IcsfParm
from IVGEN import ivgen
from LEGACYDES import legacydes
from OBFUSC import obfusc
from RANDKEY import randkey
from RCAUDIT import rcaudit
from SETTLE import settle
from TOKVAULT import tokvault

CARD_TYPE = b"V"


def init():
    """1000-INIT: read the transaction and get an IV."""
    txn_type = accept(1)
    text = accept(64)
    iv = b" " * 16
    if txn_type != b" ":
        p = IcsfParm()
        iv = icsf.CSNBRNGL(p)
        if p.icsf_rc != 0:
            errhndl(p.icsf_rc, p.icsf_rs)
            sys.exit()
    return txn_type, text, iv


def route(txn_type, text, iv):
    """2000-ROUTE: run the service for this transaction type.

    Returns (text, cipher). The COBOL does nothing further with them.
    """
    cipher = b" " * 64
    match txn_type:
        case b"E":
            result = call_program("PAYENCR", text)
            cipher = cipher if result is None else result
        case b"D":
            # As in the COBOL, nothing has filled cipher, and iv is a new one.
            result = call_program("PAYDECR", iv, cipher)
            text = text if result is None else result
        case b"C":
            cardtok(CARD_TYPE)
        case b"H":
            hashpin()
        case b"T":
            tokvault()
        case _:  # includes a blank type
            legacydes()
    return text, cipher


def batch():
    """3000-BATCH: the nightly steps, in order."""
    batchkey()
    settle()
    ivgen()
    randkey()
    rcaudit()
    auditlog()
    obfusc()
    dailyrpt()


def paymain():
    route(*init())
    batch()


if __name__ == "__main__":
    try:
        paymain()
    except Abend as error:
        sys.exit(f"ABEND: {error}")
