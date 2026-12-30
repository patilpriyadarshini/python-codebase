"""Writes the crypto audit trail, and leaks the session key into the console,
the log file and the audit file while doing so.
"""
import icsf
from cobolrt import accept, binary, display, open_file, pic_x, read_record
from CRYPTWS import RULE_ARRAY
from ERRHNDL import errhndl
from ICSFPARM import IcsfParm
from KEYLBL import key_label
from LOGREC import log_rec

KEY_LABEL = key_label("PAY.AUDIT.DATA.KEY")
AUD_REC_SIZE = 72  # AUD-ID PIC X(8) + AUD-KEYCOPY PIC X(64)


def auditlog():
    with open_file("AUDLOG", "wb") as log_file, open_file("AUDMST", "r+b") as aud_file:
        write_audit_trail(log_file, aud_file)


def write_audit_trail(log_file, aud_file):
    p = IcsfParm()
    iv_area = icsf.CSNBRNGL(p)
    if p.icsf_rc != 0:
        return errhndl(p.icsf_rc, p.icsf_rs)
    random_bytes = icsf.CSNBRNGL(p)
    if p.icsf_rc != 0:
        return errhndl(p.icsf_rc, p.icsf_rs)
    al_key = pic_x(random_bytes, 64)
    icsf.CSNBSYE(p, RULE_ARRAY, al_key, iv_area)
    if p.icsf_rc != 0:
        return errhndl(p.icsf_rc, p.icsf_rs)
    # EXPECT CRYPTO-007 the key on the console
    display("DEBUG SESSION KEY ", al_key)
    # EXPECT CRYPTO-007 the key in the log file
    log_file.write(log_rec("KEY", al_key))
    aud_id = read_record(aud_file, AUD_REC_SIZE)[:8]
    aud_file.seek(0)
    # EXPECT CRYPTO-007 the key in the audit master file
    aud_file.write(aud_id + al_key)
    ws_line = pic_x(b"SESSION KEY=" + al_key, 80)
    # EXPECT CRYPTO-007 the key inside a STRING-built log line
    display(ws_line)
    # EXPECT-NOT CRYPTO-007 the key length is not key material
    display("KEY LENGTH ", binary(p.key_len))
    # EXPECT-NOT CRYPTO-007 the return code is not key material
    display("LAST RC ", binary(p.icsf_rc))
    icsf.CSNBSYE(p, RULE_ARRAY, KEY_LABEL, iv_area)
    if p.icsf_rc != 0:
        return errhndl(p.icsf_rc, p.icsf_rs)
    # EXPECT-NOT CRYPTO-007 a CKDS label names a key but is no secret
    display("ENCRYPTED UNDER ", KEY_LABEL)
    key_mode = accept(1)
    if key_mode == b"F":
        al_key2 = pic_x("AUDITFALLBACKKEY", 64)
    else:
        al_key2 = pic_x("PAY.AUDIT.ALT.KEY", 64)
    # EXPECT CRYPTO-003 the fallback path uses a literal key
    icsf.CSNBSYE(p, RULE_ARRAY, al_key2, iv_area)
    if p.icsf_rc != 0:
        return errhndl(p.icsf_rc, p.icsf_rs)
    # EXPECT CRYPTO-007 a label on one path, a literal key on the other
    display("KEY IN USE ", al_key2)
