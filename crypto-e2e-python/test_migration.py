"""Tests with the software ICSF stand-in. Run: python -m pytest"""
import hashlib
import io
import sys
import types

import pytest

import AUDITLOG
import CARDTOK
import cobolrt
import HASHPIN
import icsf
import OBFUSC
import PAYDECR
import PAYENCR
import PAYMAIN
import RCAUDIT
from CRYPTWS import RULE_ARRAY
from ICSFPARM import IcsfParm

IV = bytes(range(16))
TEXT = cobolrt.pic_x("Hello payment 42", 64)


@pytest.fixture
def stdin(monkeypatch):
    def feed(*lines):
        data = "".join(line + "\n" for line in lines).encode()
        monkeypatch.setattr(sys, "stdin", types.SimpleNamespace(buffer=io.BytesIO(data)))
    return feed


@pytest.fixture
def files(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "KEYIN").write_bytes(cobolrt.pic_x("FILEKEY000000001", 64))
    (tmp_path / "AUDMST").write_bytes(cobolrt.pic_x("CUST0001OLDKEY", 72))
    return tmp_path


@pytest.fixture
def scramblers(monkeypatch):
    for name in ("SCRAMBLE", "XCRYPT", "ENCRYPTX"):
        module = types.ModuleType(name)
        setattr(module, name.lower(), lambda text: text)
        monkeypatch.setitem(sys.modules, name, module)


def test_aes_cbc_matches_nist_vector():
    # NIST SP 800-38A, F.2.1 (AES-128 CBC, first block)
    p = IcsfParm(clear_text=bytes.fromhex("6bc1bee22e409f96e93d7e117393172a"))
    key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c").ljust(64)
    icsf.CSNBSYE(p, RULE_ARRAY, key, IV)
    assert p.icsf_rc == 0
    assert p.cipher_text.hex() == "7649abac8119b246cee98e9b12e9197d"


@pytest.mark.parametrize("rule", [b"AES     CBC     ", b"AES     ECB     ",
                                  b"AES     GCM     ", b"TDES    CBC     "])
def test_encrypt_then_decrypt(rule):
    p = IcsfParm(clear_text=TEXT)
    icsf.CSNBSYE(p, rule, PAYENCR.KEY_LABEL, IV)
    assert p.icsf_rc == 0 and p.cipher_text != TEXT
    p.clear_text = b""
    icsf.CSNBSYD(p, rule, PAYENCR.KEY_LABEL, IV)
    assert p.icsf_rc == 0 and p.clear_text == TEXT


def test_single_des_round_trip():
    p = IcsfParm(clear_text=TEXT)
    icsf.CSNBENC(p, b"CBC     ", PAYENCR.KEY_LABEL, IV[:8])
    assert p.icsf_rc == 0 and p.cipher_text != TEXT
    p.clear_text = b""
    icsf.CSNBDEC(p, b"CBC     ", PAYENCR.KEY_LABEL, IV[:8])
    assert p.icsf_rc == 0 and p.clear_text == TEXT


@pytest.mark.parametrize("rule, key", [(b"DES3    CBC     ", PAYENCR.KEY_LABEL),
                                       (RULE_ARRAY, cobolrt.pic_x("PAY.NO.SUCH.KEY", 64))])
def test_bad_request_sets_return_code_and_keeps_output(rule, key):
    p = IcsfParm()
    icsf.CSNBSYE(p, rule, key, IV)
    assert p.icsf_rc == 8 and p.cipher_text == b" " * 64


def test_payencr_output_decrypts_with_its_iv(monkeypatch):
    monkeypatch.setattr(icsf.secrets, "token_bytes", lambda size: IV[:size])
    assert PAYDECR.paydecr(IV, PAYENCR.payencr(TEXT)) == TEXT


def test_hashpin_uses_real_hashes(stdin, monkeypatch):
    stdin("1234567890ABCDEF")
    real, seen = icsf.CSNBOWH, []
    monkeypatch.setattr(icsf, "CSNBOWH", lambda *args: seen.append(real(*args)))
    HASHPIN.hashpin()
    pin = b"1234567890ABCDEF"
    sha1 = hashlib.sha1(pin).digest().ljust(32)
    assert seen == [sha1, hashlib.md5(pin).digest().ljust(32), hashlib.sha256(pin).digest(),
                    hashlib.sha256(b"PIN BLOCK, NOT M").digest(), sha1]


@pytest.mark.parametrize("card_type", [b"V", b"L"])
def test_cardtok_runs_to_the_end(card_type, capsysbinary):
    CARDTOK.cardtok(card_type)
    assert capsysbinary.readouterr().out == b"DES TOKENS ARE BEING RETIRED\n"


def test_rcaudit_misses_only_the_planted_failures(monkeypatch, capsysbinary):
    def fail(p, *args):
        p.icsf_rc, p.icsf_rs = 8, 1
    monkeypatch.setattr(icsf, "CSNBRNGL", fail)
    monkeypatch.setattr(icsf, "CSNBRNG", fail)
    RCAUDIT.rcaudit()
    lines = capsysbinary.readouterr().out.splitlines()
    # 8 calls fail; the 3 marked EXPECT CRYPTO-006 say nothing.
    assert len(lines) == 5 and b"NEVER" not in lines


def test_auditlog_leaks_the_key_as_planted(stdin, files, capsysbinary):
    stdin("F")
    AUDITLOG.auditlog()
    log, master = (files / "AUDLOG").read_bytes(), (files / "AUDMST").read_bytes()
    assert len(log) == 80 and len(master) == 72
    assert master[:8] == b"CUST0001" and master[8:] == log[8:72]
    assert b"KEY IN USE AUDITFALLBACKKEY" in capsysbinary.readouterr().out


def test_obfusc(stdin, scramblers):
    stdin("ABC", "xyz")
    text, name, flag = OBFUSC.obfusc()
    assert (text.rstrip(), name.rstrip(), flag) == (b"QWR", b"XYZ", b"1")


def test_obfusc_abends_without_the_missing_routines(stdin):
    stdin("ABC", "xyz")
    with pytest.raises(cobolrt.Abend, match="SCRAMBLE not found"):
        OBFUSC.obfusc()


@pytest.mark.parametrize("txn_type", ["E", "D", "C", "H", "T", "X", " "])
def test_full_run(txn_type, stdin, files, scramblers, capsysbinary):
    pin = ["1234567890ABCDEF"] if txn_type == "H" else []
    stdin(txn_type, "Hello payment 42", *pin, "OPERATORKEY00001", "settle", "N", "NAME", "name")
    PAYMAIN.paymain()
    out = capsysbinary.readouterr().out
    assert out.endswith(b"DAILY CRYPTO REPORT\n") and b"ICSF ERROR" not in out
