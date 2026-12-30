"""Software stand-in for the IBM ICSF services that the programs call.

This is NOT ICSF: keys live in ordinary memory, and only the options used by
these programs are supported. To use a real service (an HSM or a cloud KMS),
replace the functions in this module; the programs do not need to change.

As in ICSF, a service never raises for a failed request. It sets
``p.icsf_rc`` / ``p.icsf_rs`` and leaves its output alone, so the caller must
test the return code. The reason codes are this module's own, not IBM's.

More lenient than real ICSF: a key label or a clear key is accepted without a
KEYIDENT / KEY-CLR keyword, and KEY-LEN is not checked.
"""
import hashlib
import json
import os
import re
import secrets

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

RS_BAD_RULE = 1
RS_UNKNOWN_LABEL = 2
RS_BAD_DATA = 3

LABELS = (
    "PAY.TXN.DATA.KEY01",
    "PAY.CARD.TOKEN.KEY",
    "PAY.BATCH.DATA.KEY",
    "PAY.STMT.DATA.KEY",
    "PAY.SESSION.KEY",
    "PAY.AUDIT.DATA.KEY",
    "PAY.AUDIT.ALT.KEY",
    "PAY.LEGACY.DES.KEY",
    "PAY.EXPORT.DES.KEY",
)
_LABEL_FORMAT = re.compile(r"[A-Z#@$][A-Z0-9#@$]*(\.[A-Z0-9#@$]+)+")


class _IcsfError(Exception):
    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


def _load_ckds():
    """Key store: label -> 32 bytes of key material.

    Read from the JSON file named by CKDS_FILE ({"label": "64 hex digits"}).
    Without it, every run gets new random keys, so data encrypted under a
    label in one run cannot be decrypted in another.
    """
    path = os.environ.get("CKDS_FILE")
    if not path:
        return {label: secrets.token_bytes(32) for label in LABELS}
    with open(path, encoding="utf-8") as file:
        ckds = {label: bytes.fromhex(key) for label, key in json.load(file).items()}
    for label, key in ckds.items():
        if len(key) != 32:
            raise ValueError(f"CKDS_FILE: key {label} must be 64 hex digits")
    return ckds


_ckds = _load_ckds()
_tokens = {}  # key tokens made by CSNBKGN -> key material


def _service(function):
    """Turn the outcome of a service into a return code and reason code."""
    def call(p, *args, **kwargs):
        try:
            result = function(p, *args, **kwargs)
        except _IcsfError as error:
            p.icsf_rc, p.icsf_rs = 8, error.reason
            return None
        p.icsf_rc, p.icsf_rs = 0, 0
        return result
    call.__name__ = function.__name__
    call.__doc__ = function.__doc__
    return call


def _keywords(rule_array):
    text = rule_array.decode("latin-1")
    return [text[i:i + 8].strip() for i in range(0, len(text), 8)]


def _find_key(key):
    """Resolve a 64-byte key identifier: token, key label or clear key."""
    if key in _tokens:
        return _tokens[key]
    name = key.decode("latin-1").rstrip()
    if name in _ckds:
        return _ckds[name]
    if _LABEL_FORMAT.fullmatch(name):
        raise _IcsfError(RS_UNKNOWN_LABEL)
    used = len(key.rstrip(b" \x00"))
    return key[:16 if used <= 16 else 24 if used <= 24 else 32]


def _cipher(rule_array, key, iv):
    algorithm, mode = _keywords(rule_array)[:2]
    material = _find_key(key)
    if algorithm == "AES":
        engine, iv_size = algorithms.AES(material), 16
    elif algorithm == "TDES":
        engine, iv_size = TripleDES(material[:24]), 8
    else:
        raise _IcsfError(RS_BAD_RULE)
    if mode == "CBC":
        return Cipher(engine, modes.CBC(iv[:iv_size]))
    if mode == "ECB":
        return Cipher(engine, modes.ECB())
    raise _IcsfError(RS_BAD_RULE)


def _run(context, data):
    try:
        return context.update(data) + context.finalize()
    except ValueError:  # not a multiple of the block size
        raise _IcsfError(RS_BAD_DATA) from None


def _is_gcm(rule_array):
    return _keywords(rule_array)[:2] == ["AES", "GCM"]


@_service
def CSNBRNGL(p):
    """Random Number Generate Long: return p.rnd_len secure random bytes."""
    return secrets.token_bytes(p.rnd_len)


@_service
def CSNBRNG(p, form):
    """Random Number Generate: return 8 secure random bytes."""
    if form.strip() != b"RANDOM":
        raise _IcsfError(RS_BAD_RULE)
    return secrets.token_bytes(8)


@_service
def CSNBSYE(p, rule_array, key, iv, text=None):
    """Symmetric Key Encipher: text (default p.clear_text) -> p.cipher_text.

    For GCM the 16-byte authentication tag goes to p.chain_data.
    """
    text = p.clear_text if text is None else text
    if _is_gcm(rule_array):
        sealed = AESGCM(_find_key(key)).encrypt(iv, text, None)
        p.cipher_text, p.chain_data = sealed[:-16], sealed[-16:].ljust(32)
    else:
        p.cipher_text = _run(_cipher(rule_array, key, iv).encryptor(), text)


@_service
def CSNBSYD(p, rule_array, key, iv):
    """Symmetric Key Decipher: p.cipher_text -> p.clear_text."""
    if _is_gcm(rule_array):
        try:
            p.clear_text = AESGCM(_find_key(key)).decrypt(
                iv, p.cipher_text + p.chain_data[:16], None)
        except InvalidTag:
            raise _IcsfError(RS_BAD_DATA) from None
    else:
        p.clear_text = _run(_cipher(rule_array, key, iv).decryptor(), p.cipher_text)


def _single_des(rule_array, key, iv):
    if _keywords(rule_array) != ["CBC"]:
        raise _IcsfError(RS_BAD_RULE)
    # Triple DES with three equal keys is single DES.
    return Cipher(TripleDES(_find_key(key)[:8] * 3), modes.CBC(iv))


@_service
def CSNBENC(p, rule_array, key, iv):
    """Encipher (DES only): p.clear_text -> p.cipher_text."""
    p.cipher_text = _run(_single_des(rule_array, key, iv).encryptor(), p.clear_text)


@_service
def CSNBDEC(p, rule_array, key, iv):
    """Decipher (DES only): p.cipher_text -> p.clear_text."""
    p.clear_text = _run(_single_des(rule_array, key, iv).decryptor(), p.cipher_text)


@_service
def CSNBOWH(p, rule_array, text):
    """One-Way Hash: return the hash of text, left-justified in 32 bytes."""
    names = {"SHA-1": "sha1", "MD5": "md5", "SHA-256": "sha256"}
    method, *rest = _keywords(rule_array)
    if method not in names or rest not in ([], ["ONLY"]):
        raise _IcsfError(RS_BAD_RULE)
    return hashlib.new(names[method], text).digest().ljust(32)


@_service
def CSNBKGN(p, form, length, type1, type2):
    """Key Generate: return a 64-byte token that stands for a new AES key."""
    if (form, length, type1) != (b"OP      ", b"KEYLN32 ", b"AESDATA "):
        raise _IcsfError(RS_BAD_RULE)
    token = secrets.token_bytes(64)
    _tokens[token] = secrets.token_bytes(32)
    return token
