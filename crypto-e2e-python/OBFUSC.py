""""Protects" customer names without ICSF: a substitution table and calls to
in-house scrambling routines.

SCRAMBLE, XCRYPT and ENCRYPTX are not part of this code base, as in the
original. To supply one, add e.g. SCRAMBLE.py with a function
``scramble(text)`` that returns the new 40-byte text.
"""
from cobolrt import accept, call_program, inspect_converting

UPPER = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
LOWER = "abcdefghijklmnopqrstuvwxyz"


def obfusc():
    ob_text = accept(40)
    ob_name = accept(40)
    ob_flag = b"Y"
    # EXPECT CRYPTO-008 substitution cipher
    ob_text = inspect_converting(ob_text, UPPER, "QWERTYUIOPASDFGHJKLZXCVBNM")
    # EXPECT CRYPTO-008 in-house routine SCRAMBLE
    ob_text = call_program("SCRAMBLE", ob_text)
    # EXPECT CRYPTO-008 in-house routine XCRYPT
    ob_text = call_program("XCRYPT", ob_text)
    ob_pgm = "ENCRYPTX"
    # EXPECT CRYPTO-008 dynamic CALL that resolves to ENCRYPTX
    ob_text = call_program(ob_pgm, ob_text)
    # EXPECT-NOT CRYPTO-008 two-character flag translation
    ob_flag = inspect_converting(ob_flag, "YN", "10")
    # EXPECT-NOT CRYPTO-008 upper-casing is not a cipher
    ob_name = inspect_converting(ob_name, LOWER, UPPER)
    # EXPECT CRYPTO-008 ROT13 (A-M only, so N-Z stay as they are)
    ob_text = inspect_converting(ob_text, "ABCDEFGHIJKLM", "NOPQRSTUVWXYZ")
    # EXPECT CRYPTO-008 upper-casing that also swaps Y and Z
    ob_name = inspect_converting(ob_name, LOWER, "ABCDEFGHIJKLMNOPQRSTUVWXZY")
    # The COBOL keeps these in working storage and does nothing with them.
    return ob_text, ob_name, ob_flag
