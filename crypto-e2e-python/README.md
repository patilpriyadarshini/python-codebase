# crypto-e2e in Python

A one-to-one port of the COBOL `crypto-e2e` folder: every program and copybook has a Python file with the same name. The planted cryptographic flaws, and the `EXPECT` / `EXPECT-NOT` / `KNOWN-FN` / `EXPECT-UNREACHABLE` comments that mark them, are kept on purpose. **Do not reuse this code to protect real data.**

## Run

Needs Python 3.10 or later.

```sh
pip install -r requirements.txt
python -c "open('KEYIN','wb').write(b'FILEKEY000000001'.ljust(64)); open('AUDMST','wb').write(b'CUST0001'.ljust(72))"
python PAYMAIN.py
```

The second line creates two sample input files. `PAYMAIN` then waits for these lines, in this order, without prompting (the COBOL has no prompts either):

1. Transaction type: `E` encrypt, `D` decrypt, `C` card token, `H` hash PIN, `T` token vault, anything else legacy DES
2. Payment text
3. PIN block (type `H` only)
4. Operator key
5. Settlement data
6. Audit key mode: `F` for the fallback key
7. Text to scramble
8. Customer name

The run stops at `OBFUSC` with `ABEND: program SCRAMBLE not found`. The original does the same, because `SCRAMBLE`, `XCRYPT` and `ENCRYPTX` are not in its source folder. To get past it, add those programs (see the note in `OBFUSC.py`).

Tests: `pip install pytest`, then `python -m pytest`.

## Files

| Files | Role |
|---|---|
| `PAYMAIN.py` ... `DAILYRPT.py` (19) | The programs. Each has one main function, named after it in lower case. |
| `ICSFPARM.py`, `CRYPTWS.py`, `KEYLBL.py`, `LEGACYK.py`, `LOGREC.py` | The copybooks |
| `icsf.py` | New. Software stand-in for IBM ICSF. |
| `cobolrt.py` | New. The few COBOL features needed: fixed-width fields, ACCEPT, DISPLAY, INSPECT, files, dynamic CALL. |
| `test_migration.py` | New. Unit tests. |

Settings (environment variables):

- `CKDS_FILE`: JSON file of `{"key label": "64 hex digits"}`. Without it, each run makes new random keys for the labels.
- `DD_KEYIN`, `DD_AUDLOG`, `DD_AUDMST`: paths of the data files. The default is a file of that name in the current folder.

## Behaviour kept from the COBOL, although it looks wrong

- `PAYENCR` does not return its IV, and `PAYMAIN` gives `PAYDECR` a new IV and an empty ciphertext. Type `D` therefore cannot recover a payment.
- A blank transaction type runs `LEGACYDES`.
- `PAYMAIN` always passes card type `V`, so the triple DES branch of `CARDTOK` never runs from there.

## Differences from the COBOL

- **`LEGACYDES`**: the COBOL has `CSNBRNGL` write 16 bytes into the 8-byte `LD-IV2`, overwriting other storage. Python drops the extra 8 bytes.
- **`SETTLE`**: the second call passes a 16-byte literal where `SETLKEY` reads 64 bytes, so the COBOL picks up 48 bytes of unrelated storage. Python pads the key with spaces.
- **`RANDKEY`**: unseeded, `FUNCTION RANDOM` gave the same numbers on every run under GnuCOBOL. Python's `random` gives different ones. Neither is secure.
- **Character set**: text is Latin-1 here and EBCDIC on the mainframe. A hard-coded key therefore has different bytes, and data encrypted with it on the mainframe will not decrypt here without conversion.
- **`icsf.py`** is more lenient than ICSF: it does not check KEY-LEN or require the KEYIDENT keyword for labels. Its reason codes are its own.
- **Scanner**: `cobol-crypto-scan` reads COBOL, so it cannot scan this folder. The markers are ready for a Python scanner.
