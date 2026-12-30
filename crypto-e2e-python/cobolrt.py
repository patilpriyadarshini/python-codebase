"""Small COBOL runtime: only the language features these programs use.

Fields are ``bytes`` with a fixed width, as PIC X items are. Text is Latin-1
here; on the mainframe it would be EBCDIC.
"""
import importlib
import os
import sys

ENCODING = "latin-1"
LOW_VALUE = b"\x00"


class Abend(RuntimeError):
    """The run cannot continue (missing file, end of file, missing program)."""


def pic_x(value, size):
    """MOVE to a PIC X(size) field: left-justify, pad with spaces, truncate."""
    if isinstance(value, str):
        value = value.encode(ENCODING)
    return bytes(value[:size]).ljust(size)


def accept(size):
    """ACCEPT a PIC X(size) field from standard input (spaces at end of input)."""
    return pic_x(sys.stdin.buffer.readline().rstrip(b"\r\n"), size)


def display(*items):
    """DISPLAY: write the items side by side, then a new line."""
    line = b"".join(i if isinstance(i, bytes) else i.encode(ENCODING) for i in items)
    sys.stdout.buffer.write(line + b"\n")
    sys.stdout.buffer.flush()


def binary(number):
    """A PIC S9(9) COMP item as DISPLAY shows it (GnuCOBOL's -std=ibm format)."""
    return f"{number:+011d}"


def inspect_converting(field, old, new):
    """INSPECT field CONVERTING old TO new."""
    return field.translate(bytes.maketrans(old.encode(ENCODING), new.encode(ENCODING)))


def open_file(ddname, mode):
    """Open a file by its DD name.

    The path is the environment variable DD_<name> when set, otherwise a file
    with that name in the current folder.
    """
    path = os.environ.get(f"DD_{ddname}", ddname)
    try:
        return open(path, mode)
    except FileNotFoundError:
        raise Abend(f"file {ddname} not found (looked for {path!r})") from None


def read_record(file, size):
    """READ one fixed-length record. No program here handles AT END, so it abends."""
    record = file.read(size)
    if not record:
        raise Abend(f"end of file reading {file.name!r}")
    return pic_x(record, size)


def call_program(name, *args):
    """Dynamic CALL: run function ``name.lower()`` of module ``name``."""
    try:
        module = importlib.import_module(name)
    except ModuleNotFoundError as error:
        if error.name != name:
            raise
        raise Abend(f"program {name} not found") from None
    return getattr(module, name.lower())(*args)
