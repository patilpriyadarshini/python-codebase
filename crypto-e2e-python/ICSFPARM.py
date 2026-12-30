"""ICSF call arguments shared by the payments programs (copybook ICSFPARM)."""
from dataclasses import dataclass


@dataclass
class IcsfParm:
    """One program's own copy of the shared arguments.

    The stand-in in icsf.py uses only the return codes, rnd_len, chain_data
    and the two texts. The rest are kept for a real ICSF binding.
    """
    icsf_rc: int = 0
    icsf_rs: int = 0
    exit_len: int = 0
    exit_data: bytes = b" " * 4
    rule_count: int = 2
    key_len: int = 64
    parm_len: int = 0
    key_parms: bytes = b" " * 4
    block_size: int = 16
    iv_len: int = 16
    chain_len: int = 32
    chain_data: bytes = b" " * 32
    clear_len: int = 64
    clear_text: bytes = b" " * 64
    cipher_len: int = 64
    cipher_text: bytes = b" " * 64
    opt_len: int = 0
    opt_data: bytes = b" " * 4
    rng_count: int = 1
    rng_rule: bytes = b"RANDOM  "
    res_len: int = 0
    reserved: bytes = b" " * 4
    rnd_len: int = 16
