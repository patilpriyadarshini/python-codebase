"""CKDS label of a data key (copybook KEYLBL; the argument replaces :LBL:)."""
from cobolrt import pic_x


def key_label(label):
    return pic_x(label, 64)
