"""Audit log record, 80 bytes (copybook LOGREC)."""
from cobolrt import pic_x


def log_rec(log_tag, log_text):
    return pic_x(log_tag, 8) + pic_x(log_text, 72)
