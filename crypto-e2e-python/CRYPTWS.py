"""Rule array: algorithm + mode keywords (copybook CRYPTWS).

The copybook's IV-AREA is a plain ``iv_area`` variable in each program.
"""
RA_ALG = b"AES     "
RA_MODE = b"CBC     "
RULE_ARRAY = RA_ALG + RA_MODE
