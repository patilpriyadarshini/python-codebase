""""Loads" the vault key: returns a constant to the caller."""
from cobolrt import pic_x


def keyload():
    return pic_x("VAULTMASTERKEY01", 64)
