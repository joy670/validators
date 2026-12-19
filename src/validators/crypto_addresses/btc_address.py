"""BTC Address."""

# standard
from hashlib import sha256
import re

# local
from validators.utils import validator


def _decode_base58(addr: str):
    """Decode base58."""
    alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    return sum((58**enm) * alphabet.index(idx) for enm, idx in enumerate(addr[::-1]))


def _validate_old_btc_address(addr: str):
    """Validate P2PKH and P2SH type address."""
    if len(addr) not in range(25, 35):
        return False
    decoded_bytes = _decode_base58(addr).to_bytes(25, "big")
    header, checksum = decoded_bytes[:-4], decoded_bytes[-4:]
    return checksum == sha256(sha256(header).digest()).digest()[:4]


def _validate_segwit_address(addr: str):
    """Validate segwit (bech32/bech32m) address checksum (BIP-173/BIP-350)."""
    if not re.compile(r"^(bc|tb)1[02-9ac-hj-np-z]{14,74}$").fullmatch(addr):
        return False
    charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
    hrp, data = addr[:2], [charset.index(char) for char in addr[3:]]
    if not data or data[0] > 16:
        return False
    polymod = 1
    for value in (
        [ord(char) >> 5 for char in hrp]
        + [0]
        + [ord(char) & 31 for char in hrp]
        + data
    ):
        top = polymod >> 25
        polymod = ((polymod & 0x1FFFFFF) << 5) ^ value
        for index, generator in enumerate(
            (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
        ):
            if (top >> index) & 1:
                polymod ^= generator
    # BIP-350: witness v0 uses bech32, v1+ (e.g. taproot) uses bech32m.
    return polymod == (1 if data[0] == 0 else 0x2BC830A3)


@validator
def btc_address(value: str, /):
    """Return whether or not given value is a valid bitcoin address.

    Full validation is implemented for P2PKH and P2SH addresses,
    and the bech32/bech32m checksum is verified for segwit addresses.

    Examples:
        >>> btc_address('3Cwgr2g7vsi1bXDUkpEnVoRLA9w4FZfC69')
        True
        >>> btc_address('1BvBMsEYstWetqTFn5Au4m4GFg7xJaNVN2')
        ValidationError(func=btc_address, args={'value': '1BvBMsEYstWetqTFn5Au4m4GFg7xJaNVN2'})

    Args:
        value:
            Bitcoin address string to validate.

    Returns:
        (Literal[True]): If `value` is a valid bitcoin address.
        (ValidationError): If `value` is an invalid bitcoin address.
    """
    if not value:
        return False

    # Bech32 (BIP-173) addresses are either all-lowercase or
    # all-uppercase; mixed case is invalid.
    if value[:2].lower() in ("bc", "tb"):
        if not (value.islower() or value.isupper()):
            return False
        return _validate_segwit_address(value.lower())
    return _validate_old_btc_address(value)
