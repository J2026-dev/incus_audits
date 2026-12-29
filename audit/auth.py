"""Versioned salted administrator password hashes, separate from random bearer tokens."""
import hashlib
import re
import secrets


def encode(password, salt=None):
    salt = salt or secrets.token_hex(16)
    key = hashlib.pbkdf2_hmac('sha256', password.encode(), bytes.fromhex(salt), 600000)
    return f'pbkdf2-sha256$600000${salt}${key.hex()}'


def valid(encoded):
    return isinstance(encoded, str) and bool(re.fullmatch(r'pbkdf2-sha256\$600000\$[0-9a-f]{32}\$[0-9a-f]{64}', encoded))


def verify(encoded, password):
    return (isinstance(password, str) and valid(encoded) and
            secrets.compare_digest(encoded, encode(password, encoded.split('$')[2])))
