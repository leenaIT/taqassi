"""UNSAFE static-analysis fixtures. Never import or execute this file."""
import os
from pathlib import Path

from Crypto.Cipher import DES
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def sql_injection(cursor, user_id):
    return cursor.execute("SELECT * FROM users WHERE id = " + user_id)


def command_injection(host):
    return os.system("ping -c 1 " + host)


def path_traversal(filename):
    return (Path("/app/uploads") / filename).read_text()


def code_injection(user_input):
    exec(user_input)


def weak_cryptography(key):
    return DES.new(key, DES.MODE_ECB)


def hardcoded_cryptographic_key():
    key = b"0123456789abcdef0123456789abcdef"
    cipher = AESGCM(key)
    return cipher
