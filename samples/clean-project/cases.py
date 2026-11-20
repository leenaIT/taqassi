"""Safe counterparts for static analysis only; do not import or execute."""
import ast
import os
import subprocess
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def parameterized_query(cursor, user_id):
    return cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))


def argument_list_command(host):
    return subprocess.run(["ping", "-c", "1", "--", host], check=True, shell=False)


def contained_file_read(filename):
    base = Path("/app/uploads").resolve()
    target = (base / filename).resolve()
    if not target.is_relative_to(base):
        raise ValueError("Path is outside the upload directory")
    return target.read_text()


def literal_data_only(user_input):
    return ast.literal_eval(user_input)


def authenticated_encryption():
    key = os.environ["APP_ENC_KEY"].encode("utf-8")
    return AESGCM(key)
