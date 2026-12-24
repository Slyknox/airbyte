"""Encryption of quarantined records with a key pair.

Syncs need only the public key, which lies next to the connections. So neither a sync nor a copy of the state volume can read a record
that has been quarantined: that takes the private key, which only the console and `replay` are given. The encryption is libsodium's sealed box.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
from pathlib import Path
from typing import Any, Optional

from nacl.exceptions import CryptoError
from nacl.public import PrivateKey, PublicKey, SealedBox


PUBLIC_NAME = "quarantine.pub"
PUBLIC_LABEL = "pipeline-gate-public-key-1"
PRIVATE_LABEL = "PIPELINE-GATE-PRIVATE-KEY-1"
CLEAR = ("run_id", "at", "stream", "error")  # Stays readable, for counting and grouping. Never contains a record's values.


class KeyProblem(RuntimeError):
    pass


def key_id(key: PublicKey) -> str:
    return hashlib.sha256(bytes(key)).hexdigest()[:16]


def _read(path: Path, label: str) -> list[bytes]:
    """The keys in a file, one on each line. Errors never quote the file, which may be the private one."""
    keys = []
    for line in path.read_text().splitlines():
        if not line.strip():
            continue
        found, _, value = line.strip().partition(" ")
        try:
            key = base64.b64decode(value, validate=True)
        except (binascii.Error, ValueError):
            key = b""
        if found != label or len(key) != 32:
            raise KeyProblem(f"{path} does not hold a {'public' if label == PUBLIC_LABEL else 'private'} key made by create-key")
        keys.append(key)
    if not keys:
        raise KeyProblem(f"{path} is empty")
    return keys


def public_key(root: Path) -> Optional[PublicKey]:
    try:
        return PublicKey(_read(root / PUBLIC_NAME, PUBLIC_LABEL)[-1])
    except FileNotFoundError:
        return None


def seal(entry: dict[str, Any], key: PublicKey) -> dict[str, Any]:
    sealed = SealedBox(key).encrypt(json.dumps(entry).encode())
    return {**{k: entry[k] for k in CLEAR}, "key": key_id(key), "sealed": base64.b64encode(sealed).decode()}


def unseal(entry: dict[str, Any], private_path: Optional[Path]) -> dict[str, Any]:
    if "sealed" not in entry:
        return entry
    if private_path is None:
        raise KeyProblem("These records are encrypted, and no private key was given.")
    try:
        keys = [PrivateKey(k) for k in _read(private_path, PRIVATE_LABEL)]
    except FileNotFoundError:
        raise KeyProblem(f"These records are encrypted, and there is no private key at {private_path}.") from None
    except (OSError, UnicodeDecodeError):
        raise KeyProblem(f"The private key at {private_path} cannot be read.") from None
    key = next((k for k in keys if key_id(k.public_key) == entry["key"]), None)
    if key is None:
        raise KeyProblem(f"These records were encrypted with another private key, whose public part is {entry['key']}.")
    try:
        opened = json.loads(SealedBox(key).decrypt(base64.b64decode(entry["sealed"])))
    except (CryptoError, ValueError):
        raise KeyProblem("An encrypted record is damaged.") from None
    if any(opened.get(k) != entry[k] for k in CLEAR):
        raise KeyProblem("The readable part of an encrypted record was changed.")
    return opened


def create(root: Path, private_path: Optional[Path], replace: bool) -> tuple[str, str]:
    """Makes a key pair and saves the private key, if a path is given. Returns the public key's id and the private key's line.

    `install` is a separate step because the private key has to be safe first: without it, the records could never be read.
    """
    if (root / PUBLIC_NAME).exists() and not replace:
        raise KeyProblem("There is already a key. To use a new one for new records, add --replace.")
    if private_path and private_path.resolve().is_relative_to(root.resolve()):
        raise KeyProblem("Keep the private key away from the state directory, or whoever copies the directory can read the records.")
    private = PrivateKey.generate()
    line = f"{PRIVATE_LABEL} {base64.b64encode(bytes(private)).decode()}"
    if private_path:
        if private_path.exists() and replace:
            _read(private_path, PRIVATE_LABEL)  # Never append to some other file.
        _write(private_path, line, 0o600, os.O_APPEND if replace else os.O_EXCL)
    return key_id(private.public_key), line


def install(root: Path, line: str) -> None:
    """Puts the public half of a private key in place, in one step."""
    public = PrivateKey(base64.b64decode(line.split()[1])).public_key
    temporary = root / f".{PUBLIC_NAME}.tmp"
    temporary.unlink(missing_ok=True)
    _write(temporary, f"{PUBLIC_LABEL} {base64.b64encode(bytes(public)).decode()}", 0o644, os.O_EXCL)
    os.replace(temporary, root / PUBLIC_NAME)


def _write(path: Path, line: str, mode: int, flag: int) -> None:
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | flag, mode)
    except FileExistsError:
        raise KeyProblem(f"{path} already exists.") from None
    with os.fdopen(fd, "a") as handle:
        handle.write(line + "\n")
        handle.flush()
        os.fsync(handle.fileno())
