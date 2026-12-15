"""Shared-secret handshake between a client and the brain.

Loopback is not a trust boundary: any program on this computer can listen on
the brain port or connect to it. Both ends therefore prove they hold the same
token before a frame or a command crosses, without sending the token itself:

  session.create.data.auth   {nonce, proof}  proof = HMAC(token, client:port:nonce)
  session.created.data.auth  proof           proof = HMAC(token, brain:port:nonce)

The port is part of the proof so a relay on another port cannot forward it.

Freefall.app hands a fresh token to the brain it starts on stdin (`serve
--secrets-stdin`): never an argument or an environment variable, which other
programs running as you can read. A brain started by hand reads
FREEFALL_SESSION_TOKEN, else ~/.freefall/session-token (0600, created on
first use), which clients on this computer read too.
"""

import hashlib
import hmac
import os
import re
import secrets
import sys
from pathlib import Path

TOKEN_ENV = "FREEFALL_SESSION_TOKEN"
NONCE = re.compile(r"[0-9a-f]{32,128}")
MIN_TOKEN_CHARS = 32


class Unauthorized(ValueError):
    pass


def private_dir() -> Path:
    """~/.freefall, owner-only on POSIX (Windows relies on the profile's ACLs)."""
    directory = Path.home() / ".freefall"
    if sys.platform == "win32":
        directory.mkdir(parents=True, exist_ok=True)
        return directory
    directory.mkdir(mode=0o700, exist_ok=True)
    info = directory.stat()
    if info.st_uid == os.getuid() and info.st_mode & 0o077 and not info.st_mode & 0o022:
        # Made earlier under the default umask: others could read it but never
        # write to it, so nothing can have been planted and tightening is safe.
        directory.chmod(0o700)
        info = directory.stat()
    if info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise PermissionError("~/.freefall must be private (0700)")
    return directory


def check_token(token) -> str:
    if not isinstance(token, str) or len(token) < MIN_TOKEN_CHARS or not token.isascii() or not token.isprintable():
        raise ValueError(f"the session token must be {MIN_TOKEN_CHARS}+ printable ASCII characters")
    return token


def load_token() -> str:
    """The token for a brain started by hand, and for clients of one."""
    if value := os.environ.get(TOKEN_ENV):
        return check_token(value)
    path = private_dir() / "session-token"
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        if sys.platform != "win32":
            info = path.stat()
            if info.st_uid != os.getuid() or info.st_mode & 0o077:
                raise PermissionError(f"{path} must be private (0600)") from None
        return check_token(path.read_text(encoding="ascii").strip())
    token = secrets.token_hex(32)
    with os.fdopen(fd, "w", encoding="ascii") as fh:
        fh.write(token + "\n")
    return token


def proof(token: str, role: str, port: int, nonce: str) -> str:
    return hmac.new(token.encode(), f"freefall-{role}-v1:{port}:{nonce}".encode(), hashlib.sha256).hexdigest()


class Handshake:
    """Checks session.create proofs for one listening brain."""

    def __init__(self, token: str, port: int):
        self.token = check_token(token)
        self.port = port
        self.seen: set[str] = set()

    def answer(self, data: dict) -> str:
        """The brain's proof for a valid session.create, else Unauthorized."""
        auth = data.get("auth")
        nonce = auth.get("nonce") if isinstance(auth, dict) else None
        presented = auth.get("proof") if isinstance(auth, dict) else None
        if not isinstance(nonce, str) or not isinstance(presented, str) or not NONCE.fullmatch(nonce):
            raise Unauthorized("this brain needs a session token")
        if nonce in self.seen or not hmac.compare_digest(presented, proof(self.token, "client", self.port, nonce)):
            raise Unauthorized("wrong session token")
        self.seen.add(nonce)
        return proof(self.token, "brain", self.port, nonce)
