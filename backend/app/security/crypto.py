from typing import Protocol

from cryptography.fernet import Fernet, InvalidToken


class PasswordCipher(Protocol):
    """Protocol for encrypting and decrypting leaked password values at rest."""

    def encrypt(self, plaintext: str) -> bytes | None: ...

    def decrypt(self, ciphertext: bytes | None) -> str: ...


class FernetPasswordCipher:
    """Fernet (AES-128-CBC + HMAC-SHA256) cipher for leaked password storage."""

    def __init__(self, key: str) -> None:
        if not key or not key.strip():
            raise ValueError("DWMON_ENCRYPTION_KEY must not be empty")
        try:
            self._fernet = Fernet(key.strip().encode("utf-8"))
        except Exception as exc:
            raise ValueError("Invalid Fernet encryption key") from exc

    def encrypt(self, plaintext: str) -> bytes | None:
        if not plaintext:
            return None
        return self._fernet.encrypt(plaintext.encode("utf-8"))

    def decrypt(self, ciphertext: bytes | None) -> str:
        if not ciphertext:
            return ""
        try:
            return self._fernet.decrypt(ciphertext).decode("utf-8")
        except InvalidToken as exc:
            raise ValueError("Failed to decrypt password payload") from exc

    def encrypt_bytes(self, plaintext: bytes) -> bytes:
        return self._fernet.encrypt(plaintext)

    def decrypt_bytes(self, ciphertext: bytes) -> bytes:
        try:
            return self._fernet.decrypt(ciphertext)
        except InvalidToken as exc:
            raise ValueError("Failed to decrypt payload") from exc
