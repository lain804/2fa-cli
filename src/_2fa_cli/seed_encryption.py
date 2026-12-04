from secrets import token_bytes

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt


class SeedCipher:
    salt_size = 16
    _nonce_size = 12
    _tag_size = 16
    _verifier_context = b"2fa-cli passphrase v1"
    _seed_context = b"2fa-cli seed v1\0"

    def __init__(self, passphrase, salt):
        if not isinstance(salt, bytes) or len(salt) != self.salt_size:
            raise ValueError("Invalid encryption salt.")
        kdf = Scrypt(salt=salt, length=32, n=2**17, r=8, p=1)
        self._cipher = AESGCM(kdf.derive(passphrase.encode("utf-8")))

    def verifier(self):
        return self._seal(b"", self._verifier_context)

    def verify(self, verifier):
        if not isinstance(verifier, bytes) or len(verifier) != self._nonce_size + self._tag_size:
            raise ValueError("Invalid passphrase verifier.")
        self._open(verifier, self._verifier_context)

    def seal(self, alias, seed):
        return self._seal(seed.encode("utf-8"), self._seed_context + alias.encode("utf-8"))

    def open(self, alias, seed):
        return self._open(seed, self._seed_context + alias.encode("utf-8")).decode("utf-8")

    def _seal(self, data, context):
        nonce = token_bytes(self._nonce_size)
        return nonce + self._cipher.encrypt(nonce, data, context)

    def _open(self, data, context):
        return self._cipher.decrypt(data[:self._nonce_size], data[self._nonce_size:], context)
