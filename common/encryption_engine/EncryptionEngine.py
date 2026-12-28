"""Symmetric encryption engine with re-encryption support (used by TA, worker nodes and clients).

Chunk layout: the plaintext is zero-padded to a whole number of blocks, encrypted with
the AONT + permutation cipher (see aont_based_encryption/AontBasedEncryption.cpp) and
stored as ciphertext of length (blocks + 1) * blockSize. The real plaintext length is
kept in the chunk metadata (`size`) and checked on decryption.
"""
import base64
import hashlib
import logging
import os

from aont_based_encryption.AontBasedEncryption import AontBasedEncryption, CipherError

log = logging.getLogger('encryptionEngine')

MIN_BLOCK_SIZE = 32


class IntegrityError(Exception):
    """The decrypted data does not match its recorded length/padding (wrong key or tampered ciphertext)."""


class EncryptionMeta:
    """Per-chunk key material: a random secret and the cipher counter (iv == ctr)."""

    def __init__(self, secret: bytes, ctr: bytes, iv: bytes = None):
        self.secret = bytes(secret)
        self.ctr = bytes(ctr)
        self.iv = bytes(iv) if iv is not None else self.ctr

    def toDict(self):
        return {
            'secret': base64.b64encode(self.secret).decode('ascii'),
            'ctr': base64.b64encode(self.ctr).decode('ascii'),
            'iv': base64.b64encode(self.iv).decode('ascii'),
        }

    @staticmethod
    def fromDict(d):
        return EncryptionMeta(base64.b64decode(d['secret']), base64.b64decode(d['ctr']), base64.b64decode(d['iv']))

    def __repr__(self):
        return f'EncryptionMeta(secret=<{len(self.secret)} bytes>, iv=<{len(self.iv)} bytes>)'


class EncryptionEngine:
    def __init__(self, blockSize=32, logPerformance=False):
        blockSize = int(blockSize)
        if blockSize < MIN_BLOCK_SIZE:
            raise ValueError(f'blockSize must be at least {MIN_BLOCK_SIZE} bytes')
        self.blockSize = blockSize
        self.enc = AontBasedEncryption(blockSize, logPerformance)

    @staticmethod
    def _keys(secret):
        prfKey1 = hashlib.sha256(secret).digest()
        prfKey2 = hashlib.sha256(prfKey1).digest()
        prfKey3 = hashlib.sha256(prfKey2).digest()
        return prfKey1, prfKey2, prfKey3

    def getBlockSize(self):
        return self.blockSize

    def genEncryptionMeta(self):
        """Fresh key material for one chunk. Never reuse it across chunks."""
        return EncryptionMeta(os.urandom(32), os.urandom(self.blockSize))

    def cipher_len(self, dataLen):
        blocks = -(-dataLen // self.blockSize)
        return (blocks + 1) * self.blockSize

    def encrypt(self, message: bytes, encryptionMeta: EncryptionMeta) -> bytes:
        padding = (-len(message)) % self.blockSize
        _, cipher = self.enc.encrypt(encryptionMeta.ctr, *self._keys(encryptionMeta.secret), message + bytes(padding))
        return cipher

    def decrypt(self, ciphertext: bytes, encryptionMeta: EncryptionMeta, dataLen: int) -> bytes:
        if dataLen is None or dataLen < 0:
            raise IntegrityError('chunk has no recorded plaintext length')
        if len(ciphertext) != self.cipher_len(dataLen):
            raise IntegrityError(f'ciphertext length {len(ciphertext)} does not match the expected length for {dataLen} bytes')
        padded = self.enc.decrypt(encryptionMeta.ctr, *self._keys(encryptionMeta.secret), ciphertext, encryptionMeta.iv)
        if any(padded[dataLen:]):
            raise IntegrityError('decrypted padding is not zero: wrong key or tampered ciphertext')
        return padded[:dataLen]

    def reEncrypt(self, ciphertext: bytes, reEncryptionKey: dict, iv: bytes) -> bytes:
        try:
            _, cipher = self.enc.re_encrypt(reEncryptionKey['reEncryptionKey1'], reEncryptionKey['key2'],
                                            reEncryptionKey['newKey2'], reEncryptionKey['reEncryptionKey3'], iv, ciphertext)
        except CipherError as e:
            raise IntegrityError(f're-encryption failed: {e}') from None
        return cipher

    def getReEncryptionKey(self, oldSecret, newSecret, cipherLen):
        prfKey1, prfKey2, prfKey3 = self._keys(oldSecret)
        newPrfKey1, newPrfKey2, newPrfKey3 = self._keys(newSecret)
        bits = self.blockSize * 8
        blocks = cipherLen // self.blockSize - 1
        key1 = self.enc.generate_permutation_key(prfKey1, bits)
        key2 = self.enc.generate_permutation_key(prfKey2, bits)
        key3 = self.enc.generate_permutation_key(prfKey3, blocks)
        newKey1 = self.enc.generate_permutation_key(newPrfKey1, bits)
        newKey2 = self.enc.generate_permutation_key(newPrfKey2, bits)
        newKey3 = self.enc.generate_permutation_key(newPrfKey3, blocks)
        return {
            'reEncryptionKey1': self.enc.find_conversion_key(key1, newKey1),
            'reEncryptionKey3': self.enc.find_conversion_key(key3, newKey3),
            'key2': key2,
            'newKey2': newKey2,
        }
