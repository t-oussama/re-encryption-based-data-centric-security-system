"""ctypes wrapper around bin/libAontBasedEncryption.so (build it with `bash build.sh`).

Every buffer the native library returns is copied into Python bytes and released
immediately, so repeated calls do not leak native memory.
"""
import ctypes
import ctypes.util
import os
from ctypes import CDLL, RTLD_GLOBAL, POINTER, byref, c_char, c_char_p, c_int, c_uint, c_ubyte, c_void_p

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
_ERR_LEN = 512


class CipherError(RuntimeError):
    """Raised when the native cipher reports an error."""


def _load_libcrypto():
    candidates = []
    found = ctypes.util.find_library('crypto')
    if found:
        candidates.append(found)
    candidates += ['libcrypto.so.3', 'libcrypto.so.1.1']
    for name in candidates:
        try:
            return CDLL(name, mode=RTLD_GLOBAL)
        except OSError:
            continue
    raise OSError('OpenSSL libcrypto not found')


def _load_cipher():
    path = os.environ.get('AONT_LIB', os.path.join(BASE_DIR, 'bin', 'libAontBasedEncryption.so'))
    if not os.path.exists(path):
        raise OSError(f'{path} not found: build it with "bash {os.path.join(BASE_DIR, "build.sh")}"')
    return CDLL(path)


libcrypto = _load_libcrypto()
lib = _load_cipher()

_UBYTE_P = POINTER(c_ubyte)
_UINT_P = POINTER(c_uint)
_ERR_P = POINTER(c_char)

lib.AontBasedEncryption_new.restype = c_void_p
lib.AontBasedEncryption_new.argtypes = [c_int, c_int, _ERR_P, c_int]
lib.AontBasedEncryption_destroy.restype = None
lib.AontBasedEncryption_destroy.argtypes = [c_void_p]
lib.AontBasedEncryption_blockSize.restype = c_int
lib.AontBasedEncryption_blockSize.argtypes = [c_void_p]

lib.AontBasedEncryption_Encrypt.restype = c_int
lib.AontBasedEncryption_Encrypt.argtypes = [c_void_p, c_char_p, c_char_p, c_char_p, c_char_p, c_char_p, c_uint,
                                            POINTER(_UBYTE_P), POINTER(_UBYTE_P), POINTER(c_uint), _ERR_P, c_int]
lib.AontBasedEncryption_Decrypt.restype = c_int
lib.AontBasedEncryption_Decrypt.argtypes = [c_void_p, c_char_p, c_char_p, c_char_p, c_char_p, c_char_p, c_uint,
                                            c_char_p, POINTER(_UBYTE_P), POINTER(c_uint), _ERR_P, c_int]
lib.AontBasedEncryption_ReEncrypt.restype = c_int
lib.AontBasedEncryption_ReEncrypt.argtypes = [c_void_p, _UINT_P, _UINT_P, _UINT_P, _UINT_P, c_char_p, c_char_p,
                                              c_uint, POINTER(_UBYTE_P), _ERR_P, c_int]
lib.AontBasedEncryption_GeneratePermutationKey.restype = c_int
lib.AontBasedEncryption_GeneratePermutationKey.argtypes = [c_void_p, c_char_p, c_uint, POINTER(_UINT_P), _ERR_P, c_int]
lib.AontBasedEncryption_FindConversionKey.restype = c_int
lib.AontBasedEncryption_FindConversionKey.argtypes = [c_void_p, _UINT_P, _UINT_P, c_uint, POINTER(_UINT_P), _ERR_P, c_int]
lib.AontBasedEncryption_free_bytes.restype = None
lib.AontBasedEncryption_free_bytes.argtypes = [c_void_p]
lib.AontBasedEncryption_free_uints.restype = None
lib.AontBasedEncryption_free_uints.argtypes = [c_void_p]
lib.AontBasedEncryption_Tests.restype = c_int
lib.AontBasedEncryption_Tests.argtypes = [c_int, _ERR_P, c_int]


def _uint_array(values):
    return (c_uint * len(values))(*values)


def _read_ints(ptr, count):
    return [ptr[i] for i in range(count)]


class AontBasedEncryption(object):
    def __init__(self, blockSize, logPerformance=False):
        err = ctypes.create_string_buffer(_ERR_LEN)
        self._ptr = lib.AontBasedEncryption_new(int(blockSize), 1 if logPerformance else 0, err, _ERR_LEN)
        if not self._ptr:
            raise ValueError(err.value.decode(errors='replace'))
        self.blockSize = int(blockSize)

    def __del__(self):
        ptr = getattr(self, '_ptr', None)
        if ptr:
            lib.AontBasedEncryption_destroy(ptr)
            self._ptr = None

    @staticmethod
    def _check(rc, err):
        if rc != 0:
            raise CipherError(err.value.decode(errors='replace'))

    def encrypt(self, ctr, prfKey1, prfKey2, prfKey3, message):
        """message must be a positive multiple of the block size. Returns (iv, cipher)."""
        iv, cipher, cipherLen = _UBYTE_P(), _UBYTE_P(), c_uint()
        err = ctypes.create_string_buffer(_ERR_LEN)
        rc = lib.AontBasedEncryption_Encrypt(self._ptr, bytes(ctr), bytes(prfKey1), bytes(prfKey2), bytes(prfKey3),
                                             bytes(message), len(message), byref(iv), byref(cipher), byref(cipherLen),
                                             err, _ERR_LEN)
        self._check(rc, err)
        try:
            return bytes(iv[:self.blockSize]), bytes(cipher[:cipherLen.value])
        finally:
            lib.AontBasedEncryption_free_bytes(ctypes.cast(iv, c_void_p))
            lib.AontBasedEncryption_free_bytes(ctypes.cast(cipher, c_void_p))

    def decrypt(self, ctr, prfKey1, prfKey2, prfKey3, cipher, iv):
        message, msgLen = _UBYTE_P(), c_uint()
        err = ctypes.create_string_buffer(_ERR_LEN)
        rc = lib.AontBasedEncryption_Decrypt(self._ptr, bytes(ctr), bytes(prfKey1), bytes(prfKey2), bytes(prfKey3),
                                             bytes(cipher), len(cipher), bytes(iv), byref(message), byref(msgLen),
                                             err, _ERR_LEN)
        self._check(rc, err)
        try:
            return bytes(message[:msgLen.value])
        finally:
            lib.AontBasedEncryption_free_bytes(ctypes.cast(message, c_void_p))

    def re_encrypt(self, reEncryptionKey1, originalKey2, newKey2, reEncryptionKey3, iv, cipher):
        cipherOut = _UBYTE_P()
        err = ctypes.create_string_buffer(_ERR_LEN)
        rc = lib.AontBasedEncryption_ReEncrypt(self._ptr, _uint_array(reEncryptionKey1), _uint_array(originalKey2),
                                               _uint_array(newKey2), _uint_array(reEncryptionKey3), bytes(iv),
                                               bytes(cipher), len(cipher), byref(cipherOut), err, _ERR_LEN)
        self._check(rc, err)
        try:
            return bytes(iv[:self.blockSize]), bytes(cipherOut[:len(cipher)])
        finally:
            lib.AontBasedEncryption_free_bytes(ctypes.cast(cipherOut, c_void_p))

    def generate_permutation_key(self, prfKey, permutationKeyLen):
        perm = _UINT_P()
        err = ctypes.create_string_buffer(_ERR_LEN)
        rc = lib.AontBasedEncryption_GeneratePermutationKey(self._ptr, bytes(prfKey), permutationKeyLen, byref(perm),
                                                            err, _ERR_LEN)
        self._check(rc, err)
        try:
            return _read_ints(perm, permutationKeyLen)
        finally:
            lib.AontBasedEncryption_free_uints(ctypes.cast(perm, c_void_p))

    def find_conversion_key(self, permutationListA, permutationListB):
        if len(permutationListA) != len(permutationListB):
            raise ValueError('permutations must have the same length')
        conv = _UINT_P()
        err = ctypes.create_string_buffer(_ERR_LEN)
        rc = lib.AontBasedEncryption_FindConversionKey(self._ptr, _uint_array(permutationListA),
                                                       _uint_array(permutationListB), len(permutationListA),
                                                       byref(conv), err, _ERR_LEN)
        self._check(rc, err)
        try:
            return _read_ints(conv, len(permutationListA))
        finally:
            lib.AontBasedEncryption_free_uints(ctypes.cast(conv, c_void_p))

    def get_block_size(self):
        return lib.AontBasedEncryption_blockSize(self._ptr)

    getBlockSize = get_block_size

    def validate(self):
        err = ctypes.create_string_buffer(_ERR_LEN)
        self._check(lib.AontBasedEncryption_Tests(self.blockSize, err, _ERR_LEN), err)
        return True
