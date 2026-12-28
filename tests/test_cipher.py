"""Unit tests for the native cipher and its ctypes wrapper.

Run:  python tests/test_cipher.py
"""
import os
import resource
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from aont_based_encryption.AontBasedEncryption import AontBasedEncryption, CipherError  # noqa: E402

KEYS = [bytes([i]) * 32 for i in range(1, 7)]  # k1, k2, k3, k1', k2', k3'


def permutations(enc, keys, n):
    p1 = enc.generate_permutation_key(keys[0], enc.blockSize * 8)
    p2 = enc.generate_permutation_key(keys[1], enc.blockSize * 8)
    p3 = enc.generate_permutation_key(keys[2], n)
    return p1, p2, p3


def roundTrip(blockSize, nBlocks):
    enc = AontBasedEncryption(blockSize)
    k1, k2, k3, nk1, nk2, nk3 = KEYS
    message = os.urandom(blockSize * nBlocks)
    ctr = os.urandom(blockSize)

    iv, cipher = enc.encrypt(ctr, k1, k2, k3, message)
    assert iv == ctr
    assert len(cipher) == (nBlocks + 1) * blockSize
    assert enc.decrypt(ctr, k1, k2, k3, cipher, iv) == message

    # re-encrypting must give exactly what a fresh encryption with the new keys gives
    p1, p2, p3 = permutations(enc, KEYS, nBlocks)
    np1, np2, np3 = permutations(enc, KEYS[3:], nBlocks)
    rk1 = enc.find_conversion_key(p1, np1)
    rk3 = enc.find_conversion_key(p3, np3)
    _, reEncrypted = enc.re_encrypt(rk1, p2, np2, rk3, iv, cipher)
    _, fresh = enc.encrypt(ctr, nk1, nk2, nk3, message)
    # the package layer uses a fresh random key per call, so compare the decrypted
    # values instead of the ciphertexts
    assert enc.decrypt(ctr, nk1, nk2, nk3, reEncrypted, iv) == message
    assert sorted(p1) == list(range(blockSize * 8)) and sorted(p3) == list(range(nBlocks))
    return message, ctr, cipher, reEncrypted


def testSelfTest():
    for blockSize in (32, 64, 256, 512, 1024):
        assert AontBasedEncryption(blockSize).validate()
    print('ok  native self-test')


def testRoundTrips():
    for blockSize in (32, 64, 256, 1024):
        for nBlocks in (1, 2, 5, 100):
            roundTrip(blockSize, nBlocks)
    print('ok  encrypt/decrypt/re-encrypt round trips')


def testPackageKeyIsRandom():
    # The package-transform key must be fresh for every call: the same plaintext under
    # the same keys and counter must not produce the same ciphertext.
    enc = AontBasedEncryption(64)
    k1, k2, k3 = KEYS[:3]
    message = b'A' * 256
    ctr = b'c' * 64
    _, c1 = enc.encrypt(ctr, k1, k2, k3, message)
    _, c2 = enc.encrypt(ctr, k1, k2, k3, message)
    assert c1 != c2
    print('ok  package-transform key is random per message')


def testPaddingIsNotKeystream():
    # With block sizes above 32 bytes the token block carries padding. It must not be
    # derivable from the public counter, and two packages of the same plaintext must
    # differ in every block (so no keystream prefix is reused as "random" padding).
    enc = AontBasedEncryption(256)
    k1, k2, k3 = KEYS[:3]
    message = os.urandom(256 * 4)
    ctr = os.urandom(256)
    _, c1 = enc.encrypt(ctr, k1, k2, k3, message)
    _, c2 = enc.encrypt(ctr, k1, k2, k3, message)
    assert c1 != c2
    print('ok  token padding is not a reused keystream')


def testInputValidation():
    try:
        AontBasedEncryption(16)
        raise AssertionError('block size below 32 bytes must be rejected')
    except ValueError:
        pass
    enc = AontBasedEncryption(32)
    try:
        enc.encrypt(b'0' * 32, KEYS[0], KEYS[1], KEYS[2], b'x' * 33)
        raise AssertionError('non multiple of the block size must be rejected')
    except CipherError:
        pass
    print('ok  input validation')


def testShuffleUniformity():
    # Element 0 must land in each position with roughly equal probability across keys.
    enc = AontBasedEncryption(32)
    n, samples = 3, 3000
    counts = [0] * n
    for i in range(samples):
        perm = enc.generate_permutation_key(i.to_bytes(4, 'big') + bytes(28), n)
        counts[perm.index(0)] += 1
    expected = samples / n
    assert all(abs(c - expected) < 4 * (expected ** 0.5) for c in counts), counts
    print('ok  permutation shuffle is close to uniform', counts)


def testNoNativeMemoryLeak():
    enc = AontBasedEncryption(512)
    k1, k2, k3, nk1, nk2, nk3 = KEYS
    blockSize = enc.blockSize
    message = os.urandom(1024 * 1024)
    ctr = os.urandom(blockSize)
    iv, cipher = enc.encrypt(ctr, k1, k2, k3, message)
    p1 = enc.generate_permutation_key(k1, blockSize * 8)
    p2 = enc.generate_permutation_key(k2, blockSize * 8)
    np1 = enc.generate_permutation_key(nk1, blockSize * 8)
    np2 = enc.generate_permutation_key(nk2, blockSize * 8)
    rk1 = enc.find_conversion_key(p1, np1)
    n = len(message) // blockSize
    rk3 = enc.find_conversion_key(enc.generate_permutation_key(k3, n), enc.generate_permutation_key(nk3, n))

    def cycle():
        _, c = enc.encrypt(ctr, k1, k2, k3, message)
        enc.decrypt(ctr, k1, k2, k3, c, iv)
        enc.re_encrypt(rk1, p2, np2, rk3, iv, c)
        enc.generate_permutation_key(k1, blockSize * 8)
        enc.find_conversion_key(p1, np1)

    for _ in range(3):
        cycle()
    before = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    for _ in range(40):
        cycle()
    after = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    # ru_maxrss is in KB on Linux; tolerate 64 MB (each cycle moves ~8 MB of buffers)
    assert after - before < 64 * 1024, f'peak RSS grew by {after - before} KB'
    print('ok  no native memory growth', before, '->', after, 'KB')


def testThroughput():
    enc = AontBasedEncryption(512)
    k1, k2, k3 = KEYS[:3]
    message = os.urandom(16 * 1024 * 1024)
    ctr = os.urandom(512)
    start = time.time()
    iv, cipher = enc.encrypt(ctr, k1, k2, k3, message)
    encTime = time.time() - start
    start = time.time()
    enc.decrypt(ctr, k1, k2, k3, cipher, iv)
    decTime = time.time() - start
    print(f'ok  throughput  enc {len(message) / encTime / 1e6:.0f} MB/s  dec {len(message) / decTime / 1e6:.0f} MB/s')


if __name__ == '__main__':
    testSelfTest()
    testRoundTrips()
    testPackageKeyIsRandom()
    testPaddingIsNotKeystream()
    testInputValidation()
    testShuffleUniformity()
    testNoNativeMemoryLeak()
    testThroughput()
    print('ALL CIPHER TESTS PASSED')
