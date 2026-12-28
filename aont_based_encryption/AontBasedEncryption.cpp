// Symmetric cipher with proxy re-encryption used by the proof of concept.
//
//   package layer      AES-256-CTR under a random per-message key that can only be
//                      recovered from the whole package (Rivest's package transform);
//                      the key is XORed into a SHA-256 based "token" block
//   obfuscation layer  bit permutations P1/P2 inside each block and a block
//                      permutation P3, derived from the secret through an AES-CTR PRF
//   chaining           CBC-like XOR chain: every block depends on the previous one
//
// Re-encryption converts a ciphertext from keys (k1, k2, k3) to (k1', k2', k3') without
// ever inverting the package layer, so the proxy learns no plaintext.
//
// The permutation layers come from the construction the accompanying paper builds on;
// they have no formal security analysis.  See README.md ("Security notes").
//
// Build: bash build.sh

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <stdexcept>
#include <string>
#include <vector>

#include <openssl/sha.h>
#include <openssl/rand.h>
#include <openssl/evp.h>

namespace {

constexpr unsigned KEY_LEN = SHA256_DIGEST_LENGTH;   // 32 bytes: AES-256 keys, PRF keys
constexpr unsigned TOKEN_LEN = SHA256_DIGEST_LENGTH; // 32 bytes: the package token
constexpr unsigned CTR_IV_LEN = 16;                  // AES block size

std::vector<unsigned char> sha256(const unsigned char* data, size_t len) {
    std::vector<unsigned char> out(SHA256_DIGEST_LENGTH);
    SHA256(data, len, out.data());
    return out;
}

std::vector<unsigned char> sha256(const std::vector<unsigned char>& data) {
    return sha256(data.data(), data.size());
}

// AES-256-CTR. Only the first 16 bytes of the 32-byte counter are used by AES.
std::vector<unsigned char> aesCtr(const std::vector<unsigned char>& key,
                                  const std::vector<unsigned char>& counter,
                                  const unsigned char* in, size_t len) {
    if (key.size() != KEY_LEN) throw std::invalid_argument("AES key must be 32 bytes");
    std::vector<unsigned char> out(len);
    if (len == 0) return out;
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) throw std::runtime_error("EVP_CIPHER_CTX_new failed");
    try {
        int outLen = 0;
        unsigned char finalBuf[EVP_MAX_BLOCK_LENGTH];
        if (EVP_EncryptInit_ex(ctx, EVP_aes_256_ctr(), nullptr, key.data(), counter.data()) != 1
            || EVP_EncryptUpdate(ctx, out.data(), &outLen, in, static_cast<int>(len)) != 1) {
            throw std::runtime_error("AES-CTR failed");
        }
        int finalLen = 0;
        if (EVP_EncryptFinal_ex(ctx, finalBuf, &finalLen) != 1) {
            throw std::runtime_error("AES-CTR finalisation failed");
        }
    } catch (...) {
        EVP_CIPHER_CTX_free(ctx);
        throw;
    }
    EVP_CIPHER_CTX_free(ctx);
    return out;
}

// Unbiased 32-bit values from an AES-256-CTR stream keyed by prfKey.
class PrfStream {
public:
    explicit PrfStream(const std::vector<unsigned char>& prfKey) : key_(prfKey) {
        if (key_.size() != KEY_LEN) throw std::invalid_argument("PRF key must be 32 bytes");
        static const unsigned char zeros[CHUNK] = {0};
        zeros_ = std::vector<unsigned char>(zeros, zeros + CHUNK);
    }

    uint32_t next() {
        if (pos_ + 4 > buf_.size()) refill();
        uint32_t v = (static_cast<uint32_t>(buf_[pos_]) << 24)
                   | (static_cast<uint32_t>(buf_[pos_ + 1]) << 16)
                   | (static_cast<uint32_t>(buf_[pos_ + 2]) << 8)
                   | static_cast<uint32_t>(buf_[pos_ + 3]);
        pos_ += 4;
        return v;
    }

private:
    static constexpr size_t CHUNK = 4096;
    std::vector<unsigned char> key_;
    std::vector<unsigned char> zeros_;
    std::vector<unsigned char> buf_;
    size_t pos_ = 0;
    uint32_t block_ = 0;

    void refill() {
        std::vector<unsigned char> iv(CTR_IV_LEN, 0);
        iv[12] = static_cast<unsigned char>(block_ >> 24);
        iv[13] = static_cast<unsigned char>(block_ >> 16);
        iv[14] = static_cast<unsigned char>(block_ >> 8);
        iv[15] = static_cast<unsigned char>(block_);
        block_++;
        buf_ = aesCtr(key_, iv, zeros_.data(), zeros_.size());
        pos_ = 0;
    }
};

class Timer {
public:
    explicit Timer(bool enabled) : enabled_(enabled), start_(std::chrono::steady_clock::now()) {}
    ~Timer() {
        if (!enabled_) return;
        auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - start_).count();
        std::fprintf(stderr, "       %s took %lld ms\n", label_, static_cast<long long>(ms));
    }
    void setLabel(const char* label) { label_ = label; }
    bool enabled_;
    const char* label_ = "step";
    std::chrono::steady_clock::time_point start_;
};

void xorInto(std::vector<unsigned char>& dst, const std::vector<unsigned char>& src, size_t dstOffset = 0) {
    for (size_t i = 0; i < src.size(); i++) dst[dstOffset + i] ^= src[i];
}

} // namespace

class AontBasedEncryption {
public:
    static constexpr unsigned MIN_BLOCK_SIZE = TOKEN_LEN;

    AontBasedEncryption(int blockSize, bool logPerformance = false)
        : blockSize_(static_cast<unsigned>(blockSize)), logPerformance_(logPerformance) {
        if (blockSize < static_cast<int>(MIN_BLOCK_SIZE)) {
            throw std::invalid_argument("blockSize must be at least 32 bytes (the token is one SHA-256 digest)");
        }
    }

    unsigned blockSize() const { return blockSize_; }

    // message: n whole blocks. Returns (iv, cipher) with cipher = (n + 1) blocks.
    std::pair<std::vector<unsigned char>, std::vector<unsigned char>> encrypt(
            const unsigned char* ctr, const unsigned char k1[KEY_LEN], const unsigned char k2[KEY_LEN],
            const unsigned char k3[KEY_LEN], const unsigned char* message, size_t msgLen) {
        const unsigned B = blockSize_;
        if (msgLen == 0 || msgLen % B != 0) {
            throw std::invalid_argument("message length must be a positive multiple of the block size");
        }
        const unsigned n = static_cast<unsigned>(msgLen / B);
        Timer total(logPerformance_);
        total.setLabel("total");
        auto permKey1 = generatePermutationKey(k1, B * 8);
        auto permKey2 = generatePermutationKey(k2, B * 8);
        auto permKey3 = generatePermutationKey(k3, n);

        std::vector<unsigned char> m1;
        {
            Timer t(logPerformance_); t.setLabel("package transform (AONT)");
            m1 = packageTransform(ctr, message, n);
        }
        const unsigned messageLength = n * B;

        std::vector<unsigned char> cipher((n + 1) * B);
        // token block: P1(token) XOR P2(iv)
        std::vector<unsigned char> encryptedToken = bitPermute(m1.data() + messageLength, B, permKey1);
        std::vector<unsigned char> iv(ctr, ctr + B);
        xorInto(encryptedToken, bitPermute(iv.data(), B, permKey2));
        std::copy(encryptedToken.begin(), encryptedToken.end(), cipher.begin());

        {
            Timer t(logPerformance_); t.setLabel("final cipher");
            for (unsigned i = 0; i < n; i++) {
                // position i of the permuted package data, then P1(...) XOR P2(previous cipher block)
                std::vector<unsigned char> block(B);
                std::memcpy(block.data(), m1.data() + permKey3[i] * B, B);
                std::vector<unsigned char> x = bitPermute(block.data(), B, permKey1);
                std::vector<unsigned char> y = bitPermute(cipher.data() + i * B, B, permKey2);
                xorInto(x, y);
                std::copy(x.begin(), x.end(), cipher.begin() + (i + 1) * B);
            }
        }
        return {iv, cipher};
    }

    // cipher: (n + 1) blocks. Returns the n plaintext blocks.
    std::vector<unsigned char> decrypt(
            const unsigned char* ctr, const unsigned char k1[KEY_LEN], const unsigned char k2[KEY_LEN],
            const unsigned char k3[KEY_LEN], const unsigned char* cipher, size_t cipherLen,
            const unsigned char* iv) {
        const unsigned B = blockSize_;
        checkCipherLen(cipherLen);
        const unsigned n = static_cast<unsigned>(cipherLen / B) - 1;
        auto permKey1 = generatePermutationKey(k1, B * 8);
        auto permKey2 = generatePermutationKey(k2, B * 8);

        std::vector<unsigned char> m2(n * B);
        for (unsigned i = 0; i < n; i++) {
            // walk the chain backwards
            std::vector<unsigned char> y = bitPermute(cipher + (n - i - 1) * B, B, permKey2);
            for (unsigned j = 0; j < B; j++) y[j] ^= cipher[(n - i) * B + j];
            std::vector<unsigned char> x = bitPermuteInverse(y.data(), B, permKey1);
            std::memcpy(m2.data() + (n - 1 - i) * B, x.data(), B);
        }

        std::vector<unsigned char> encryptedToken = bitPermute(iv, B, permKey2);
        for (unsigned j = 0; j < B; j++) encryptedToken[j] ^= cipher[j];
        std::vector<unsigned char> token = bitPermuteInverse(encryptedToken.data(), B, permKey1);

        auto permKey3 = generatePermutationKey(k3, n);
        std::vector<unsigned char> m1((n + 1) * B);
        for (unsigned i = 0; i < n; i++) {
            std::memcpy(m1.data() + permKey3[i] * B, m2.data() + i * B, B);
        }
        std::copy(token.begin(), token.end(), m1.data() + n * B);
        return packageRevert(ctr, m1, n);
    }

    // rk1 = P1^-1 o P1', rk3 = P3^-1 o P3' (see findConversionKey).
    std::vector<unsigned char> reEncrypt(
            const std::vector<unsigned>& rk1, const std::vector<unsigned>& originalKey2,
            const std::vector<unsigned>& newKey2, const std::vector<unsigned>& rk3,
            const unsigned char* iv, const unsigned char* cipher, size_t cipherLen) {
        const unsigned B = blockSize_;
        checkCipherLen(cipherLen);
        const unsigned n = static_cast<unsigned>(cipherLen / B) - 1;
        checkPerm(rk1, B * 8, "rk1");
        checkPerm(originalKey2, B * 8, "originalKey2");
        checkPerm(newKey2, B * 8, "newKey2");
        checkPerm(rk3, n, "rk3");

        std::vector<unsigned char> c1(n * B);
        for (unsigned i = 0; i < n; i++) {
            std::vector<unsigned char> y = bitPermute(cipher + (n - i - 1) * B, B, originalKey2);
            for (unsigned j = 0; j < B; j++) y[j] ^= cipher[(n - i) * B + j];
            std::vector<unsigned char> x = bitPermute(y.data(), B, rk1);
            std::memcpy(c1.data() + (n - 1 - i) * B, x.data(), B);
        }

        std::vector<unsigned char> c2((n + 1) * B);
        for (unsigned i = 0; i < n; i++) {
            std::memcpy(c2.data() + (i + 1) * B, c1.data() + rk3[i] * B, B);
        }

        // token block: undo P2(iv) with the old key, apply rk1, redo P2(iv) with the new key
        std::vector<unsigned char> encryptedToken(cipher, cipher + B);
        xorInto(encryptedToken, bitPermute(iv, B, originalKey2));
        std::vector<unsigned char> token = bitPermute(encryptedToken.data(), B, rk1);
        xorInto(token, bitPermute(iv, B, newKey2));
        std::copy(token.begin(), token.end(), c2.begin());

        for (unsigned i = 0; i < n; i++) {
            std::vector<unsigned char> y = bitPermute(c2.data() + i * B, B, newKey2);
            for (unsigned j = 0; j < B; j++) y[j] ^= c2[(i + 1) * B + j];
            std::memcpy(c2.data() + (i + 1) * B, y.data(), B);
        }
        return c2;
    }

    // Uniformly random permutation of {0 .. n-1} derived from prfKey (Fisher-Yates with
    // rejection sampling over an AES-CTR stream).
    static std::vector<unsigned> generatePermutationKey(const unsigned char prfKey[KEY_LEN], unsigned n) {
        if (n == 0) throw std::invalid_argument("permutation length must be positive");
        std::vector<unsigned> perm(n);
        for (unsigned i = 0; i < n; i++) perm[i] = i;
        PrfStream stream(std::vector<unsigned char>(prfKey, prfKey + KEY_LEN));
        for (unsigned long long i = n - 1; i > 0; i--) {
            const unsigned long long range = i + 1;
            const unsigned long long limit = (0x100000000ULL / range) * range; // largest multiple of range below 2^32
            uint32_t r;
            do { r = stream.next(); } while (static_cast<unsigned long long>(r) >= limit);
            std::swap(perm[i], perm[r % range]);
        }
        return perm;
    }

    // Returns c with c[j] = a^-1(b(j)): applying c after a gives b (E_c o E_a = E_b).
    static std::vector<unsigned> findConversionKey(const std::vector<unsigned>& a, const std::vector<unsigned>& b) {
        if (a.size() != b.size()) throw std::invalid_argument("permutations must have the same length");
        const unsigned n = static_cast<unsigned>(a.size());
        std::vector<unsigned> inverseA(n), inverseB(n);
        invert(a, inverseA);
        invert(b, inverseB);
        std::vector<unsigned> conversionKey(n);
        for (unsigned i = 0; i < n; i++) conversionKey[inverseB[i]] = inverseA[i];
        return conversionKey;
    }

    static void selfTest(unsigned blockSize) {
        AontBasedEncryption enc(static_cast<int>(blockSize));
        const unsigned B = enc.blockSize_;
        const unsigned n = 5;
        std::vector<unsigned char> message(n * B);
        for (size_t i = 0; i < message.size(); i++) message[i] = static_cast<unsigned char>('a' + (i % 26));
        std::vector<unsigned char> ctr(B);
        for (unsigned i = 0; i < B; i++) ctr[i] = static_cast<unsigned char>('0' + (i % 10));

        auto package = enc.packageTransform(ctr.data(), message.data(), n);
        auto reverted = enc.packageRevert(ctr.data(), package, n);
        if (reverted != message) throw std::runtime_error("package transform round trip failed");

        std::vector<unsigned char> k1(KEY_LEN, 1), k2(KEY_LEN, 2), k3(KEY_LEN, 3);
        std::vector<unsigned char> nk1(KEY_LEN, 4), nk2(KEY_LEN, 5), nk3(KEY_LEN, 6);
        auto res = enc.encrypt(ctr.data(), k1.data(), k2.data(), k3.data(), message.data(), message.size());
        auto plain = enc.decrypt(ctr.data(), k1.data(), k2.data(), k3.data(), res.second.data(), res.second.size(), res.first.data());
        if (plain != message) throw std::runtime_error("encrypt/decrypt round trip failed");

        // re-encrypted ciphertext must decrypt under the new keys (the package layer is untouched)
        auto p1 = generatePermutationKey(k1.data(), B * 8);
        auto p2 = generatePermutationKey(k2.data(), B * 8);
        auto p3 = generatePermutationKey(k3.data(), n);
        auto np1 = generatePermutationKey(nk1.data(), B * 8);
        auto np2 = generatePermutationKey(nk2.data(), B * 8);
        auto np3 = generatePermutationKey(nk3.data(), n);
        auto rk1 = findConversionKey(p1, np1);
        auto rk3 = findConversionKey(p3, np3);
        auto reEncrypted = enc.reEncrypt(rk1, p2, np2, rk3, res.first.data(), res.second.data(), res.second.size());
        auto rotated = enc.decrypt(ctr.data(), nk1.data(), nk2.data(), nk3.data(), reEncrypted.data(), reEncrypted.size(), res.first.data());
        if (rotated != message) throw std::runtime_error("re-encrypted ciphertext does not decrypt with the new keys");

        // permutation sanity: bijection and inverse relation
        std::vector<unsigned> inverse(n);
        invert(p3, inverse);
        for (unsigned i = 0; i < n; i++) if (p3[inverse[i]] != i) throw std::runtime_error("bad permutation");
    }

private:
    static void invert(const std::vector<unsigned>& p, std::vector<unsigned>& out) {
        out.assign(p.size(), 0);
        std::vector<bool> seen(p.size(), false);
        for (size_t i = 0; i < p.size(); i++) {
            if (p[i] >= p.size() || seen[p[i]]) throw std::invalid_argument("not a permutation");
            seen[p[i]] = true;
            out[p[i]] = static_cast<unsigned>(i);
        }
    }

    void checkPerm(const std::vector<unsigned>& p, unsigned expected, const char* name) const {
        if (p.size() != expected) throw std::invalid_argument(std::string(name) + " has the wrong length");
    }

    void checkCipherLen(size_t cipherLen) const {
        if (cipherLen < 2 * blockSize_ || cipherLen % blockSize_ != 0) {
            throw std::invalid_argument("ciphertext length must be a multiple of the block size");
        }
    }

    // Package transform: AES-CTR under a fresh random key; token = SHA256(cipher) XOR key.
    // The key is never stored or sent: it can only be recovered from the whole package.
    std::vector<unsigned char> packageTransform(const unsigned char* ctr, const unsigned char* m, unsigned n) const {
        const unsigned B = blockSize_;
        std::vector<unsigned char> key(KEY_LEN);
        if (RAND_bytes(key.data(), static_cast<int>(key.size())) != 1) {
            throw std::runtime_error("RAND_bytes failed");
        }
        std::vector<unsigned char> prfCounter = sha256(ctr, B); // 32 bytes, AES uses the first 16
        const unsigned messageLength = n * B;

        std::vector<unsigned char> cipher((n + 1) * B);
        std::vector<unsigned char> encrypted = aesCtr(key, prfCounter, m, messageLength);
        std::copy(encrypted.begin(), encrypted.end(), cipher.begin());

        std::vector<unsigned char> token = sha256(encrypted);
        xorInto(token, key);
        std::copy(token.begin(), token.end(), cipher.begin() + messageLength);

        // pad the token block up to the block size with random bits
        const unsigned paddingLength = B - TOKEN_LEN;
        if (paddingLength > 0) {
            if (RAND_bytes(cipher.data() + messageLength + TOKEN_LEN, static_cast<int>(paddingLength)) != 1) {
                throw std::runtime_error("RAND_bytes failed");
            }
        }
        return cipher;
    }

    std::vector<unsigned char> packageRevert(const unsigned char* ctr, const std::vector<unsigned char>& pkg, unsigned n) const {
        const unsigned B = blockSize_;
        const unsigned messageLength = n * B;
        std::vector<unsigned char> prfCounter = sha256(ctr, B);
        std::vector<unsigned char> key = sha256(pkg.data(), messageLength);
        for (unsigned i = 0; i < TOKEN_LEN; i++) key[i] ^= pkg[messageLength + i];
        return aesCtr(key, prfCounter, pkg.data(), messageLength);
    }

    // out bit p = in bit perm[p]
    static std::vector<unsigned char> bitPermute(const unsigned char* in, unsigned nBytes, const std::vector<unsigned>& perm) {
        std::vector<unsigned char> out(nBytes);
        for (unsigned i = 0; i < nBytes; i++) {
            unsigned char b = 0;
            for (unsigned j = 0; j < 8; j++) {
                unsigned src = perm[i * 8 + j];
                b |= static_cast<unsigned char>(((in[src >> 3] >> (src & 7)) & 1u) << j);
            }
            out[i] = b;
        }
        return out;
    }

    // inverse of bitPermute: out bit perm[p] = in bit p
    static std::vector<unsigned char> bitPermuteInverse(const unsigned char* in, unsigned nBytes, const std::vector<unsigned>& perm) {
        std::vector<unsigned char> out(nBytes, 0);
        for (unsigned i = 0; i < nBytes; i++) {
            for (unsigned j = 0; j < 8; j++) {
                unsigned dst = perm[i * 8 + j];
                out[dst >> 3] |= static_cast<unsigned char>(((in[i] >> j) & 1u) << (dst & 7));
            }
        }
        return out;
    }

    unsigned blockSize_;
    bool logPerformance_;
};

namespace {
template <typename F> int guarded(char* err, int errLen, F&& f) {
    try {
        f();
        return 0;
    } catch (const std::exception& e) {
        if (err != nullptr && errLen > 0) std::snprintf(err, static_cast<size_t>(errLen), "%s", e.what());
        return -1;
    } catch (...) {
        if (err != nullptr && errLen > 0) std::snprintf(err, static_cast<size_t>(errLen), "unknown error");
        return -1;
    }
}

template <typename T> T* release(std::vector<T>&& v, unsigned int* len) {
    T* p = new T[v.size()];
    std::copy(v.begin(), v.end(), p);
    if (len != nullptr) *len = static_cast<unsigned int>(v.size());
    return p;
}

constexpr int ERR_LEN = 256;
} // namespace

extern "C" {

// Every function returns 0 on success and -1 on error, in which case `err` holds a
// message. Buffers returned through pointer out-parameters are heap allocated and must
// be released with AontBasedEncryption_free_bytes / AontBasedEncryption_free_uints.

AontBasedEncryption* AontBasedEncryption_new(int blockSize, int logPerformance, char* err, int errLen) {
    AontBasedEncryption* enc = nullptr;
    guarded(err, errLen, [&] { enc = new AontBasedEncryption(blockSize, logPerformance != 0); });
    return enc;
}

void AontBasedEncryption_destroy(AontBasedEncryption* enc) { delete enc; }

int AontBasedEncryption_blockSize(AontBasedEncryption* enc) {
    return enc == nullptr ? -1 : static_cast<int>(enc->blockSize());
}

int AontBasedEncryption_Encrypt(AontBasedEncryption* enc, const unsigned char* ctr, const unsigned char* k1,
        const unsigned char* k2, const unsigned char* k3, const unsigned char* message, unsigned int msgLen,
        unsigned char** iv, unsigned char** cipher, unsigned int* cipherLen, char* err, int errLen) {
    return guarded(err, errLen, [&] {
        auto res = enc->encrypt(ctr, k1, k2, k3, message, msgLen);
        *iv = release(std::move(res.first), nullptr);
        *cipher = release(std::move(res.second), cipherLen);
    });
}

int AontBasedEncryption_Decrypt(AontBasedEncryption* enc, const unsigned char* ctr, const unsigned char* k1,
        const unsigned char* k2, const unsigned char* k3, const unsigned char* cipher, unsigned int cipherLen,
        const unsigned char* iv, unsigned char** message, unsigned int* msgLen, char* err, int errLen) {
    return guarded(err, errLen, [&] {
        *message = release(enc->decrypt(ctr, k1, k2, k3, cipher, cipherLen, iv), msgLen);
    });
}

int AontBasedEncryption_ReEncrypt(AontBasedEncryption* enc, const unsigned int* rk1, const unsigned int* originalKey2,
        const unsigned int* newKey2, const unsigned int* rk3, const unsigned char* iv, const unsigned char* cipher,
        unsigned int cipherLen, unsigned char** cipherOut, char* err, int errLen) {
    return guarded(err, errLen, [&] {
        const unsigned bits = enc->blockSize() * 8;
        if (cipherLen < 2 * enc->blockSize() || cipherLen % enc->blockSize() != 0) {
            throw std::invalid_argument("ciphertext length must be a multiple of the block size");
        }
        const unsigned n = cipherLen / enc->blockSize() - 1;
        std::vector<unsigned> vRk1(rk1, rk1 + bits), vOld(originalKey2, originalKey2 + bits), vNew(newKey2, newKey2 + bits), vRk3(rk3, rk3 + n);
        *cipherOut = release(enc->reEncrypt(vRk1, vOld, vNew, vRk3, iv, cipher, cipherLen), nullptr);
    });
}

int AontBasedEncryption_GeneratePermutationKey(AontBasedEncryption* enc, const unsigned char* prfKey,
        unsigned int n, unsigned int** perm, char* err, int errLen) {
    (void)enc; // the permutation generator only depends on the PRF key
    return guarded(err, errLen, [&] { *perm = release(AontBasedEncryption::generatePermutationKey(prfKey, n), nullptr); });
}

int AontBasedEncryption_FindConversionKey(AontBasedEncryption* enc, const unsigned int* a, const unsigned int* b,
        unsigned int n, unsigned int** conv, char* err, int errLen) {
    (void)enc;
    return guarded(err, errLen, [&] {
        *conv = release(AontBasedEncryption::findConversionKey(std::vector<unsigned>(a, a + n), std::vector<unsigned>(b, b + n)), nullptr);
    });
}

void AontBasedEncryption_free_bytes(unsigned char* p) { delete[] p; }
void AontBasedEncryption_free_uints(unsigned int* p) { delete[] p; }

int AontBasedEncryption_Tests(int blockSize, char* err, int errLen) {
    return guarded(err, errLen, [&] { AontBasedEncryption::selfTest(blockSize); });
}

} // extern "C"
