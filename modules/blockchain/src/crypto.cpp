#include "blockchain/crypto.h"
#include "blockchain/errors.h"
#include "blockchain/serializer.h"
#include <sodium.h>
#include <algorithm>
#include <cstdint>

namespace {

// Ensure libsodium is initialised exactly once per process.
// abort() is intentional: failure here means the platform is fundamentally broken.
struct SodiumGuard {
    SodiumGuard() {
        if (sodium_init() < 0) {
            abort();
        }
    }
};

const SodiumGuard sodium_guard;

} // namespace

namespace blockchain {

namespace {

constexpr uint8_t kSealMark[8] = {'B', 'C', 'S', 'E', 'A', 'L', '1', 0};
constexpr std::size_t kSealHead = sizeof(kSealMark) + 8 + 8 + crypto_pwhash_SALTBYTES +
                                  crypto_secretbox_NONCEBYTES;

void put_be64(std::vector<uint8_t>& out, uint64_t v) {
    for (int i = 7; i >= 0; --i) out.push_back(static_cast<uint8_t>(v >> (8 * i)));
}
uint64_t get_be64(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v = (v << 8) | p[i];
    return v;
}

} // namespace

std::vector<uint8_t> Crypto::seal(const std::vector<uint8_t>& plain, const std::string& passphrase,
                                  Strength strength) {
    const uint64_t ops = strength == Strength::moderate ? crypto_pwhash_OPSLIMIT_MODERATE
                                                        : crypto_pwhash_OPSLIMIT_INTERACTIVE;
    const uint64_t mem = strength == Strength::moderate ? crypto_pwhash_MEMLIMIT_MODERATE
                                                        : crypto_pwhash_MEMLIMIT_INTERACTIVE;
    std::vector<uint8_t> out(kSealMark, kSealMark + sizeof(kSealMark));
    put_be64(out, ops);
    put_be64(out, mem);
    uint8_t salt[crypto_pwhash_SALTBYTES], nonce[crypto_secretbox_NONCEBYTES];
    randombytes_buf(salt, sizeof salt);
    randombytes_buf(nonce, sizeof nonce);
    out.insert(out.end(), salt, salt + sizeof salt);
    out.insert(out.end(), nonce, nonce + sizeof nonce);

    unsigned char key[crypto_secretbox_KEYBYTES];
    if (crypto_pwhash(key, sizeof key, passphrase.data(), passphrase.size(), salt,
                      ops, static_cast<size_t>(mem), crypto_pwhash_ALG_ARGON2ID13) != 0)
        throw CryptoError("seal: not enough memory for the passphrase key");
    const std::size_t at = out.size();
    out.resize(at + crypto_secretbox_MACBYTES + plain.size());
    crypto_secretbox_easy(out.data() + at, plain.data(), plain.size(), nonce, key);
    sodium_memzero(key, sizeof key);
    return out;
}

std::vector<uint8_t> Crypto::open_sealed(const std::vector<uint8_t>& sealed,
                                         const std::string& passphrase) {
    if (sealed.size() < kSealHead + crypto_secretbox_MACBYTES ||
        !std::equal(kSealMark, kSealMark + sizeof(kSealMark), sealed.begin()))
        throw CryptoError("open_sealed: not a sealed file");
    const uint8_t* p     = sealed.data() + sizeof(kSealMark);
    const uint64_t ops   = get_be64(p);
    const uint64_t mem   = get_be64(p + 8);
    const uint8_t* salt  = p + 16;
    const uint8_t* nonce = salt + crypto_pwhash_SALTBYTES;
    if (ops < crypto_pwhash_OPSLIMIT_MIN || ops > crypto_pwhash_OPSLIMIT_MAX ||
        mem < crypto_pwhash_MEMLIMIT_MIN || mem > crypto_pwhash_MEMLIMIT_SENSITIVE)
        throw CryptoError("open_sealed: the seal names a cost out of range");
    unsigned char key[crypto_secretbox_KEYBYTES];
    if (crypto_pwhash(key, sizeof key, passphrase.data(), passphrase.size(), salt,
                      ops, static_cast<size_t>(mem), crypto_pwhash_ALG_ARGON2ID13) != 0)
        throw CryptoError("open_sealed: not enough memory for the passphrase key");
    const std::size_t body = sealed.size() - kSealHead;
    std::vector<uint8_t> plain(body - crypto_secretbox_MACBYTES);
    const int rc = crypto_secretbox_open_easy(plain.data(), sealed.data() + kSealHead, body,
                                              nonce, key);
    sodium_memzero(key, sizeof key);
    if (rc != 0) throw CryptoError("open_sealed: wrong passphrase, or the file was changed");
    return plain;
}

KeyPair Crypto::generate_keypair() {
    KeyPair kp;
    static_assert(sizeof(kp.pub.bytes) == crypto_sign_PUBLICKEYBYTES);
    static_assert(sizeof(kp.sec.bytes) == crypto_sign_SECRETKEYBYTES);
    if (crypto_sign_keypair(kp.pub.bytes.data(), kp.sec.bytes.data()) != 0) {
        throw CryptoError("Ed25519 keypair generation failed");
    }
    return kp;
}

Hash Crypto::hash(const uint8_t* data, size_t len) noexcept {
    Hash h;
    static_assert(sizeof(h.bytes) == crypto_generichash_BYTES);
    crypto_generichash(h.bytes.data(), h.bytes.size(), data, len, nullptr, 0);
    return h;
}

Signature Crypto::sign(const uint8_t* data, size_t len, const SecretKey& key) {
    Signature sig;
    static_assert(sizeof(sig.bytes) == crypto_sign_BYTES);
    unsigned long long siglen = 0;
    if (crypto_sign_detached(sig.bytes.data(), &siglen, data, len, key.bytes.data()) != 0) {
        throw CryptoError("Ed25519 signing failed");
    }
    return sig;
}

bool Crypto::verify(const uint8_t* data, size_t len,
                    const Signature& sig, const PublicKey& key) noexcept {
    return crypto_sign_verify_detached(
               sig.bytes.data(), data, len, key.bytes.data()) == 0;
}

uint64_t Crypto::random_below(uint64_t n) {
    if (n == 0) throw InvalidArgumentError("random_below: no number below 0");
    // The largest multiple of n that fits: draws at or past it would favour
    // the small remainders.
    const uint64_t limit = UINT64_MAX - UINT64_MAX % n;
    for (;;) {
        uint64_t r = 0;
        randombytes_buf(&r, sizeof r);
        if (r < limit) return r % n;
    }
}

Hash Crypto::hash_node(const Node& node) {
    auto encoded = Serializer::encode(node);
    return hash(encoded.data(), encoded.size());
}

Hash Crypto::hash_block(const Block& block) {
    auto encoded = Serializer::encode(block);
    return hash(encoded.data(), encoded.size());
}

} // namespace blockchain
