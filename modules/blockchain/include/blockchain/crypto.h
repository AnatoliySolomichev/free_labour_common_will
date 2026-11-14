#pragma once

#include "types.h"

#include <string>
#include <vector>

namespace blockchain {

// Wrapper around libsodium. All methods are static; no state.
class Crypto {
public:
    Crypto() = delete;

    // Generate a new Ed25519 key pair. Throws: CryptoError.
    static KeyPair generate_keypair();

    // BLAKE2b-256 hash of arbitrary data.
    static Hash hash(const uint8_t* data, size_t len) noexcept;

    // Ed25519 signature. Throws: CryptoError.
    static Signature sign(const uint8_t* data, size_t len, const SecretKey& key);

    // Ed25519 signature verification. Returns false on invalid signature (no throw).
    static bool verify(const uint8_t* data, size_t len,
                       const Signature& sig, const PublicKey& key) noexcept;

    // A uniform random number in [0, n) from the system's secure source, with
    // no bias: draws past the largest multiple of n are thrown away. For the
    // sampling of the cut (sync.md §13.7): the aggregator must not know the
    // numbers ahead. Throws: InvalidArgumentError (n == 0).
    static uint64_t random_below(uint64_t n);

    // Hash of a node's canonical CBOR encoding (used as parent_hash in children).
    // Throws: SerializationError, CryptoError.
    static Hash hash_node(const Node& node);

    // Hash of a block's canonical CBOR encoding.
    // Throws: SerializationError, CryptoError.
    static Hash hash_block(const Block& block);

    // Secrets sealed with a passphrase — the safe that keeps the keys of the
    // nodes above the branches off the device (blockchain.md §4.5): the key
    // from the passphrase by Argon2id, the seal XSalsa20-Poly1305. The sealed
    // bytes carry what opening needs: a mark, the Argon2id cost, salt, nonce.
    // `strength`: how hard the passphrase is to guess per try — `moderate`
    // (256 MiB, about a second) for a safe, `interactive` for tests.
    enum class Strength { interactive, moderate };
    // Throws: CryptoError.
    static std::vector<uint8_t> seal(const std::vector<uint8_t>& plain,
                                     const std::string& passphrase,
                                     Strength strength = Strength::moderate);
    // Throws: CryptoError — a wrong passphrase, or a seal that was tampered with.
    static std::vector<uint8_t> open_sealed(const std::vector<uint8_t>& sealed,
                                            const std::string& passphrase);
};

} // namespace blockchain
