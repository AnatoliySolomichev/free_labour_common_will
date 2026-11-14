#include "blockchain/crypto.h"
#include "blockchain/errors.h"
#include <gtest/gtest.h>
#include <array>

using namespace blockchain;

TEST(Crypto, GenerateKeypair) {
    auto kp = Crypto::generate_keypair();
    // Public key must not be all-zero (probability of collision is negligible)
    bool nonzero = false;
    for (auto b : kp.pub.bytes) nonzero |= (b != 0);
    EXPECT_TRUE(nonzero);
}

TEST(Crypto, TwoKeypairsAreDifferent) {
    auto kp1 = Crypto::generate_keypair();
    auto kp2 = Crypto::generate_keypair();
    EXPECT_NE(kp1.pub, kp2.pub);
}

TEST(Crypto, HashIsDeterministic) {
    std::vector<uint8_t> data = {1, 2, 3, 4, 5};
    auto h1 = Crypto::hash(data.data(), data.size());
    auto h2 = Crypto::hash(data.data(), data.size());
    EXPECT_EQ(h1, h2);
}

TEST(Crypto, HashDifferentData) {
    std::vector<uint8_t> a = {1, 2, 3};
    std::vector<uint8_t> b = {1, 2, 4};
    EXPECT_NE(Crypto::hash(a.data(), a.size()), Crypto::hash(b.data(), b.size()));
}

TEST(Crypto, HashEmptyData) {
    auto h = Crypto::hash(nullptr, 0);
    bool nonzero = false;
    for (auto byte : h.bytes) nonzero |= (byte != 0);
    EXPECT_TRUE(nonzero);  // BLAKE2b of empty input is not all-zero
}

TEST(Crypto, SignAndVerify) {
    auto kp = Crypto::generate_keypair();
    std::vector<uint8_t> data = {10, 20, 30};
    auto sig = Crypto::sign(data.data(), data.size(), kp.sec);
    EXPECT_TRUE(Crypto::verify(data.data(), data.size(), sig, kp.pub));
}

TEST(Crypto, VerifyWrongKey) {
    auto kp1 = Crypto::generate_keypair();
    auto kp2 = Crypto::generate_keypair();
    std::vector<uint8_t> data = {10, 20, 30};
    auto sig = Crypto::sign(data.data(), data.size(), kp1.sec);
    EXPECT_FALSE(Crypto::verify(data.data(), data.size(), sig, kp2.pub));
}

TEST(Crypto, VerifyTamperedData) {
    auto kp = Crypto::generate_keypair();
    std::vector<uint8_t> data = {10, 20, 30};
    auto sig = Crypto::sign(data.data(), data.size(), kp.sec);
    data[0] ^= 0xFF;
    EXPECT_FALSE(Crypto::verify(data.data(), data.size(), sig, kp.pub));
}

TEST(Crypto, VerifyTamperedSig) {
    auto kp = Crypto::generate_keypair();
    std::vector<uint8_t> data = {10, 20, 30};
    auto sig = Crypto::sign(data.data(), data.size(), kp.sec);
    sig.bytes[0] ^= 0xFF;
    EXPECT_FALSE(Crypto::verify(data.data(), data.size(), sig, kp.pub));
}

// ── Seal with a passphrase (blockchain.md §4.5) ────────────────────────────────

TEST(CryptoSeal, OpensWithTheSamePassphraseOnly) {
    const std::vector<uint8_t> secret{1, 2, 3, 4, 5, 250, 251, 252};
    const auto sealed = Crypto::seal(secret, "кот на крыше", Crypto::Strength::interactive);
    EXPECT_NE(std::vector<uint8_t>(sealed.end() - secret.size(), sealed.end()), secret);
    EXPECT_EQ(Crypto::open_sealed(sealed, "кот на крыше"), secret);
    EXPECT_THROW(Crypto::open_sealed(sealed, "кот на крыш"), CryptoError);
    EXPECT_NE(Crypto::seal(secret, "кот на крыше", Crypto::Strength::interactive), sealed);   // своя соль
}

TEST(CryptoSeal, ATamperedSealDoesNotOpen) {
    const std::vector<uint8_t> secret(100, 0x42);
    auto sealed = Crypto::seal(secret, "pass", Crypto::Strength::interactive);
    sealed.back() ^= 0x01;
    EXPECT_THROW(Crypto::open_sealed(sealed, "pass"), CryptoError);
    EXPECT_THROW(Crypto::open_sealed({1, 2, 3}, "pass"), CryptoError);
}

// ── random_below (sync.md §13.7: the sampling of the cut) ─────────────────────

TEST(Crypto, RandomBelowStaysBelow) {
    EXPECT_THROW(Crypto::random_below(0), InvalidArgumentError);
    for (int i = 0; i < 100; ++i) EXPECT_EQ(Crypto::random_below(1), 0u);
    for (uint64_t n : {2ull, 3ull, 7ull, 1000ull, 0x8000'0000'0000'0001ull, 0xFFFF'FFFF'FFFF'FFFFull})
        for (int i = 0; i < 200; ++i) EXPECT_LT(Crypto::random_below(n), n) << n;
}

TEST(Crypto, RandomBelowIsRoughlyUniform) {
    constexpr uint64_t kBins = 10;
    constexpr int      kDraws = 20'000;
    std::array<int, kBins> seen{};
    for (int i = 0; i < kDraws; ++i) ++seen[Crypto::random_below(kBins)];
    // Each bin expects 2000; 5 standard deviations is about ±212.
    for (int c : seen) {
        EXPECT_GT(c, 1700);
        EXPECT_LT(c, 2300);
    }
    // Large n: both halves are hit.
    const uint64_t big = 0xC000'0000'0000'0000ull;
    int high = 0;
    for (int i = 0; i < 2000; ++i) high += Crypto::random_below(big) >= big / 2 ? 1 : 0;
    EXPECT_GT(high, 800);
    EXPECT_LT(high, 1200);
}
