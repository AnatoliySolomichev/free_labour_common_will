#include "blockchain/merge_snapshot.h"
#include "blockchain/merkle.h"
#include <gtest/gtest.h>
#include <cstdint>

using namespace blockchain;

// ── Helpers ───────────────────────────────────────────────────────────────────

static ExternalRef make_ref(uint32_t user, NodeIndex node, BlockIndex block) {
    ExternalRef r{};
    r.address.user_id.bytes[0] = static_cast<uint8_t>(user);
    r.address.user_id.bytes[1] = static_cast<uint8_t>(user >> 8);
    r.address.user_id.bytes[2] = static_cast<uint8_t>(user >> 16);
    r.address.user_id.bytes[3] = static_cast<uint8_t>(user >> 24);
    r.address.node_index  = node;
    r.address.block_index = block;
    r.block_hash.bytes.fill(static_cast<uint8_t>(user));
    return r;
}

// Fold participants [lo, hi) into one snapshot by repeated left-leaning merge.
static MergeSnapshot fold(uint32_t lo, uint32_t hi) {
    MergeSnapshot s = MergeSnapshot::leaf(make_ref(lo, lo, 0));
    for (uint32_t i = lo + 1; i < hi; ++i)
        s = MergeSnapshot::merge(s, MergeSnapshot::leaf(make_ref(i, i, 0)));
    return s;
}

// ── leaf ──────────────────────────────────────────────────────────────────────

TEST(MergeSnapshot, LeafRootIsLeafHash) {
    ExternalRef r = make_ref(1, 10, 5);
    MergeSnapshot s = MergeSnapshot::leaf(r);
    EXPECT_EQ(s.merkle_root, MerkleTree::leaf_hash(r));
}

// ── merge: hierarchical root ──────────────────────────────────────────────────

TEST(MergeSnapshot, MergeTwoLeavesRootIsCanonicalCombine) {
    ExternalRef a = make_ref(1, 1, 0), b = make_ref(2, 2, 0);
    Hash la = MerkleTree::leaf_hash(a);
    Hash lb = MerkleTree::leaf_hash(b);
    Hash expected = (la.bytes <= lb.bytes) ? MerkleTree::combine(la, lb)
                                           : MerkleTree::combine(lb, la);

    MergeSnapshot s = MergeSnapshot::merge(MergeSnapshot::leaf(a),
                                           MergeSnapshot::leaf(b));
    EXPECT_EQ(s.merkle_root, expected);
}

TEST(MergeSnapshot, MergeIsCommutative) {
    MergeSnapshot a = MergeSnapshot::leaf(make_ref(1, 1, 0));
    MergeSnapshot b = MergeSnapshot::leaf(make_ref(2, 2, 0));

    MergeSnapshot ab = MergeSnapshot::merge(a, b);
    MergeSnapshot ba = MergeSnapshot::merge(b, a);
    EXPECT_EQ(ab, ba);
    EXPECT_EQ(ab.merkle_root, ba.merkle_root);
}

TEST(MergeSnapshot, MergeOfPacketsIsCommutative) {
    MergeSnapshot a = fold(0, 5);
    MergeSnapshot b = fold(5, 9);
    EXPECT_EQ(MergeSnapshot::merge(a, b), MergeSnapshot::merge(b, a));
}

// The snapshot is the root alone (blockchain.md §11.12): two snapshots differ
// exactly when their roots do — nothing else rides along.
TEST(MergeSnapshot, EqualityIsRootEquality) {
    MergeSnapshot a = fold(0, 3);
    MergeSnapshot b;
    b.merkle_root = a.merkle_root;
    EXPECT_EQ(a, b);
    b.merkle_root.bytes[0] ^= 1;
    EXPECT_NE(a, b);
}

// Merging a packet with itself is not idempotent: the root grows a level, so
// a repeated merge of the same packets is seen in the root
// (blockchain.md §11.12, item 3 — what the keyed cut fixes later).
TEST(MergeSnapshot, SelfMergeGrowsTheRoot) {
    MergeSnapshot a = fold(0, 2);
    MergeSnapshot aa = MergeSnapshot::merge(a, a);
    EXPECT_NE(aa, a);
    EXPECT_EQ(aa.merkle_root, MerkleTree::combine(a.merkle_root, a.merkle_root));
}

// ── determinism ───────────────────────────────────────────────────────────────

TEST(MergeSnapshot, DeterministicFold) {
    EXPECT_EQ(fold(0, 64), fold(0, 64));
}
