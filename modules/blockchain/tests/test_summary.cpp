#include "blockchain/summary.h"
#include "blockchain/blockchain.h"
#include "blockchain/crypto.h"
#include "blockchain/errors.h"
#include "blockchain/merkle.h"
#include "blockchain/serializer.h"
#include "blockchain/storage.h"
#include "blockchain/validator.h"

#include <gtest/gtest.h>

#include <algorithm>
#include <filesystem>
#include <map>

using namespace blockchain;

namespace {

constexpr NodeIndex LEAF  = 0x7FFF'FFFFu;   // the default branch
constexpr NodeIndex HIGH  = 5;              // depth 2: a high node's branch
constexpr NodeIndex OTHER = 0x8000'0000u;   // another leaf

Hash filled(uint8_t b) {
    Hash h;
    h.bytes.fill(b);
    return h;
}

// One person's chain on one device.
struct Person {
    std::filesystem::path        dir;
    std::unique_ptr<LmdbStorage> storage;
    std::unique_ptr<Validator>   validator;
    std::unique_ptr<Blockchain>  bc;
    std::map<NodeIndex, KeyPair> keys;
    UserId                       uid{};
    Timestamp                    now = 1'800'000'000;

    explicit Person(const std::string& name) {
        static int counter = 0;
        dir = std::filesystem::temp_directory_path() /
              ("bc_summary_" + name + "_" + std::to_string(++counter));
        std::filesystem::remove_all(dir);
        storage   = std::make_unique<LmdbStorage>(dir);
        validator = std::make_unique<Validator>(*storage);
        bc        = std::make_unique<Blockchain>(*storage, *validator);
        keys[0]   = Crypto::generate_keypair();
        uid       = keys[0].pub;
        bc->create_identity(keys[0]);
    }
    ~Person() {
        bc.reset();
        validator.reset();
        storage.reset();
        std::filesystem::remove_all(dir);
    }
    // The node's key; the path to it is born first.
    KeyPair key(NodeIndex n) {
        for (NodeIndex i : path_indices(n))
            if (!keys.count(i)) keys[i] = Crypto::generate_keypair();
        bc->ensure_path(uid, n, [&](NodeIndex i) { return keys.at(i); }, now);
        return keys.at(n);
    }
    Block write(NodeIndex n) { return bc->append_stub_block(uid, n, key(n), ++now); }
    Block summary(NodeIndex vertex = LEAF) {
        return bc->write_summary(uid, vertex, key(vertex), ++now);
    }
    // A block put by hand at the next place of `n`, signed by its key.
    Block craft(NodeIndex n, BlockType type, std::vector<uint8_t> payload) {
        const KeyPair kp = key(n);
        const auto tip = storage->branch_tip_index(uid, n);
        Block b{};
        b.address           = {uid, n, tip ? *tip + 1 : 0};
        b.prev_hash         = bc->branch_tip_hash(uid, n);
        b.timestamp_claimed = ++now;
        b.type              = type;
        b.payload           = std::move(payload);
        b.signature         = Signature::null();
        const auto bytes    = Serializer::encode(b);
        b.signature         = Crypto::sign(bytes.data(), bytes.size(), kp.sec);
        return b;
    }
    std::vector<BranchState> manifest(const Block& s) {
        return *storage->get_summary_manifest(s.address);
    }
};

SummaryPayload payload_of(const Block& b) {
    return Serializer::decode_summary_payload(b.payload.data(), b.payload.size());
}

// The state of a branch worked out by hand from its blocks, with MerkleTree.
BranchState by_hand(Person& p, NodeIndex node, BlockIndex tip) {
    std::vector<Hash> leaves;
    Hash last{};
    for (BlockIndex i = 0; i <= tip; ++i) {
        const Block b = p.storage->get_block({p.uid, node, i});
        last = Crypto::hash_block(b);
        leaves.push_back(MerkleTree::leaf_hash(ExternalRef{b.address, last}));
    }
    return BranchState{node, tip, last, MerkleTree::root(leaves)};
}

// Every branch of the chain with blocks, by hand, the vertex before `before`.
std::vector<BranchState> all_by_hand(Person& p, NodeIndex vertex, BlockIndex before) {
    std::vector<BranchState> out;
    std::vector<NodeIndex> nodes;
    p.storage->for_each_node([&](const UserId& c, const Node& n) {
        if (c == p.uid) nodes.push_back(n.index);
        return true;
    });
    std::sort(nodes.begin(), nodes.end());
    for (NodeIndex n : nodes) {
        if (n == vertex) {
            if (before > 0) out.push_back(by_hand(p, n, before - 1));
            continue;
        }
        if (const auto tip = p.storage->branch_tip_index(p.uid, n)) out.push_back(by_hand(p, n, *tip));
    }
    return out;
}

} // namespace

// ── The state of a branch ─────────────────────────────────────────────────────

TEST(Summary, BlocksRootIsTheMerkleRootOverTheBranch) {
    Person p("root");
    p.write(LEAF);
    p.write(LEAF);
    p.write(LEAF);
    const auto blocks = p.bc->get_branch(p.uid, LEAF);
    const BranchState want = by_hand(p, LEAF, 2);
    EXPECT_EQ(Summary::blocks_root(blocks), want.blocks_root);

    const auto states = p.bc->branch_states(p.uid, LEAF, 3);
    const auto it = std::find_if(states.begin(), states.end(),
                                 [](const BranchState& s) { return s.node == LEAF; });
    ASSERT_NE(it, states.end());
    EXPECT_EQ(*it, want);

    p.write(LEAF);                                    // a new block — a new root
    const BranchState after = by_hand(p, LEAF, 3);
    EXPECT_NE(after.blocks_root, want.blocks_root);
    EXPECT_EQ(Summary::blocks_root(p.bc->get_branch(p.uid, LEAF)), after.blocks_root);
    // An earlier `before` gives the vertex as it stood then.
    const auto then = p.bc->branch_states(p.uid, LEAF, 2);
    const auto v = std::find_if(then.begin(), then.end(),
                                [](const BranchState& s) { return s.node == LEAF; });
    ASSERT_NE(v, then.end());
    EXPECT_EQ(*v, by_hand(p, LEAF, 1));
    EXPECT_TRUE(Summary::blocks_root({}) == Hash::zero());
}

TEST(Summary, BranchValueFollowsTheFormula) {
    const BranchState s{0x01020304u, 0x0A0B0C0Du, filled(0x11), filled(0x22)};
    std::vector<uint8_t> buf{0x04, 0x01, 0x02, 0x03, 0x04, 0x0A, 0x0B, 0x0C, 0x0D};
    buf.insert(buf.end(), 32, 0x11);
    buf.insert(buf.end(), 32, 0x22);
    EXPECT_EQ(Summary::branch_value(s), Crypto::hash(buf.data(), buf.size()));
    const KeyedEntry e = Summary::branch_entry(s);
    EXPECT_EQ(e.key, (std::vector<uint8_t>{0x01, 0x02, 0x03, 0x04}));
    EXPECT_EQ(e.value, Summary::branch_value(s));
    BranchState t = s;  t.tip_index += 1;
    EXPECT_NE(Summary::branch_value(t), Summary::branch_value(s));
}

// ── Writing a summary ─────────────────────────────────────────────────────────

// A chain whose only branch is the root's own.
TEST(Summary, ASummaryOverOneBranch) {
    Person p("one");
    p.write(0);
    p.write(0);
    const Block s = p.summary(0);
    EXPECT_EQ(s.type, BlockType::SUMMARY);
    EXPECT_EQ(s.address.block_index, 2u);
    const SummaryPayload pl = payload_of(s);
    EXPECT_EQ(pl.state.count, 1u);
    EXPECT_EQ(pl.state, KeyedTree::leaf_rec(Summary::branch_entry(by_hand(p, 0, 1))));
    EXPECT_FALSE(pl.prev_summary.has_value());
    EXPECT_FALSE(pl.seen_cut.has_value());
    EXPECT_EQ(p.manifest(s), std::vector<BranchState>{by_hand(p, 0, 1)});
    EXPECT_NO_THROW(p.bc->validate_branch(p.uid, 0));

    const SummaryProof proof = p.bc->prove_branch(s.address, 0);
    EXPECT_TRUE(proof.path.siblings.empty());
    EXPECT_TRUE(Summary::verify(s, proof));
}

TEST(Summary, ASummaryOverThreeBranchesWithAHighNode) {
    Person p("three");
    p.write(LEAF);
    p.write(LEAF);
    p.write(HIGH);
    p.write(OTHER);
    const Block s = p.summary(LEAF);
    const auto manifest = p.manifest(s);
    EXPECT_EQ(manifest, all_by_hand(p, LEAF, s.address.block_index));
    const SummaryPayload pl = payload_of(s);
    EXPECT_EQ(pl.state, Summary::state_of(manifest));
    EXPECT_EQ(pl.state.count, manifest.size());
    for (NodeIndex n : {LEAF, HIGH, OTHER, NodeIndex{0}})
        EXPECT_TRUE(std::any_of(manifest.begin(), manifest.end(),
                                [&](const BranchState& b) { return b.node == n; })) << n;
    // The vertex stands as it was right before the summary.
    const auto v = std::find_if(manifest.begin(), manifest.end(),
                                [](const BranchState& b) { return b.node == LEAF; });
    ASSERT_NE(v, manifest.end());
    EXPECT_EQ(v->tip_index, s.address.block_index - 1);
    EXPECT_EQ(v->tip_hash, s.prev_hash);
    // Every branch proves.
    for (const BranchState& b : manifest) {
        const SummaryProof proof = p.bc->prove_branch(s.address, b.node);
        EXPECT_EQ(proof.branch, b);
        EXPECT_TRUE(Summary::verify(s, proof)) << b.node;
    }
    EXPECT_NO_THROW(p.bc->validate_branch(p.uid, LEAF));
}

TEST(Summary, ASummaryAsBlockZeroLeavesTheVertexOut) {
    Person p("zero");
    (void)p.key(LEAF);                                // the branch is born, no block in it
    p.write(HIGH);
    const Block s = p.summary(LEAF);
    EXPECT_EQ(s.address.block_index, 0u);
    const auto manifest = p.manifest(s);
    EXPECT_TRUE(std::none_of(manifest.begin(), manifest.end(),
                             [](const BranchState& b) { return b.node == LEAF; }));
    EXPECT_EQ(manifest, all_by_hand(p, LEAF, 0));
    EXPECT_THROW(p.bc->prove_branch(s.address, LEAF), InvalidArgumentError);
    // An entry for the vertex in a block-#0 summary is refused outright.
    const SummaryProof high = p.bc->prove_branch(s.address, HIGH);
    EXPECT_TRUE(Summary::verify(s, high));
    SummaryProof vertex = high;
    vertex.branch.node = LEAF;
    EXPECT_FALSE(Summary::verify(s, vertex));
}

TEST(Summary, EachSummaryNamesTheOneBefore) {
    Person p("chain");
    p.write(LEAF);
    EXPECT_FALSE(p.bc->last_summary(p.uid, LEAF).has_value());
    const Block s1 = p.summary();
    EXPECT_EQ(Crypto::hash_block(*p.bc->last_summary(p.uid, LEAF)), Crypto::hash_block(s1));
    p.write(LEAF);
    p.write(HIGH);
    EXPECT_EQ(Crypto::hash_block(*p.bc->last_summary(p.uid, LEAF)), Crypto::hash_block(s1));
    const Block s2 = p.summary();
    const Block s3 = p.summary();
    EXPECT_FALSE(payload_of(s1).prev_summary.has_value());
    EXPECT_EQ(payload_of(s2).prev_summary, (SummaryRef{s1.address.block_index, Crypto::hash_block(s1)}));
    EXPECT_EQ(payload_of(s3).prev_summary, (SummaryRef{s2.address.block_index, Crypto::hash_block(s2)}));
    EXPECT_NO_THROW(p.bc->validate_branch(p.uid, LEAF));
    // The summary of another branch does not count here.
    const Block other = p.summary(HIGH);
    EXPECT_FALSE(payload_of(other).prev_summary.has_value());
    EXPECT_NO_THROW(p.bc->validate_branch(p.uid, HIGH));
}

TEST(Summary, TheManifestGivesTheRootAndOneChangedTipDoesNot) {
    Person p("manifest");
    p.write(LEAF);
    p.write(OTHER);
    const Block s = p.summary();
    auto manifest = p.manifest(s);
    EXPECT_EQ(Summary::state_of(manifest), payload_of(s).state);
    manifest.back().tip_index += 1;
    EXPECT_NE(Summary::state_of(manifest), payload_of(s).state);
    manifest = p.manifest(s);
    manifest.front().tip_hash.bytes[0] ^= 1;
    EXPECT_NE(Summary::state_of(manifest), payload_of(s).state);
    // A node listed twice is no tree.
    manifest = p.manifest(s);
    manifest.push_back(manifest.front());
    EXPECT_THROW(Summary::state_of(manifest), InvalidArgumentError);
    EXPECT_EQ(Summary::state_of({}), KeyedRec{});
}

// ── Proofs ────────────────────────────────────────────────────────────────────

TEST(Summary, TamperedProofsAreRefused) {
    Person p("tamper");
    p.write(LEAF);
    p.write(HIGH);
    p.write(OTHER);
    const Block s = p.summary();
    for (const BranchState& b : p.manifest(s)) {
        const SummaryProof good = p.bc->prove_branch(s.address, b.node);
        ASSERT_TRUE(Summary::verify(s, good));
        SummaryProof x = good;  x.branch.tip_index += 1;
        EXPECT_FALSE(Summary::verify(s, x));
        x = good;               x.branch.tip_hash.bytes[5] ^= 1;
        EXPECT_FALSE(Summary::verify(s, x));
        x = good;               x.branch.blocks_root.bytes[5] ^= 1;
        EXPECT_FALSE(Summary::verify(s, x));
        x = good;               x.branch.node ^= 1;
        EXPECT_FALSE(Summary::verify(s, x));
        for (std::size_t i = 0; i < good.path.siblings.size(); ++i) {
            x = good;
            if (x.path.siblings[i].empty()) x.path.siblings[i] = KeyedRec{filled(1), 1};
            else x.path.siblings[i].hash.bytes[0] ^= 1;
            EXPECT_FALSE(Summary::verify(s, x));
        }
        // Another block: not a summary, or a summary with another root.
        Block data = s;  data.type = BlockType::DATA;
        EXPECT_FALSE(Summary::verify(data, good));
        Block other = s;
        SummaryPayload pl = payload_of(s);
        pl.state.hash.bytes[0] ^= 1;
        other.payload = Serializer::encode(pl);
        EXPECT_FALSE(Summary::verify(other, good));
        Block junk = s;  junk.payload = {0x01};
        EXPECT_FALSE(Summary::verify(junk, good));
    }
    // The vertex's entry must be the block right before the summary.
    SummaryProof vertex = p.bc->prove_branch(s.address, LEAF);
    Block moved = s;
    moved.prev_hash.bytes[0] ^= 1;
    EXPECT_FALSE(Summary::verify(moved, vertex));
    Block later = s;
    later.address.block_index += 1;
    EXPECT_FALSE(Summary::verify(later, vertex));
    EXPECT_THROW(p.bc->prove_branch(s.address, 12345u), InvalidArgumentError);
    EXPECT_THROW(p.bc->prove_branch({p.uid, LEAF, 0}, LEAF), InvalidArgumentError);   // not a summary
    EXPECT_THROW(p.bc->prove_branch({p.uid, LEAF, 99}, LEAF), BlockNotFoundError);
}

// Proofs by an old summary are built after the branches moved on: from the
// manifest kept beside it.
TEST(Summary, AnOldSummaryStillProvesAfterTheBranchesMovedOn) {
    Person p("old");
    p.write(LEAF);
    p.write(HIGH);
    const Block s1 = p.summary();
    const auto old_manifest = p.manifest(s1);
    p.write(HIGH);
    p.write(LEAF);
    p.write(OTHER);
    const Block s2 = p.summary();
    for (const BranchState& b : old_manifest) {
        const SummaryProof proof = p.bc->prove_branch(s1.address, b.node);
        EXPECT_EQ(proof.branch, b);
        EXPECT_TRUE(Summary::verify(s1, proof));
    }
    const SummaryProof high_then = p.bc->prove_branch(s1.address, HIGH);
    const SummaryProof high_now  = p.bc->prove_branch(s2.address, HIGH);
    EXPECT_NE(high_then.branch, high_now.branch);
    EXPECT_FALSE(Summary::verify(s2, high_then));
    EXPECT_TRUE(Summary::verify(s2, high_now));
    // A manifest kept here that does not give the root is refused.
    auto broken = old_manifest;
    broken.front().tip_index += 7;
    p.storage->put_summary_manifest(s1.address, broken);
    EXPECT_THROW(p.bc->prove_branch(s1.address, HIGH), ChainIntegrityError);
}

// ── Rules (blockchain.md §5.6) ────────────────────────────────────────────────

TEST(Summary, AWrongLinkToThePreviousSummaryIsRefused) {
    {   // no prev_summary, while there was a summary before
        Person p("nolink");
        p.write(LEAF);
        const Block s1 = p.summary();
        SummaryPayload pl = payload_of(s1);
        const Block bad = p.craft(LEAF, BlockType::SUMMARY, Serializer::encode(pl));
        EXPECT_THROW(p.validator->check_continuation(p.uid, LEAF, {bad}), ChainIntegrityError);
        p.storage->put_block(bad);
        EXPECT_THROW(p.bc->validate_branch(p.uid, LEAF), ChainIntegrityError);
    }
    {   // a prev_summary with another hash
        Person p("wronghash");
        const Block s1 = p.summary();
        SummaryPayload pl = payload_of(s1);
        pl.prev_summary = SummaryRef{s1.address.block_index, filled(9)};
        const Block bad = p.craft(LEAF, BlockType::SUMMARY, Serializer::encode(pl));
        EXPECT_THROW(p.validator->check_continuation(p.uid, LEAF, {bad}), ChainIntegrityError);
        p.storage->put_block(bad);
        EXPECT_THROW(p.bc->validate_branch(p.uid, LEAF), ChainIntegrityError);
    }
    {   // a prev_summary that is not the last one
        Person p("notlast");
        const Block s1 = p.summary();
        const Block s2 = p.summary();
        SummaryPayload pl = payload_of(s2);
        pl.prev_summary = SummaryRef{s1.address.block_index, Crypto::hash_block(s1)};
        const Block bad = p.craft(LEAF, BlockType::SUMMARY, Serializer::encode(pl));
        EXPECT_THROW(p.validator->check_continuation(p.uid, LEAF, {bad}), ChainIntegrityError);
        p.storage->put_block(bad);
        EXPECT_THROW(p.bc->validate_branch(p.uid, LEAF), ChainIntegrityError);
    }
    {   // a prev_summary while there was none
        Person p("phantom");
        p.write(LEAF);
        const Block d = p.write(LEAF);
        SummaryPayload pl{};
        pl.prev_summary = SummaryRef{d.address.block_index, Crypto::hash_block(d)};
        const Block bad = p.craft(LEAF, BlockType::SUMMARY, Serializer::encode(pl));
        EXPECT_THROW(p.validator->check_continuation(p.uid, LEAF, {bad}), ChainIntegrityError);
        p.storage->put_block(bad);
        EXPECT_THROW(p.bc->validate_branch(p.uid, LEAF), ChainIntegrityError);
    }
    {   // a payload that does not read
        Person p("junk");
        const Block bad = p.craft(LEAF, BlockType::SUMMARY, {0xA0});
        EXPECT_THROW(p.validator->check_continuation(p.uid, LEAF, {bad}), ChainIntegrityError);
    }
    {   // a right link passes, in a continuation too
        Person p("right");
        const Block s1 = p.summary();
        SummaryPayload pl{};
        pl.prev_summary = SummaryRef{s1.address.block_index, Crypto::hash_block(s1)};
        const Block good = p.craft(LEAF, BlockType::SUMMARY, Serializer::encode(pl));
        EXPECT_NO_THROW(p.validator->check_continuation(p.uid, LEAF, {good}));
        p.storage->put_block(good);
        EXPECT_NO_THROW(p.bc->validate_branch(p.uid, LEAF));
    }
}

TEST(Summary, NoSummaryIntoAFrozenBranch) {
    Person p("frozen");
    p.write(LEAF);
    const NodeIndex parent = (LEAF - 1) / 2;
    p.bc->revoke_node(p.uid, LEAF, std::nullopt, parent, p.key(parent), ++p.now);
    EXPECT_THROW(p.summary(), RevocationError);
    EXPECT_THROW(p.bc->write_summary(p.uid, 0xFFFF'FFFFu, p.key(0), ++p.now), InvalidArgumentError);
}

// Time only goes forward in a branch (blockchain.md §9.4): a summary after a
// block from the future is dated no earlier than that block.
TEST(Summary, ASummaryIsNotDatedBeforeTheBlockItFollows) {
    Person p("time");
    const Block future = p.bc->append_stub_block(p.uid, LEAF, p.key(LEAF), p.now + 30 * 86'400);
    const Block s = p.bc->write_summary(p.uid, LEAF, p.key(LEAF), p.now);
    EXPECT_EQ(s.timestamp_claimed, future.timestamp_claimed);
    EXPECT_NO_THROW(p.bc->validate_branch(p.uid, LEAF));
    const Block later = p.bc->write_summary(p.uid, LEAF, p.key(LEAF), p.now + 40 * 86'400);
    EXPECT_EQ(later.timestamp_claimed, p.now + 40 * 86'400);

    // Block #0 of a branch: not before its birth.
    Person q("birth");
    q.now += 1000;
    (void)q.key(OTHER);                               // born at q.now
    const Block s0 = q.bc->write_summary(q.uid, OTHER, q.key(OTHER), q.now - 500);
    EXPECT_GE(s0.timestamp_claimed, q.now);
    EXPECT_NO_THROW(q.bc->validate_branch(q.uid, OTHER));
}

TEST(Summary, ASummaryCarriesTheConfirmationWhenGiven) {
    Person p("seen");
    p.write(LEAF);
    const SeenCut cut{86'400, 20'000, KeyedRec{filled(0x5C), 12}};
    const Block s = p.bc->write_summary(p.uid, LEAF, p.key(LEAF), ++p.now, cut);
    EXPECT_EQ(payload_of(s).seen_cut, cut);
    EXPECT_NO_THROW(p.bc->validate_branch(p.uid, LEAF));
}

// ── Codec ─────────────────────────────────────────────────────────────────────

TEST(SummaryCodec, PayloadRoundTrip) {
    SummaryPayload p{};
    p.state = KeyedRec{filled(0x11), 3};
    for (int variant = 0; variant < 4; ++variant) {
        SummaryPayload q = p;
        if (variant & 1) q.prev_summary = SummaryRef{7, filled(0x22)};
        if (variant & 2) q.seen_cut = SeenCut{86'400, 9, KeyedRec{filled(0x33), 1000}};
        const auto enc = Serializer::encode(q);
        EXPECT_EQ(enc[0], 0xA0 + 2 + (variant & 1) + ((variant >> 1) & 1));
        const SummaryPayload d = Serializer::decode_summary_payload(enc.data(), enc.size());
        EXPECT_EQ(d.state, q.state);
        EXPECT_EQ(d.prev_summary, q.prev_summary);
        EXPECT_EQ(d.seen_cut, q.seen_cut);
        EXPECT_EQ(Serializer::encode(d), enc);
    }
    // An empty tree: zero hash, count 0.
    const auto empty = Serializer::encode(SummaryPayload{});
    EXPECT_EQ(Serializer::decode_summary_payload(empty.data(), empty.size()).state, KeyedRec{});
}

TEST(SummaryCodec, OtherShapesAreRefused) {
    auto head = [](uint8_t map) {
        std::vector<uint8_t> b{map, 0x00, 0x58, 0x20};
        b.insert(b.end(), 32, 0x11);
        b.push_back(0x01);
        b.push_back(0x03);                            // count 3
        return b;
    };
    auto prev = [](std::vector<uint8_t>& b) {
        b.insert(b.end(), {0x02, 0x82, 0x07, 0x58, 0x20});
        b.insert(b.end(), 32, 0x22);
    };
    auto seen = [](std::vector<uint8_t>& b) {
        b.insert(b.end(), {0x03, 0x84, 0x18, 0x3C, 0x05, 0x58, 0x20});
        b.insert(b.end(), 32, 0x33);
        b.push_back(0x02);
    };
    auto refused = [](const std::vector<uint8_t>& b) {
        EXPECT_THROW(Serializer::decode_summary_payload(b.data(), b.size()), SerializationError);
    };
    {   // in order: reads
        auto b = head(0xA4); prev(b); seen(b);
        EXPECT_NO_THROW(Serializer::decode_summary_payload(b.data(), b.size()));
    }
    { auto b = head(0xA4); seen(b); prev(b); refused(b); }        // 3 before 2
    { auto b = head(0xA3); b.insert(b.end(), {0x04, 0x00}); refused(b); }   // unknown key 4
    { auto b = head(0xA4); prev(b); prev(b); refused(b); }        // key 2 twice
    { auto b = head(0xA1); refused(b); }                           // one field
    { auto b = head(0xA2); b.push_back(0x00); refused(b); }        // trailing byte
    {   // an empty tree with a hash
        auto b = head(0xA2);
        b.back() = 0x00;
        refused(b);
    }
    {   // a period of zero
        auto b = head(0xA3);
        b.insert(b.end(), {0x03, 0x84, 0x00, 0x05, 0x58, 0x20});
        b.insert(b.end(), 32, 0x33);
        b.push_back(0x02);
        refused(b);
    }
    {   // key 0 missing
        std::vector<uint8_t> b{0xA2, 0x01, 0x03, 0x02, 0x82, 0x07, 0x58, 0x20};
        b.insert(b.end(), 32, 0x22);
        refused(b);
    }
    EXPECT_THROW(Serializer::encode(SummaryPayload{KeyedRec{filled(1), 0}, {}, {}}), SerializationError);
    SummaryPayload zero_period{};
    zero_period.seen_cut = SeenCut{0, 1, KeyedRec{}};
    EXPECT_THROW(Serializer::encode(zero_period), SerializationError);
}

TEST(SummaryCodec, StatesManifestsAndProofsRoundTrip) {
    const BranchState a{5, 9, filled(0x01), filled(0x02)};
    const BranchState b{0x7FFF'FFFFu, 0, filled(0x03), filled(0x04)};
    const auto enc = Serializer::encode(a);
    EXPECT_EQ(Serializer::decode_branch_state(enc.data(), enc.size()), a);

    const std::vector<BranchState> m{a, b};
    const auto me = Serializer::encode_manifest(m);
    EXPECT_EQ(Serializer::decode_manifest(me.data(), me.size()), m);
    EXPECT_THROW(Serializer::encode_manifest({b, a}), SerializationError);   // not ascending
    EXPECT_THROW(Serializer::encode_manifest({a, a}), SerializationError);   // twice
    std::vector<uint8_t> swapped{0x82};
    const auto eb = Serializer::encode(b);
    swapped.insert(swapped.end(), eb.begin(), eb.end());
    swapped.insert(swapped.end(), enc.begin(), enc.end());
    EXPECT_THROW(Serializer::decode_manifest(swapped.data(), swapped.size()), SerializationError);
    const auto empty = Serializer::encode_manifest({});
    EXPECT_TRUE(Serializer::decode_manifest(empty.data(), empty.size()).empty());

    Person p("codec");
    p.write(LEAF);
    p.write(HIGH);
    const Block s = p.summary();
    const SummaryProof proof = p.bc->prove_branch(s.address, HIGH);
    const auto pe = Serializer::encode(proof);
    const SummaryProof back = Serializer::decode_summary_proof(pe.data(), pe.size());
    EXPECT_EQ(back, proof);
    EXPECT_TRUE(Summary::verify(s, back));
    auto trailing = pe;
    trailing.push_back(0);
    EXPECT_THROW(Serializer::decode_summary_proof(trailing.data(), trailing.size()), SerializationError);
}

// ── Storage ───────────────────────────────────────────────────────────────────

TEST(Summary, ManifestsAreKeptByAddress) {
    Person p("store");
    const BlockAddress at{p.uid, LEAF, 4};
    EXPECT_FALSE(p.storage->get_summary_manifest(at).has_value());
    const std::vector<BranchState> m{{1, 2, filled(3), filled(4)}, {9, 0, filled(5), filled(6)}};
    p.storage->put_summary_manifest(at, m);
    EXPECT_EQ(p.storage->get_summary_manifest(at), m);
    EXPECT_FALSE(p.storage->get_summary_manifest({p.uid, LEAF, 5}).has_value());
    p.storage->put_summary_manifest(at, {});
    EXPECT_EQ(p.storage->get_summary_manifest(at), std::vector<BranchState>{});
    // Kept across reopening.
    p.storage->put_summary_manifest(at, m);
    p.bc.reset();
    p.validator.reset();
    p.storage.reset();
    p.storage   = std::make_unique<LmdbStorage>(p.dir);
    p.validator = std::make_unique<Validator>(*p.storage);
    p.bc        = std::make_unique<Blockchain>(*p.storage, *p.validator);
    EXPECT_EQ(p.storage->get_summary_manifest(at), m);
}
