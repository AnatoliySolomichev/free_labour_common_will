// The chain proof (sync.md §13.9): from a block, through its branch's blocks
// root and the person's summary, to the round's root — checked with no network
// and no storage.

#include "blockchain/chain_proof.h"
#include "blockchain/blockchain.h"
#include "blockchain/crypto.h"
#include "blockchain/errors.h"
#include "blockchain/key_path.h"
#include "blockchain/serializer.h"

#include <gtest/gtest.h>

#include <filesystem>
#include <map>

using namespace blockchain;

namespace {

constexpr NodeIndex LEAF  = 0x7FFF'FFFFu;
constexpr NodeIndex HIGH  = 5;
constexpr uint64_t  kP    = 86'400;
constexpr Timestamp kT0   = 1'800'000'000;          // inside round kT0 / kP
constexpr uint64_t  kE    = static_cast<uint64_t>(kT0) / kP;

struct Person {
    std::filesystem::path        dir;
    std::unique_ptr<LmdbStorage> storage;
    std::unique_ptr<Validator>   validator;
    std::unique_ptr<Blockchain>  bc;
    std::map<NodeIndex, KeyPair> keys;
    UserId                       uid{};
    Timestamp                    now = kT0;

    explicit Person(const std::string& name) {
        static int n = 0;
        dir = std::filesystem::temp_directory_path() / ("bc_chain_proof_" + name + std::to_string(++n));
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
    KeyPair key(NodeIndex n) {
        for (NodeIndex i : path_indices(n))
            if (!keys.count(i)) keys[i] = Crypto::generate_keypair();
        bc->ensure_path(uid, n, [&](NodeIndex i) { return keys.at(i); }, kT0 - 1000);
        return keys.at(n);
    }
    Block write(NodeIndex n) { return bc->append_stub_block(uid, n, key(n), ++now); }
    Block summary(NodeIndex vertex = LEAF) { return bc->write_summary(uid, vertex, key(vertex), ++now); }
};

// A round's tree: the person's summary among some others.
struct Round {
    KeyedTree tree{{}, 256};
    explicit Round(const Block& summary, int others = 6) {
        std::vector<KeyedEntry> entries;
        const auto entry_of = [](const UserId& chain, const Hash& value) {
            const Hash k = ChainProofCheck::cut_key(chain);
            return KeyedEntry{{k.bytes.begin(), k.bytes.end()}, value};
        };
        entries.push_back(entry_of(summary.address.user_id, Crypto::hash_block(summary)));
        for (int i = 0; i < others; ++i) {
            UserId u;
            u.bytes.fill(static_cast<uint8_t>(i + 1));
            entries.push_back(entry_of(u, Crypto::hash(u.bytes.data(), 32)));
        }
        tree = KeyedTree(std::move(entries), 256);
    }
    KeyedProof path_of(const UserId& chain) const {
        const Hash k = ChainProofCheck::cut_key(chain);
        return *tree.prove({k.bytes.begin(), k.bytes.end()});
    }
};

// The whole proof of `block`, as the owner makes it.
ChainProof make(Person& p, const Block& block, const Block& summary, const Round& round,
                bool with_paths = true) {
    ChainProof c;
    c.block     = block;
    c.in_branch = p.bc->prove_block(block.address, summary.address);
    const SummaryProof sp = p.bc->prove_branch(summary.address, block.address.node_index);
    c.branch    = sp.branch;
    c.in_person = sp.path;
    c.summary   = summary;
    c.in_cut    = round.path_of(p.uid);
    c.period    = kP;
    c.epoch     = kE;
    if (with_paths) {
        c.summary_path = KeyPathCert::build(*p.storage, p.uid, summary.address.node_index);
        c.block_path   = KeyPathCert::build(*p.storage, p.uid, block.address.node_index);
    }
    return c;
}

} // namespace

// ── Step (1) ──────────────────────────────────────────────────────────────────

TEST(ChainProof, EveryBlockOfABranchProvesItsPlace) {
    for (int n : {1, 2, 5, 100}) {
        Person p("step1");
        std::vector<Block> blocks;
        for (int i = 0; i < n; ++i) blocks.push_back(p.write(HIGH));
        const Block s = p.summary(LEAF);
        const SummaryProof sp = p.bc->prove_branch(s.address, HIGH);
        for (const Block& b : blocks) {
            const auto proof = p.bc->prove_block(b.address, s.address);
            const Hash leaf = MerkleTree::leaf_hash(ExternalRef{b.address, Crypto::hash_block(b)});
            EXPECT_TRUE(MerkleTree::verify(leaf, proof, sp.branch.blocks_root)) << n;
        }
        // A block newer than the summary is not proved by it.
        const Block later = p.write(HIGH);
        EXPECT_THROW(p.bc->prove_block(later.address, s.address), InvalidArgumentError);
        EXPECT_THROW(p.bc->prove_block(blocks[0].address, blocks[0].address), InvalidArgumentError);
    }
}

// ── The whole proof ───────────────────────────────────────────────────────────

TEST(ChainProof, ABlockOfTheVertexOfAnotherBranchAndOfAHighNodeProve) {
    Person p("whole");
    const Block v0 = p.write(LEAF);
    const Block h0 = p.write(HIGH);
    const Block o0 = p.write(0x8000'0000u);
    const Block s  = p.summary(LEAF);
    const Round round(s);
    for (const Block* b : {&v0, &h0, &o0}) {
        const ChainProof c = make(p, *b, s, round);
        const ChainProofResult r = ChainProofCheck::verify(c, round.tree.root());
        EXPECT_TRUE(r.ok()) << ChainProofCheck::failure_text(r.failure);
        EXPECT_TRUE(r.summary_signature_checked);
        EXPECT_TRUE(r.block_signature_checked);
    }
    // Without key paths: the steps check, the signatures are not attached.
    const ChainProofResult bare = ChainProofCheck::verify(make(p, h0, s, round, false), round.tree.root());
    EXPECT_TRUE(bare.ok());
    EXPECT_FALSE(bare.summary_signature_checked);
    EXPECT_FALSE(bare.block_signature_checked);
}

TEST(ChainProof, EachStepFailsForItsOwnReason) {
    Person p("fail");
    const Block b = p.write(HIGH);
    (void)p.write(LEAF);
    const Block s = p.summary(LEAF);
    const Round round(s);
    const KeyedRec root = round.tree.root();
    const ChainProof good = make(p, b, s, round);
    ASSERT_TRUE(ChainProofCheck::verify(good, root).ok());
    const auto reason = [&](const ChainProof& c, const KeyedRec& r) {
        return ChainProofCheck::verify(c, r).failure;
    };

    ChainProof x = good;  x.summary.type = BlockType::DATA;
    EXPECT_EQ(reason(x, root), ChainProofFailure::not_a_summary);
    Person q("other");
    x = good;  x.block = q.write(HIGH);
    EXPECT_EQ(reason(x, root), ChainProofFailure::other_chain);
    x = good;  x.branch.node = LEAF;
    EXPECT_EQ(reason(x, root), ChainProofFailure::other_branch);
    x = good;  x.block = p.write(HIGH);                      // came after the summary
    EXPECT_EQ(reason(x, root), ChainProofFailure::newer_than_summary);
    x = good;  x.block.payload = {0x81, 0x00};              // another block at the place
    EXPECT_EQ(reason(x, root), ChainProofFailure::branch_mismatch);
    x = good;
    if (!x.in_branch.path.empty()) {
        x.in_branch.path[0].bytes[0] ^= 1;
        EXPECT_EQ(reason(x, root), ChainProofFailure::branch_mismatch);
    }
    x = good;  x.branch.blocks_root.bytes[0] ^= 1;
    EXPECT_EQ(reason(x, root), ChainProofFailure::branch_mismatch);
    x = good;  x.branch.tip_hash.bytes[0] ^= 1;              // the state the summary did not name
    EXPECT_EQ(reason(x, root), ChainProofFailure::person_mismatch);
    x = good;  x.in_person.siblings[0].hash.bytes[0] ^= 1;
    EXPECT_EQ(reason(x, root), ChainProofFailure::person_mismatch);
    x = good;
    SummaryPayload pl = Serializer::decode_summary_payload(s.payload.data(), s.payload.size());
    pl.state.count += 1;
    x.summary.payload = Serializer::encode(pl);              // another summary
    EXPECT_EQ(reason(x, root), ChainProofFailure::person_mismatch);
    x = good;  x.summary.timestamp_claimed += 1;            // the same root, another block
    EXPECT_EQ(reason(x, root), ChainProofFailure::cut_mismatch);
    x = good;  x.epoch += 1;                                 // another round
    EXPECT_EQ(reason(x, root), ChainProofFailure::outside_window);
    x = good;  x.period = 0;
    EXPECT_EQ(reason(x, root), ChainProofFailure::outside_window);
    x = good;  x.in_cut.siblings[0].hash.bytes[0] ^= 1;
    EXPECT_EQ(reason(x, root), ChainProofFailure::cut_mismatch);
    KeyedRec other_root = root;  other_root.count += 1;
    EXPECT_EQ(reason(good, other_root), ChainProofFailure::cut_mismatch);

    for (int f = 0; f <= static_cast<int>(ChainProofFailure::block_signature_bad); ++f)
        EXPECT_STRNE(ChainProofCheck::failure_text(static_cast<ChainProofFailure>(f)), "unknown");
}

// A summary dated outside the window of the round it is asked against.
TEST(ChainProof, ASummaryOutsideTheWindowIsRefused) {
    Person p("window");
    const Block b = p.write(LEAF);
    p.now = static_cast<Timestamp>((kE + 1) * kP) + 5;     // the summary falls into the next round
    const Block s = p.summary(LEAF);
    const Round round(s);
    EXPECT_EQ(ChainProofCheck::verify(make(p, b, s, round), round.tree.root()).failure,
              ChainProofFailure::outside_window);
    ChainProof next = make(p, b, s, round);
    next.epoch = kE + 1;
    EXPECT_TRUE(ChainProofCheck::verify(next, round.tree.root()).ok());
}

TEST(ChainProof, KeyPathsAreCheckedWhenTheyCome) {
    Person p("paths");
    const Block b = p.write(HIGH);
    const Block s = p.summary(LEAF);
    const Round round(s);
    const KeyedRec root = round.tree.root();
    ChainProof c = make(p, b, s, round);
    // A path to another branch.
    c.summary_path = KeyPathCert::build(*p.storage, p.uid, HIGH);
    EXPECT_EQ(ChainProofCheck::verify(c, root).failure, ChainProofFailure::summary_path_bad);
    c = make(p, b, s, round);
    c.block_path = KeyPathCert::build(*p.storage, p.uid, LEAF);
    EXPECT_EQ(ChainProofCheck::verify(c, root).failure, ChainProofFailure::block_path_bad);
    // Another person's path.
    Person q("stranger");
    (void)q.key(HIGH);
    c = make(p, b, s, round);
    c.block_path = KeyPathCert::build(*q.storage, q.uid, HIGH);
    EXPECT_EQ(ChainProofCheck::verify(c, root).failure, ChainProofFailure::block_path_bad);

    // A summary signed by a stranger and a round built over that very block:
    // every step holds, and the signature does not.
    Block forged = s;
    const KeyPair stranger = Crypto::generate_keypair();
    forged.signature = Signature::null();
    const auto bytes = Serializer::encode(forged);
    forged.signature = Crypto::sign(bytes.data(), bytes.size(), stranger.sec);
    const Round forged_round(forged);
    ChainProof f = make(p, b, s, forged_round);
    f.summary = forged;
    f.in_cut  = forged_round.path_of(p.uid);
    EXPECT_EQ(ChainProofCheck::verify(f, forged_round.tree.root()).failure,
              ChainProofFailure::summary_signature_bad);
    f.summary_path.reset();
    const ChainProofResult r = ChainProofCheck::verify(f, forged_round.tree.root());
    EXPECT_TRUE(r.ok());
    EXPECT_FALSE(r.summary_signature_checked);              // nobody checked it — and it says so
    EXPECT_TRUE(r.block_signature_checked);
}

// ── Codec ─────────────────────────────────────────────────────────────────────

TEST(ChainProof, TheCodecRoundTrips) {
    Person p("codec");
    const Block b = p.write(HIGH);
    const Block s = p.summary(LEAF);
    const Round round(s);
    for (bool with_paths : {true, false}) {
        const ChainProof c = make(p, b, s, round, with_paths);
        const auto enc = Serializer::encode(c);
        const ChainProof d = Serializer::decode_chain_proof(enc.data(), enc.size());
        EXPECT_EQ(Serializer::encode(d), enc);
        EXPECT_EQ(d.summary_path.has_value(), with_paths);
        EXPECT_TRUE(ChainProofCheck::verify(d, round.tree.root()).ok());
        auto trailing = enc;
        trailing.push_back(0x00);
        EXPECT_THROW(Serializer::decode_chain_proof(trailing.data(), trailing.size()), SerializationError);
        EXPECT_THROW(Serializer::decode_chain_proof(enc.data(), enc.size() - 1), SerializationError);
    }
}

TEST(ChainProof, TheCutKeyAndWindow) {
    UserId u;
    u.bytes.fill(0x42);
    std::vector<uint8_t> in{0x05};
    in.insert(in.end(), u.bytes.begin(), u.bytes.end());
    EXPECT_EQ(ChainProofCheck::cut_key(u), Crypto::hash(in.data(), in.size()));
    Timestamp from = 0, to = 0;
    ASSERT_TRUE(ChainProofCheck::cut_window(kP, kE, from, to));
    EXPECT_EQ(from, static_cast<Timestamp>(kE * kP));
    EXPECT_EQ(to, static_cast<Timestamp>((kE + 1) * kP));
    EXPECT_FALSE(ChainProofCheck::cut_window(0, 1, from, to));
}
