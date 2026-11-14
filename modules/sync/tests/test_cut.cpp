// The reader's side of the cut (sync.md §13.5): a path checked with no network
// and no keys — the kind of block, the chain, the window, the path to the root;
// the absence of a chain; the wire of the aggregator's answers.

#include "sync/cut.h"
#include "sync/wire_cbor.h"

#include <aggregator/cut.h>
#include <blockchain/crypto.h>
#include <blockchain/errors.h>
#include <blockchain/keyed_tree.h>
#include <blockchain/serializer.h>

#include <gtest/gtest.h>

using namespace blockchain;
using namespace chainsync;

namespace {

constexpr uint64_t kP = 86'400;
constexpr uint64_t kE = 20'000;
constexpr Timestamp kFrom = static_cast<Timestamp>(kP * kE);

UserId chain_n(uint8_t n) {
    UserId u;
    u.bytes.fill(n);
    return u;
}

// A summary block of a chain, dated `ts` — what a leaf holds (no signature:
// the path does not check it).
Block summary_of(const UserId& chain, Timestamp ts, uint8_t salt = 0) {
    Block b{};
    b.address           = {chain, 0x7FFF'FFFFu, 3};
    b.prev_hash.bytes.fill(salt);
    b.timestamp_claimed = ts;
    b.type              = BlockType::SUMMARY;
    SummaryPayload p{};
    p.state = KeyedRec{Crypto::hash(&salt, 1), 4};
    b.payload = Serializer::encode(p);
    return b;
}

struct Round {
    std::vector<UserId> chains;
    std::vector<Block>  blocks;
    KeyedTree           tree{{}, 256};

    explicit Round(int n) {
        std::vector<KeyedEntry> entries;
        for (int i = 0; i < n; ++i) {
            chains.push_back(chain_n(static_cast<uint8_t>(i + 1)));
            blocks.push_back(summary_of(chains.back(), kFrom + i, static_cast<uint8_t>(i)));
            entries.push_back(cut_entry(chains.back(), blocks.back()));
        }
        tree = KeyedTree(std::move(entries), 256);
    }
    CutPath path(int i) const {
        const Hash k = cut_key(chains[i]);
        return CutPath{blocks[i], *tree.prove({k.bytes.begin(), k.bytes.end()})};
    }
};

} // namespace

TEST(Cut, TheKeyIsTheHashOfTheTaggedRootKey) {
    const UserId c = chain_n(7);
    std::vector<uint8_t> in{0x05};
    in.insert(in.end(), c.bytes.begin(), c.bytes.end());
    EXPECT_EQ(cut_key(c), Crypto::hash(in.data(), in.size()));
    EXPECT_EQ(cut_key(c), aggregator::cut_key(c));    // one key, the reader's and the aggregator's
    EXPECT_NE(cut_key(c), cut_key(chain_n(8)));
    const Block s = summary_of(c, kFrom);
    const KeyedEntry e = cut_entry(c, s);
    EXPECT_EQ(e.value, Crypto::hash_block(s));
    EXPECT_EQ(e.key.size(), 32u);
}

TEST(Cut, TheWindowAndTheRound) {
    Timestamp from = 0, to = 0;
    ASSERT_TRUE(cut_window({kP, kE}, from, to));
    EXPECT_EQ(from, kFrom);
    EXPECT_EQ(to, kFrom + static_cast<Timestamp>(kP));
    EXPECT_FALSE(cut_window({0, kE}, from, to));
    EXPECT_FALSE(cut_window({kP, UINT64_MAX / 2}, from, to));
    EXPECT_EQ(cut_epoch_of(kFrom, kP), kE);
    EXPECT_EQ(cut_epoch_of(kFrom - 1, kP), kE - 1);
    EXPECT_EQ(cut_epoch_of(kFrom + static_cast<Timestamp>(kP) - 1, kP), kE);
    EXPECT_EQ(cut_epoch_of(-5, kP), 0u);
    EXPECT_EQ(cut_epoch_of(100, 0), 0u);
}

TEST(Cut, EveryPathOfARoundChecks) {
    const Round r(9);
    for (int i = 0; i < 9; ++i)
        EXPECT_EQ(check_cut_path(r.path(i), r.chains[i], {kP, kE}, r.tree.root()), CutCheck::ok) << i;
}

TEST(Cut, EachReasonToRefuse) {
    const Round r(5);
    const CutPath good = r.path(2);
    const UserId& me = r.chains[2];
    const KeyedRec root = r.tree.root();

    CutPath data = good;  data.summary.type = BlockType::DATA;
    EXPECT_EQ(check_cut_path(data, me, {kP, kE}, root), CutCheck::not_a_summary);
    CutPath junk = good;  junk.summary.payload = {0x01, 0x02};
    EXPECT_EQ(check_cut_path(junk, me, {kP, kE}, root), CutCheck::not_a_summary);

    EXPECT_EQ(check_cut_path(good, r.chains[1], {kP, kE}, root), CutCheck::wrong_chain);

    EXPECT_EQ(check_cut_path(good, me, {kP, kE + 1}, root), CutCheck::outside_window);
    EXPECT_EQ(check_cut_path(good, me, {kP, kE - 1}, root), CutCheck::outside_window);
    EXPECT_EQ(check_cut_path(good, me, {0, kE}, root), CutCheck::outside_window);
    EXPECT_EQ(check_cut_path(good, me, {kP / 2, kE}, root), CutCheck::outside_window);

    // The block, the path, the root swapped: the path does not lead there.
    CutPath other_block = good;  other_block.summary.prev_hash.bytes[0] ^= 1;
    EXPECT_EQ(check_cut_path(other_block, me, {kP, kE}, root), CutCheck::path_mismatch);
    CutPath other_path = good;
    ASSERT_FALSE(other_path.proof.siblings.empty());
    other_path.proof.siblings[0].hash.bytes[0] ^= 1;
    EXPECT_EQ(check_cut_path(other_path, me, {kP, kE}, root), CutCheck::path_mismatch);
    CutPath someone_elses = r.path(3);
    someone_elses.summary = good.summary;
    EXPECT_EQ(check_cut_path(someone_elses, me, {kP, kE}, root), CutCheck::path_mismatch);
    KeyedRec other_root = root;  other_root.count += 1;
    EXPECT_EQ(check_cut_path(good, me, {kP, kE}, other_root), CutCheck::path_mismatch);

    for (CutCheck c : {CutCheck::ok, CutCheck::not_a_summary, CutCheck::wrong_chain,
                       CutCheck::outside_window, CutCheck::path_mismatch})
        EXPECT_STRNE(cut_check_text(c), "unknown");
}

TEST(Cut, AnAbsentChainIsShownAbsent) {
    const Round r(6);
    const UserId outsider = chain_n(200);
    const Hash k = cut_key(outsider);
    const KeyedAbsence a = r.tree.prove_absent({k.bytes.begin(), k.bytes.end()});
    EXPECT_TRUE(check_cut_absence(a, outsider, r.tree.root()));
    EXPECT_FALSE(check_cut_absence(a, r.chains[0], r.tree.root()));
    KeyedRec other = r.tree.root();  other.count += 1;
    EXPECT_FALSE(check_cut_absence(a, outsider, other));
    KeyedAbsence tampered = a;
    if (!tampered.siblings.empty()) {
        tampered.siblings.back().hash.bytes[1] ^= 1;
        EXPECT_FALSE(check_cut_absence(tampered, outsider, r.tree.root()));
    }
    // An empty round: every chain is absent with no siblings.
    const KeyedTree empty({}, 256);
    EXPECT_TRUE(check_cut_absence(KeyedAbsence{}, outsider, empty.root()));
}

// ── The wire of the answers (sync.md §13.4) ───────────────────────────────────

TEST(CutWire, PathAnswersRoundTrip) {
    const Round r(4);
    const CutPath p = r.path(1);
    const auto in = encode_path_answer(p);
    EXPECT_EQ(in[0], 0x83);
    EXPECT_EQ(in[1], 0xF5);
    const PathAnswer a = decode_path_answer(in.data(), in.size());
    ASSERT_TRUE(a.in.has_value());
    EXPECT_FALSE(a.out.has_value());
    EXPECT_EQ(Serializer::encode(a.in->summary), Serializer::encode(p.summary));
    EXPECT_EQ(a.in->proof, p.proof);
    EXPECT_EQ(check_cut_path(*a.in, r.chains[1], {kP, kE}, r.tree.root()), CutCheck::ok);

    const UserId outsider = chain_n(99);
    const Hash k = cut_key(outsider);
    const KeyedAbsence absent = r.tree.prove_absent({k.bytes.begin(), k.bytes.end()});
    const auto out = encode_path_answer(absent);
    EXPECT_EQ(out[0], 0x82);
    EXPECT_EQ(out[1], 0xF4);
    const PathAnswer b = decode_path_answer(out.data(), out.size());
    ASSERT_TRUE(b.out.has_value());
    EXPECT_FALSE(b.in.has_value());
    EXPECT_EQ(*b.out, absent);

    // Another shape is refused: a wrong flag, trailing bytes, a cut short.
    auto wrong = in;  wrong[1] = 0xF4;
    EXPECT_THROW(decode_path_answer(wrong.data(), wrong.size()), SerializationError);
    auto trailing = out;  trailing.push_back(0x00);
    EXPECT_THROW(decode_path_answer(trailing.data(), trailing.size()), SerializationError);
    EXPECT_THROW(decode_path_answer(in.data(), in.size() - 1), SerializationError);
}

TEST(CutWire, LeafAndNodeAnswersRoundTrip) {
    const Round r(5);
    const auto [entry, proof] = r.tree.at(3);
    int at = -1;
    for (int i = 0; i < 5; ++i)
        if (cut_entry(r.chains[i], r.blocks[i]) == entry) at = i;
    ASSERT_GE(at, 0);
    const auto leaf = encode_at_answer(CutPath{r.blocks[at], proof});
    const CutPath back = decode_at_answer(leaf.data(), leaf.size());
    EXPECT_EQ(back.proof, proof);
    EXPECT_EQ(KeyedTree::index_of(cut_entry(r.chains[at], back.summary), back.proof, 256), 3u);

    const NodeAnswer n{r.tree.node({}), r.tree.node({false}), r.tree.node({true})};
    const auto nb = encode_node_answer(n);
    const NodeAnswer m = decode_node_answer(nb.data(), nb.size());
    EXPECT_EQ(m.node, n.node);
    EXPECT_EQ(m.left, n.left);
    EXPECT_EQ(m.right, n.right);
    EXPECT_THROW(decode_node_answer(leaf.data(), leaf.size()), SerializationError);
    EXPECT_THROW(decode_at_answer(nb.data(), nb.size()), SerializationError);
}

TEST(CutWire, SkipStepsOverOneWholeItem) {
    // [1, "ab", {0: [true, null]}, h'00', -3, 1.5 (f16)]
    const std::vector<uint8_t> bytes{0x86, 0x01, 0x62, 'a', 'b', 0xA1, 0x00, 0x82, 0xF5, 0xF6,
                                     0x41, 0x00, 0x22, 0xF9, 0x3E, 0x00};
    wire::CborReader r{bytes.data(), bytes.size()};
    EXPECT_EQ(r.skip(), 0u);
    EXPECT_EQ(r.pos, bytes.size());
    wire::CborReader in{bytes.data(), bytes.size()};
    EXPECT_EQ(in.head(4), 6u);
    for (size_t want : {1u, 2u, 5u, 10u, 12u, 13u}) EXPECT_EQ(in.skip(), want);
    in.expect_end();
    // Cut short, nested past the limit: refused.
    wire::CborReader cut{bytes.data(), 8};
    EXPECT_THROW(cut.skip(), SerializationError);
    std::vector<uint8_t> deep(100, 0x81);
    deep.push_back(0x00);
    wire::CborReader d{deep.data(), deep.size()};
    EXPECT_THROW(d.skip(), SerializationError);
}
