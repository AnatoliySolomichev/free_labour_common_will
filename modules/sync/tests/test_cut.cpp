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
#include <blockchain/validator.h>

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

// ── The sample of a round (sync.md §13.7) ─────────────────────────────────────

namespace {

// A round of signed summaries: each chain's root key signs its summary.
struct SignedRound {
    std::vector<KeyPair> keys;
    std::vector<Block>   blocks;
    KeyedTree            tree{{}, 256};

    explicit SignedRound(int n, uint64_t confirm_epoch = 0, const KeyedRec* confirm_root = nullptr) {
        std::vector<KeyedEntry> entries;
        for (int i = 0; i < n; ++i) {
            keys.push_back(Crypto::generate_keypair());
            Block b{};
            b.address           = {keys.back().pub, 0, 1};
            b.prev_hash.bytes.fill(static_cast<uint8_t>(i));
            b.timestamp_claimed = kFrom + i;
            b.type              = BlockType::SUMMARY;
            SummaryPayload p{};
            p.state = KeyedRec{Crypto::hash(b.prev_hash.bytes.data(), 32), 1};
            if (confirm_root) p.seen_cut = SeenCut{kP, confirm_epoch, *confirm_root};
            b.payload = Serializer::encode(p);
            b.signature = Signature::null();
            const auto bytes = Serializer::encode(b);
            b.signature = Crypto::sign(bytes.data(), bytes.size(), keys.back().sec);
            blocks.push_back(b);
            entries.push_back(cut_entry(b.address.user_id, b));
        }
        tree = KeyedTree(std::move(entries), 256);
    }
    const Block& block_of(const Hash& h) const {
        for (const Block& b : blocks)
            if (Crypto::hash_block(b) == h) return b;
        throw std::runtime_error("no such summary");
    }
    // What an honest aggregator answers for a place.
    std::vector<uint8_t> answer(uint64_t index) const {
        auto [entry, proof] = tree.at(index);
        return encode_at_answer(CutPath{block_of(entry.value), std::move(proof)});
    }
    std::function<bool(const Block&)> signed_ok() const {
        return [this](const Block& b) {
            for (const KeyPair& k : keys)
                if (k.pub == b.address.user_id) return block_signed_by(b, k.pub);
            return false;
        };
    }
};

} // namespace

TEST(CutSample, HonestAnswersCheck) {
    const SignedRound r(12);
    for (uint64_t i = 0; i < 12; ++i) {
        const SampleResult s = check_sample(i, r.answer(i), {kP, kE}, r.tree.root(), r.signed_ok());
        EXPECT_EQ(s.check, SampleCheck::ok) << i << ": " << sample_check_text(s.check);
        ASSERT_TRUE(s.chain.has_value());
        EXPECT_FALSE(s.seen_cut.has_value());
    }
}

TEST(CutSample, EachReasonToFail) {
    const SignedRound r(8);
    const KeyedRec root = r.tree.root();
    const auto ok = r.signed_ok();
    EXPECT_EQ(check_sample(3, {}, {kP, kE}, root, ok).check, SampleCheck::no_answer);
    EXPECT_EQ(check_sample(3, {0x01, 0x02}, {kP, kE}, root, ok).check, SampleCheck::malformed);
    // The answer for another place.
    EXPECT_EQ(check_sample(3, r.answer(4), {kP, kE}, root, ok).check, SampleCheck::wrong_index);
    // A path swapped.
    auto [entry, proof] = r.tree.at(3);
    CutPath bad{r.block_of(entry.value), proof};
    bad.proof.siblings[0].hash.bytes[0] ^= 1;
    EXPECT_EQ(check_sample(3, encode_at_answer(bad), {kP, kE}, root, ok).check, SampleCheck::path_mismatch);
    // A block of another kind; a summary of another round.
    CutPath data{r.block_of(entry.value), proof};
    data.summary.type = BlockType::DATA;
    EXPECT_EQ(check_sample(3, encode_at_answer(data), {kP, kE}, root, ok).check, SampleCheck::malformed);
    EXPECT_EQ(check_sample(3, r.answer(3), {kP, kE + 1}, root, ok).check, SampleCheck::malformed);
    // Signed by someone else: a block's hash covers its signature, so the
    // leaf is that block — a tree built over it — and only the signature fails.
    SignedRound forged(8);
    const KeyPair stranger = Crypto::generate_keypair();
    Block& b = forged.blocks[5];
    b.signature = Signature::null();
    const auto bytes = Serializer::encode(b);
    b.signature = Crypto::sign(bytes.data(), bytes.size(), stranger.sec);
    std::vector<KeyedEntry> entries;
    for (const Block& x : forged.blocks) entries.push_back(cut_entry(x.address.user_id, x));
    forged.tree = KeyedTree(std::move(entries), 256);
    const Hash fk = cut_key(b.address.user_id);
    const auto fproof = *forged.tree.prove({fk.bytes.begin(), fk.bytes.end()});
    const uint64_t fat = *KeyedTree::index_of(cut_entry(b.address.user_id, b), fproof, 256);
    EXPECT_EQ(check_sample(fat, forged.answer(fat), {kP, kE}, forged.tree.root(), forged.signed_ok()).check,
              SampleCheck::bad_signature);
    EXPECT_EQ(check_sample(3, r.answer(3), {kP, kE}, root, nullptr).check, SampleCheck::bad_signature);
    for (SampleCheck c : {SampleCheck::ok, SampleCheck::no_answer, SampleCheck::malformed,
                          SampleCheck::path_mismatch, SampleCheck::wrong_index, SampleCheck::bad_signature})
        EXPECT_STRNE(sample_check_text(c), "unknown");
}

// A root one of whose subtrees claims more leaves than it holds: for the
// places it claims there is nothing to answer — whatever real leaf, with
// whatever path, the check refuses each of them.
TEST(CutSample, AnInflatedRootHasNoAnswersForWhatItClaims) {
    const SignedRound r(40);
    const std::vector<bool> p = {true, false};           // the subtree under 10
    const KeyedRec x = r.tree.node(p);
    ASSERT_GE(x.count, 2u);
    const uint64_t extra = 6;
    std::vector<KeyedRec> fake(p.size() + 1);
    fake[p.size()] = KeyedRec{x.hash, x.count + extra};
    for (std::size_t d = p.size(); d-- > 0;) {
        std::vector<bool> sib(p.begin(), p.begin() + static_cast<std::ptrdiff_t>(d));
        sib.push_back(!p[d]);
        fake[d] = p[d] ? KeyedTree::combine(r.tree.node(sib), fake[d + 1])
                       : KeyedTree::combine(fake[d + 1], r.tree.node(sib));
    }
    const KeyedRec forged = fake[0];
    ASSERT_EQ(forged.count, 40u + extra);
    const uint64_t first = r.tree.node({false}).count;    // the places before the subtree
    for (uint64_t index = first; index < first + x.count + extra; ++index) {
        for (uint64_t i = 0; i < 40; ++i) {
            auto [entry, proof] = r.tree.at(i);
            const Block& b = r.block_of(entry.value);
            // Its honest path, and the path with the forged node put in.
            std::vector<CutPath> tries{CutPath{b, proof}};
            const Hash k = cut_key(b.address.user_id);
            const bool b0 = (k.bytes[0] & 0x80) != 0, b1 = (k.bytes[0] & 0x40) != 0;
            if (!(b0 == p[0] && b1 == p[1])) {
                std::size_t q = 0;
                if (b0 == p[0]) q = 1;
                CutPath f{b, proof};
                f.proof.siblings[proof.siblings.size() - 1 - q] = fake[q + 1];
                tries.push_back(f);
            }
            for (const CutPath& t : tries)
                EXPECT_NE(check_sample(index, encode_at_answer(t), {kP, kE}, forged, r.signed_ok()).check,
                          SampleCheck::ok) << "place " << index;
        }
    }
}

// A leaf whose value is not the hash of any summary: whatever block comes for
// its place, the path does not lead.
TEST(CutSample, ADummyLeafDoesNotPass) {
    SignedRound r(6);
    std::vector<KeyedEntry> entries;
    for (const Block& b : r.blocks) entries.push_back(cut_entry(b.address.user_id, b));
    const KeyPair dummy = Crypto::generate_keypair();
    const Hash k = cut_key(dummy.pub);
    entries.push_back(KeyedEntry{{k.bytes.begin(), k.bytes.end()}, Crypto::hash(k.bytes.data(), 32)});
    const KeyedTree tree(std::move(entries), 256);
    const auto proof = *tree.prove({k.bytes.begin(), k.bytes.end()});
    const KeyedEntry dummy_leaf{{k.bytes.begin(), k.bytes.end()}, Crypto::hash(k.bytes.data(), 32)};
    const uint64_t at = *KeyedTree::index_of(dummy_leaf, proof, 256);
    ASSERT_EQ(tree.at(at).first, dummy_leaf);
    Block forged{};
    forged.address = {dummy.pub, 0, 1};
    forged.timestamp_claimed = kFrom;
    forged.type = BlockType::SUMMARY;
    forged.payload = Serializer::encode(SummaryPayload{});
    const auto bytes = Serializer::encode(forged);
    forged.signature = Crypto::sign(bytes.data(), bytes.size(), dummy.sec);
    const std::function<bool(const Block&)> ok = [&](const Block& b) {
        return block_signed_by(b, dummy.pub);
    };
    EXPECT_EQ(check_sample(at, encode_at_answer(CutPath{forged, proof}), {kP, kE}, tree.root(), ok).check,
              SampleCheck::path_mismatch);
}

TEST(CutSample, TheBoundFollowsTheTable) {
    EXPECT_NEAR(unsupported_bound(30), 0.095, 0.001);
    EXPECT_NEAR(unsupported_bound(100), 0.0295, 0.001);
    EXPECT_NEAR(unsupported_bound(300), 0.00994, 0.0005);
    EXPECT_NEAR(unsupported_bound(1000), 0.002991, 0.0001);
    EXPECT_NEAR(unsupported_bound(3000), 0.000998, 0.00005);
    EXPECT_EQ(unsupported_bound(0), 1.0);
    EXPECT_EQ(unsupported_bound(10, 1.0), 1.0);
    EXPECT_GT(unsupported_bound(10, 0.99), unsupported_bound(10, 0.95));
}

// ── Recognition and the confirmation (sync.md §13.6, sync.md §13.8) ─────────────

TEST(CutSample, RecognitionSortsWhatTheSummariesConfirm) {
    const KeyedRec seen{Crypto::hash(nullptr, 0), 5};
    KeyedRec other = seen;
    other.count = 6;
    auto with = [](std::optional<SeenCut> c, SampleCheck check = SampleCheck::ok) {
        SampleResult s;
        s.check = check;
        s.seen_cut = c;
        return s;
    };
    const std::vector<SampleResult> samples{
        with(SeenCut{kP, kE - 1, seen}), with(SeenCut{kP, kE - 1, seen}),
        with(SeenCut{kP, kE - 1, other}),
        with(SeenCut{kP, kE - 5, seen}),
        with(std::nullopt), with(std::nullopt), with(std::nullopt),
        with(SeenCut{kP + 1, kE - 1, seen}), with(SeenCut{kP, kE, seen}),
        with(SeenCut{kP, kE - 1, seen}, SampleCheck::bad_signature),   // a failed place does not count
    };
    const Recognition t = tally_recognition(samples, {kP, kE}, seen);
    EXPECT_EQ(t.same, 2u);
    EXPECT_EQ(t.other_root, 1u);
    EXPECT_EQ(t.earlier, 1u);
    EXPECT_EQ(t.none, 3u);
    EXPECT_EQ(t.other, 2u);
    // The root of the round before not known: its confirmations are «other».
    const Recognition u = tally_recognition(samples, {kP, kE}, std::nullopt);
    EXPECT_EQ(u.same + u.other_root, 0u);
    EXPECT_EQ(u.other, 5u);
}

TEST(CutSample, AConfirmationWantsThePassedSampleAndMyPath) {
    EXPECT_TRUE(may_confirm(true, false, false));    // not in the round: the sample is enough
    EXPECT_TRUE(may_confirm(true, true, true));
    EXPECT_FALSE(may_confirm(true, true, false));    // my summary was there, my path does not check
    EXPECT_FALSE(may_confirm(false, false, false));
    EXPECT_FALSE(may_confirm(false, true, true));
}
