// The cut (sync.md §13): the aggregator builds a keyed tree over the summaries
// of a round, closes the round once, keeps it, and answers paths, absences,
// leaves by place and nodes by key prefix. It signs nothing; the reader checks.

#include "aggregator/branch_keys.h"
#include "aggregator/cut.h"
#include "aggregator/server.h"

#include <blockchain/blockchain.h>
#include <blockchain/crypto.h>
#include <blockchain/key_path.h>
#include <blockchain/revocation.h>
#include <blockchain/serializer.h>
#include <blockchain/storage.h>
#include <blockchain/validator.h>
#include <sync/cut.h>

#include <gtest/gtest.h>
#include <httplib.h>

#include <algorithm>
#include <atomic>
#include <ctime>
#include <filesystem>
#include <map>
#include <thread>

using namespace aggregator;
using namespace blockchain;

namespace {

constexpr NodeIndex kLeaf = 0x7FFF'FFFFu;
constexpr NodeIndex kHigh = 5;    // depth 2
constexpr NodeIndex kSide = 6;    // depth 2, beside kHigh

// A long period: a test's blocks stay in one round whenever it runs.
constexpr uint64_t kP = 100'000;

Timestamp real_now() { return static_cast<Timestamp>(std::time(nullptr)); }

// The round of the moment a test starts: its number and its window's start.
struct Now {
    Timestamp now  = real_now();
    uint64_t  e    = static_cast<uint64_t>(now) / kP;
    Timestamp base = static_cast<Timestamp>(e * kP);
};

std::string hex(const std::array<uint8_t, 32>& a) {
    static const char* d = "0123456789abcdef";
    std::string out;
    for (const auto b : a) { out += d[b >> 4]; out += d[b & 15]; }
    return out;
}

// A chain as a client keeps it.
struct Chain {
    std::filesystem::path        dir;
    std::unique_ptr<LmdbStorage> storage;
    std::unique_ptr<Validator>   validator;
    std::unique_ptr<Blockchain>  bc;
    std::map<NodeIndex, KeyPair> keys;
    UserId                       uid{};

    explicit Chain(const std::string& name) {
        static int n = 0;
        dir = std::filesystem::temp_directory_path() / ("bc_cut_" + name + std::to_string(++n));
        std::filesystem::remove_all(dir);
        storage   = std::make_unique<LmdbStorage>(dir);
        validator = std::make_unique<Validator>(*storage);
        bc        = std::make_unique<Blockchain>(*storage, *validator);
        keys[0]   = Crypto::generate_keypair();
        uid       = keys[0].pub;
        bc->create_identity(keys[0]);
        (void)key(kLeaf);
    }
    ~Chain() {
        bc.reset();
        validator.reset();
        storage.reset();
        std::filesystem::remove_all(dir);
    }
    KeyPair key(NodeIndex n) {
        for (NodeIndex i : path_indices(n))
            if (!keys.count(i)) keys[i] = Crypto::generate_keypair();
        bc->ensure_path(uid, n, [&](NodeIndex i) { return keys.at(i); }, 1'000'000);
        return keys.at(n);
    }
    Block stub(NodeIndex n, Timestamp ts) { return bc->append_stub_block(uid, n, key(n), ts); }
    Block summary(NodeIndex n, Timestamp ts) { return bc->write_summary(uid, n, key(n), ts); }
    KeyPath path(NodeIndex n) { return KeyPathCert::build(*storage, uid, n); }
    // A block at the next place of `n` put by hand, signed by `kp`.
    Block craft(NodeIndex n, BlockIndex idx, const Hash& prev, BlockType type,
                std::vector<uint8_t> payload, Timestamp ts, const KeyPair& kp) {
        Block b{};
        b.address           = {uid, n, idx};
        b.prev_hash         = prev;
        b.timestamp_claimed = ts;
        b.type              = type;
        b.payload           = std::move(payload);
        b.signature         = Signature::null();
        const auto bytes    = Serializer::encode(b);
        b.signature         = Crypto::sign(bytes.data(), bytes.size(), kp.sec);
        return b;
    }
};

// The aggregator's side: its table and its door.
struct Agg {
    std::filesystem::path              dir;
    std::unique_ptr<AggregatorStorage> storage;
    BranchKeys                         keys;

    explicit Agg(const std::string& name) {
        static int n = 0;
        dir = std::filesystem::temp_directory_path() / ("bc_cut_agg_" + name + std::to_string(++n));
        std::filesystem::remove_all(dir);
        storage = std::make_unique<AggregatorStorage>(dir);
    }
    ~Agg() {
        storage.reset();
        std::filesystem::remove_all(dir);
    }
    // The branch's path, as a client uploads it first.
    void know(Chain& c, NodeIndex node) {
        const KeyPath kp = c.path(node);
        keys.learn_path(kp, storage.get());
        storage->put_keypath_bytes(KeyPathCert::signer_key(kp), Serializer::encode(kp));
    }
    // Every block of a branch, the path first.
    void take(Chain& c, NodeIndex node) {
        know(c, node);
        for (const Block& b : c.bc->get_branch(c.uid, node)) storage->add_block(b);
    }
    // The round as it would close a minute from now: every block here came by then.
    Cut cut(uint64_t epoch, Timestamp closed_at = real_now() + 60) {
        return build_cut(*storage, keys, kP, epoch, closed_at);
    }
};

const CutLeaf* leaf_of(const Cut& c, const UserId& chain) {
    for (const auto& l : c.leaves)
        if (l.chain == chain) return &l;
    return nullptr;
}

} // namespace

// ── Leaves (sync.md §13.2) ────────────────────────────────────────────────────

TEST(Cut, OneLeafPerChainTheFirstSummaryOfTheHighestBranch) {
    const Now t;
    Chain a("a"), b("b"), c("c");
    Agg   agg("leaves");
    const Block a1 = a.summary(kLeaf, t.base + 1);
    const Block a2 = a.summary(kLeaf, t.base + 2);   // later in the same branch: not the leaf
    agg.take(a, kLeaf);
    (void)b.summary(kLeaf, t.base + 1);
    const Block bh = b.summary(kHigh, t.base + 3);   // a higher node wins over an earlier leaf
    agg.take(b, kLeaf);
    agg.take(b, kHigh);
    const Block c6 = c.summary(kSide, t.base + 1);
    const Block c5 = c.summary(kHigh, t.base + 4);   // the same depth: the lower node
    agg.take(c, kSide);
    agg.take(c, kHigh);

    const Cut cut = agg.cut(t.e);
    ASSERT_EQ(cut.leaves.size(), 3u);
    EXPECT_EQ(cut.root.count, 3u);
    EXPECT_EQ(leaf_of(cut, a.uid)->summary, Crypto::hash_block(a1));
    EXPECT_EQ(leaf_of(cut, b.uid)->summary, Crypto::hash_block(bh));
    EXPECT_EQ(leaf_of(cut, c.uid)->summary, Crypto::hash_block(c5));
    (void)a2;
    (void)c6;
    // The leaves by ascending key; the key is H(0x05 ‖ root key).
    for (std::size_t i = 1; i < cut.leaves.size(); ++i)
        EXPECT_LT(cut.leaves[i - 1].key.bytes, cut.leaves[i].key.bytes);
    for (const auto& l : cut.leaves) {
        std::vector<uint8_t> in{0x05};
        in.insert(in.end(), l.chain.bytes.begin(), l.chain.bytes.end());
        EXPECT_EQ(l.key, Crypto::hash(in.data(), in.size()));
        EXPECT_EQ(l.key, chainsync::cut_key(l.chain));
    }
    EXPECT_EQ(cut_tree(cut).root(), cut.root);
}

TEST(Cut, TheRootDoesNotDependOnTheOrderBlocksCameIn) {
    const Now t;
    Chain a("oa"), b("ob"), c("oc");
    for (Chain* ch : {&a, &b, &c}) (void)ch->summary(kLeaf, t.base + 2);
    Agg one("one"), two("two");
    for (Chain* ch : {&a, &b, &c}) one.take(*ch, kLeaf);
    for (Chain* ch : {&c, &b, &a}) two.take(*ch, kLeaf);
    EXPECT_EQ(one.cut(t.e).root, two.cut(t.e).root);
    EXPECT_EQ(one.cut(t.e).root.count, 3u);
}

TEST(Cut, WhatIsNotALeaf) {
    const Now t;
    Agg agg("not");
    // Outside the window: a leaf of the round before, not of this one.
    Chain early("early");
    const Block before = early.summary(kLeaf, t.base - 1);
    agg.take(early, kLeaf);
    // From the future: dated past the slack of the time it came.
    Chain future("future");
    const Timestamp later = t.now + 7200;
    (void)future.summary(kLeaf, later);
    agg.take(future, kLeaf);
    // Not a summary at all.
    Chain plain("plain");
    (void)plain.stub(kLeaf, t.base + 1);
    agg.take(plain, kLeaf);

    const Cut cut = agg.cut(t.e);
    EXPECT_EQ(cut.leaves.size(), 0u);
    const Cut prev = agg.cut(t.e - 1);
    ASSERT_NE(leaf_of(prev, early.uid), nullptr);
    EXPECT_EQ(leaf_of(prev, early.uid)->summary, Crypto::hash_block(before));
    const uint64_t future_round = static_cast<uint64_t>(later) / kP;
    EXPECT_EQ(leaf_of(agg.cut(future_round, later + 10), future.uid), nullptr);

    // Come after the close: not in.
    Chain late("late");
    (void)late.summary(kLeaf, t.base + 1);
    agg.take(late, kLeaf);
    EXPECT_EQ(agg.cut(t.e, t.now - 3600).leaves.size(), 0u);
    EXPECT_NE(leaf_of(agg.cut(t.e, real_now() + 60), late.uid), nullptr);
}

// A thief with the branch's key writes a summary after the owner's line an
// ancestor named (blockchain.md §6.7 rule 12): it is not the owner's, not a leaf.
TEST(Cut, ASummaryOffTheOwnersLineIsNotALeaf) {
    const Now t;
    Chain owner("owner");
    Agg   agg("line");
    const Block last = owner.stub(kLeaf, t.base + 1);
    agg.take(owner, kLeaf);
    const NodeIndex parent = (kLeaf - 1) / 2;
    const Block rev = owner.bc->revoke_node(owner.uid, kLeaf, std::nullopt, parent,
                                            owner.key(parent), t.base + 2, Crypto::hash_block(last));
    const auto cert = RevocationCert::build(*owner.storage, rev.address);
    agg.keys.learn_revocation(cert);
    agg.storage->put_revocation(owner.uid, parent, Crypto::hash_block(rev), Serializer::encode(cert));
    agg.storage->add_block(rev);

    SummaryPayload p{};
    const Block thief = owner.craft(kLeaf, 1, Crypto::hash_block(last), BlockType::SUMMARY,
                                    Serializer::encode(p), t.base + 3, owner.keys.at(kLeaf));
    agg.storage->add_block(thief);                     // put past the door, as a test may
    EXPECT_EQ(agg.keys.whose(thief, *agg.storage), BranchKeys::Whose::not_owner);
    EXPECT_EQ(leaf_of(agg.cut(t.e), owner.uid), nullptr);
}

// A fork whose line nobody named (blockchain.md §6.7 rule 13): the branch's
// summary waits; the rival aside is no leaf in any case. Once an ancestor names
// the line, the summary on it is the leaf.
TEST(Cut, AForkWithoutANamedLineKeepsTheSummaryOut) {
    const Now t;
    Chain c("fork");
    Agg   agg("fork");
    const Block s0 = c.stub(kLeaf, t.base + 1);
    const Block s1 = c.summary(kLeaf, t.base + 2);
    agg.take(c, kLeaf);
    ASSERT_NE(leaf_of(agg.cut(t.e), c.uid), nullptr);
    SummaryPayload p{};
    const Block rival = c.craft(kLeaf, 1, Crypto::hash_block(s0), BlockType::SUMMARY,
                                Serializer::encode(p), t.base + 3, c.keys.at(kLeaf));
    EXPECT_EQ(agg.storage->place_block(rival), AggregatorStorage::Placed::rival);
    EXPECT_EQ(leaf_of(agg.cut(t.e), c.uid), nullptr);
    // The parent names the line at the owner's summary.
    const NodeIndex parent = (kLeaf - 1) / 2;
    const Block rev = c.bc->revoke_node(c.uid, kLeaf, Crypto::generate_keypair().pub, parent,
                                        c.key(parent), t.base + 4, Crypto::hash_block(s1));
    const auto cert = RevocationCert::build(*c.storage, rev.address);
    agg.keys.learn_revocation(cert);
    agg.storage->put_revocation(c.uid, parent, Crypto::hash_block(rev), Serializer::encode(cert));
    const Cut named = agg.cut(t.e);
    const CutLeaf* l = leaf_of(named, c.uid);
    ASSERT_NE(l, nullptr);
    EXPECT_EQ(l->summary, Crypto::hash_block(s1));
}

// ── Keeping a closed round (sync.md §13.3) ────────────────────────────────────

TEST(Cut, AClosedRoundIsKeptAndReadBackTheSame) {
    const Now t;
    Chain a("keep_a"), b("keep_b");
    auto agg = std::make_unique<Agg>("keep");
    (void)a.summary(kLeaf, t.base + 1);
    (void)b.summary(kLeaf, t.base + 1);
    agg->take(a, kLeaf);
    agg->take(b, kLeaf);
    const Cut cut = agg->cut(t.e);
    EXPECT_FALSE(agg->storage->last_cut_epoch(kP).has_value());
    ASSERT_TRUE(agg->storage->put_cut(kP, t.e, encode_cut(cut)));
    EXPECT_FALSE(agg->storage->put_cut(kP, t.e, encode_cut(Cut{})));   // first write wins
    ASSERT_TRUE(agg->storage->put_cut(kP, t.e - 3, encode_cut(Cut{kP, t.e - 3, t.now, {}, {}})));
    ASSERT_TRUE(agg->storage->put_cut(kP + 1, t.e + 9, encode_cut(Cut{kP + 1, t.e + 9, t.now, {}, {}})));
    EXPECT_EQ(agg->storage->last_cut_epoch(kP), t.e);
    EXPECT_EQ(agg->storage->last_cut_epoch(kP + 1), t.e + 9);
    EXPECT_FALSE(agg->storage->last_cut_epoch(kP + 2).has_value());

    // Reopened: the same round; a summary come later changes nothing kept.
    const auto dir = agg->dir;
    agg->storage.reset();
    agg->storage = std::make_unique<AggregatorStorage>(dir);
    Chain c("keep_c");
    (void)c.summary(kLeaf, t.base + 1);
    agg->take(c, kLeaf);
    const auto bytes = agg->storage->get_cut(kP, t.e);
    ASSERT_TRUE(bytes.has_value());
    const Cut back = decode_cut(kP, t.e, *bytes);
    EXPECT_EQ(back.root, cut.root);
    EXPECT_EQ(back.closed_at, cut.closed_at);
    ASSERT_EQ(back.leaves.size(), 2u);
    for (std::size_t i = 0; i < 2; ++i) {
        EXPECT_EQ(back.leaves[i].key, cut.leaves[i].key);
        EXPECT_EQ(back.leaves[i].summary, cut.leaves[i].summary);
        EXPECT_EQ(back.leaves[i].chain, cut.leaves[i].chain);
    }
    EXPECT_EQ(agg->cut(t.e).root.count, 3u);              // the open view moved on, the kept did not

    // Kept bytes that do not give their root are refused.
    auto broken = *bytes;
    broken[broken.size() - 40] ^= 1;                   // inside the last leaf's summary hash
    EXPECT_THROW(decode_cut(kP, t.e, broken), SerializationError);
}

// ── The routes (sync.md §13.4) ────────────────────────────────────────────────

namespace {

// A live aggregator over `storage` whose clock the test turns.
struct LiveCut {
    std::atomic<Timestamp> clock;
    AggregatorServer       server;
    std::thread            thread;
    httplib::Client        cli;
    LiveCut(AggregatorStorage& storage, uint16_t port, Timestamp start,
            std::vector<std::string> peers = {})
        : clock(start),
          server(storage, port, std::move(peers), std::chrono::seconds(1), std::chrono::seconds(3600),
                 {}, {}, CutConfig{kP, 10, [this] { return clock.load(); }}),
          thread([this] { server.run(); }),
          cli("127.0.0.1:" + std::to_string(port)) {
        for (int i = 0; i < 100; ++i) {
            if (auto res = cli.Get("/stats"); res && res->status == 200) return;
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
        }
    }
    ~LiveCut() {
        server.stop();
        thread.join();
    }
    httplib::Result get(const std::string& path) { return cli.Get(path); }
};

std::string round_path(uint64_t e) { return "/cut/" + std::to_string(kP) + "/" + std::to_string(e); }

} // namespace

TEST(CutServer, TheRoutesAnswer) {
    const Now t;
    Chain a("ra"), b("rb"), outsider("rx");
    Agg   agg("routes");
    (void)a.summary(kLeaf, t.base + 1);
    (void)b.summary(kLeaf, t.base + 2);
    agg.take(a, kLeaf);
    agg.take(b, kLeaf);
    const Timestamp in_round = real_now() + 5;       // in the round, after the blocks came
    const Timestamp closing  = static_cast<Timestamp>((t.e + 1) * kP + 10);
    LiveCut live(*agg.storage, 18990, in_round);

    // Before the close: the round is open and counts two. What closed the
    // first time is the last round whose time had come — the one before, empty.
    auto res = live.get("/cut/latest");
    ASSERT_TRUE(res);
    EXPECT_NE(res->body.find("\"open\":{\"epoch\":" + std::to_string(t.e) + ",\"count\":2"),
              std::string::npos) << res->body;
    if (res->status == 200)
        EXPECT_NE(res->body.find("\"epoch\":" + std::to_string(t.e - 1) + ",\"root\":\"" +
                                 std::string(64, '0') + "\",\"count\":0"),
                  std::string::npos) << res->body;
    else
        EXPECT_EQ(res->status, 404);
    res = live.get(round_path(t.e));
    ASSERT_TRUE(res);
    EXPECT_EQ(res->status, 404);

    // The close.
    live.clock = closing;
    res = live.get("/cut/latest");
    ASSERT_TRUE(res && res->status == 200) << (res ? res->body : "no answer");
    const Cut expected = build_cut(*agg.storage, agg.keys, kP, t.e, closing);
    EXPECT_NE(res->body.find("\"epoch\":" + std::to_string(t.e)), std::string::npos);
    EXPECT_NE(res->body.find("\"count\":2"), std::string::npos);
    EXPECT_NE(res->body.find(hex(expected.root.hash.bytes)), std::string::npos);
    EXPECT_NE(res->body.find("\"open\":{\"epoch\":" + std::to_string(t.e + 1)), std::string::npos);
    res = live.get(round_path(t.e));
    ASSERT_TRUE(res && res->status == 200);
    EXPECT_NE(res->body.find("\"window\":[" + std::to_string(t.base) + "," +
                             std::to_string(t.base + static_cast<Timestamp>(kP)) + "]"),
              std::string::npos) << res->body;

    // Paths: in, and the absence of an outsider.
    for (const Chain* c : {&a, &b}) {
        res = live.get(round_path(t.e) + "/path/" + hex(c->uid.bytes));
        ASSERT_TRUE(res && res->status == 200);
        const auto ans = chainsync::decode_path_answer(
            reinterpret_cast<const uint8_t*>(res->body.data()), res->body.size());
        ASSERT_TRUE(ans.in.has_value());
        EXPECT_EQ(chainsync::check_cut_path(*ans.in, c->uid, {kP, t.e}, expected.root),
                  chainsync::CutCheck::ok);
    }
    res = live.get(round_path(t.e) + "/path/" + hex(outsider.uid.bytes));
    ASSERT_TRUE(res && res->status == 200);
    const auto out = chainsync::decode_path_answer(
        reinterpret_cast<const uint8_t*>(res->body.data()), res->body.size());
    ASSERT_TRUE(out.out.has_value());
    EXPECT_TRUE(chainsync::check_cut_absence(*out.out, outsider.uid, expected.root));

    // Leaves by place; the place past the last is 404.
    for (uint64_t i = 0; i < 2; ++i) {
        res = live.get(round_path(t.e) + "/at/" + std::to_string(i));
        ASSERT_TRUE(res && res->status == 200);
        const auto leaf = chainsync::decode_at_answer(
            reinterpret_cast<const uint8_t*>(res->body.data()), res->body.size());
        const UserId& chain = leaf.summary.address.user_id;
        EXPECT_EQ(chainsync::check_cut_path(leaf, chain, {kP, t.e}, expected.root),
                  chainsync::CutCheck::ok);
        EXPECT_EQ(KeyedTree::index_of(chainsync::cut_entry(chain, leaf.summary), leaf.proof, 256), i);
    }
    res = live.get(round_path(t.e) + "/at/2");
    ASSERT_TRUE(res);
    EXPECT_EQ(res->status, 404);

    // Nodes by prefix: the root and its children.
    res = live.get(round_path(t.e) + "/node");
    ASSERT_TRUE(res && res->status == 200);
    const auto top = chainsync::decode_node_answer(
        reinterpret_cast<const uint8_t*>(res->body.data()), res->body.size());
    EXPECT_EQ(top.node, expected.root);
    EXPECT_EQ(top.left.count + top.right.count, 2u);
    res = live.get(round_path(t.e) + "/node/0");
    ASSERT_TRUE(res && res->status == 200);
    const auto zero = chainsync::decode_node_answer(
        reinterpret_cast<const uint8_t*>(res->body.data()), res->body.size());
    EXPECT_EQ(zero.node, top.left);
    res = live.get(round_path(t.e) + "/node/01x");
    ASSERT_TRUE(res);
    EXPECT_EQ(res->status, 400);

    // Another period, a round not closed: 404 with the reason.
    res = live.get("/cut/" + std::to_string(kP + 1) + "/" + std::to_string(t.e));
    ASSERT_TRUE(res);
    EXPECT_EQ(res->status, 404);
    EXPECT_NE(res->body.find("period"), std::string::npos);
    res = live.get(round_path(t.e + 1));
    ASSERT_TRUE(res);
    EXPECT_EQ(res->status, 404);
    EXPECT_NE(res->body.find("not closed"), std::string::npos);

    // Closed once: a summary that comes now does not change the round.
    Chain late("rlate");
    (void)late.summary(kLeaf, t.base + 3);
    agg.take(late, kLeaf);
    live.clock = closing + 100;
    res = live.get(round_path(t.e));
    ASSERT_TRUE(res && res->status == 200);
    EXPECT_NE(res->body.find("\"count\":2"), std::string::npos);
}

// Two aggregators with the same blocks give one root; the peer's answer
// shows in the round as «same». One summary more on one of them — and not.
TEST(CutServer, TwoAggregatorsWithTheSameBlocksShowOneRoot) {
    const Now t;
    Chain a("pa"), b("pb"), extra("px");
    Agg   first("first"), second("second");
    (void)a.summary(kLeaf, t.base + 1);
    (void)b.summary(kLeaf, t.base + 1);
    first.take(a, kLeaf);
    first.take(b, kLeaf);
    const Timestamp closing = static_cast<Timestamp>((t.e + 1) * kP + 10);
    {
        LiveCut one(*first.storage, 18991, closing);
        LiveCut two(*second.storage, 18992, closing, {"http://127.0.0.1:18991"});
        ASSERT_TRUE(one.get(round_path(t.e)));         // the first closes on the request
        bool same = false;
        std::string body;
        for (int i = 0; i < 100 && !same; ++i) {
            const auto res = two.get(round_path(t.e));
            body = res ? res->body : "";
            same = res && res->status == 200 && body.find("\"same\":true") != std::string::npos;
            if (!same) std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
        EXPECT_TRUE(same) << body;
        EXPECT_NE(body.find("\"count\":2"), std::string::npos) << body;
    }

    // An extra summary only the second has: another root, «same» false.
    Agg third("third"), fourth("fourth");
    for (Agg* g : {&third, &fourth}) {
        g->take(a, kLeaf);
        g->take(b, kLeaf);
    }
    (void)extra.summary(kLeaf, t.base + 2);
    fourth.take(extra, kLeaf);
    EXPECT_NE(third.cut(t.e).root, fourth.cut(t.e).root);
    {
        LiveCut three(*third.storage, 18993, closing);
        LiveCut four(*fourth.storage, 18994, closing, {"http://127.0.0.1:18993"});
        ASSERT_TRUE(three.get(round_path(t.e)));
        bool answered = false;
        std::string body;
        for (int i = 0; i < 100 && !answered; ++i) {
            const auto res = four.get(round_path(t.e));
            body = res ? res->body : "";
            answered = res && res->status == 200 && body.find("\"same\":false") != std::string::npos &&
                       body.find("\"root\":null") == std::string::npos;
            if (!answered) std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
        EXPECT_TRUE(answered) << body;
        EXPECT_NE(body.find("\"count\":3"), std::string::npos) << body;
    }
}

// ── Manifests and chain proofs (sync.md §13.9, sync.md §13.10) ────────────────

namespace {

std::vector<uint8_t> manifest_bytes(Chain& c, const Block& summary) {
    return Serializer::encode_manifest(*c.storage->get_summary_manifest(summary.address));
}

} // namespace

TEST(CutProof, AManifestIsTakenOnlyWhenItGivesTheSummarysRoot) {
    const Now t;
    Chain a("ma"), b("mb");
    Agg   agg("manifests");
    (void)a.stub(kHigh, t.base + 1);
    const Block sa = a.summary(kLeaf, t.base + 2);
    const Block sb = b.summary(kLeaf, t.base + 2);
    agg.take(a, kLeaf);
    agg.take(b, kLeaf);
    const Hash ha = Crypto::hash_block(sa);
    const auto good = manifest_bytes(a, sa);

    EXPECT_EQ(admit_summary_manifest(*agg.storage, ha, good), ManifestAdmission::stored);
    EXPECT_EQ(admit_summary_manifest(*agg.storage, ha, good), ManifestAdmission::known);
    EXPECT_EQ(agg.storage->get_summary_manifest(ha), good);
    // Another chain's list for this summary, a list changed, junk.
    EXPECT_EQ(admit_summary_manifest(*agg.storage, Crypto::hash_block(sb), good),
              ManifestAdmission::rejected);
    auto changed = *a.storage->get_summary_manifest(sa.address);
    changed.front().tip_index += 1;
    EXPECT_EQ(admit_summary_manifest(*agg.storage, Crypto::hash_block(sb),
                                     Serializer::encode_manifest(changed)),
              ManifestAdmission::rejected);
    EXPECT_EQ(admit_summary_manifest(*agg.storage, Crypto::hash_block(sb), {0x01}),
              ManifestAdmission::rejected);
    // A summary not here; a block that is not a summary; a list too large.
    Chain c("mc");
    const Block sc = c.summary(kLeaf, t.base + 2);
    EXPECT_EQ(admit_summary_manifest(*agg.storage, Crypto::hash_block(sc), manifest_bytes(c, sc)),
              ManifestAdmission::unknown_summary);
    const Block stub = a.bc->get_branch(a.uid, kHigh).front();
    agg.take(a, kHigh);
    EXPECT_EQ(admit_summary_manifest(*agg.storage, Crypto::hash_block(stub), good),
              ManifestAdmission::rejected);
    EXPECT_EQ(admit_summary_manifest(*agg.storage, Crypto::hash_block(sb),
                                     std::vector<uint8_t>(kSummaryManifestMax + 1, 0x80)),
              ManifestAdmission::too_large);
    EXPECT_EQ(agg.storage->all_summary_manifest_hashes(), std::vector<Hash>{ha});
}

TEST(CutProof, TheAggregatorAssemblesAProofAThirdChainChecks) {
    const Now t;
    Chain a("pa"), b("pb"), c("pc"), d("pd");
    Agg   agg("assemble");
    const Block h0 = a.stub(kHigh, t.base + 1);
    (void)a.stub(kHigh, t.base + 2);
    const Block l0 = a.stub(kLeaf, t.base + 3);
    const Block sa = a.summary(kLeaf, t.base + 4);
    agg.take(a, kLeaf);
    agg.take(a, kHigh);
    ASSERT_EQ(admit_summary_manifest(*agg.storage, Crypto::hash_block(sa), manifest_bytes(a, sa)),
              ManifestAdmission::stored);
    const Block sc = c.summary(kLeaf, t.base + 4);          // in the round, no manifest
    agg.take(c, kLeaf);
    (void)d.stub(kHigh, t.base + 1);
    const Block sd = d.summary(kLeaf, t.base + 4);           // its high branch's blocks not here
    agg.take(d, kLeaf);
    ASSERT_EQ(admit_summary_manifest(*agg.storage, Crypto::hash_block(sd), manifest_bytes(d, sd)),
              ManifestAdmission::stored);
    const Cut cut = agg.cut(t.e);
    const KeyedTree tree = cut_tree(cut);

    std::string why;
    for (const Block* blk : {&h0, &l0}) {
        const auto proof = assemble_chain_proof(*agg.storage, agg.keys, cut, tree, a.uid,
                                                blk->address.node_index, blk->address.block_index, why);
        ASSERT_TRUE(proof.has_value()) << why;
        // A third chain holds the root alone, nothing else.
        const auto bytes = Serializer::encode(*proof);
        const ChainProof read = Serializer::decode_chain_proof(bytes.data(), bytes.size());
        const ChainProofResult r = ChainProofCheck::verify(read, cut.root);
        EXPECT_TRUE(r.ok()) << ChainProofCheck::failure_text(r.failure);
        EXPECT_TRUE(r.summary_signature_checked);
        EXPECT_TRUE(r.block_signature_checked);
    }
    // Each reason for no proof.
    EXPECT_FALSE(assemble_chain_proof(*agg.storage, agg.keys, cut, tree, b.uid, kLeaf, 0, why));
    EXPECT_NE(why.find("not in round"), std::string::npos) << why;
    EXPECT_FALSE(assemble_chain_proof(*agg.storage, agg.keys, cut, tree, c.uid, kLeaf, 0, why));
    EXPECT_NE(why.find("no manifest"), std::string::npos) << why;
    EXPECT_FALSE(assemble_chain_proof(*agg.storage, agg.keys, cut, tree, a.uid, kHigh, 7, why));
    EXPECT_NE(why.find("newer than the summary"), std::string::npos) << why;
    EXPECT_FALSE(assemble_chain_proof(*agg.storage, agg.keys, cut, tree, a.uid, 12345u, 0, why));
    EXPECT_NE(why.find("is not in the chain's summary"), std::string::npos) << why;
    EXPECT_FALSE(assemble_chain_proof(*agg.storage, agg.keys, cut, tree, d.uid, kHigh, 0, why));
    EXPECT_NE(why.find("not all here"), std::string::npos) << why;
    (void)sc;
}

TEST(CutProof, TheRoutesTakeGiveAndPassManifestsAndProofs) {
    const Now t;
    Chain a("ra2"), outsider("rx2");
    Agg   first("rfirst"), second("rsecond");
    const Block h0 = a.stub(kHigh, t.base + 1);
    const Block sa = a.summary(kLeaf, t.base + 2);
    first.take(a, kLeaf);
    first.take(a, kHigh);
    const Timestamp closing = static_cast<Timestamp>((t.e + 1) * kP + 10);
    const std::string mhex = hex(Crypto::hash_block(sa).bytes);
    const auto bytes = manifest_bytes(a, sa);
    const std::string body(reinterpret_cast<const char*>(bytes.data()), bytes.size());
    {
        LiveCut one(*first.storage, 18995, closing);
        auto res = one.cli.Post("/summaries/" + mhex, body, "application/cbor");
        ASSERT_TRUE(res);
        EXPECT_EQ(res->status, 200);
        res = one.cli.Post("/summaries/" + std::string(64, 'a'), body, "application/cbor");
        ASSERT_TRUE(res);
        EXPECT_EQ(res->status, 404);
        res = one.cli.Post("/summaries/" + mhex, std::string(kSummaryManifestMax + 1, '\x80'),
                           "application/cbor");
        ASSERT_TRUE(res);
        EXPECT_EQ(res->status, 413);
        res = one.get("/summaries/" + mhex);
        ASSERT_TRUE(res && res->status == 200);
        EXPECT_EQ(res->body, body);
        res = one.get("/summaries/manifest");
        ASSERT_TRUE(res && res->status == 200);
        EXPECT_NE(res->body.find(mhex), std::string::npos);

        // The proof of a's block in the closed round.
        res = one.get(round_path(t.e) + "/proof/" + hex(a.uid.bytes) + "/" + std::to_string(kHigh) + "/0");
        ASSERT_TRUE(res && res->status == 200) << (res ? res->body : "no answer");
        const ChainProof p = Serializer::decode_chain_proof(
            reinterpret_cast<const uint8_t*>(res->body.data()), res->body.size());
        const Cut cut = build_cut(*first.storage, first.keys, kP, t.e, closing);
        EXPECT_TRUE(ChainProofCheck::verify(p, cut.root).ok());
        EXPECT_EQ(Crypto::hash_block(p.block), Crypto::hash_block(h0));
        res = one.get(round_path(t.e) + "/proof/" + hex(outsider.uid.bytes) + "/" + std::to_string(kLeaf) + "/0");
        ASSERT_TRUE(res);
        EXPECT_EQ(res->status, 404);
        EXPECT_NE(res->body.find("not in round"), std::string::npos);

        // The neighbour pulls the manifest through the same door.
        LiveCut two(*second.storage, 18996, closing, {"http://127.0.0.1:18995"});
        bool arrived = false;
        for (int i = 0; i < 100 && !arrived; ++i) {
            arrived = second.storage->get_summary_manifest(Crypto::hash_block(sa)).has_value();
            if (!arrived) std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
        EXPECT_TRUE(arrived) << "the manifest did not pass to the neighbour within 10s";
    }
}
