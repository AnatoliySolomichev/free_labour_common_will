#include "blockchain/serializer.h"
#include "blockchain/crypto.h"
#include "blockchain/errors.h"
#include <gtest/gtest.h>
#include <fstream>
#include <string>

using namespace blockchain;

// ── Helpers ───────────────────────────────────────────────────────────────────

static PublicKey make_pubkey(uint8_t fill) {
    PublicKey k;
    k.bytes.fill(fill);
    return k;
}

static Hash make_hash(uint8_t fill) {
    Hash h;
    h.bytes.fill(fill);
    return h;
}

static Signature make_sig(uint8_t fill) {
    Signature s;
    s.bytes.fill(fill);
    return s;
}

static Node make_node(NodeIndex idx, uint8_t fill = 0xAB) {
    Node n{};
    n.index              = idx;
    n.structural_pubkey  = make_pubkey(fill);
    n.working_pubkey     = make_pubkey(static_cast<uint8_t>(fill + 1));
    n.birth              = BirthRef{fill, make_hash(fill)};
    n.root_sig           = make_sig(fill);
    return n;
}

static BlockAddress make_addr(NodeIndex ni, BlockIndex bi, uint8_t uid_fill = 0x01) {
    BlockAddress a{};
    a.user_id    = make_pubkey(uid_fill);
    a.node_index  = ni;
    a.block_index = bi;
    return a;
}

static Block make_data_block(NodeIndex ni, BlockIndex bi) {
    Block b{};
    b.address           = make_addr(ni, bi);
    b.prev_hash         = make_hash(0x22);
    b.timestamp_claimed = 1'700'000'042LL;
    b.type              = BlockType::DATA;
    b.payload           = {0x01, 0x02, 0x03};
    b.signature         = make_sig(0x55);
    return b;
}

// ── CBOR integer encoding (deterministic / shortest form) ─────────────────────

// We verify the raw bytes for small integers that must use inline encoding.
// A CBOR map with 1 pair {uint(0): uint(5)} must be:  0xa1 0x00 0x05
// (not 0xa1 0x18 0x00 0x18 0x05 which libcbor would produce with fixed widths).

TEST(Serializer, NodeIndexInlineEncoding) {
    // Encode a node with index=0.  The first field key is 0 and the value is 0.
    // In the CBOR map header (5 fields = 0xa5) the key 0 → 0x00 (1 byte inline).
    Node n = make_node(0);
    auto bytes = Serializer::encode(n);

    // First byte: map(5) = 0xa5
    ASSERT_FALSE(bytes.empty());
    EXPECT_EQ(bytes[0], 0xa5u);

    // Second byte: key 0 = 0x00  (inline, not 0x18 0x00)
    ASSERT_GE(bytes.size(), 2u);
    EXPECT_EQ(bytes[1], 0x00u);

    // Third byte: value 0 (node.index=0) = 0x00  (inline)
    ASSERT_GE(bytes.size(), 3u);
    EXPECT_EQ(bytes[2], 0x00u);
}

TEST(Serializer, LargeNodeIndex) {
    // node_index = 256 → must be encoded as 0x19 0x01 0x00 (3 bytes)
    Node n = make_node(256);
    auto bytes = Serializer::encode(n);
    // map(5), key(0), uint(256): bytes[0]=0xa5, [1]=0x00, [2]=0x19, [3]=0x01, [4]=0x00
    ASSERT_GE(bytes.size(), 5u);
    EXPECT_EQ(bytes[2], 0x19u);
    EXPECT_EQ(bytes[3], 0x01u);
    EXPECT_EQ(bytes[4], 0x00u);
}

// ── Node round-trip ───────────────────────────────────────────────────────────

TEST(Serializer, NodeRoundTrip) {
    Node original = make_node(42);
    auto encoded  = Serializer::encode(original);
    Node decoded  = Serializer::decode_node(encoded.data(), encoded.size());
    EXPECT_EQ(original, decoded);
}

TEST(Serializer, NodeRoundTripRootIndex) {
    Node n = make_node(0);
    auto enc = Serializer::encode(n);
    EXPECT_EQ(n, Serializer::decode_node(enc.data(), enc.size()));
}

TEST(Serializer, NodeRoundTripLargeIndex) {
    Node n = make_node(0xFFFF'FFFFu);
    auto enc = Serializer::encode(n);
    EXPECT_EQ(n, Serializer::decode_node(enc.data(), enc.size()));
}

TEST(Serializer, NodeNamesItsBirth) {
    Node n       = make_node(1);
    n.birth      = BirthRef{7, make_hash(0x42)};
    auto enc     = Serializer::encode(n);
    Node decoded = Serializer::decode_node(enc.data(), enc.size());
    EXPECT_EQ(decoded.birth, n.birth);
}

TEST(Serializer, BirthPayloadRoundTrip) {
    const BirthPayload p{3, make_pubkey(0x11), make_pubkey(0x22)};
    const auto enc = Serializer::encode(p);
    const BirthPayload d = Serializer::decode_birth_payload(enc.data(), enc.size());
    EXPECT_EQ(d.child_index, 3u);
    EXPECT_EQ(d.structural_pubkey, p.structural_pubkey);
    EXPECT_EQ(d.working_pubkey, p.working_pubkey);
}

TEST(Serializer, NodeDeterministic) {
    Node n    = make_node(7);
    auto enc1 = Serializer::encode(n);
    auto enc2 = Serializer::encode(n);
    EXPECT_EQ(enc1, enc2);
}

// ── Block round-trip ──────────────────────────────────────────────────────────

TEST(Serializer, BlockRoundTripData) {
    Block b = make_data_block(3, 0);
    auto enc = Serializer::encode(b);
    Block d  = Serializer::decode_block(enc.data(), enc.size());

    EXPECT_EQ(b.address,           d.address);
    EXPECT_EQ(b.prev_hash,         d.prev_hash);
    EXPECT_EQ(b.timestamp_claimed, d.timestamp_claimed);
    EXPECT_EQ(b.type,              d.type);
    EXPECT_EQ(b.payload,           d.payload);
    EXPECT_EQ(b.external_refs,     d.external_refs);
    EXPECT_EQ(b.signature,         d.signature);
}

TEST(Serializer, BlockEmptyPayload) {
    Block b = make_data_block(0, 0);
    b.payload.clear();
    auto enc = Serializer::encode(b);
    Block d  = Serializer::decode_block(enc.data(), enc.size());
    EXPECT_TRUE(d.payload.empty());
}

TEST(Serializer, BlockWithExternalRefs) {
    Block b = make_data_block(2, 5);
    ExternalRef ref{};
    ref.address   = make_addr(10, 3, 0x02);
    ref.block_hash = make_hash(0x33);
    b.external_refs.push_back(ref);

    auto enc = Serializer::encode(b);
    Block d  = Serializer::decode_block(enc.data(), enc.size());

    ASSERT_EQ(d.external_refs.size(), 1u);
    EXPECT_EQ(d.external_refs[0], ref);
}

TEST(Serializer, BlockAllTypes) {
    for (auto t : {BlockType::DATA, BlockType::MERGE,
                   BlockType::KEY_ROTATION, BlockType::REVOCATION}) {
        Block b  = make_data_block(0, 0);
        b.type   = t;
        auto enc = Serializer::encode(b);
        Block d  = Serializer::decode_block(enc.data(), enc.size());
        EXPECT_EQ(d.type, t);
    }
}

TEST(Serializer, BlockDeterministic) {
    Block b   = make_data_block(7, 0);
    auto enc1 = Serializer::encode(b);
    auto enc2 = Serializer::encode(b);
    EXPECT_EQ(enc1, enc2);
}

// ── BranchTipInfo round-trip ──────────────────────────────────────────────────

TEST(Serializer, BranchTipInfoRoundTrip) {
    BranchTipInfo t{};
    t.tip_address = make_addr(5, 10);
    t.tip_hash    = make_hash(0x77);
    t.path.root   = make_node(0, 0x10);
    t.path.births.push_back(make_data_block(0, 3));

    auto enc = Serializer::encode(t);
    BranchTipInfo d = Serializer::decode_tip(enc.data(), enc.size());

    EXPECT_EQ(d.tip_address, t.tip_address);
    EXPECT_EQ(d.tip_hash,    t.tip_hash);
    EXPECT_EQ(d.path.root,   t.path.root);
    ASSERT_EQ(d.path.births.size(), 1u);
    EXPECT_EQ(Serializer::encode(d.path.births[0]), Serializer::encode(t.path.births[0]));
    EXPECT_FALSE(d.tip_block.has_value());
}

TEST(Serializer, BranchTipInfoEmptyPath) {
    BranchTipInfo t{};
    t.tip_address = make_addr(0, EMPTY_BRANCH_INDEX);
    t.tip_hash    = make_hash(0x00);

    auto enc = Serializer::encode(t);
    BranchTipInfo d = Serializer::decode_tip(enc.data(), enc.size());
    EXPECT_TRUE(d.path.births.empty());
    EXPECT_TRUE(d.path.changes.empty());
    EXPECT_EQ(d.tip_address.block_index, EMPTY_BRANCH_INDEX);
    EXPECT_FALSE(d.tip_block.has_value());
}

TEST(Serializer, BranchTipInfoWithTipBlockRoundTrip) {
    Block blk = make_data_block(5, 3);

    BranchTipInfo t{};
    t.tip_address = blk.address;
    t.tip_hash    = make_hash(0xAB);
    t.path.root   = make_node(0, 0x10);
    t.tip_block   = blk;

    auto enc = Serializer::encode(t);
    BranchTipInfo d = Serializer::decode_tip(enc.data(), enc.size());

    EXPECT_EQ(d.tip_address, t.tip_address);
    ASSERT_TRUE(d.tip_block.has_value());
    EXPECT_EQ(d.tip_block->address,           blk.address);
    EXPECT_EQ(d.tip_block->timestamp_claimed, blk.timestamp_claimed);
    EXPECT_EQ(d.tip_block->payload,           blk.payload);
}

// ── Key path and replacement (blockchain.md §7.5, blockchain.md §6.7 rule 9) ─────

TEST(Serializer, KeyPathRoundTrip) {
    KeyPath kp{};
    kp.root = make_node(0, 0x10);
    kp.births.push_back(make_data_block(0, 1));
    kp.changes.push_back(make_data_block(1, 4));
    kp.changes.push_back(make_data_block(1, 9));
    kp.records.push_back(make_data_block(0, 6));
    const auto enc = Serializer::encode(kp);
    const KeyPath d = Serializer::decode_key_path(enc.data(), enc.size());
    EXPECT_EQ(d.root, kp.root);
    ASSERT_EQ(d.births.size(), 1u);
    ASSERT_EQ(d.changes.size(), 2u);
    ASSERT_EQ(d.records.size(), 1u);
    EXPECT_EQ(Serializer::encode(d), enc);
}

TEST(Serializer, ReplacementPayloadRoundTrip) {
    const ReplacementPayload p{make_addr(3, 7), make_hash(0x5A)};
    const auto enc = Serializer::encode(p);
    const ReplacementPayload d = Serializer::decode_replacement_payload(enc.data(), enc.size());
    EXPECT_EQ(d.record_address, p.record_address);
    EXPECT_EQ(d.record_hash, p.record_hash);
}

// ── MergePayload round-trip ───────────────────────────────────────────────────

static MergePayload sample_merge_payload() {
    MergePayload mp{};
    mp.partner_last_address = make_addr(7, 42);
    mp.partner_last_hash    = make_hash(0xCC);
    mp.merge_timestamp      = 1'700'000'999LL;
    return mp;
}

static void expect_same_merge_payload(const MergePayload& d, const MergePayload& mp) {
    EXPECT_EQ(d.partner_last_address, mp.partner_last_address);
    EXPECT_EQ(d.partner_last_hash,    mp.partner_last_hash);
    EXPECT_EQ(d.merge_timestamp,      mp.merge_timestamp);
}

// The payload as written before the snapshot was retired (blockchain.md §11.12):
// key 3 (the participants' root), key 4 (the counter's hash — until the first
// change of 2026-11-14) and key 5 (the declared depth) after keys 0–2.
static std::vector<uint8_t> old_payload(const MergePayload& mp, bool with_key4) {
    const auto enc = Serializer::encode(mp);          // A3 00 … 01 … 02 …
    std::vector<uint8_t> old{static_cast<uint8_t>(with_key4 ? 0xA6 : 0xA5)};
    old.insert(old.end(), enc.begin() + 1, enc.end());
    old.insert(old.end(), {0x03, 0x58, 0x20});
    old.insert(old.end(), 32, 0xA1);
    if (with_key4) {
        old.insert(old.end(), {0x04, 0x58, 0x20});
        old.insert(old.end(), 32, 0xB2);
    }
    old.insert(old.end(), {0x05, 0x07});              // depth 7
    return old;
}

static std::vector<uint8_t> read_hex_file(const std::string& name) {
    std::ifstream f(std::string(BC_TEST_DATA_DIR) + "/" + name);
    std::string hex;
    f >> hex;
    std::vector<uint8_t> out;
    for (std::size_t i = 0; i + 1 < hex.size(); i += 2)
        out.push_back(static_cast<uint8_t>(std::stoul(hex.substr(i, 2), nullptr, 16)));
    return out;
}

static std::string hex_of(const Hash& h) {
    static const char* d = "0123456789abcdef";
    std::string out;
    for (uint8_t b : h.bytes) { out += d[b >> 4]; out += d[b & 15]; }
    return out;
}

TEST(Serializer, MergePayloadRoundTrip) {
    const MergePayload mp = sample_merge_payload();
    auto enc = Serializer::encode(mp);
    MergePayload d = Serializer::decode_merge_payload(enc.data(), enc.size());
    expect_same_merge_payload(d, mp);
    EXPECT_EQ(Serializer::encode(d), enc);
}

// New blocks: a map of three keys 0, 1, 2 — keys 3, 4, 5 are retired, not reused.
TEST(Serializer, MergePayloadIsThreeKeys) {
    const auto enc = Serializer::encode(sample_merge_payload());
    ASSERT_FALSE(enc.empty());
    EXPECT_EQ(enc[0], 0xA3);                          // map(3)
}

// A MERGE block written with a snapshot still reads: keys 3–5 are dropped.
TEST(Serializer, MergePayloadsOfTheOldFormsRead) {
    const MergePayload mp = sample_merge_payload();
    for (bool with_key4 : {true, false}) {
        const auto old = old_payload(mp, with_key4);
        const MergePayload d = Serializer::decode_merge_payload(old.data(), old.size());
        expect_same_merge_payload(d, mp);
        EXPECT_EQ(Serializer::encode(d), Serializer::encode(mp));
    }
}

TEST(Serializer, MergePayloadOtherShapesAreRejected) {
    const MergePayload mp = sample_merge_payload();
    auto four = Serializer::encode(mp);
    four[0] = 0xA4;                                   // a fourth key promised, none given
    EXPECT_THROW(Serializer::decode_merge_payload(four.data(), four.size()), SerializationError);
    auto wrong = old_payload(mp, false);
    const size_t key3_at = Serializer::encode(mp).size();
    ASSERT_EQ(wrong[key3_at], 0x03);
    wrong[key3_at] = 0x06;                            // five keys, the fourth not key 3
    EXPECT_THROW(Serializer::decode_merge_payload(wrong.data(), wrong.size()), SerializationError);
    auto seven = old_payload(mp, true);
    seven[0] = 0xA7;
    EXPECT_THROW(Serializer::decode_merge_payload(seven.data(), seven.size()), SerializationError);
}

// Halves written by the builds before: their bytes and hashes do not change,
// whatever the reader no longer knows (tests/data, hashes by a separate tool).
TEST(Serializer, SavedOldMergeBlocksKeepTheirBytesAndHashes) {
    const struct { const char* file; const char* hash; uint8_t head; } saved[] = {
        {"merge_half_six_keys.hex", "68a0cf2d6fa15b6541480180a5d02246dff75863efc240a189f0a6f9cfe079de", 0xA6},
        {"merge_half_five_keys.hex", "c42d5c8478d49fec8aee7e18cdc410c588ab42bd6170ab9249470a17d3ca91c9", 0xA5},
    };
    for (const auto& s : saved) {
        const auto bytes = read_hex_file(s.file);
        ASSERT_FALSE(bytes.empty()) << s.file;
        const Block b = Serializer::decode_block(bytes.data(), bytes.size());
        EXPECT_EQ(b.type, BlockType::MERGE);
        EXPECT_EQ(Serializer::encode(b), bytes) << s.file;
        EXPECT_EQ(hex_of(Crypto::hash_block(b)), s.hash) << s.file;
        ASSERT_FALSE(b.payload.empty());
        EXPECT_EQ(b.payload[0], s.head);
        const MergePayload mp = Serializer::decode_merge_payload(b.payload.data(), b.payload.size());
        EXPECT_EQ(Serializer::encode(mp)[0], 0xA3);
    }
}

// ── Error cases ───────────────────────────────────────────────────────────────

TEST(Serializer, DecodeNodeEmptyData) {
    EXPECT_THROW(Serializer::decode_node(nullptr, 0), SerializationError);
}

TEST(Serializer, DecodeNodeTruncated) {
    Node n   = make_node(1);
    auto enc = Serializer::encode(n);
    enc.resize(enc.size() / 2);  // cut in half
    EXPECT_THROW(
        Serializer::decode_node(enc.data(), enc.size()),
        SerializationError);
}

TEST(Serializer, DecodeBlockWrongType) {
    // Feed node bytes to decode_block — should throw on field count mismatch
    Node n   = make_node(1);
    auto enc = Serializer::encode(n);
    EXPECT_THROW(
        Serializer::decode_block(enc.data(), enc.size()),
        SerializationError);
}

// ── RevocationPayload round-trip (blockchain.md §6.7) ───────────────────────────────────────

TEST(Serializer, RevocationPayloadRoundTripStop) {
    RevocationPayload rp{};
    rp.revoked_node_index = 47;
    rp.revoked_pubkey.bytes.fill(0xAB);
    // no replacement: emergency stop → 3-field map

    auto enc = Serializer::encode(rp);
    auto d   = Serializer::decode_revocation_payload(enc.data(), enc.size());

    EXPECT_EQ(d.revoked_node_index, 47u);
    EXPECT_EQ(d.revoked_pubkey, rp.revoked_pubkey);
    EXPECT_FALSE(d.replacement_pubkey.has_value());
}

TEST(Serializer, RevocationPayloadRoundTripReplacement) {
    RevocationPayload rp{};
    rp.revoked_node_index = 0x7FFF'FFFFu;
    rp.revoked_pubkey.bytes.fill(0x11);
    PublicKey repl{};
    repl.bytes.fill(0x22);
    rp.replacement_pubkey = repl;

    auto enc = Serializer::encode(rp);
    auto d   = Serializer::decode_revocation_payload(enc.data(), enc.size());

    EXPECT_EQ(d.revoked_node_index, rp.revoked_node_index);
    EXPECT_EQ(d.revoked_pubkey, rp.revoked_pubkey);
    ASSERT_TRUE(d.replacement_pubkey.has_value());
    EXPECT_EQ(*d.replacement_pubkey, repl);
}

TEST(Serializer, RevocationPayloadDeterministic) {
    RevocationPayload rp{};
    rp.revoked_node_index = 7;
    rp.revoked_pubkey.bytes.fill(0x33);

    EXPECT_EQ(Serializer::encode(rp), Serializer::encode(rp));
    // Stop form is strictly shorter than the replacement form.
    RevocationPayload with_repl = rp;
    PublicKey repl{};
    with_repl.replacement_pubkey = repl;
    EXPECT_LT(Serializer::encode(rp).size(), Serializer::encode(with_repl).size());
}

TEST(Serializer, RevocationPayloadRoundTripLastGood) {
    RevocationPayload rp{};
    rp.revoked_node_index = 7;
    rp.revoked_pubkey.bytes.fill(0x44);
    LastGood last{12, {}};
    last.hash.bytes.fill(0x55);
    rp.last_good = last; // stop with the owner's line, no replacement yet

    auto enc = Serializer::encode(rp);
    auto d   = Serializer::decode_revocation_payload(enc.data(), enc.size());
    EXPECT_FALSE(d.replacement_pubkey.has_value());
    ASSERT_TRUE(d.last_good.has_value());
    EXPECT_EQ(*d.last_good, last);

    PublicKey repl{};
    repl.bytes.fill(0x66);
    rp.replacement_pubkey = repl;
    enc = Serializer::encode(rp);
    d   = Serializer::decode_revocation_payload(enc.data(), enc.size());
    ASSERT_TRUE(d.replacement_pubkey.has_value());
    EXPECT_EQ(*d.replacement_pubkey, repl);
    ASSERT_TRUE(d.last_good.has_value());
    EXPECT_EQ(*d.last_good, last);
}

TEST(Serializer, RevocationPayloadRejectsUnknownAndRepeatedKeys) {
    RevocationPayload rp{};
    rp.revoked_node_index = 7;
    rp.revoked_pubkey.bytes.fill(0x44);
    rp.last_good = LastGood{};
    auto enc = Serializer::encode(rp);
    // The optional key sits right after the 2 fixed fields: 0xA3 map, then
    // key 4 at offset 1 + (1 + 1) + (1 + 2 + 32) = 38.
    ASSERT_EQ(enc[0], 0xA3);
    ASSERT_EQ(enc[38], 0x04);
    auto bad = enc;
    bad[38] = 0x05;                  // unknown field
    EXPECT_THROW(Serializer::decode_revocation_payload(bad.data(), bad.size()),
                 SerializationError);
    bad[38] = 0x02;                  // not ascending
    EXPECT_THROW(Serializer::decode_revocation_payload(bad.data(), bad.size()),
                 SerializationError);
}
