#include "blockchain/serializer.h"
#include "blockchain/errors.h"
#include <array>
#include <cstring>
#include <limits>

// CBOR encoding is implemented manually to guarantee deterministic (shortest-form)
// output per RFC 8949 §4.2.1. External CBOR libraries (e.g. libcbor) fix the integer
// width at allocation time and cannot produce the inline 1-byte form for values 0–23.
//
// Map key ordering: all maps use integer keys 0, 1, 2, ... in ascending order.
// No indefinite-length items are used.

namespace blockchain {
namespace {

using Buf = std::vector<uint8_t>;

// ── CBOR writer ───────────────────────────────────────────────────────────────

// Emit the CBOR initial byte + optional additional bytes for a given major type
// and numeric value, using the shortest possible encoding.
//   major  0 = uint      1 = negint    2 = bytes
//          3 = text      4 = array     5 = map
void write_head(Buf& out, uint8_t major, uint64_t val) {
    const uint8_t base = static_cast<uint8_t>(major << 5);
    if (val <= 23) {
        out.push_back(base | static_cast<uint8_t>(val));
    } else if (val <= 0xFFu) {
        out.push_back(base | 24u);
        out.push_back(static_cast<uint8_t>(val));
    } else if (val <= 0xFFFFu) {
        out.push_back(base | 25u);
        out.push_back(static_cast<uint8_t>(val >> 8));
        out.push_back(static_cast<uint8_t>(val));
    } else if (val <= 0xFFFF'FFFFu) {
        out.push_back(base | 26u);
        out.push_back(static_cast<uint8_t>(val >> 24));
        out.push_back(static_cast<uint8_t>(val >> 16));
        out.push_back(static_cast<uint8_t>(val >> 8));
        out.push_back(static_cast<uint8_t>(val));
    } else {
        out.push_back(base | 27u);
        for (int i = 7; i >= 0; --i)
            out.push_back(static_cast<uint8_t>(val >> (8 * i)));
    }
}

void w_uint (Buf& out, uint64_t v)   { write_head(out, 0, v); }
void w_map  (Buf& out, uint64_t n)   { write_head(out, 5, n); }
void w_arr  (Buf& out, uint64_t n)   { write_head(out, 4, n); }

void w_int64(Buf& out, int64_t v) {
    if (v >= 0) write_head(out, 0, static_cast<uint64_t>(v));
    else        write_head(out, 1, static_cast<uint64_t>(-1 - v));
}

void w_bytes(Buf& out, const uint8_t* data, size_t len) {
    write_head(out, 2, len);
    out.insert(out.end(), data, data + len);
}

template<size_t N>
void w_fixed(Buf& out, const std::array<uint8_t, N>& a) {
    w_bytes(out, a.data(), N);
}

// ── Sub-type encoders ─────────────────────────────────────────────────────────

void enc_address(Buf& out, const BlockAddress& a) {
    w_map(out, 3);
    w_uint(out, 0); w_fixed(out, a.user_id.bytes);
    w_uint(out, 1); w_uint(out, a.node_index);
    w_uint(out, 2); w_uint(out, a.block_index);
}

void enc_ext_ref(Buf& out, const ExternalRef& r) {
    w_map(out, 2);
    w_uint(out, 0); enc_address(out, r.address);
    w_uint(out, 1); w_fixed(out, r.block_hash.bytes);
}

void enc_node(Buf& out, const Node& n) {
    // Keys 3 (parent_hash) and 4 (parent_sig) retired 2026-11-02: a node is
    // signed once, by its parent in the birth block (blockchain.md §11.2).
    w_map(out, 5);
    w_uint(out, 0); w_uint(out,  n.index);
    w_uint(out, 1); w_fixed(out, n.structural_pubkey.bytes);
    w_uint(out, 2); w_fixed(out, n.working_pubkey.bytes);
    w_uint(out, 5); w_arr(out, 2); w_uint(out, n.birth.index); w_fixed(out, n.birth.hash.bytes);
    w_uint(out, 6); w_fixed(out, n.root_sig.bytes);
}

void enc_blocks(Buf& out, const std::vector<Block>& blocks);

void enc_block(Buf& out, const Block& b) {
    w_map(out, 7);
    w_uint(out, 0); enc_address(out, b.address);
    w_uint(out, 1); w_fixed(out, b.prev_hash.bytes);
    w_uint(out, 2); w_int64(out, b.timestamp_claimed);
    w_uint(out, 3); w_uint(out, static_cast<uint64_t>(b.type));
    w_uint(out, 4); w_bytes(out, b.payload.data(), b.payload.size());
    w_uint(out, 5);
    w_arr(out, b.external_refs.size());
    for (const auto& ref : b.external_refs) enc_ext_ref(out, ref);
    w_uint(out, 6); w_fixed(out, b.signature.bytes);
}

void enc_merge_payload(Buf& out, const MergePayload& mp) {
    // Key 4 (the unique-count commitment) retired 2026-11-14 and never reused
    // (blockchain.md §11.12): new blocks are a map of keys 0, 1, 2, 3, 5.
    w_map(out, 5);
    w_uint(out, 0); enc_address(out, mp.partner_last_address);
    w_uint(out, 1); w_fixed(out, mp.partner_last_hash.bytes);
    w_uint(out, 2); w_int64(out, mp.merge_timestamp);
    w_uint(out, 3); w_fixed(out, mp.merkle_root.bytes);
    w_uint(out, 5); w_uint(out, mp.validated_depth);
}

void enc_revocation_payload(Buf& out, const RevocationPayload& rp) {
    // Map of 2 fields (emergency stop), plus the replacement (key 3) and the
    // last valid block (key 4) when given — blockchain.md §6.7.
    w_map(out, 2 + (rp.replacement_pubkey.has_value() ? 1 : 0)
                 + (rp.last_good.has_value() ? 1 : 0));
    w_uint(out, 0); w_uint(out, rp.revoked_node_index);
    w_uint(out, 1); w_fixed(out, rp.revoked_pubkey.bytes);
    if (rp.replacement_pubkey.has_value()) {
        w_uint(out, 3); w_fixed(out, rp.replacement_pubkey->bytes);
    }
    if (rp.last_good.has_value()) {
        w_uint(out, 4);
        w_arr(out, 2);
        w_uint(out, rp.last_good->index);
        w_fixed(out, rp.last_good->hash.bytes);
    }
}

void enc_blocks(Buf& out, const std::vector<Block>& blocks) {
    w_arr(out, blocks.size());
    for (const auto& b : blocks) enc_block(out, b);
}

void enc_key_path(Buf& out, const KeyPath& kp) {
    // Keys 0 (nodes) and 1 (rotations) retired 2026-11-02: nodes are what the
    // births say, and the key changes of every path node go under key 4
    // (blockchain.md §7.5).
    w_map(out, 4);
    w_uint(out, 2); enc_blocks(out, kp.births);
    w_uint(out, 3); enc_node(out, kp.root);
    w_uint(out, 4); enc_blocks(out, kp.changes);
    w_uint(out, 5); enc_blocks(out, kp.records);
}

void enc_revocation_cert(Buf& out, const RevocationCertificate& c) {
    // Keys 1 (nodes) and 2 (births) retired 2026-11-02: key 3 — the key path
    // to the author.
    w_map(out, 2);
    w_uint(out, 0); enc_block(out, c.block);
    w_uint(out, 3); enc_key_path(out, c.path);
}

void enc_replacement_payload(Buf& out, const ReplacementPayload& p) {
    w_map(out, 2);
    w_uint(out, 0); enc_address(out, p.record_address);
    w_uint(out, 1); w_fixed(out, p.record_hash.bytes);
}

void enc_merkle_proof(Buf& out, const MerkleTree::Proof& p) {
    w_map(out, 2);
    w_uint(out, 0);
    w_arr(out, p.path.size());
    for (const auto& h : p.path) w_fixed(out, h.bytes);
    w_uint(out, 1);
    w_arr(out, p.sibling_is_right.size());
    for (bool b : p.sibling_is_right) w_uint(out, b ? 1u : 0u);
}

void enc_fraud_proof(Buf& out, const FraudProofData& d) {
    // Key 2 (nodes) retired 2026-11-02: key 4 — the key path.
    w_map(out, 4);
    w_uint(out, 0); enc_ext_ref(out, d.leaf);
    w_uint(out, 1); enc_merkle_proof(out, d.merkle_path);
    w_uint(out, 3); enc_block(out, d.evidence);
    w_uint(out, 4); enc_key_path(out, d.path);
}

void enc_snapshot(Buf& out, const MergeSnapshot& s) {
    // Key 1 (the counter's registers) retired 2026-11-14 (blockchain.md §11.12).
    w_map(out, 1);
    w_uint(out, 0); w_fixed(out, s.merkle_root.bytes);
}

void enc_tip(Buf& out, const BranchTipInfo& t) {
    // Keys 2 (nodes) and 4 (births) retired 2026-11-02: key 5 — the key path.
    w_map(out, 4);
    w_uint(out, 0); enc_address(out, t.tip_address);
    w_uint(out, 1); w_fixed(out, t.tip_hash.bytes);
    w_uint(out, 3);
    if (t.tip_block.has_value()) {
        Buf block_bytes;
        enc_block(block_bytes, *t.tip_block);
        w_bytes(out, block_bytes.data(), block_bytes.size());
    } else {
        w_bytes(out, nullptr, 0);
    }
    w_uint(out, 5); enc_key_path(out, t.path);
}

// Keyed tree (blockchain.md §5.5). The empty node has one form — null.
constexpr uint8_t kCborNull = 0xF6;

void enc_keyed_rec(Buf& out, const KeyedRec& r) {
    if (r.count == 0) {
        if (r.hash != Hash::zero())
            throw SerializationError("KeyedRec: the empty node has the zero hash");
        out.push_back(kCborNull);
        return;
    }
    w_arr(out, 2);
    w_fixed(out, r.hash.bytes);
    w_uint(out, r.count);
}

void enc_keyed_recs(Buf& out, const std::vector<KeyedRec>& recs) {
    w_arr(out, recs.size());
    for (const auto& r : recs) enc_keyed_rec(out, r);
}

// The person's summary (blockchain.md §5.6).
void enc_summary_payload(Buf& out, const SummaryPayload& p) {
    if (p.state.count == 0 && p.state.hash != Hash::zero())
        throw SerializationError("SummaryPayload: an empty tree has the zero hash");
    w_map(out, 2 + (p.prev_summary ? 1 : 0) + (p.seen_cut ? 1 : 0));
    w_uint(out, 0); w_fixed(out, p.state.hash.bytes);
    w_uint(out, 1); w_uint(out, p.state.count);
    if (p.prev_summary) {
        w_uint(out, 2);
        w_arr(out, 2);
        w_uint(out, p.prev_summary->index);
        w_fixed(out, p.prev_summary->hash.bytes);
    }
    if (p.seen_cut) {
        const SeenCut& c = *p.seen_cut;
        if (c.period == 0) throw SerializationError("SeenCut: a period of zero seconds");
        if (c.root.count == 0 && c.root.hash != Hash::zero())
            throw SerializationError("SeenCut: an empty round has the zero hash");
        w_uint(out, 3);
        w_arr(out, 4);
        w_uint(out, c.period);
        w_uint(out, c.epoch);
        w_fixed(out, c.root.hash.bytes);
        w_uint(out, c.root.count);
    }
}

void enc_branch_state(Buf& out, const BranchState& s) {
    w_arr(out, 4);
    w_uint(out, s.node);
    w_uint(out, s.tip_index);
    w_fixed(out, s.tip_hash.bytes);
    w_fixed(out, s.blocks_root.bytes);
}

void enc_manifest(Buf& out, const std::vector<BranchState>& m) {
    for (std::size_t i = 1; i < m.size(); ++i)
        if (m[i - 1].node >= m[i].node)
            throw SerializationError("manifest: the states go by ascending node, once each");
    w_arr(out, m.size());
    for (const auto& s : m) enc_branch_state(out, s);
}

// ── CBOR reader ───────────────────────────────────────────────────────────────

class CborReader {
public:
    CborReader(const uint8_t* data, size_t size)
        : data_(data), size_(size), pos_(0) {}

    // Reads the initial byte and any extension bytes.
    // Returns {major_type, numeric_value}.
    std::pair<uint8_t, uint64_t> read_head() {
        need(1);
        const uint8_t initial = data_[pos_++];
        const uint8_t major   = initial >> 5;
        const uint8_t info    = initial & 0x1fu;
        if (info <= 23) return {major, info};
        if (info == 24) { need(1); return {major, data_[pos_++]}; }
        if (info == 25) {
            need(2);
            const uint64_t v = (static_cast<uint64_t>(data_[pos_]) << 8)
                             |  static_cast<uint64_t>(data_[pos_+1]);
            pos_ += 2; return {major, v};
        }
        if (info == 26) {
            need(4);
            const uint64_t v = (static_cast<uint64_t>(data_[pos_  ]) << 24)
                             | (static_cast<uint64_t>(data_[pos_+1]) << 16)
                             | (static_cast<uint64_t>(data_[pos_+2]) <<  8)
                             |  static_cast<uint64_t>(data_[pos_+3]);
            pos_ += 4; return {major, v};
        }
        if (info == 27) {
            need(8);
            uint64_t v = 0;
            for (int i = 0; i < 8; ++i) v = (v << 8) | data_[pos_++];
            return {major, v};
        }
        throw SerializationError("CBOR: unsupported additional info (indefinite/reserved)");
    }

    uint64_t r_uint() {
        const auto [m, v] = read_head();
        if (m != 0) throw SerializationError("CBOR: expected uint");
        return v;
    }

    // Decodes both unsigned (major 0) and negative (major 1) as int64_t.
    int64_t r_int() {
        const auto [m, v] = read_head();
        if (m == 0) {
            if (v > static_cast<uint64_t>(std::numeric_limits<int64_t>::max()))
                throw SerializationError("CBOR: uint value overflows int64_t");
            return static_cast<int64_t>(v);
        }
        if (m == 1) {
            if (v > static_cast<uint64_t>(std::numeric_limits<int64_t>::max()))
                throw SerializationError("CBOR: negative int underflows int64_t");
            return -1LL - static_cast<int64_t>(v);
        }
        throw SerializationError("CBOR: expected integer");
    }

    void r_bytes_exact(uint8_t* out, size_t expected) {
        const auto [m, len] = read_head();
        if (m != 2) throw SerializationError("CBOR: expected byte string");
        if (len != static_cast<uint64_t>(expected))
            throw SerializationError("CBOR: byte string length mismatch");
        need(static_cast<size_t>(len));
        std::memcpy(out, data_ + pos_, len);
        pos_ += static_cast<size_t>(len);
    }

    std::vector<uint8_t> r_bytes() {
        const auto [m, len] = read_head();
        if (m != 2) throw SerializationError("CBOR: expected byte string");
        need(static_cast<size_t>(len));
        std::vector<uint8_t> result(data_ + pos_, data_ + pos_ + len);
        pos_ += static_cast<size_t>(len);
        return result;
    }

    uint64_t r_map() {
        const auto [m, n] = read_head();
        if (m != 5) throw SerializationError("CBOR: expected map");
        return n;
    }

    uint64_t r_arr() {
        const auto [m, n] = read_head();
        if (m != 4) throw SerializationError("CBOR: expected array");
        return n;
    }

    template<size_t N>
    void r_fixed(std::array<uint8_t, N>& arr) { r_bytes_exact(arr.data(), N); }

    // Consumes a CBOR null (0xF6) if it comes next.
    bool r_null() {
        need(1);
        if (data_[pos_] != 0xF6) return false;
        ++pos_;
        return true;
    }

    void expect_end() const {
        if (pos_ != size_) throw SerializationError("CBOR: trailing bytes");
    }

private:
    const uint8_t* data_;
    size_t         size_;
    size_t         pos_;

    void need(size_t n) const {
        if (pos_ + n > size_)
            throw SerializationError("CBOR: unexpected end of data");
    }
};

// ── Sub-type decoders ─────────────────────────────────────────────────────────

void expect_key(CborReader& r, uint64_t expected) {
    if (r.r_uint() != expected)
        throw SerializationError("CBOR: unexpected map key (non-canonical or wrong schema)");
}

BlockAddress dec_address(CborReader& r) {
    if (r.r_map() != 3) throw SerializationError("BlockAddress: expected 3 fields");
    BlockAddress a{};
    expect_key(r, 0); r.r_fixed(a.user_id.bytes);
    expect_key(r, 1); a.node_index  = static_cast<NodeIndex> (r.r_uint());
    expect_key(r, 2); a.block_index = static_cast<BlockIndex>(r.r_uint());
    return a;
}

ExternalRef dec_ext_ref(CborReader& r) {
    if (r.r_map() != 2) throw SerializationError("ExternalRef: expected 2 fields");
    ExternalRef ref{};
    expect_key(r, 0); ref.address = dec_address(r);
    expect_key(r, 1); r.r_fixed(ref.block_hash.bytes);
    return ref;
}

Node dec_node(CborReader& r) {
    if (r.r_map() != 5) throw SerializationError("Node: expected 5 fields");
    Node n{};
    expect_key(r, 0); n.index = static_cast<NodeIndex>(r.r_uint());
    expect_key(r, 1); r.r_fixed(n.structural_pubkey.bytes);
    expect_key(r, 2); r.r_fixed(n.working_pubkey.bytes);
    expect_key(r, 5);
    if (r.r_arr() != 2) throw SerializationError("Node: birth must be [index, hash]");
    n.birth.index = static_cast<BlockIndex>(r.r_uint());
    r.r_fixed(n.birth.hash.bytes);
    expect_key(r, 6); r.r_fixed(n.root_sig.bytes);
    return n;
}

Block dec_block(CborReader& r) {
    if (r.r_map() != 7) throw SerializationError("Block: expected 7 fields");
    Block b{};
    expect_key(r, 0); b.address = dec_address(r);
    expect_key(r, 1); r.r_fixed(b.prev_hash.bytes);
    expect_key(r, 2); b.timestamp_claimed = r.r_int();
    expect_key(r, 3); b.type = static_cast<BlockType>(r.r_uint());
    expect_key(r, 4); b.payload = r.r_bytes();
    expect_key(r, 5);
    const uint64_t ref_count = r.r_arr();
    b.external_refs.reserve(static_cast<size_t>(ref_count));
    for (uint64_t i = 0; i < ref_count; ++i)
        b.external_refs.push_back(dec_ext_ref(r));
    expect_key(r, 6); r.r_fixed(b.signature.bytes);
    return b;
}

MergePayload dec_merge_payload(CborReader& r) {
    const uint64_t n = r.r_map();
    if (n != 5 && n != 6) throw SerializationError("MergePayload: expected 5 fields");
    MergePayload mp{};
    expect_key(r, 0); mp.partner_last_address = dec_address(r);
    expect_key(r, 1); r.r_fixed(mp.partner_last_hash.bytes);
    expect_key(r, 2); mp.merge_timestamp = r.r_int();
    expect_key(r, 3); r.r_fixed(mp.merkle_root.bytes);
    if (n == 6) {
        // A block written before 2026-11-14 carries key 4: the BLAKE2b of the
        // HLL registers (blockchain.md §11.12). Its payload stays as signed;
        // the field is read and dropped.
        Hash retired{};
        expect_key(r, 4); r.r_fixed(retired.bytes);
    }
    expect_key(r, 5); mp.validated_depth = static_cast<uint32_t>(r.r_uint());
    return mp;
}

RevocationPayload dec_revocation_payload(CborReader& r) {
    const uint64_t n = r.r_map();
    if (n < 2 || n > 4)
        throw SerializationError("RevocationPayload: expected 2 to 4 fields");
    RevocationPayload rp{};
    expect_key(r, 0); rp.revoked_node_index = static_cast<NodeIndex>(r.r_uint());
    expect_key(r, 1); r.r_fixed(rp.revoked_pubkey.bytes);
    // Optional fields, each at most once, in ascending key order.
    uint64_t prev_key = 2;     // key 2 was the date of compromise; retired 2026-10-30
    for (uint64_t i = 2; i < n; ++i) {
        const uint64_t key = r.r_uint();
        if (key <= prev_key)
            throw SerializationError("CBOR: unexpected map key (non-canonical or wrong schema)");
        prev_key = key;
        if (key == 3) {
            PublicKey repl{};
            r.r_fixed(repl.bytes);
            rp.replacement_pubkey = repl;
        } else if (key == 4) {
            if (r.r_arr() != 2)
                throw SerializationError("RevocationPayload: last_good expects [index, hash]");
            LastGood last{};
            last.index = static_cast<BlockIndex>(r.r_uint());
            r.r_fixed(last.hash.bytes);
            rp.last_good = last;
        } else {
            throw SerializationError("RevocationPayload: unknown field");
        }
    }
    return rp;
}

std::vector<Block> dec_blocks(CborReader& r) {
    const uint64_t n = r.r_arr();
    std::vector<Block> out;
    out.reserve(static_cast<size_t>(std::min<uint64_t>(n, 4096)));
    for (uint64_t i = 0; i < n; ++i) out.push_back(dec_block(r));
    return out;
}

KeyPath dec_key_path(CborReader& r) {
    if (r.r_map() != 4) throw SerializationError("KeyPath: expected 4 fields");
    KeyPath kp{};
    expect_key(r, 2); kp.births  = dec_blocks(r);
    expect_key(r, 3); kp.root    = dec_node(r);
    expect_key(r, 4); kp.changes = dec_blocks(r);
    expect_key(r, 5); kp.records = dec_blocks(r);
    return kp;
}

RevocationCertificate dec_revocation_cert(CborReader& r) {
    if (r.r_map() != 2) throw SerializationError("RevocationCertificate: expected 2 fields");
    RevocationCertificate c{};
    expect_key(r, 0); c.block = dec_block(r);
    expect_key(r, 3); c.path  = dec_key_path(r);
    return c;
}

ReplacementPayload dec_replacement_payload(CborReader& r) {
    if (r.r_map() != 2) throw SerializationError("ReplacementPayload: expected 2 fields");
    ReplacementPayload p{};
    expect_key(r, 0); p.record_address = dec_address(r);
    expect_key(r, 1); r.r_fixed(p.record_hash.bytes);
    return p;
}

MerkleTree::Proof dec_merkle_proof(CborReader& r) {
    if (r.r_map() != 2) throw SerializationError("MerkleProof: expected 2 fields");
    MerkleTree::Proof p{};
    expect_key(r, 0);
    const uint64_t np = r.r_arr();
    p.path.reserve(static_cast<size_t>(np));
    for (uint64_t i = 0; i < np; ++i) { Hash h{}; r.r_fixed(h.bytes); p.path.push_back(h); }
    expect_key(r, 1);
    const uint64_t nd = r.r_arr();
    p.sibling_is_right.reserve(static_cast<size_t>(nd));
    for (uint64_t i = 0; i < nd; ++i) p.sibling_is_right.push_back(r.r_uint() != 0);
    return p;
}

FraudProofData dec_fraud_proof(CborReader& r) {
    if (r.r_map() != 4) throw SerializationError("FraudProofData: expected 4 fields");
    FraudProofData d{};
    expect_key(r, 0); d.leaf        = dec_ext_ref(r);
    expect_key(r, 1); d.merkle_path = dec_merkle_proof(r);
    expect_key(r, 3); d.evidence    = dec_block(r);
    expect_key(r, 4); d.path        = dec_key_path(r);
    return d;
}

MergeSnapshot dec_snapshot(CborReader& r) {
    const uint64_t n = r.r_map();
    if (n != 1 && n != 2) throw SerializationError("MergeSnapshot: expected 1 field");
    MergeSnapshot s{};
    expect_key(r, 0); r.r_fixed(s.merkle_root.bytes);
    if (n == 2) {
        // A snapshot kept before 2026-11-14 — in the snapshots table or in a
        // manual merge's merge/<leaf>.half — carries key 1: the 2048 HLL
        // registers (blockchain.md §11.12). Read and dropped.
        constexpr size_t kRetiredRegisters = 2048;
        std::array<uint8_t, kRetiredRegisters> retired{};
        expect_key(r, 1); r.r_bytes_exact(retired.data(), retired.size());
    }
    return s;
}

BranchTipInfo dec_tip(CborReader& r) {
    if (r.r_map() != 4) throw SerializationError("BranchTipInfo: expected 4 fields");
    BranchTipInfo t{};
    expect_key(r, 0); t.tip_address = dec_address(r);
    expect_key(r, 1); r.r_fixed(t.tip_hash.bytes);
    expect_key(r, 3);
    std::vector<uint8_t> block_bytes = r.r_bytes();
    if (!block_bytes.empty()) {
        CborReader br(block_bytes.data(), block_bytes.size());
        t.tip_block = dec_block(br);
    }
    expect_key(r, 5); t.path = dec_key_path(r);
    return t;
}

KeyedRec dec_keyed_rec(CborReader& r) {
    KeyedRec rec{};
    if (r.r_null()) return rec;
    if (r.r_arr() != 2) throw SerializationError("KeyedRec: expected [hash, count] or null");
    r.r_fixed(rec.hash.bytes);
    rec.count = r.r_uint();
    if (rec.count == 0)
        throw SerializationError("KeyedRec: the empty node is written as null");
    return rec;
}

std::vector<KeyedRec> dec_keyed_recs(CborReader& r) {
    const uint64_t n = r.r_arr();
    std::vector<KeyedRec> out;
    out.reserve(static_cast<size_t>(std::min<uint64_t>(n, 4096)));
    for (uint64_t i = 0; i < n; ++i) out.push_back(dec_keyed_rec(r));
    return out;
}

uint32_t r_u32(CborReader& r, const char* what) {
    const uint64_t v = r.r_uint();
    if (v > 0xFFFF'FFFFu) throw SerializationError(std::string(what) + ": does not fit 32 bits");
    return static_cast<uint32_t>(v);
}

SummaryPayload dec_summary_payload(CborReader& r) {
    const uint64_t n = r.r_map();
    if (n < 2 || n > 4) throw SerializationError("SummaryPayload: expected 2 to 4 fields");
    SummaryPayload p{};
    expect_key(r, 0); r.r_fixed(p.state.hash.bytes);
    expect_key(r, 1); p.state.count = r.r_uint();
    if (p.state.count == 0 && p.state.hash != Hash::zero())
        throw SerializationError("SummaryPayload: an empty tree has the zero hash");
    uint64_t prev_key = 1;
    for (uint64_t i = 2; i < n; ++i) {
        const uint64_t key = r.r_uint();
        if (key <= prev_key)
            throw SerializationError("CBOR: unexpected map key (non-canonical or wrong schema)");
        prev_key = key;
        if (key == 2) {
            if (r.r_arr() != 2) throw SerializationError("SummaryPayload: prev_summary is [index, hash]");
            SummaryRef ref{};
            ref.index = r_u32(r, "prev_summary");
            r.r_fixed(ref.hash.bytes);
            p.prev_summary = ref;
        } else if (key == 3) {
            if (r.r_arr() != 4)
                throw SerializationError("SummaryPayload: seen_cut is [period, epoch, root, count]");
            SeenCut c{};
            c.period = r.r_uint();
            c.epoch  = r.r_uint();
            r.r_fixed(c.root.hash.bytes);
            c.root.count = r.r_uint();
            if (c.period == 0) throw SerializationError("SeenCut: a period of zero seconds");
            if (c.root.count == 0 && c.root.hash != Hash::zero())
                throw SerializationError("SeenCut: an empty round has the zero hash");
            p.seen_cut = c;
        } else {
            throw SerializationError("SummaryPayload: unknown field");
        }
    }
    return p;
}

BranchState dec_branch_state(CborReader& r) {
    if (r.r_arr() != 4)
        throw SerializationError("BranchState: expected [node, tip_index, tip_hash, blocks_root]");
    BranchState s{};
    s.node      = r_u32(r, "BranchState node");
    s.tip_index = r_u32(r, "BranchState tip_index");
    r.r_fixed(s.tip_hash.bytes);
    r.r_fixed(s.blocks_root.bytes);
    return s;
}

std::vector<BranchState> dec_manifest(CborReader& r) {
    const uint64_t n = r.r_arr();
    std::vector<BranchState> out;
    out.reserve(static_cast<size_t>(std::min<uint64_t>(n, 4096)));
    for (uint64_t i = 0; i < n; ++i) {
        out.push_back(dec_branch_state(r));
        if (i > 0 && out[i - 1].node >= out[i].node)
            throw SerializationError("manifest: the states go by ascending node, once each");
    }
    return out;
}

} // namespace (anonymous)

// ── Public Serializer methods ─────────────────────────────────────────────────

std::vector<uint8_t> Serializer::encode(const Node& node) {
    Buf out; enc_node(out, node); return out;
}

std::vector<uint8_t> Serializer::encode(const Block& block) {
    Buf out; enc_block(out, block); return out;
}

std::vector<uint8_t> Serializer::encode(const BranchTipInfo& tip) {
    Buf out; enc_tip(out, tip); return out;
}

Node Serializer::decode_node(const uint8_t* data, size_t len) {
    CborReader r(data, len); return dec_node(r);
}

Block Serializer::decode_block(const uint8_t* data, size_t len) {
    CborReader r(data, len); return dec_block(r);
}

BranchTipInfo Serializer::decode_tip(const uint8_t* data, size_t len) {
    CborReader r(data, len); return dec_tip(r);
}

std::vector<uint8_t> Serializer::encode(const ReplacementPayload& payload) {
    Buf out; enc_replacement_payload(out, payload); return out;
}

ReplacementPayload Serializer::decode_replacement_payload(const uint8_t* data, size_t len) {
    CborReader r(data, len); return dec_replacement_payload(r);
}

std::vector<uint8_t> Serializer::encode(const BirthPayload& payload) {
    Buf out;
    w_arr(out, 3);
    w_uint(out, payload.child_index);
    w_fixed(out, payload.structural_pubkey.bytes);
    w_fixed(out, payload.working_pubkey.bytes);
    return out;
}

BirthPayload Serializer::decode_birth_payload(const uint8_t* data, size_t len) {
    CborReader r(data, len);
    if (r.r_arr() != 3) throw SerializationError("BirthPayload: expected 3 fields");
    BirthPayload p{};
    p.child_index = static_cast<NodeIndex>(r.r_uint());
    r.r_fixed(p.structural_pubkey.bytes);
    r.r_fixed(p.working_pubkey.bytes);
    return p;
}

std::vector<uint8_t> Serializer::encode(const MergePayload& payload) {
    Buf out; enc_merge_payload(out, payload); return out;
}

MergePayload Serializer::decode_merge_payload(const uint8_t* data, size_t len) {
    CborReader r(data, len); return dec_merge_payload(r);
}

std::vector<uint8_t> Serializer::encode(const ExternalRef& ref) {
    Buf out; enc_ext_ref(out, ref); return out;
}

std::vector<uint8_t> Serializer::encode(const MergeSnapshot& snapshot) {
    Buf out; enc_snapshot(out, snapshot); return out;
}

MergeSnapshot Serializer::decode_snapshot(const uint8_t* data, size_t len) {
    CborReader r(data, len); return dec_snapshot(r);
}

std::vector<uint8_t> Serializer::encode(const FraudProofData& proof) {
    Buf out; enc_fraud_proof(out, proof); return out;
}

std::vector<uint8_t> Serializer::encode(const RevocationPayload& payload) {
    Buf out; enc_revocation_payload(out, payload); return out;
}

RevocationPayload Serializer::decode_revocation_payload(const uint8_t* data, size_t len) {
    CborReader r(data, len); return dec_revocation_payload(r);
}

std::vector<uint8_t> Serializer::encode(const RevocationCertificate& cert) {
    Buf out; enc_revocation_cert(out, cert); return out;
}

RevocationCertificate Serializer::decode_revocation_cert(const uint8_t* data, size_t len) {
    CborReader r(data, len); return dec_revocation_cert(r);
}

std::vector<uint8_t> Serializer::encode(const KeyPath& key_path) {
    Buf out; enc_key_path(out, key_path); return out;
}

KeyPath Serializer::decode_key_path(const uint8_t* data, size_t len) {
    CborReader r(data, len); return dec_key_path(r);
}

FraudProofData Serializer::decode_fraud_proof(const uint8_t* data, size_t len) {
    CborReader r(data, len); return dec_fraud_proof(r);
}

std::vector<uint8_t> Serializer::encode(const KeyedRec& rec) {
    Buf out; enc_keyed_rec(out, rec); return out;
}

std::vector<uint8_t> Serializer::encode(const KeyedProof& proof) {
    Buf out; enc_keyed_recs(out, proof.siblings); return out;
}

std::vector<uint8_t> Serializer::encode(const KeyedAbsence& absence) {
    Buf out;
    w_arr(out, 2);
    if (absence.other.has_value()) {
        w_arr(out, 2);
        w_bytes(out, absence.other->key.data(), absence.other->key.size());
        w_fixed(out, absence.other->value.bytes);
    } else {
        out.push_back(kCborNull);
    }
    enc_keyed_recs(out, absence.siblings);
    return out;
}

KeyedRec Serializer::decode_keyed_rec(const uint8_t* data, size_t len) {
    CborReader r(data, len);
    KeyedRec rec = dec_keyed_rec(r);
    r.expect_end();
    return rec;
}

KeyedProof Serializer::decode_keyed_proof(const uint8_t* data, size_t len) {
    CborReader r(data, len);
    KeyedProof p{dec_keyed_recs(r)};
    r.expect_end();
    return p;
}

std::vector<uint8_t> Serializer::encode(const SummaryPayload& payload) {
    Buf out; enc_summary_payload(out, payload); return out;
}

std::vector<uint8_t> Serializer::encode(const BranchState& state) {
    Buf out; enc_branch_state(out, state); return out;
}

std::vector<uint8_t> Serializer::encode_manifest(const std::vector<BranchState>& manifest) {
    Buf out; enc_manifest(out, manifest); return out;
}

std::vector<uint8_t> Serializer::encode(const ChainProof& p) {
    Buf out;
    w_arr(out, 10);
    enc_block(out, p.block);
    enc_merkle_proof(out, p.in_branch);
    enc_branch_state(out, p.branch);
    enc_keyed_recs(out, p.in_person.siblings);
    enc_block(out, p.summary);
    enc_keyed_recs(out, p.in_cut.siblings);
    w_uint(out, p.period);
    w_uint(out, p.epoch);
    for (const auto* path : {&p.summary_path, &p.block_path}) {
        if (*path) enc_key_path(out, **path);
        else       out.push_back(kCborNull);
    }
    return out;
}

ChainProof Serializer::decode_chain_proof(const uint8_t* data, size_t len) {
    CborReader r(data, len);
    if (r.r_arr() != 10) throw SerializationError("ChainProof: expected 10 fields");
    ChainProof p{};
    p.block              = dec_block(r);
    p.in_branch          = dec_merkle_proof(r);
    p.branch             = dec_branch_state(r);
    p.in_person.siblings = dec_keyed_recs(r);
    p.summary            = dec_block(r);
    p.in_cut.siblings    = dec_keyed_recs(r);
    p.period             = r.r_uint();
    p.epoch              = r.r_uint();
    for (auto* path : {&p.summary_path, &p.block_path})
        if (!r.r_null()) *path = dec_key_path(r);
    r.expect_end();
    return p;
}

std::vector<uint8_t> Serializer::encode(const SummaryProof& proof) {
    Buf out;
    w_arr(out, 2);
    enc_branch_state(out, proof.branch);
    enc_keyed_recs(out, proof.path.siblings);
    return out;
}

SummaryPayload Serializer::decode_summary_payload(const uint8_t* data, size_t len) {
    CborReader r(data, len);
    SummaryPayload p = dec_summary_payload(r);
    r.expect_end();
    return p;
}

BranchState Serializer::decode_branch_state(const uint8_t* data, size_t len) {
    CborReader r(data, len);
    BranchState s = dec_branch_state(r);
    r.expect_end();
    return s;
}

std::vector<BranchState> Serializer::decode_manifest(const uint8_t* data, size_t len) {
    CborReader r(data, len);
    auto m = dec_manifest(r);
    r.expect_end();
    return m;
}

SummaryProof Serializer::decode_summary_proof(const uint8_t* data, size_t len) {
    CborReader r(data, len);
    if (r.r_arr() != 2) throw SerializationError("SummaryProof: expected [state, path]");
    SummaryProof p{};
    p.branch         = dec_branch_state(r);
    p.path.siblings  = dec_keyed_recs(r);
    r.expect_end();
    return p;
}

KeyedAbsence Serializer::decode_keyed_absence(const uint8_t* data, size_t len) {
    CborReader r(data, len);
    if (r.r_arr() != 2) throw SerializationError("KeyedAbsence: expected [other, siblings]");
    KeyedAbsence a{};
    if (!r.r_null()) {
        if (r.r_arr() != 2) throw SerializationError("KeyedAbsence: other is [key, value] or null");
        KeyedEntry e{};
        e.key = r.r_bytes();
        r.r_fixed(e.value.bytes);
        a.other = std::move(e);
    }
    a.siblings = dec_keyed_recs(r);
    r.expect_end();
    return a;
}

} // namespace blockchain
