#include "sync/cut.h"
#include "sync/wire_cbor.h"

#include <blockchain/crypto.h>
#include <blockchain/errors.h>
#include <blockchain/serializer.h>

#include <algorithm>
#include <array>
#include <limits>

namespace chainsync {

using blockchain::Block;
using blockchain::BlockType;
using blockchain::Crypto;
using blockchain::Hash;
using blockchain::KeyedAbsence;
using blockchain::KeyedEntry;
using blockchain::KeyedProof;
using blockchain::KeyedRec;
using blockchain::KeyedTree;
using blockchain::SerializationError;
using blockchain::Serializer;
using blockchain::Timestamp;
using blockchain::UserId;

namespace {

constexpr uint8_t     kChainTag = 0x05;   // blockchain.md §10: the key of a chain in the cut
constexpr std::size_t kKeyBits  = 256;

constexpr uint8_t kFalse = 0xF4;
constexpr uint8_t kTrue  = 0xF5;

void append(std::vector<uint8_t>& out, const std::vector<uint8_t>& item) {
    out.insert(out.end(), item.begin(), item.end());
}

Block block_item(wire::CborReader& r) {
    const size_t b = r.skip();
    return Serializer::decode_block(r.data + b, r.pos - b);
}

KeyedProof proof_item(wire::CborReader& r) {
    const size_t b = r.skip();
    return Serializer::decode_keyed_proof(r.data + b, r.pos - b);
}

KeyedRec rec_item(wire::CborReader& r) {
    const size_t b = r.skip();
    return Serializer::decode_keyed_rec(r.data + b, r.pos - b);
}

} // namespace (anonymous)

bool cut_window(CutId cut, Timestamp& from, Timestamp& to) noexcept {
    constexpr uint64_t kMax = static_cast<uint64_t>(std::numeric_limits<Timestamp>::max());
    if (cut.period == 0 || cut.epoch >= kMax / cut.period) return false;
    const uint64_t lo = cut.epoch * cut.period;
    if (lo > kMax - cut.period) return false;
    from = static_cast<Timestamp>(lo);
    to   = static_cast<Timestamp>(lo + cut.period);
    return true;
}

uint64_t cut_epoch_of(Timestamp t, uint64_t period) noexcept {
    if (period == 0 || t < 0) return 0;
    return static_cast<uint64_t>(t) / period;
}

const char* cut_check_text(CutCheck c) noexcept {
    switch (c) {
        case CutCheck::ok:             return "the path checks";
        case CutCheck::not_a_summary:  return "the leaf is not a summary block";
        case CutCheck::wrong_chain:    return "the summary is of another chain";
        case CutCheck::outside_window: return "the summary is dated outside the round's window";
        case CutCheck::path_mismatch:  return "the path does not lead to the round's root";
    }
    return "unknown";
}

Hash cut_key(const UserId& chain) noexcept {
    std::array<uint8_t, 33> buf{};
    buf[0] = kChainTag;
    std::copy(chain.bytes.begin(), chain.bytes.end(), buf.begin() + 1);
    return Crypto::hash(buf.data(), buf.size());
}

KeyedEntry cut_entry(const UserId& chain, const Block& summary) {
    const Hash k = cut_key(chain);
    return KeyedEntry{std::vector<uint8_t>(k.bytes.begin(), k.bytes.end()),
                      Crypto::hash_block(summary)};
}

CutCheck check_cut_path(const CutPath& path, const UserId& chain, CutId cut,
                        const KeyedRec& root) noexcept {
    const Block& s = path.summary;
    if (s.type != BlockType::SUMMARY) return CutCheck::not_a_summary;
    try {
        (void)Serializer::decode_summary_payload(s.payload.data(), s.payload.size());
    } catch (const std::exception&) {
        return CutCheck::not_a_summary;
    }
    if (!(s.address.user_id == chain)) return CutCheck::wrong_chain;
    Timestamp from = 0, to = 0;
    if (!cut_window(cut, from, to) || s.timestamp_claimed < from || s.timestamp_claimed >= to)
        return CutCheck::outside_window;
    try {
        if (!KeyedTree::verify(cut_entry(chain, s), path.proof, root, kKeyBits))
            return CutCheck::path_mismatch;
    } catch (const std::exception&) {
        return CutCheck::path_mismatch;
    }
    return CutCheck::ok;
}

bool check_cut_absence(const KeyedAbsence& absence, const UserId& chain,
                       const KeyedRec& root) noexcept {
    const Hash k = cut_key(chain);
    try {
        return KeyedTree::verify_absent(std::vector<uint8_t>(k.bytes.begin(), k.bytes.end()),
                                        absence, root, kKeyBits);
    } catch (const std::exception&) {
        return false;
    }
}

// ── Wire ──────────────────────────────────────────────────────────────────────

std::vector<uint8_t> encode_path_answer(const CutPath& in) {
    std::vector<uint8_t> out;
    wire::put_head(out, 4, 3);
    out.push_back(kTrue);
    append(out, Serializer::encode(in.summary));
    append(out, Serializer::encode(in.proof));
    return out;
}

std::vector<uint8_t> encode_path_answer(const KeyedAbsence& absent) {
    std::vector<uint8_t> out;
    wire::put_head(out, 4, 2);
    out.push_back(kFalse);
    append(out, Serializer::encode(absent));
    return out;
}

PathAnswer decode_path_answer(const uint8_t* data, size_t len) {
    wire::CborReader r{data, len};
    const uint64_t n = r.head(4);
    const uint8_t  flag = r.byte();
    PathAnswer a;
    if (flag == kTrue && n == 3) {
        CutPath p;
        p.summary = block_item(r);
        p.proof   = proof_item(r);
        a.in = std::move(p);
    } else if (flag == kFalse && n == 2) {
        const size_t b = r.skip();
        a.out = Serializer::decode_keyed_absence(r.data + b, r.pos - b);
    } else {
        throw SerializationError("cut path answer: expected [true, block, path] or "
                                 "[false, absence]");
    }
    r.expect_end();
    return a;
}

std::vector<uint8_t> encode_at_answer(const CutPath& leaf) {
    std::vector<uint8_t> out;
    wire::put_head(out, 4, 2);
    append(out, Serializer::encode(leaf.summary));
    append(out, Serializer::encode(leaf.proof));
    return out;
}

CutPath decode_at_answer(const uint8_t* data, size_t len) {
    wire::CborReader r{data, len};
    if (r.head(4) != 2) throw SerializationError("cut leaf answer: expected [block, path]");
    CutPath p;
    p.summary = block_item(r);
    p.proof   = proof_item(r);
    r.expect_end();
    return p;
}

std::vector<uint8_t> encode_node_answer(const NodeAnswer& a) {
    std::vector<uint8_t> out;
    wire::put_head(out, 4, 3);
    append(out, Serializer::encode(a.node));
    append(out, Serializer::encode(a.left));
    append(out, Serializer::encode(a.right));
    return out;
}

NodeAnswer decode_node_answer(const uint8_t* data, size_t len) {
    wire::CborReader r{data, len};
    if (r.head(4) != 3) throw SerializationError("cut node answer: expected [node, left, right]");
    NodeAnswer a;
    a.node  = rec_item(r);
    a.left  = rec_item(r);
    a.right = rec_item(r);
    r.expect_end();
    return a;
}

} // namespace chainsync
