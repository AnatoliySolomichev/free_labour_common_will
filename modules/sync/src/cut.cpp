#include "sync/cut.h"
#include "sync/wire_cbor.h"

#include <blockchain/crypto.h>
#include <blockchain/errors.h>
#include <blockchain/serializer.h>

#include <algorithm>
#include <array>
#include <cmath>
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

// ── The sample of a round ─────────────────────────────────────────────────────

const char* sample_check_text(SampleCheck c) noexcept {
    switch (c) {
        case SampleCheck::ok:            return "it checks";
        case SampleCheck::no_answer:     return "no answer for the place";
        case SampleCheck::malformed:     return "the answer does not read, or is not a summary of this round";
        case SampleCheck::path_mismatch: return "the path does not lead to the round's root";
        case SampleCheck::wrong_index:   return "the path leads to another place";
        case SampleCheck::bad_signature: return "the summary is not signed by its branch";
    }
    return "unknown";
}

SampleResult check_sample(uint64_t index, const std::vector<uint8_t>& answer_cbor, CutId cut,
                          const KeyedRec& root,
                          const std::function<bool(const Block&)>& signed_ok) noexcept {
    SampleResult r;
    r.index = index;
    if (answer_cbor.empty()) return r;                        // no_answer
    CutPath p;
    try {
        p = decode_at_answer(answer_cbor.data(), answer_cbor.size());
    } catch (const std::exception&) {
        r.check = SampleCheck::malformed;
        return r;
    }
    const UserId chain = p.summary.address.user_id;
    r.chain = chain;
    try {
        r.seen_cut = Serializer::decode_summary_payload(p.summary.payload.data(),
                                                        p.summary.payload.size()).seen_cut;
    } catch (const std::exception&) {}
    const CutCheck c = check_cut_path(p, chain, cut, root);
    if (c == CutCheck::not_a_summary || c == CutCheck::outside_window) {
        r.check = SampleCheck::malformed;
        return r;
    }
    if (c != CutCheck::ok) {
        r.check = SampleCheck::path_mismatch;
        return r;
    }
    std::optional<uint64_t> at;
    try { at = KeyedTree::index_of(cut_entry(chain, p.summary), p.proof, kKeyBits); }
    catch (const std::exception&) {}
    if (!at || *at != index) {
        r.check = SampleCheck::wrong_index;
        return r;
    }
    bool sig = false;
    try { sig = signed_ok && signed_ok(p.summary); } catch (...) {}
    r.check = sig ? SampleCheck::ok : SampleCheck::bad_signature;
    return r;
}

double unsupported_bound(uint64_t k, double conf) noexcept {
    if (k == 0 || !(conf > 0.0) || !(conf < 1.0)) return 1.0;
    return 1.0 - std::pow(1.0 - conf, 1.0 / static_cast<double>(k));
}

Recognition tally_recognition(const std::vector<SampleResult>& samples, CutId audited,
                              const std::optional<KeyedRec>& previous_root) noexcept {
    Recognition t;
    for (const SampleResult& s : samples) {
        if (s.check != SampleCheck::ok) continue;
        if (!s.seen_cut) { ++t.none; continue; }
        const blockchain::SeenCut& c = *s.seen_cut;
        if (c.period != audited.period || audited.epoch == 0 || c.epoch >= audited.epoch) {
            ++t.other;
        } else if (c.epoch < audited.epoch - 1) {
            ++t.earlier;
        } else if (!previous_root) {
            ++t.other;                                // E − 1, a root the checker does not know
        } else if (c.root == *previous_root) {
            ++t.same;
        } else {
            ++t.other_root;
        }
    }
    return t;
}

bool may_confirm(bool sample_passed, bool had_summary, bool my_path_checked) noexcept {
    return sample_passed && (!had_summary || my_path_checked);
}

} // namespace chainsync
