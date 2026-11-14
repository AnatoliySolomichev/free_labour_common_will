#include "blockchain/keyed_tree.h"
#include "blockchain/crypto.h"
#include "blockchain/errors.h"

#include <algorithm>
#include <array>
#include <cstring>
#include <limits>
#include <string>

namespace blockchain {
namespace {

constexpr uint8_t kLeafTag = 0x02;   // blockchain.md §5.5: H(0x02 ‖ key ‖ value)
constexpr uint8_t kNodeTag = 0x03;   // H(0x03 ‖ L.hash ‖ be64(L.count) ‖ R.hash ‖ be64(R.count))

// Bit i of a key: bit 0 is the most significant bit of the first byte.
bool bit_of(const uint8_t* key, uint64_t i) noexcept {
    return ((key[i >> 3] >> (7 - (i & 7))) & 1u) != 0;
}

bool valid_key_bits(std::size_t key_bits) noexcept {
    return key_bits > 0 && key_bits % 8 == 0;
}

void put_be64(uint8_t* out, uint64_t v) noexcept {
    for (int i = 7; i >= 0; --i) { out[i] = static_cast<uint8_t>(v); v >>= 8; }
}

// The first bit where two keys of `bytes` bytes differ; they must differ.
uint64_t first_diff_bit(const uint8_t* a, const uint8_t* b, std::size_t bytes) noexcept {
    std::size_t i = 0;
    while (i < bytes && a[i] == b[i]) ++i;
    const uint8_t x = static_cast<uint8_t>(a[i] ^ b[i]);
    uint64_t bit = 0;
    while ((x & (0x80u >> bit)) == 0) ++bit;
    return i * 8 + bit;
}

// An empty node has one form: the zero hash.
bool canonical(const KeyedRec& r) noexcept {
    return r.count != 0 || r.hash == Hash::zero();
}

// Up from `start` along the bits of `key`: siblings[i] stands at level
// n - 1 - i. None on a count past 2^64 or an empty sibling of another form.
std::optional<KeyedRec> climb(KeyedRec cur, const uint8_t* key,
                              const std::vector<KeyedRec>& siblings) noexcept {
    const std::size_t n = siblings.size();
    for (std::size_t i = 0; i < n; ++i) {
        const KeyedRec& sib = siblings[i];
        if (!canonical(sib)) return std::nullopt;
        if (cur.count > std::numeric_limits<uint64_t>::max() - sib.count) return std::nullopt;
        cur = bit_of(key, n - 1 - i) ? KeyedTree::combine(sib, cur)
                                     : KeyedTree::combine(cur, sib);
    }
    return cur;
}

} // namespace (anonymous)

bool KeyedRec::operator==(const KeyedRec& o) const noexcept {
    return hash == o.hash && count == o.count;
}

// ── Static checks ─────────────────────────────────────────────────────────────

KeyedRec KeyedTree::leaf_rec(const KeyedEntry& entry) noexcept {
    std::vector<uint8_t> buf;
    buf.reserve(1 + entry.key.size() + entry.value.bytes.size());
    buf.push_back(kLeafTag);
    buf.insert(buf.end(), entry.key.begin(), entry.key.end());
    buf.insert(buf.end(), entry.value.bytes.begin(), entry.value.bytes.end());
    return KeyedRec{Crypto::hash(buf.data(), buf.size()), 1};
}

KeyedRec KeyedTree::combine(const KeyedRec& left, const KeyedRec& right) noexcept {
    std::array<uint8_t, 1 + 32 + 8 + 32 + 8> buf{};
    buf[0] = kNodeTag;
    std::memcpy(buf.data() + 1, left.hash.bytes.data(), 32);
    put_be64(buf.data() + 33, left.count);
    std::memcpy(buf.data() + 41, right.hash.bytes.data(), 32);
    put_be64(buf.data() + 73, right.count);
    return KeyedRec{Crypto::hash(buf.data(), buf.size()), left.count + right.count};
}

bool KeyedTree::verify(const KeyedEntry& entry, const KeyedProof& proof,
                       const KeyedRec& root, std::size_t key_bits) noexcept {
    if (!valid_key_bits(key_bits) || entry.key.size() != key_bits / 8) return false;
    const auto& sib = proof.siblings;
    if (sib.size() > key_bits) return false;
    // Above a leaf stands a node of two and more entries: a node over one
    // entry does not exist, the entry would stand there as the leaf.
    if (!sib.empty() && sib.front().empty()) return false;
    const auto top = climb(leaf_rec(entry), entry.key.data(), sib);
    return top.has_value() && *top == root;
}

bool KeyedTree::verify_absent(const std::vector<uint8_t>& key, const KeyedAbsence& absence,
                              const KeyedRec& root, std::size_t key_bits) noexcept {
    if (!valid_key_bits(key_bits) || key.size() != key_bits / 8) return false;
    const auto& sib = absence.siblings;
    const std::size_t n = sib.size();
    if (n > key_bits) return false;

    KeyedRec start{};
    if (absence.other.has_value()) {
        // A leaf with another key that shares the first n bits: the key would
        // stand in its subtree, and that subtree holds this one entry.
        const KeyedEntry& other = *absence.other;
        if (other.key.size() != key.size() || other.key == key) return false;
        for (std::size_t i = 0; i < n; ++i)
            if (bit_of(other.key.data(), i) != bit_of(key.data(), i)) return false;
        if (n > 0 && sib.front().empty()) return false;   // as in verify
        start = leaf_rec(other);
    } else if (!root.empty()) {
        // The empty node stands only beside a subtree of two and more entries:
        // one entry would have risen into its parent's place as the leaf.
        if (n == 0 || sib.front().count < 2) return false;
    }
    const auto top = climb(start, key.data(), sib);
    return top.has_value() && *top == root;
}

std::optional<uint64_t> KeyedTree::index_of(const KeyedEntry& entry, const KeyedProof& proof,
                                            std::size_t key_bits) noexcept {
    if (!valid_key_bits(key_bits) || entry.key.size() != key_bits / 8) return std::nullopt;
    const auto& sib = proof.siblings;
    const std::size_t n = sib.size();
    if (n > key_bits) return std::nullopt;
    uint64_t sum = 0;
    for (std::size_t i = 0; i < n; ++i) {
        if (!bit_of(entry.key.data(), n - 1 - i)) continue;   // the sibling is on the right
        if (sum > std::numeric_limits<uint64_t>::max() - sib[i].count) return std::nullopt;
        sum += sib[i].count;
    }
    return sum;
}

// ── Building ──────────────────────────────────────────────────────────────────

KeyedTree::KeyedTree(std::vector<KeyedEntry> entries, std::size_t key_bits)
    : key_bits_(key_bits), key_bytes_(key_bits / 8) {
    if (!valid_key_bits(key_bits))
        throw InvalidArgumentError("KeyedTree: key_bits must be a positive multiple of 8, got " +
                                   std::to_string(key_bits));
    for (const auto& e : entries)
        if (e.key.size() != key_bytes_)
            throw InvalidArgumentError("KeyedTree: a key of " + std::to_string(e.key.size()) +
                                       " bytes in a tree of " + std::to_string(key_bytes_));
    std::sort(entries.begin(), entries.end(),
              [](const KeyedEntry& a, const KeyedEntry& b) { return a.key < b.key; });
    for (std::size_t i = 1; i < entries.size(); ++i)
        if (entries[i - 1].key == entries[i].key)
            throw InvalidArgumentError("KeyedTree: a key repeats — one key stands once");

    const uint64_t n = entries.size();
    keys_.reserve(n * key_bytes_);
    values_.reserve(n);
    for (auto& e : entries) {
        keys_.insert(keys_.end(), e.key.begin(), e.key.end());
        values_.push_back(e.value);
    }
    entries.clear();
    entries.shrink_to_fit();

    if (n == 0) return;                       // the empty node: zero hash, count 0
    branches_.reserve(n - 1);
    root_ref_ = build(0, n, 0, root_);
}

// The subtree over sorted entries [lo, hi) that heads at depth `depth`: its
// reference, and in `head` the node at that depth.
uint64_t KeyedTree::build(uint64_t lo, uint64_t hi, uint64_t depth, KeyedRec& head) {
    if (hi - lo == 1) {
        head = head_of(kLeaf | lo);
        return kLeaf | lo;
    }
    // A sorted range shares the prefix of its first and last keys; past it
    // the entries with bit 0 come first.
    const uint64_t bit = first_diff_bit(key_at(lo), key_at(hi - 1), key_bytes_);
    uint64_t a = lo, b = hi;                  // first place in [lo, hi) with the bit set
    while (a < b) {
        const uint64_t mid = a + (b - a) / 2;
        if (bit_of(key_at(mid), bit)) b = mid; else a = mid + 1;
    }
    const uint64_t mid = a;

    const uint64_t self = branches_.size();
    branches_.push_back(Branch{});
    KeyedRec l{}, r{};
    const uint64_t lref = build(lo, mid, bit + 1, l);
    const uint64_t rref = build(mid, hi, bit + 1, r);

    Branch& br  = branches_[self];
    br.first    = lo;
    br.bit      = bit;
    br.child[0] = lref;
    br.child[1] = rref;
    KeyedRec cur = combine(l, r);
    for (uint64_t j = bit; j > depth; --j) {  // the chain: levels bit-1 … depth
        const KeyedRec none{};
        cur = bit_of(key_at(lo), j - 1) ? combine(none, cur) : combine(cur, none);
    }
    br.top = cur;
    head   = cur;
    return self;
}

KeyedEntry KeyedTree::entry_at(uint64_t place) const {
    const uint8_t* k = key_at(place);
    return KeyedEntry{std::vector<uint8_t>(k, k + key_bytes_), values_[place]};
}

KeyedRec KeyedTree::head_of(uint64_t ref) const noexcept {
    if ((ref & kLeaf) == 0) return branches_[ref].top;
    const uint64_t place = ref & ~kLeaf;
    std::vector<uint8_t> buf;
    buf.reserve(1 + key_bytes_ + 32);
    buf.push_back(kLeafTag);
    buf.insert(buf.end(), key_at(place), key_at(place) + key_bytes_);
    buf.insert(buf.end(), values_[place].bytes.begin(), values_[place].bytes.end());
    return KeyedRec{Crypto::hash(buf.data(), buf.size()), 1};
}

// The node at `depth` on the branch's chain, depth in [head depth, b.bit].
KeyedRec KeyedTree::chain_rec(const Branch& b, uint64_t depth) const noexcept {
    KeyedRec cur = combine(head_of(b.child[0]), head_of(b.child[1]));
    for (uint64_t j = b.bit; j > depth; --j) {
        const KeyedRec none{};
        cur = bit_of(key_at(b.first), j - 1) ? combine(none, cur) : combine(cur, none);
    }
    return cur;
}

// ── Queries ───────────────────────────────────────────────────────────────────

std::optional<KeyedProof> KeyedTree::prove(const std::vector<uint8_t>& key) const {
    if (key.size() != key_bytes_)
        throw InvalidArgumentError("KeyedTree::prove: a key of another length");
    if (values_.empty()) return std::nullopt;
    std::vector<KeyedRec> down;               // siblings from the root down
    uint64_t ref = root_ref_, depth = 0;
    while ((ref & kLeaf) == 0) {
        const Branch& b = branches_[ref];
        down.resize(down.size() + (b.bit - depth));   // the chain: empty siblings
        const bool dir = bit_of(key.data(), b.bit);
        down.push_back(head_of(b.child[dir ? 0 : 1]));
        ref   = b.child[dir ? 1 : 0];
        depth = b.bit + 1;
    }
    // A key that is not here left the path somewhere on a chain, and the
    // descent ends at another key.
    if (std::memcmp(key_at(ref & ~kLeaf), key.data(), key_bytes_) != 0) return std::nullopt;
    std::reverse(down.begin(), down.end());
    return KeyedProof{std::move(down)};
}

KeyedAbsence KeyedTree::prove_absent(const std::vector<uint8_t>& key) const {
    if (key.size() != key_bytes_)
        throw InvalidArgumentError("KeyedTree::prove_absent: a key of another length");
    if (values_.empty()) return KeyedAbsence{};        // the empty node, no siblings
    std::vector<KeyedRec> down;
    uint64_t ref = root_ref_, depth = 0;
    while ((ref & kLeaf) == 0) {
        const Branch& b = branches_[ref];
        for (uint64_t j = depth; j < b.bit; ++j) {
            if (bit_of(key.data(), j) != bit_of(key_at(b.first), j)) {
                // Off the chain at level j: the key's side at depth j + 1 is
                // the empty node, beside it the chain goes on.
                down.push_back(chain_rec(b, j + 1));
                std::reverse(down.begin(), down.end());
                return KeyedAbsence{std::nullopt, std::move(down)};
            }
            down.push_back(KeyedRec{});
        }
        const bool dir = bit_of(key.data(), b.bit);
        down.push_back(head_of(b.child[dir ? 0 : 1]));
        ref   = b.child[dir ? 1 : 0];
        depth = b.bit + 1;
    }
    const uint64_t place = ref & ~kLeaf;
    if (std::memcmp(key_at(place), key.data(), key_bytes_) == 0)
        throw InvalidArgumentError("KeyedTree::prove_absent: the key is in the tree");
    std::reverse(down.begin(), down.end());
    return KeyedAbsence{entry_at(place), std::move(down)};
}

std::pair<KeyedEntry, KeyedProof> KeyedTree::at(uint64_t index) const {
    if (index >= values_.size())
        throw InvalidArgumentError("KeyedTree::at: place " + std::to_string(index) +
                                   " of " + std::to_string(values_.size()));
    // Leaves stand in ascending key order, so the place is the sorted place.
    KeyedEntry e = entry_at(index);
    auto proof = prove(e.key);
    return {std::move(e), std::move(*proof)};
}

KeyedRec KeyedTree::node(const std::vector<bool>& prefix) const {
    if (prefix.size() > key_bits_)
        throw InvalidArgumentError("KeyedTree::node: a prefix longer than the key");
    if (values_.empty()) return KeyedRec{};
    const uint64_t t = prefix.size();
    uint64_t ref = root_ref_, depth = 0;
    for (;;) {
        if (ref & kLeaf) {
            // One entry: the leaf at any depth, if its key goes on with the prefix.
            const uint8_t* k = key_at(ref & ~kLeaf);
            for (uint64_t j = depth; j < t; ++j)
                if (bit_of(k, j) != prefix[j]) return KeyedRec{};
            return head_of(ref);
        }
        const Branch& b = branches_[ref];
        const uint64_t stop = std::min<uint64_t>(t, b.bit);
        for (uint64_t j = depth; j < stop; ++j)
            if (bit_of(key_at(b.first), j) != prefix[j]) return KeyedRec{};
        if (t <= b.bit) return t == depth ? b.top : chain_rec(b, t);
        ref   = b.child[prefix[b.bit] ? 1 : 0];
        depth = b.bit + 1;
    }
}

} // namespace blockchain
