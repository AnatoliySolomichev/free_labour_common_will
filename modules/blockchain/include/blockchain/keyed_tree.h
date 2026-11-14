#pragma once

#include "types.h"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <utility>
#include <vector>

namespace blockchain {

// Keyed tree (blockchain.md §5.5): a binary tree whose leaf places are given by
// the bits of their keys. One key stands once; the same set of entries gives the
// same root whoever builds it and in whatever order the entries come; every node
// carries the number of leaves under it, so the root names an exact count.
//
// Nodes over a set S of entries at depth d:
//   no entry   — the empty node: 32 zero bytes, count 0;
//   one entry  — the leaf: H(0x02 ‖ key ‖ value), count 1, at whatever depth;
//   two or more — H(0x03 ‖ L.hash ‖ be64(L.count) ‖ R.hash ‖ be64(R.count)),
//                 count L.count + R.count; L — over the entries whose bit d is 0.
// Bit 0 is the most significant bit of the first key byte. H is Crypto::hash.
//
// Used by the person's summary (key — the node number, 32 bits) and by the cut
// (key — the hash of the chain's root key, 256 bits).

// A node: hash and the number of leaves under it.
struct KeyedRec {
    Hash     hash{};      // zero for the empty node
    uint64_t count = 0;

    bool empty() const noexcept { return count == 0; }
    bool operator==(const KeyedRec& o) const noexcept;
    bool operator!=(const KeyedRec& o) const noexcept { return !(*this == o); }
};

// An entry: a key of key_bits / 8 bytes and a 32-byte value.
struct KeyedEntry {
    std::vector<uint8_t> key;
    Hash                 value;

    bool operator==(const KeyedEntry& o) const noexcept {
        return key == o.key && value == o.value;
    }
    bool operator!=(const KeyedEntry& o) const noexcept { return !(*this == o); }
};

// The path of a leaf: its siblings from the leaf up to the root. Directions are
// not stored — the bits of the leaf's own key give them: at level j (from the
// root) the leaf goes left when bit j is 0. The leaf's depth is siblings.size().
struct KeyedProof {
    std::vector<KeyedRec> siblings;          // from the leaf to the root

    bool operator==(const KeyedProof& o) const noexcept { return siblings == o.siblings; }
    bool operator!=(const KeyedProof& o) const noexcept { return !(*this == o); }
};

// Absence of a key: the descent by its bits stopped at a leaf with another key,
// or at the empty node.
struct KeyedAbsence {
    std::optional<KeyedEntry> other;         // the leaf with another key; none — the empty node
    std::vector<KeyedRec>     siblings;      // from the stopping point to the root

    bool operator==(const KeyedAbsence& o) const noexcept {
        return other == o.other && siblings == o.siblings;
    }
    bool operator!=(const KeyedAbsence& o) const noexcept { return !(*this == o); }
};

class KeyedTree {
public:
    // Throws: InvalidArgumentError (key_bits not a positive multiple of 8, a key
    //         of another length, a repeated key).
    KeyedTree(std::vector<KeyedEntry> entries, std::size_t key_bits);

    KeyedRec    root() const noexcept { return root_; }
    std::size_t size() const noexcept { return values_.size(); }

    // The path of the key's leaf; none when the key is not in the tree.
    // Throws: InvalidArgumentError (a key of another length).
    std::optional<KeyedProof> prove(const std::vector<uint8_t>& key) const;

    // Throws: InvalidArgumentError, if the key is in the tree or is of another length.
    KeyedAbsence prove_absent(const std::vector<uint8_t>& key) const;

    // The entry at place `index` — the number of entries with a smaller key —
    // and its path.
    // Throws: InvalidArgumentError, if index >= size().
    std::pair<KeyedEntry, KeyedProof> at(uint64_t index) const;

    // The node over the entries whose keys begin with `prefix` (bits from the
    // root), at depth prefix.size(). An empty prefix — the root. A prefix that
    // goes past a leaf gives that leaf, if its key goes on with the prefix, and
    // the empty node otherwise: a single entry is a leaf at any depth.
    // Throws: InvalidArgumentError (a prefix longer than key_bits).
    KeyedRec node(const std::vector<bool>& prefix) const;

    // Checks without the tree: what a reader uses.
    static KeyedRec leaf_rec(const KeyedEntry& entry) noexcept;
    // The parent of two children (the formula for two and more entries). The
    // caller keeps the shape: a node over one entry is the leaf itself.
    // The count wraps past 2^64; verify and verify_absent refuse such sums.
    static KeyedRec combine(const KeyedRec& left, const KeyedRec& right) noexcept;
    static bool verify(const KeyedEntry& entry, const KeyedProof& proof,
                       const KeyedRec& root, std::size_t key_bits) noexcept;
    static bool verify_absent(const std::vector<uint8_t>& key, const KeyedAbsence& absence,
                              const KeyedRec& root, std::size_t key_bits) noexcept;
    // The place of the entry: the sum of the counts of the siblings that stand
    // on its left — at the levels where its key's bit is 1. Does not check the
    // path against a root: verify does. None for a malformed path.
    static std::optional<uint64_t> index_of(const KeyedEntry& entry, const KeyedProof& proof,
                                            std::size_t key_bits) noexcept;

private:
    // A node of two and more entries that splits on bit `bit` (and stands at
    // depth `bit`). Between it and its parent branch lies a chain of nodes with
    // an empty sibling each: its entries share bits [parent.bit + 1, bit).
    struct Branch {
        KeyedRec top;        // the node at the head of the chain: depth parent.bit + 1, 0 at the root
        uint64_t first = 0;  // sorted place of its first entry
        uint64_t bit   = 0;
        uint64_t child[2]{}; // kLeaf | sorted place, or a branch number
    };
    static constexpr uint64_t kLeaf = uint64_t{1} << 63;

    std::size_t          key_bits_  = 0;
    std::size_t          key_bytes_ = 0;
    std::vector<uint8_t> keys_;      // sorted by key, key_bytes_ each
    std::vector<Hash>    values_;
    std::vector<Branch>  branches_;
    uint64_t             root_ref_  = 0;
    KeyedRec             root_;

    const uint8_t* key_at(uint64_t place) const noexcept {
        return keys_.data() + place * key_bytes_;
    }
    KeyedEntry entry_at(uint64_t place) const;
    KeyedRec   head_of(uint64_t ref) const noexcept;
    KeyedRec   chain_rec(const Branch& b, uint64_t depth) const noexcept;
    uint64_t   build(uint64_t lo, uint64_t hi, uint64_t depth, KeyedRec& head);
};

} // namespace blockchain
