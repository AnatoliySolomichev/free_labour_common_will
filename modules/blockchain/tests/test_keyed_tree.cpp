#include "blockchain/keyed_tree.h"
#include "blockchain/crypto.h"
#include "blockchain/errors.h"
#include "blockchain/serializer.h"

#include <gtest/gtest.h>

#include <algorithm>
#include <cstdio>
#include <limits>
#include <set>
#include <string>

using namespace blockchain;

namespace {

Hash filled(uint8_t b) {
    Hash h;
    h.bytes.fill(b);
    return h;
}

std::vector<uint8_t> k32(uint32_t x) {
    return {static_cast<uint8_t>(x >> 24), static_cast<uint8_t>(x >> 16),
            static_cast<uint8_t>(x >> 8), static_cast<uint8_t>(x)};
}

std::string hex(const Hash& h) {
    std::string s;
    char buf[3];
    for (uint8_t b : h.bytes) { std::snprintf(buf, sizeof buf, "%02x", b); s += buf; }
    return s;
}

Hash hash_bytes(const std::vector<uint8_t>& b) { return Crypto::hash(b.data(), b.size()); }

// A deterministic stream of keys and values: H(tag ‖ seed ‖ i).
Hash stream(uint8_t tag, uint64_t seed, uint64_t i) {
    std::vector<uint8_t> b{tag};
    for (int s = 56; s >= 0; s -= 8) b.push_back(static_cast<uint8_t>(seed >> s));
    for (int s = 56; s >= 0; s -= 8) b.push_back(static_cast<uint8_t>(i >> s));
    return hash_bytes(b);
}

// n entries with distinct random keys of key_bytes bytes.
std::vector<KeyedEntry> random_entries(std::size_t n, std::size_t key_bytes, uint64_t seed) {
    std::vector<KeyedEntry> out;
    std::set<std::vector<uint8_t>> seen;
    for (uint64_t i = 0; out.size() < n; ++i) {
        const Hash k = stream('k', seed, i);
        std::vector<uint8_t> key(k.bytes.begin(), k.bytes.begin() + key_bytes);
        if (!seen.insert(key).second) continue;
        out.push_back(KeyedEntry{std::move(key), stream('v', seed, i)});
    }
    return out;
}

// 32-bit keys crowded near a few bases: long shared prefixes, long chains.
std::vector<KeyedEntry> crowded_entries(std::size_t n, uint64_t seed) {
    const uint32_t bases[] = {0x00000000u, 0x7FFFFFF0u, 0x80000000u, 0xFFFFFF00u};
    std::vector<KeyedEntry> out;
    std::set<uint32_t> seen;
    for (uint64_t i = 0; out.size() < n; ++i) {
        const Hash r = stream('c', seed, i);
        const uint32_t key = bases[r.bytes[0] % 4] + (r.bytes[1] % 64);
        if (!seen.insert(key).second) continue;
        out.push_back(KeyedEntry{k32(key), stream('v', seed, i)});
    }
    return out;
}

std::vector<KeyedEntry> sorted(std::vector<KeyedEntry> v) {
    std::sort(v.begin(), v.end(),
              [](const KeyedEntry& a, const KeyedEntry& b) { return a.key < b.key; });
    return v;
}

bool bit(const std::vector<uint8_t>& k, std::size_t i) {
    return ((k[i / 8] >> (7 - i % 8)) & 1u) != 0;
}

std::vector<bool> bits(const std::vector<uint8_t>& k, std::size_t n) {
    std::vector<bool> out;
    for (std::size_t i = 0; i < n; ++i) out.push_back(bit(k, i));
    return out;
}

// The definition once more (blockchain.md §5.5), written straight from the
// table and without the tree: a second implementation must give the same root.
KeyedRec by_definition(const std::vector<KeyedEntry>& s, std::size_t d) {
    if (s.empty()) return KeyedRec{};
    if (s.size() == 1) return KeyedTree::leaf_rec(s[0]);
    std::vector<KeyedEntry> l, r;
    for (const auto& e : s) (bit(e.key, d) ? r : l).push_back(e);
    return KeyedTree::combine(by_definition(l, d + 1), by_definition(r, d + 1));
}

KeyedRec node_by_definition(const std::vector<KeyedEntry>& all, const std::vector<bool>& prefix) {
    std::vector<KeyedEntry> s;
    for (const auto& e : all)
        if (bits(e.key, prefix.size()) == prefix) s.push_back(e);
    return by_definition(s, prefix.size());
}

const KeyedRec kEmpty{};

} // namespace

// ── Shapes ────────────────────────────────────────────────────────────────────

TEST(KeyedTree, EmptyTree) {
    KeyedTree t({}, 32);
    EXPECT_EQ(t.size(), 0u);
    EXPECT_TRUE(t.root().empty());
    EXPECT_EQ(t.root(), kEmpty);
    EXPECT_EQ(t.root().hash, Hash::zero());
    EXPECT_FALSE(t.prove(k32(5)).has_value());
    EXPECT_THROW(t.at(0), InvalidArgumentError);
    EXPECT_EQ(t.node({}), kEmpty);
    EXPECT_EQ(t.node({true, false}), kEmpty);

    // The absence of any key: the empty node, no siblings.
    const KeyedAbsence a = t.prove_absent(k32(5));
    EXPECT_FALSE(a.other.has_value());
    EXPECT_TRUE(a.siblings.empty());
    EXPECT_TRUE(KeyedTree::verify_absent(k32(5), a, t.root(), 32));
    EXPECT_TRUE(KeyedTree::verify_absent(k32(0xFFFFFFFF), a, t.root(), 32));
}

TEST(KeyedTree, OneEntryIsTheRootLeaf) {
    const KeyedEntry e{k32(0x80000001), filled(0x11)};
    KeyedTree t({e}, 32);
    EXPECT_EQ(t.size(), 1u);
    EXPECT_EQ(t.root(), KeyedTree::leaf_rec(e));
    EXPECT_EQ(t.root().count, 1u);

    const auto p = t.prove(e.key);
    ASSERT_TRUE(p.has_value());
    EXPECT_TRUE(p->siblings.empty());
    EXPECT_TRUE(KeyedTree::verify(e, *p, t.root(), 32));
    EXPECT_EQ(KeyedTree::index_of(e, *p, 32), 0u);
    const auto [got, path] = t.at(0);
    EXPECT_EQ(got, e);
    EXPECT_EQ(path, *p);

    // A single entry is a leaf at any depth: node by its prefix is the leaf.
    EXPECT_EQ(t.node({}), t.root());
    EXPECT_EQ(t.node({true}), t.root());
    EXPECT_EQ(t.node({false}), kEmpty);
    EXPECT_EQ(t.node(bits(e.key, 32)), t.root());
}

TEST(KeyedTree, TwoEntriesWithDifferentFirstBit) {
    const KeyedEntry a{k32(0x12345678), filled(0x11)};   // bit 0 = 0
    const KeyedEntry b{k32(0x92345678), filled(0x22)};   // bit 0 = 1
    KeyedTree t({b, a}, 32);
    const KeyedRec la = KeyedTree::leaf_rec(a), lb = KeyedTree::leaf_rec(b);
    EXPECT_EQ(t.root(), KeyedTree::combine(la, lb));
    EXPECT_EQ(t.root().count, 2u);
    EXPECT_EQ(t.node({false}), la);
    EXPECT_EQ(t.node({true}), lb);

    const auto pa = t.prove(a.key), pb = t.prove(b.key);
    ASSERT_TRUE(pa && pb);
    EXPECT_EQ(pa->siblings, std::vector<KeyedRec>{lb});
    EXPECT_EQ(pb->siblings, std::vector<KeyedRec>{la});
    EXPECT_TRUE(KeyedTree::verify(a, *pa, t.root(), 32));
    EXPECT_TRUE(KeyedTree::verify(b, *pb, t.root(), 32));
    EXPECT_EQ(KeyedTree::index_of(a, *pa, 32), 0u);
    EXPECT_EQ(KeyedTree::index_of(b, *pb, 32), 1u);
}

// Two keys sharing their first 31 bits: the split is at bit 31, the leaves
// stand at depth 32, and above the split stands a chain of 31 nodes with an
// empty sibling each.
TEST(KeyedTree, TwoEntriesSharing31BitsHangUnderAChain) {
    for (uint32_t base : {0x00000000u, 0xFFFFFFFEu, 0x5A5A5A5Au}) {
        const KeyedEntry a{k32(base), filled(0x11)};
        const KeyedEntry b{k32(base + 1), filled(0x22)};
        KeyedTree t({a, b}, 32);

        KeyedRec want = KeyedTree::combine(KeyedTree::leaf_rec(a), KeyedTree::leaf_rec(b));
        for (std::size_t j = 31; j-- > 0;)
            want = bit(a.key, j) ? KeyedTree::combine(kEmpty, want) : KeyedTree::combine(want, kEmpty);
        EXPECT_EQ(t.root(), want);
        EXPECT_EQ(t.root().count, 2u);

        const auto pa = t.prove(a.key);
        ASSERT_TRUE(pa.has_value());
        ASSERT_EQ(pa->siblings.size(), 32u);
        EXPECT_EQ(pa->siblings[0], KeyedTree::leaf_rec(b));
        for (std::size_t i = 1; i < 32; ++i) EXPECT_TRUE(pa->siblings[i].empty()) << i;
        EXPECT_TRUE(KeyedTree::verify(a, *pa, t.root(), 32));
        EXPECT_EQ(KeyedTree::index_of(a, *pa, 32), 0u);

        const auto pb = t.prove(b.key);
        ASSERT_TRUE(pb.has_value());
        EXPECT_TRUE(KeyedTree::verify(b, *pb, t.root(), 32));
        EXPECT_EQ(KeyedTree::index_of(b, *pb, 32), 1u);

        // Every node of the chain is the pair below it.
        for (std::size_t d = 0; d <= 31; ++d)
            EXPECT_EQ(t.node(bits(a.key, d)).count, 2u) << d;
        EXPECT_EQ(t.node(bits(a.key, 31)),
                  KeyedTree::combine(KeyedTree::leaf_rec(a), KeyedTree::leaf_rec(b)));
    }
}

TEST(KeyedTree, RootDoesNotDependOnOrder) {
    auto entries = random_entries(200, 32, 1);
    const KeyedRec root = KeyedTree(entries, 256).root();
    std::reverse(entries.begin(), entries.end());
    EXPECT_EQ(KeyedTree(entries, 256).root(), root);
    for (uint64_t round = 0; round < 5; ++round) {
        // A deterministic shuffle: sort by a hash of the round and the value.
        std::sort(entries.begin(), entries.end(), [&](const KeyedEntry& x, const KeyedEntry& y) {
            return stream('s', round, x.value.bytes[0] * 256u + x.value.bytes[1]).bytes <
                   stream('s', round, y.value.bytes[0] * 256u + y.value.bytes[1]).bytes;
        });
        EXPECT_EQ(KeyedTree(entries, 256).root(), root) << round;
    }
    EXPECT_EQ(KeyedTree(sorted(entries), 256).root(), root);
}

// The tree agrees with the definition read literally: on random and on
// crowded keys, at the root and at nodes under random prefixes.
TEST(KeyedTree, RootAndNodesMatchTheDefinition) {
    for (std::size_t n : {0u, 1u, 2u, 3u, 5u, 17u, 64u}) {
        for (uint64_t seed = 0; seed < 3; ++seed) {
            const auto r256 = random_entries(n, 32, 100 + seed);
            const auto r32  = random_entries(n, 4, 200 + seed);
            const auto c32  = crowded_entries(n, 300 + seed);
            const std::pair<const std::vector<KeyedEntry>*, std::size_t> sets[] = {
                {&r256, 256}, {&r32, 32}, {&c32, 32}};
            for (const auto& [set, kb] : sets) {
                KeyedTree t(*set, kb);
                EXPECT_EQ(t.root(), by_definition(*set, 0)) << "n=" << n;
                EXPECT_EQ(t.root().count, n);
                for (uint64_t i = 0; i < 20; ++i) {
                    const Hash r = stream('p', seed * 1000 + n, i);
                    std::vector<bool> prefix;
                    const std::size_t len = r.bytes[0] % (kb + 1);
                    for (std::size_t j = 0; j < len; ++j)
                        prefix.push_back(((r.bytes[1 + (j / 8) % 31] >> (j % 8)) & 1u) != 0);
                    EXPECT_EQ(t.node(prefix), node_by_definition(*set, prefix));
                }
                // Along the path of an existing key the nodes are never empty.
                if (n > 0) {
                    const auto& k = (*set)[0].key;
                    for (std::size_t d = 0; d <= kb; d += 3)
                        EXPECT_EQ(t.node(bits(k, d)), node_by_definition(*set, bits(k, d)));
                }
            }
        }
    }
}

// Roots computed by a second implementation (Python, hashlib.blake2b with
// digest_size=32) from the definition alone; also in blockchain.md §5.5.
TEST(KeyedTree, KnownRoots) {
    EXPECT_EQ(hex(KeyedTree({}, 32).root().hash),
              "0000000000000000000000000000000000000000000000000000000000000000");
    {
        KeyedTree t({KeyedEntry{k32(0x00000001), filled(0x11)}}, 32);
        EXPECT_EQ(t.root().count, 1u);
        EXPECT_EQ(hex(t.root().hash),
                  "d088d896c7891dbd5bb2ca859412bf7ae0c5e987fe3c499f3a0f7dec6fda6a21");
    }
    {
        KeyedTree t({KeyedEntry{k32(0x00000001), filled(0x11)},
                     KeyedEntry{k32(0x00000002), filled(0x22)},
                     KeyedEntry{k32(0x80000000), filled(0x33)}}, 32);
        EXPECT_EQ(t.root().count, 3u);
        EXPECT_EQ(hex(t.root().hash),
                  "480a04e911c7dd5d51bbdc1e0f4bba17d428e32c41d21be96bc8867743ff5bc1");
    }
    {
        KeyedTree t({KeyedEntry{k32(0x00000000), filled(0x11)},
                     KeyedEntry{k32(0x00000001), filled(0x22)}}, 32);
        EXPECT_EQ(hex(t.root().hash),
                  "4c84788482faada58c9b55ae445c7137e73c9496aff210fbca7077a9f455e98f");
    }
    {
        std::vector<KeyedEntry> five;
        for (uint8_t i = 0; i < 5; ++i) {
            const Hash k = hash_bytes({i});
            five.push_back(KeyedEntry{std::vector<uint8_t>(k.bytes.begin(), k.bytes.end()),
                                      hash_bytes({static_cast<uint8_t>(100 + i)})});
        }
        KeyedTree t(five, 256);
        EXPECT_EQ(t.root().count, 5u);
        EXPECT_EQ(hex(t.root().hash),
                  "c22cc4e7207e777a56694970966657834d77b51736579edaa7f8ef95155953c7");
    }
}

// ── Paths, places, leaves by place ────────────────────────────────────────────

TEST(KeyedTree, EveryLeafProvesItsPlace) {
    for (std::size_t n : {1u, 2u, 3u, 100u, 10000u}) {
        const auto entries = random_entries(n, 32, 7 + n);
        KeyedTree t(entries, 256);
        EXPECT_EQ(t.size(), n);
        EXPECT_EQ(t.root().count, n);
        const auto in_order = sorted(entries);
        for (uint64_t i = 0; i < n; ++i) {
            const KeyedEntry& e = in_order[i];
            const auto p = t.prove(e.key);
            ASSERT_TRUE(p.has_value());
            ASSERT_TRUE(KeyedTree::verify(e, *p, t.root(), 256)) << "n=" << n << " i=" << i;
            ASSERT_EQ(KeyedTree::index_of(e, *p, 256), i);
            const auto [got, path] = t.at(i);
            ASSERT_EQ(got, e);
            ASSERT_EQ(path, *p);
        }
        EXPECT_THROW(t.at(n), InvalidArgumentError);
    }
}

// The person's summary: 32-bit node numbers, crowded at the top of the tree.
TEST(KeyedTree, NodeNumberKeysProve) {
    std::vector<KeyedEntry> entries;
    for (uint32_t node : {0u, 1u, 2u, 5u, 6u, 1000u, 0x7FFFFFFEu, 0x7FFFFFFFu, 0xFFFFFFFEu})
        entries.push_back(KeyedEntry{k32(node), stream('n', 0, node)});
    KeyedTree t(entries, 32);
    EXPECT_EQ(t.root(), by_definition(entries, 0));
    const auto in_order = sorted(entries);
    for (uint64_t i = 0; i < in_order.size(); ++i) {
        const auto p = t.prove(in_order[i].key);
        ASSERT_TRUE(p.has_value());
        EXPECT_TRUE(KeyedTree::verify(in_order[i], *p, t.root(), 32));
        EXPECT_EQ(KeyedTree::index_of(in_order[i], *p, 32), i);
    }
    EXPECT_FALSE(t.prove(k32(3)).has_value());
    EXPECT_FALSE(t.prove(k32(0x7FFFFFFD)).has_value());
}

TEST(KeyedTree, TamperedPathsAreRefused) {
    const auto entries = crowded_entries(40, 9);
    KeyedTree t(entries, 32);
    for (const KeyedEntry& e : entries) {
        const KeyedProof p = *t.prove(e.key);
        ASSERT_TRUE(KeyedTree::verify(e, p, t.root(), 32));

        KeyedEntry v = e;  v.value.bytes[31] ^= 1;
        EXPECT_FALSE(KeyedTree::verify(v, p, t.root(), 32));
        KeyedEntry k = e;  k.key[3] ^= 0x01;
        EXPECT_FALSE(KeyedTree::verify(k, p, t.root(), 32));
        k = e;             k.key[0] ^= 0x80;
        EXPECT_FALSE(KeyedTree::verify(k, p, t.root(), 32));

        for (std::size_t i = 0; i < p.siblings.size(); ++i) {
            KeyedProof h = p;  h.siblings[i].hash.bytes[i % 32] ^= 0x40;
            EXPECT_FALSE(KeyedTree::verify(e, h, t.root(), 32)) << "hash " << i;
            KeyedProof c = p;  c.siblings[i].count += 1;
            EXPECT_FALSE(KeyedTree::verify(e, c, t.root(), 32)) << "count+ " << i;
            if (p.siblings[i].count > 1) {
                KeyedProof d = p;  d.siblings[i].count -= 1;
                EXPECT_FALSE(KeyedTree::verify(e, d, t.root(), 32)) << "count- " << i;
            }
            if (i + 1 < p.siblings.size() && p.siblings[i] != p.siblings[i + 1]) {
                KeyedProof s = p;  std::swap(s.siblings[i], s.siblings[i + 1]);
                EXPECT_FALSE(KeyedTree::verify(e, s, t.root(), 32)) << "swap " << i;
            }
        }
        if (!p.siblings.empty()) {
            KeyedProof r = p;  std::reverse(r.siblings.begin(), r.siblings.end());
            if (r != p) { EXPECT_FALSE(KeyedTree::verify(e, r, t.root(), 32)); }
            KeyedProof shorter = p;  shorter.siblings.pop_back();
            EXPECT_FALSE(KeyedTree::verify(e, shorter, t.root(), 32));
        }
        KeyedProof longer = p;  longer.siblings.push_back(kEmpty);
        EXPECT_FALSE(KeyedTree::verify(e, longer, t.root(), 32));
        // The right path against another root.
        KeyedRec other = t.root();  other.count += 1;
        EXPECT_FALSE(KeyedTree::verify(e, p, other, 32));
        // The right path with another key width.
        EXPECT_FALSE(KeyedTree::verify(e, p, t.root(), 64));
    }
}

// A tree put together by hand with combine, where a leaf hangs under another
// key's prefix: its own bits lead the check elsewhere.
TEST(KeyedTree, ALeafOutOfItsPlaceIsRefused) {
    const KeyedEntry a{k32(0x00000000), filled(0x11)};   // 00…
    const KeyedEntry b{k32(0x40000000), filled(0x22)};   // 01…
    const KeyedEntry c{k32(0x80000000), filled(0x33)};   // 1…
    const KeyedRec la = KeyedTree::leaf_rec(a), lb = KeyedTree::leaf_rec(b),
                   lc = KeyedTree::leaf_rec(c);
    EXPECT_EQ(KeyedTree({a, b, c}, 32).root(), KeyedTree::combine(KeyedTree::combine(la, lb), lc));

    // c put at 01, b put at 1.
    const KeyedRec forged = KeyedTree::combine(KeyedTree::combine(la, lc), lb);
    EXPECT_FALSE(KeyedTree::verify(c, KeyedProof{{la, lb}}, forged, 32));
    EXPECT_FALSE(KeyedTree::verify(b, KeyedProof{{KeyedTree::combine(la, lc)}}, forged, 32));
    // a stands at its own place there, and is accepted.
    EXPECT_TRUE(KeyedTree::verify(a, KeyedProof{{lc, lb}}, forged, 32));

    // a leaf one level too high: c in place of the pair under 0.
    const KeyedRec too_high = KeyedTree::combine(lc, lb);
    EXPECT_FALSE(KeyedTree::verify(c, KeyedProof{{lb}}, too_high, 32));
}

// A path whose lowest sibling is empty would make a node over one entry,
// which does not exist: the entry stands there as the leaf.
TEST(KeyedTree, ANodeOverOneEntryIsRefused) {
    const KeyedEntry a{k32(0x00000000), filled(0x11)};
    const KeyedEntry b{k32(0x80000000), filled(0x22)};
    const KeyedRec la = KeyedTree::leaf_rec(a), lb = KeyedTree::leaf_rec(b);

    const KeyedRec forged = KeyedTree::combine(la, kEmpty);      // over one entry
    EXPECT_FALSE(KeyedTree::verify(a, KeyedProof{{kEmpty}}, forged, 32));

    const KeyedRec deeper = KeyedTree::combine(KeyedTree::combine(la, kEmpty), lb);
    EXPECT_FALSE(KeyedTree::verify(a, KeyedProof{{kEmpty, lb}}, deeper, 32));
    // The honest tree of the two has a at depth 1.
    KeyedTree t({a, b}, 32);
    EXPECT_TRUE(KeyedTree::verify(a, *t.prove(a.key), t.root(), 32));
    EXPECT_EQ(t.prove(a.key)->siblings.size(), 1u);
}

TEST(KeyedTree, BadInputThrows) {
    const KeyedEntry a{k32(7), filled(0x11)};
    EXPECT_THROW(KeyedTree({a, KeyedEntry{k32(7), filled(0x22)}}, 32), InvalidArgumentError);
    EXPECT_THROW(KeyedTree({a, a}, 32), InvalidArgumentError);
    EXPECT_THROW(KeyedTree({KeyedEntry{{1, 2, 3}, filled(0)}}, 32), InvalidArgumentError);
    EXPECT_THROW(KeyedTree({a}, 31), InvalidArgumentError);
    EXPECT_THROW(KeyedTree({a}, 0), InvalidArgumentError);
    EXPECT_THROW(KeyedTree({}, 12), InvalidArgumentError);
    EXPECT_NO_THROW(KeyedTree({}, 8));

    KeyedTree t({a}, 32);
    EXPECT_THROW(t.prove({1, 2}), InvalidArgumentError);
    EXPECT_THROW(t.prove_absent({1, 2}), InvalidArgumentError);
    EXPECT_THROW(t.node(std::vector<bool>(33, false)), InvalidArgumentError);
    EXPECT_NO_THROW(t.node(std::vector<bool>(32, false)));

    // The checks refuse what does not fit the key width, without throwing.
    const KeyedProof none{};
    EXPECT_FALSE(KeyedTree::verify(a, none, t.root(), 0));
    EXPECT_FALSE(KeyedTree::verify(a, none, t.root(), 12));
    EXPECT_FALSE(KeyedTree::verify(KeyedEntry{{7}, filled(0x11)}, none, t.root(), 32));
    EXPECT_FALSE(KeyedTree::index_of(a, none, 12).has_value());
    EXPECT_FALSE(KeyedTree::verify_absent({7}, KeyedAbsence{}, t.root(), 32));
}

// ── Absence ───────────────────────────────────────────────────────────────────

TEST(KeyedTree, AbsenceAtTheEmptyNode) {
    const KeyedEntry a{k32(0x00000000), filled(0x11)};
    const KeyedEntry b{k32(0x00000001), filled(0x22)};
    KeyedTree t({a, b}, 32);

    // 1… : off the chain at once, the empty node at depth 1.
    const KeyedAbsence x = t.prove_absent(k32(0x80000000));
    EXPECT_FALSE(x.other.has_value());
    ASSERT_EQ(x.siblings.size(), 1u);
    EXPECT_EQ(x.siblings[0], t.node({false}));
    EXPECT_EQ(x.siblings[0].count, 2u);
    EXPECT_TRUE(KeyedTree::verify_absent(k32(0x80000000), x, t.root(), 32));

    // Off the chain at level 15: the empty node at depth 16.
    const auto key = k32(0x00010000);
    const KeyedAbsence y = t.prove_absent(key);
    EXPECT_FALSE(y.other.has_value());
    ASSERT_EQ(y.siblings.size(), 16u);
    EXPECT_EQ(y.siblings[0], t.node(std::vector<bool>(16, false)));
    for (std::size_t i = 1; i < 16; ++i) EXPECT_TRUE(y.siblings[i].empty());
    EXPECT_TRUE(KeyedTree::verify_absent(key, y, t.root(), 32));
    EXPECT_FALSE(t.prove(key).has_value());
}

TEST(KeyedTree, AbsenceAtAnotherLeaf) {
    const KeyedEntry a{k32(0x00000000), filled(0x11)};
    const KeyedEntry b{k32(0x80000000), filled(0x22)};
    const KeyedEntry c{k32(0xC0000000), filled(0x33)};
    KeyedTree t({a, b, c}, 32);

    const auto key = k32(0x40000000);           // 01…: the descent meets a at depth 1
    const KeyedAbsence x = t.prove_absent(key);
    ASSERT_TRUE(x.other.has_value());
    EXPECT_EQ(*x.other, a);
    ASSERT_EQ(x.siblings.size(), 1u);
    EXPECT_EQ(x.siblings[0], t.node({true}));
    EXPECT_TRUE(KeyedTree::verify_absent(key, x, t.root(), 32));

    // A one-entry tree: the root is the leaf with another key.
    KeyedTree one({b}, 32);
    const KeyedAbsence y = one.prove_absent(key);
    ASSERT_TRUE(y.other.has_value());
    EXPECT_EQ(*y.other, b);
    EXPECT_TRUE(y.siblings.empty());
    EXPECT_TRUE(KeyedTree::verify_absent(key, y, one.root(), 32));
}

TEST(KeyedTree, AbsenceOfAPresentKeyCannotBeShown) {
    const auto entries = crowded_entries(30, 11);
    KeyedTree t(entries, 32);
    const KeyedEntry& e = entries[3];
    EXPECT_THROW(t.prove_absent(e.key), InvalidArgumentError);

    // The leaf with the sought key named as «another leaf».
    const KeyedAbsence self{e, t.prove(e.key)->siblings};
    EXPECT_FALSE(KeyedTree::verify_absent(e.key, self, t.root(), 32));
    // The absence of a neighbouring key used for this one.
    for (uint32_t d : {1u, 2u, 64u, 0x100u, 0x80000000u}) {
        const uint32_t x = (uint32_t(e.key[0]) << 24 | uint32_t(e.key[1]) << 16 |
                            uint32_t(e.key[2]) << 8 | e.key[3]) ^ d;
        if (t.prove(k32(x)).has_value()) continue;
        const KeyedAbsence other = t.prove_absent(k32(x));
        EXPECT_TRUE(KeyedTree::verify_absent(k32(x), other, t.root(), 32));
        EXPECT_FALSE(KeyedTree::verify_absent(e.key, other, t.root(), 32)) << d;
    }
}

TEST(KeyedTree, TamperedAbsenceIsRefused) {
    const auto entries = crowded_entries(30, 12);
    KeyedTree t(entries, 32);
    std::size_t seen_leaf = 0, seen_empty = 0;
    for (uint32_t x = 0; x < 200; ++x) {
        const auto key = k32(0x7FFFFFC0u + x * 7);
        if (t.prove(key).has_value()) continue;
        const KeyedAbsence a = t.prove_absent(key);
        ASSERT_TRUE(KeyedTree::verify_absent(key, a, t.root(), 32));
        (a.other ? seen_leaf : seen_empty) += 1;
        for (std::size_t i = 0; i < a.siblings.size(); ++i) {
            KeyedAbsence h = a;
            if (h.siblings[i].empty()) h.siblings[i] = KeyedRec{filled(1), 1};
            else h.siblings[i].hash.bytes[0] ^= 1;
            EXPECT_FALSE(KeyedTree::verify_absent(key, h, t.root(), 32));
            KeyedAbsence c = a;  c.siblings[i].count += 1;
            EXPECT_FALSE(KeyedTree::verify_absent(key, c, t.root(), 32));
        }
        if (a.other) {
            KeyedAbsence v = a;  v.other->value.bytes[0] ^= 1;
            EXPECT_FALSE(KeyedTree::verify_absent(key, v, t.root(), 32));
            KeyedAbsence k = a;  k.other->key = key;
            EXPECT_FALSE(KeyedTree::verify_absent(key, k, t.root(), 32));
            KeyedAbsence gone = a;  gone.other.reset();
            EXPECT_FALSE(KeyedTree::verify_absent(key, gone, t.root(), 32));
        } else {
            KeyedAbsence planted = a;  planted.other = KeyedEntry{k32(0), filled(5)};
            EXPECT_FALSE(KeyedTree::verify_absent(key, planted, t.root(), 32));
        }
    }
    EXPECT_GT(seen_leaf, 0u);
    EXPECT_GT(seen_empty, 0u);

    // The empty node beside a lone leaf: such a node does not exist.
    const KeyedEntry c{k32(0x80000000), filled(0x33)};
    const KeyedRec forged = KeyedTree::combine(kEmpty, KeyedTree::leaf_rec(c));
    const KeyedAbsence beside{std::nullopt, {KeyedTree::leaf_rec(c)}};
    EXPECT_FALSE(KeyedTree::verify_absent(k32(0x00000001), beside, forged, 32));
    // A non-empty root, but no siblings at all.
    EXPECT_FALSE(KeyedTree::verify_absent(k32(1), KeyedAbsence{}, t.root(), 32));
    // An empty tree's absence claims nothing about a non-empty one, and back.
    KeyedTree empty({}, 32);
    EXPECT_FALSE(KeyedTree::verify_absent(k32(1), KeyedAbsence{c, {}}, empty.root(), 32));
}

TEST(KeyedTree, AbsenceOfRandomKeys) {
    const auto entries = random_entries(1000, 32, 13);
    KeyedTree t(entries, 256);
    std::size_t leaf = 0, none = 0;
    for (uint64_t i = 0; i < 500; ++i) {
        const Hash k = stream('a', 13, i);
        const std::vector<uint8_t> key(k.bytes.begin(), k.bytes.end());
        const KeyedAbsence a = t.prove_absent(key);
        ASSERT_TRUE(KeyedTree::verify_absent(key, a, t.root(), 256)) << i;
        (a.other ? leaf : none) += 1;
        EXPECT_FALSE(KeyedTree::verify(KeyedEntry{key, filled(0)}, KeyedProof{a.siblings},
                                       t.root(), 256));
    }
    EXPECT_GT(leaf, 0u);
    EXPECT_GT(none, 0u);
}

// ── Count ─────────────────────────────────────────────────────────────────────

// A root put together by hand where one subtree claims more leaves than it
// has. For the places the subtree claims there is no leaf with a path that
// verify accepts with that place: real leaves only ever land outside it.
TEST(KeyedTree, AnInflatedCountLeavesItsPlacesWithoutLeaves) {
    const auto entries = random_entries(64, 32, 21);
    KeyedTree t(entries, 256);
    const std::vector<bool> p = {false, true};     // the subtree under 01
    const KeyedRec x = t.node(p);
    ASSERT_GE(x.count, 2u);
    const uint64_t extra = 5;

    // fake[d]: the forged node at depth d on the way from the subtree to the root.
    std::vector<KeyedRec> fake(p.size() + 1);
    fake[p.size()] = KeyedRec{x.hash, x.count + extra};
    for (std::size_t d = p.size(); d-- > 0;) {
        std::vector<bool> sib(p.begin(), p.begin() + static_cast<std::ptrdiff_t>(d));
        sib.push_back(!p[d]);
        fake[d] = p[d] ? KeyedTree::combine(t.node(sib), fake[d + 1])
                       : KeyedTree::combine(fake[d + 1], t.node(sib));
    }
    const KeyedRec forged_root = fake[0];
    EXPECT_EQ(forged_root.count, t.root().count + extra);

    uint64_t first = 0;                            // the subtree's first claimed place
    for (const auto& e : entries) if (!bit(e.key, 0) && !bit(e.key, 1)) ++first;

    std::set<uint64_t> covered;
    for (uint64_t i = 0; i < t.size(); ++i) {
        const auto [e, proof] = t.at(i);
        EXPECT_FALSE(KeyedTree::verify(e, proof, forged_root, 256));
        const bool under = bit(e.key, 0) == p[0] && bit(e.key, 1) == p[1];
        KeyedProof forged = proof;
        if (!under) {
            // The level where the leaf leaves the subtree's way: its sibling
            // there holds the subtree — put in the forged one.
            std::size_t q = 0;
            while (q < p.size() && bit(e.key, q) == p[q]) ++q;
            const std::size_t at = proof.siblings.size() - 1 - q;
            std::vector<bool> holder(p.begin(), p.begin() + static_cast<std::ptrdiff_t>(q + 1));
            ASSERT_EQ(proof.siblings[at], t.node(holder));
            forged.siblings[at] = fake[q + 1];
        }
        const bool ok = KeyedTree::verify(e, forged, forged_root, 256);
        EXPECT_EQ(ok, !under) << i;
        if (ok) covered.insert(*KeyedTree::index_of(e, forged, 256));
    }
    for (uint64_t k = first; k < first + x.count + extra; ++k)
        EXPECT_EQ(covered.count(k), 0u) << "place " << k << " has a leaf";
    EXPECT_EQ(covered.size(), t.size() - x.count);
    EXPECT_EQ(*covered.rbegin(), forged_root.count - 1);   // the places after it moved on
}

// Counts that would pass 2^64 are refused, not wrapped into a small number.
TEST(KeyedTree, CountsPast2To64AreRefused) {
    const KeyedEntry a{k32(0x00000000), filled(0x11)};
    const KeyedRec huge{filled(0x77), std::numeric_limits<uint64_t>::max()};
    const KeyedRec wrapped = KeyedTree::combine(KeyedTree::leaf_rec(a), huge);
    EXPECT_EQ(wrapped.count, 0u);                  // combine itself wraps
    EXPECT_FALSE(KeyedTree::verify(a, KeyedProof{{huge}}, wrapped, 32));
    // b (10…) has one sibling on its left — at level 0: the sum fits.
    const KeyedEntry b{k32(0x80000000), filled(0x22)};
    EXPECT_EQ(KeyedTree::index_of(b, KeyedProof{{huge, huge}}, 32),
              std::numeric_limits<uint64_t>::max());
    // c (11…) has two: the sum would pass 2^64.
    const KeyedEntry c{k32(0xC0000000), filled(0x33)};
    EXPECT_FALSE(KeyedTree::index_of(c, KeyedProof{{huge, huge}}, 32).has_value());
}

// An empty sibling has one form: the zero hash.
TEST(KeyedTree, AnEmptySiblingOfAnotherFormIsRefused) {
    const KeyedEntry a{k32(0x00000000), filled(0x11)};
    const KeyedEntry b{k32(0x00000001), filled(0x22)};
    KeyedTree t({a, b}, 32);
    KeyedProof p = *t.prove(a.key);
    ASSERT_TRUE(p.siblings[5].empty());
    p.siblings[5].hash = filled(9);
    EXPECT_FALSE(KeyedTree::verify(a, p, t.root(), 32));
}

// ── Places ────────────────────────────────────────────────────────────────────

TEST(KeyedTree, IndexOfCountsTheSiblingsOnTheLeft) {
    const KeyedEntry e{k32(0xA0000000), filled(0)};   // bits 1 0 1 …
    const KeyedProof p{{KeyedRec{filled(1), 3}, KeyedRec{filled(2), 5}, KeyedRec{filled(3), 7}}};
    // siblings[0] at level 2 (bit 1, left), [1] at level 1 (bit 0, right),
    // [2] at level 0 (bit 1, left).
    EXPECT_EQ(KeyedTree::index_of(e, p, 32), 3u + 7u);
    KeyedProof too_long;
    too_long.siblings.assign(33, KeyedRec{filled(1), 1});
    EXPECT_FALSE(KeyedTree::index_of(e, too_long, 32).has_value());
    EXPECT_FALSE(KeyedTree::verify(e, too_long, KeyedRec{}, 32));
}

TEST(KeyedTree, NodeByPrefix) {
    const auto entries = random_entries(50, 4, 31);
    KeyedTree t(entries, 32);
    EXPECT_EQ(t.node({}), t.root());
    const KeyedRec l = t.node({false}), r = t.node({true});
    EXPECT_EQ(l.count + r.count, t.root().count);
    if (!l.empty() && !r.empty()) { EXPECT_EQ(KeyedTree::combine(l, r), t.root()); }

    for (const auto& e : entries) {
        const std::size_t depth = t.prove(e.key)->siblings.size();
        const KeyedRec leaf = KeyedTree::leaf_rec(e);
        EXPECT_EQ(t.node(bits(e.key, depth)), leaf);
        // Past the leaf's depth: the leaf, while the prefix follows its key.
        EXPECT_EQ(t.node(bits(e.key, std::min<std::size_t>(32, depth + 5))), leaf);
        EXPECT_EQ(t.node(bits(e.key, 32)), leaf);
        if (depth < 32) {
            auto off = bits(e.key, depth + 1);
            off.back() = !off.back();
            EXPECT_EQ(t.node(off), kEmpty);
        }
        if (depth > 0) { EXPECT_GE(t.node(bits(e.key, depth - 1)).count, 2u); }
    }
}

TEST(KeyedTree, LeafRecAndCombineFollowTheFormulas) {
    const KeyedEntry e{k32(0x01020304), filled(0xAB)};
    std::vector<uint8_t> leaf{0x02, 0x01, 0x02, 0x03, 0x04};
    leaf.insert(leaf.end(), 32, 0xAB);
    EXPECT_EQ(KeyedTree::leaf_rec(e), (KeyedRec{hash_bytes(leaf), 1}));

    const KeyedRec l{filled(0x01), 0x0102030405060708ull};
    const KeyedRec r{filled(0x02), 3};
    std::vector<uint8_t> node{0x03};
    node.insert(node.end(), 32, 0x01);
    for (uint8_t b : {1, 2, 3, 4, 5, 6, 7, 8}) node.push_back(b);
    node.insert(node.end(), 32, 0x02);
    for (uint8_t b : {0, 0, 0, 0, 0, 0, 0, 3}) node.push_back(b);
    const KeyedRec n = KeyedTree::combine(l, r);
    EXPECT_EQ(n.hash, hash_bytes(node));
    EXPECT_EQ(n.count, 0x0102030405060708ull + 3);
    EXPECT_NE(KeyedTree::combine(r, l), n);

    EXPECT_TRUE(kEmpty.empty());
    EXPECT_FALSE(n.empty());
    EXPECT_EQ(n, (KeyedRec{n.hash, n.count}));
    EXPECT_NE(n, (KeyedRec{n.hash, n.count + 1}));
}

// ── Codec ─────────────────────────────────────────────────────────────────────

TEST(KeyedTreeCodec, NodeRoundTripAndForm) {
    EXPECT_EQ(Serializer::encode(kEmpty), std::vector<uint8_t>{0xF6});
    const KeyedRec r{filled(0x5A), 300};
    std::vector<uint8_t> want{0x82, 0x58, 0x20};
    want.insert(want.end(), 32, 0x5A);
    want.insert(want.end(), {0x19, 0x01, 0x2C});           // uint 300
    EXPECT_EQ(Serializer::encode(r), want);
    for (const KeyedRec& x : {kEmpty, r, KeyedRec{filled(1), 1}}) {
        const auto enc = Serializer::encode(x);
        EXPECT_EQ(Serializer::decode_keyed_rec(enc.data(), enc.size()), x);
    }
}

TEST(KeyedTreeCodec, PathRoundTrip) {
    const auto entries = crowded_entries(20, 41);
    KeyedTree t(entries, 32);
    for (const auto& e : entries) {
        const KeyedProof p = *t.prove(e.key);
        const auto enc = Serializer::encode(p);
        const KeyedProof d = Serializer::decode_keyed_proof(enc.data(), enc.size());
        EXPECT_EQ(d, p);
        EXPECT_TRUE(KeyedTree::verify(e, d, t.root(), 32));
    }
    const auto enc = Serializer::encode(KeyedProof{});
    EXPECT_EQ(enc, std::vector<uint8_t>{0x80});
    EXPECT_EQ(Serializer::decode_keyed_proof(enc.data(), enc.size()), KeyedProof{});
}

TEST(KeyedTreeCodec, AbsenceRoundTrip) {
    const KeyedEntry a{k32(0x00000000), filled(0x11)};
    const KeyedEntry b{k32(0x00000001), filled(0x22)};
    const KeyedEntry c{k32(0x80000000), filled(0x33)};
    KeyedTree t({a, b, c}, 32);
    for (uint32_t key : {0x40000000u, 0x00010000u, 0xC0000000u}) {
        const KeyedAbsence x = t.prove_absent(k32(key));
        const auto enc = Serializer::encode(x);
        const KeyedAbsence d = Serializer::decode_keyed_absence(enc.data(), enc.size());
        EXPECT_EQ(d, x);
        EXPECT_TRUE(KeyedTree::verify_absent(k32(key), d, t.root(), 32));
    }
    const auto none = Serializer::encode(KeyedAbsence{});
    EXPECT_EQ(none, (std::vector<uint8_t>{0x82, 0xF6, 0x80}));
    EXPECT_EQ(Serializer::decode_keyed_absence(none.data(), none.size()), KeyedAbsence{});
}

TEST(KeyedTreeCodec, OneFormPerValue) {
    // [hash, 0]: the empty node is written as null only.
    std::vector<uint8_t> zero{0x82, 0x58, 0x20};
    zero.insert(zero.end(), 32, 0x00);
    zero.push_back(0x00);
    EXPECT_THROW(Serializer::decode_keyed_rec(zero.data(), zero.size()), SerializationError);
    std::vector<uint8_t> in_path{0x81};
    in_path.insert(in_path.end(), zero.begin(), zero.end());
    EXPECT_THROW(Serializer::decode_keyed_proof(in_path.data(), in_path.size()), SerializationError);
    // An empty node with a hash cannot be written at all.
    EXPECT_THROW(Serializer::encode(KeyedRec{filled(1), 0}), SerializationError);
    // Trailing bytes, a short hash, a wrong shape.
    std::vector<uint8_t> trailing = Serializer::encode(KeyedRec{filled(1), 1});
    trailing.push_back(0x00);
    EXPECT_THROW(Serializer::decode_keyed_rec(trailing.data(), trailing.size()), SerializationError);
    const std::vector<uint8_t> short_hash{0x82, 0x41, 0x00, 0x01};
    EXPECT_THROW(Serializer::decode_keyed_rec(short_hash.data(), short_hash.size()), SerializationError);
    const std::vector<uint8_t> three{0x83, 0xF6, 0x80, 0x80};
    EXPECT_THROW(Serializer::decode_keyed_absence(three.data(), three.size()), SerializationError);
    const std::vector<uint8_t> truncated{0x82, 0xF6};
    EXPECT_THROW(Serializer::decode_keyed_absence(truncated.data(), truncated.size()),
                 SerializationError);
}
