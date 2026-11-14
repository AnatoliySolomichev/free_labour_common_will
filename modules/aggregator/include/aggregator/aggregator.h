#pragma once
#include <atomic>

#include "blockchain/types.h"
#include "blockchain/crypto.h"
#include <cstdint>
#include <filesystem>
#include <memory>
#include <optional>
#include <vector>

namespace aggregator {

using namespace blockchain;

// ── Idea ─────────────────────────────────────────────────────────────────────
//
// An "idea" is a unique payload identified by its BLAKE2b-256 hash.
// Multiple users (witnesses) may have a block with byte-identical payload —
// they all reference the same idea.

struct IdeaInfo {
    Hash                     payload_hash;
    std::vector<uint8_t>     payload;
    std::vector<BlockAddress> witnesses;  // all blocks carrying this payload
};

// ── AggregatorStorage ─────────────────────────────────────────────────────────
//
// LMDB-backed store with five tables:
//   "blocks"      — block_key(40B) → CBOR(Block)
//   "hashes"      — block_hash(32B) → block_key(40B)   (for sync dedup)
//   "ideas"       — payload_hash(32B) → N×40B witness list
//   "snap_leaves" — leaf_hash(32B) → opaque LeafRecord bytes (sync.md §7.1)
//   "snap_comps"  — parent_root(32B) → left‖right (64B)
//
// The snapshot tables are a dumb warehouse: values are stored verbatim and
// never parsed — the *fetching* node verifies an entry against its own key
// (sync.md §7.1). First write wins: overwriting is refused, so a later
// attacker cannot displace an honest entry; a bogus first write is useless —
// clients discard it on verification.

class AggregatorStorage {
public:
    explicit AggregatorStorage(std::filesystem::path db_path);
    ~AggregatorStorage();

    AggregatorStorage(const AggregatorStorage&) = delete;
    AggregatorStorage& operator=(const AggregatorStorage&) = delete;

    // Where a block lands (blockchain.md §6.7 rule 13, sync.md §10.11.2): at its
    // address; or, the address taken by another block, aside as the branch's
    // rival — one per branch: the fork is proven by the first, and a third
    // block of a forked branch is not taken here (branch_forked).
    // Throws: StorageError on LMDB failure.
    enum class Placed { in_place, rival, duplicate, branch_forked };
    Placed place_block(const Block& block);

    // place_block: true when the block was stored, in place or as the rival.
    bool add_block(const Block& block);

    // The rival lying aside in a branch, if one does.
    std::optional<Hash> rival_of(const UserId& chain, NodeIndex node) const;

    // `block` takes its address from the block standing there, which goes
    // aside as the branch's rival; the rival lying aside before is dropped
    // (sync.md §10.11.2). The caller found `block` the owner's and the one in
    // place not (blockchain.md §6.7 rules 9, 12). A block that is the rival
    // itself is swapped (swap_fork). False — the address is free, or holds it.
    bool take_place(const Block& block);

    bool has_block_hash(const Hash& block_hash) const noexcept;
    bool has_block(const BlockAddress& address) const noexcept;

    // Returns nullopt if not found. By hash — a fork's rival too.
    std::optional<Block> get_block(const BlockAddress& address) const;
    std::optional<Block> get_block_by_hash(const Hash& block_hash) const;

    // Forks of a chain's branches (blockchain.md §6.7 rule 13): two blocks at one
    // address. The one that came first stays in place, the rival is kept by
    // its hash — add_block takes it and returns true. Readers decide which is
    // the owner's; an ancestor's revocation names the line.
    struct Fork {
        BlockAddress address;
        Hash         kept;    // the block in place
        Hash         rival;   // the one that came later
    };
    std::vector<Fork> forks(const UserId& chain) const;

    // The chains whose branches have a rival here — what a peer asks for to
    // pull the evidence of forks (sync.md §7.6).
    std::vector<UserId> chains_with_forks() const;

    // The last block in place of each branch of a chain, by node — what the
    // owner holds against their own branches (sync.md §10.11.7): blocks past
    // their last one, or another block on its number, were not written on
    // their device.
    struct Tip {
        NodeIndex  node  = 0;
        BlockIndex index = 0;
        Hash       hash{};
    };
    std::vector<Tip> branch_tips(const UserId& chain) const;

    // The rival goes in place and the block that stood there goes aside
    // (blockchain.md §6.7 rules 9, 12): the caller found the rival the owner's and the other
    // not. Indexes follow — the hash, the payload index. False — no such rival.
    bool swap_fork(const Hash& rival);

    // All known block hashes (used to build sync manifest).
    std::vector<Hash> all_block_hashes() const;

    // All ideas (payload dedup index).
    std::vector<IdeaInfo> all_ideas() const;
    std::optional<IdeaInfo> get_idea(const Hash& payload_hash) const;

    std::size_t block_count() const noexcept;
    std::size_t idea_count() const noexcept;
    std::size_t revocation_count() const noexcept;

    // Unique per storage object in this process — with block_count() and
    // revocation_count() it names one state of what the table of deals reads,
    // so a reader may cache what it computed from it. A swap of a fork
    // (swap_fork) and a record dropped from the revocation shelf
    // (drop_revocation) change what stands without a count telling it — each
    // takes a fresh id, so the views recompute.
    uint64_t instance_id() const noexcept { return instance_id_.load(); }

    // Snapshot warehouse (sync.md §7.1). Values are opaque bytes.
    // put_* return false when the key already exists (first write wins).
    // Throws: StorageError on LMDB failure.
    bool put_snapshot_leaf(const Hash& leaf_hash, const std::vector<uint8_t>& bytes);
    bool put_snapshot_composition(const Hash& parent_root, const std::vector<uint8_t>& bytes);
    std::optional<std::vector<uint8_t>> get_snapshot_leaf(const Hash& leaf_hash) const;
    std::optional<std::vector<uint8_t>> get_snapshot_composition(const Hash& parent_root) const;
    std::vector<Hash> all_snapshot_leaf_hashes() const;
    std::vector<Hash> all_snapshot_composition_roots() const;

    // Revocation shelf (sync.md §7.2; blockchain.md §6.7 rule 8): one certificate
    // per record — keyed chain(32)‖author(4)‖hash of the REVOCATION block(32) —
    // and the order they came in. The same record packed with another path is
    // the same entry. The storage keeps what it is given: what may come onto
    // the shelf is decided by admit_revocation (revocation_shelf.h).
    // Throws: StorageError.
    struct ShelfRecord {
        NodeIndex            author = 0;
        Hash                 record{};   // hash of the REVOCATION block
        uint64_t             seq    = 0; // arrival order on this aggregator
        std::vector<uint8_t> bytes;      // the certificate as it came
    };
    // False — this record is on the shelf already.
    bool put_revocation(const UserId& chain, NodeIndex author, const Hash& record,
                        const std::vector<uint8_t>& bytes);
    bool has_revocation(const UserId& chain, NodeIndex author, const Hash& record) const;
    // False — no such record. What the views computed from the shelf is stale
    // after it: the storage takes a fresh instance_id().
    bool drop_revocation(const UserId& chain, NodeIndex author, const Hash& record);
    // One author's records, every author's records, every author's
    // certificates — in arrival order; and how many records the chain holds.
    std::vector<ShelfRecord>          revocations_by(const UserId& chain, NodeIndex author) const;
    std::vector<ShelfRecord>          revocations_of(const UserId& chain) const;
    std::size_t                       revocations_in(const UserId& chain) const;
    std::vector<std::vector<uint8_t>> get_revocation_bytes(const UserId& chain) const;
    std::vector<UserId> all_revoked_chains() const;

    // Key-path warehouse (sync.md §7.5; blockchain.md §7.5). Paths are opaque
    // bytes keyed signing_key(32)‖BLAKE2b(bytes)(32). The warehouse carries
    // them without looking inside: whether a path really leads from a chain's
    // root to this key is decided by the reader (KeyPathCert::verify), so a
    // forged claim costs the warehouse nothing and buys its author nothing.
    // The order paths came in is kept: of two births at one place of the tree
    // the first stands until an ancestor names the parent's line
    // (sync.md §10.11.3) — the same after a restart.
    // Throws: StorageError.
    bool put_keypath_bytes(const PublicKey& key, const std::vector<uint8_t>& bytes);
    std::vector<std::vector<uint8_t>> get_keypath_bytes(const PublicKey& key) const;
    std::vector<PublicKey> all_keypath_keys() const;
    std::vector<std::vector<uint8_t>> all_keypath_bytes() const;   // every path, in arrival order

    // When a block first came here (blockchain.md §9.4): it existed by then,
    // whatever time it claims. Recorded by add_block; nullopt for blocks stored
    // before arrivals were kept.
    std::optional<Timestamp> block_arrival(const Hash& block_hash) const;

    // Note that a block came here now — a revocation certificate's block, which
    // comes to the warehouse, not to add_block (blockchain.md §11.10). First write wins.
    void note_arrival(const Hash& block_hash);

    // Closed rounds of the cut (sync.md §13.3): keyed be64(period)‖be64(epoch),
    // the value as encode_cut writes it (cut.h). First write wins: a closed
    // round is never rewritten. Throws: StorageError.
    bool put_cut(uint64_t period, uint64_t epoch, const std::vector<uint8_t>& bytes);
    std::optional<std::vector<uint8_t>> get_cut(uint64_t period, uint64_t epoch) const;
    // The last round of this period closed here, if any.
    std::optional<uint64_t> last_cut_epoch(uint64_t period) const;

    // Manifests of summaries (sync.md §13.10): keyed by the summary's hash,
    // the CBOR list of branch states as it came. What may come is decided by
    // admit_summary_manifest (cut.h). First write wins. Throws: StorageError.
    bool put_summary_manifest(const Hash& summary, const std::vector<uint8_t>& bytes);
    std::optional<std::vector<uint8_t>> get_summary_manifest(const Hash& summary) const;
    std::vector<Hash> all_summary_manifest_hashes() const;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
    std::atomic<uint64_t> instance_id_;
};

} // namespace aggregator
