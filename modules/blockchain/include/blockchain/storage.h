#pragma once

#include "types.h"
#include "merge_snapshot.h"
#include <filesystem>
#include <functional>
#include <memory>
#include <optional>
#include <vector>

namespace blockchain {

class IStorage {
public:
    virtual ~IStorage() = default;

    // ── Nodes ─────────────────────────────────────────────────────────────────

    // Store a node. Overwrites are forbidden.
    // Throws: StorageError, InvalidArgumentError (duplicate).
    virtual void put_node(const UserId& user_id, const Node& node) = 0;

    // Throws: NodeNotFoundError.
    virtual Node get_node(const UserId& user_id, NodeIndex index) const = 0;

    virtual bool has_node(const UserId& user_id, NodeIndex index) const noexcept = 0;

    // Scan every stored node — own and imported from partners during merges
    // (blockchain.md §6.4) — calling visitor(chain, node). Return false from the
    // visitor to stop early. This is how a reader attributes a signing key to a
    // chain on its own (blockchain.md §7.5). Throws: StorageError.
    virtual void for_each_node(
        std::function<bool(const UserId&, const Node&)> visitor) const = 0;

    // ── Blocks ────────────────────────────────────────────────────────────────

    // Store a block. Overwrites are forbidden.
    // Throws: StorageError, InvalidArgumentError (duplicate).
    virtual void put_block(const Block& block) = 0;

    // Throws: BlockNotFoundError.
    virtual Block get_block(const BlockAddress& address) const = 0;

    virtual bool has_block(const BlockAddress& address) const noexcept = 0;

    // Index of the last block in a branch, or nullopt if the branch is empty.
    virtual std::optional<BlockIndex> branch_tip_index(
        const UserId& user_id, NodeIndex leaf_index) const noexcept = 0;

    // ── Revocation index (blockchain.md §6.7) ───────────────────────────────────────────────

    // Addresses of REVOCATION blocks targeting revoked_node in this user's tree,
    // in insertion order. Maintained automatically by put_block. Entries are not
    // semantically validated here — Validator filters them (ancestry, author
    // validity, key match).
    virtual std::vector<BlockAddress> get_revocation_addresses(
        const UserId& user_id, NodeIndex revoked_node) const = 0;

    // ── External blocks (other users, received during sync) ───────────────────

    virtual void  put_external_block(const Block& block) = 0;
    virtual Block get_external_block(const BlockAddress& address) const = 0;
    virtual bool  has_external_block(const BlockAddress& address) const noexcept = 0;

    // Scan all external blocks, calling visitor(block) for each.
    // Return false from visitor to stop early. Throws: StorageError.
    virtual void for_each_external_block(
        std::function<bool(const Block&)> visitor) const = 0;

    // ── Forks of other chains (sync.md §10.11.3) ───────────────────────────────
    //
    // Another chain's branch or tree may fork: two blocks on one address, two
    // births at one place — a thief's and the owner's. Neither is dropped:
    // the first stays where get_external_block / get_node find it, the next
    // ones lie beside it in the order they came (up to kBeside), and which of
    // them counts is the Validator's to say by the owner's line.

    static constexpr std::size_t kBeside = 8;   // kept beside one address or place

    // A block of another chain: in place if its address is free, else beside
    // the one there. When kBeside lie beside it already, the newest of them
    // that `gives_way` takes no place any more and this one takes it — only if
    // this one does not give way itself: a record that counts pushes out one
    // that does not (sync.md §10.11.3). False — it is here already, or there is
    // no room for it. Throws: StorageError.
    virtual bool keep_external_block(
        const Block& block, const std::function<bool(const Block&)>& gives_way = nullptr) = 0;

    // Every block of another chain at an address: the one in place, then those
    // beside it, in the order they came. Throws: StorageError.
    virtual std::vector<Block> external_blocks_at(const BlockAddress& address) const = 0;

    // A node of another chain's tree: in place if its place is free, else beside
    // the one there — another birth at the same place. When the place holds
    // kBeside beside it, a node that does not give way takes the place of the
    // newest that does: a birth that stands pushes out one that does not.
    // False — this birth is here already, or there is no room for it.
    // Throws: StorageError.
    virtual bool keep_node(const UserId& user_id, const Node& node,
                           const std::function<bool(const Node&)>& gives_way = nullptr) = 0;

    // Every node at a place: the one in place, then those beside it, in the
    // order they came. Throws: StorageError.
    virtual std::vector<Node> nodes_at(const UserId& user_id, NodeIndex index) const = 0;

    // ── Merge snapshots (one per branch, blockchain.md §6.5) ────────────────────────────────

    // Store/replace the accumulated snapshot of a branch (overwrite allowed).
    // Throws: StorageError.
    virtual void put_snapshot(
        const UserId& user_id, NodeIndex leaf_index, const MergeSnapshot& snapshot) = 0;

    // Current snapshot of a branch, or nullopt if none stored yet.
    virtual std::optional<MergeSnapshot> get_snapshot(
        const UserId& user_id, NodeIndex leaf_index) const = 0;

    // ── Summary manifests (blockchain.md §5.6) ──────────────────────────────────

    // The list of branch states a summary's root was built from, kept beside
    // the summary block at its address: proofs by an old summary are built from
    // it after the branches moved on. Overwrite allowed. Throws: StorageError.
    virtual void put_summary_manifest(const BlockAddress& summary_at,
                                      const std::vector<BranchState>& manifest) = 0;

    // nullopt — no manifest kept for that address. Throws: StorageError,
    // SerializationError.
    virtual std::optional<std::vector<BranchState>> get_summary_manifest(
        const BlockAddress& summary_at) const = 0;

    // ── Transactions ──────────────────────────────────────────────────────────

    // RAII transaction: commits on commit(), rolls back on destruction without commit().
    class Transaction {
    public:
        virtual ~Transaction() = default;
        virtual void commit() = 0;
    };

    // Only one write transaction may be active at a time (LMDB constraint).
    // Throws: StorageError.
    virtual std::unique_ptr<Transaction> begin_write() = 0;
};

// ── LMDB implementation ───────────────────────────────────────────────────────

class LmdbStorage : public IStorage {
public:
    // Open or create the store at db_path. Throws: StorageError.
    explicit LmdbStorage(std::filesystem::path db_path);
    ~LmdbStorage() override;

    LmdbStorage(const LmdbStorage&) = delete;
    LmdbStorage& operator=(const LmdbStorage&) = delete;
    LmdbStorage(LmdbStorage&&) noexcept;
    LmdbStorage& operator=(LmdbStorage&&) noexcept;

    void put_node(const UserId& user_id, const Node& node) override;
    Node get_node(const UserId& user_id, NodeIndex index) const override;
    bool has_node(const UserId& user_id, NodeIndex index) const noexcept override;
    void for_each_node(
        std::function<bool(const UserId&, const Node&)> visitor) const override;

    void  put_block(const Block& block) override;
    Block get_block(const BlockAddress& address) const override;
    bool  has_block(const BlockAddress& address) const noexcept override;
    std::optional<BlockIndex> branch_tip_index(
        const UserId& user_id, NodeIndex leaf_index) const noexcept override;

    std::vector<BlockAddress> get_revocation_addresses(
        const UserId& user_id, NodeIndex revoked_node) const override;


    void  put_external_block(const Block& block) override;
    Block get_external_block(const BlockAddress& address) const override;
    bool  has_external_block(const BlockAddress& address) const noexcept override;
    void  for_each_external_block(
        std::function<bool(const Block&)> visitor) const override;

    bool               keep_external_block(
        const Block& block, const std::function<bool(const Block&)>& gives_way = nullptr) override;
    std::vector<Block> external_blocks_at(const BlockAddress& address) const override;
    bool               keep_node(const UserId& user_id, const Node& node,
                                 const std::function<bool(const Node&)>& gives_way = nullptr) override;
    std::vector<Node>  nodes_at(const UserId& user_id, NodeIndex index) const override;

    void put_snapshot(
        const UserId& user_id, NodeIndex leaf_index, const MergeSnapshot& snapshot) override;
    std::optional<MergeSnapshot> get_snapshot(
        const UserId& user_id, NodeIndex leaf_index) const override;

    void put_summary_manifest(const BlockAddress& summary_at,
                              const std::vector<BranchState>& manifest) override;
    std::optional<std::vector<BranchState>> get_summary_manifest(
        const BlockAddress& summary_at) const override;

    std::unique_ptr<Transaction> begin_write() override;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace blockchain
