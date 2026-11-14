#pragma once

#include "types.h"
#include "keyed_tree.h"

#include <vector>

namespace blockchain {

// The person's summary (blockchain.md §5.6): a SUMMARY block in a branch — the
// vertex — whose payload is the root of a keyed tree over the states of all the
// chain's branches. Key — be32(node); value — H(0x04 ‖ be32(node) ‖
// be32(tip_index) ‖ tip_hash ‖ blocks_root). The vertex enters the tree as it
// stood before the summary; a summary that is block #0 has no entry for it.
//
// The list of branch states the root is built from — the manifest — does not
// go into the block: whoever has it checks it by rebuilding the root.

// «Branch such-and-such is in the summary».
struct SummaryProof {
    BranchState branch;
    KeyedProof  path;

    bool operator==(const SummaryProof& o) const noexcept {
        return branch == o.branch && path == o.path;
    }
};

class Summary {
public:
    Summary() = delete;

    static constexpr std::size_t kKeyBits = 32;     // the key is the node number

    // H(0x04 ‖ be32(node) ‖ be32(tip_index) ‖ tip_hash ‖ blocks_root).
    static Hash       branch_value(const BranchState& s) noexcept;
    static KeyedEntry branch_entry(const BranchState& s);
    // The root over a manifest: hash and number of branches.
    // Throws: InvalidArgumentError (a node listed twice).
    static KeyedRec   state_of(const std::vector<BranchState>& manifest);
    // The Merkle root over a branch's blocks #0 … in order: MerkleTree::root of
    // MerkleTree::leaf_hash(ExternalRef{address, hash}). Throws: SerializationError.
    static Hash       blocks_root(const std::vector<Block>& blocks);
    // The block is a SUMMARY, the branch is in its tree, and the vertex's own
    // entry stands right before the summary. Does not check the block's
    // signature: whoever counts the block does, as for any block.
    static bool verify(const Block& summary, const SummaryProof& proof) noexcept;
};

} // namespace blockchain
