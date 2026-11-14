#pragma once

// The cut (sync.md §13): the aggregator builds a keyed tree
// (blockchain.md §5.5) over the summaries of one round as it builds any of its
// views — the leaves are ordinary blocks it already carries — and signs
// nothing (sync.md §1). The reader checks its own path and samples.

#include "aggregator.h"
#include "branch_keys.h"

#include <blockchain/chain_proof.h>
#include <blockchain/keyed_tree.h>

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace aggregator {

// A leaf of the round: the chain's key H(0x05 ‖ root_pubkey), the hash of its
// summary block, the chain.
struct CutLeaf {
    Hash   key{};
    Hash   summary{};
    UserId chain{};
};

// A round, closed: its period and number, when it was closed, the root — hash
// and number of chains — and the leaves by ascending key.
struct Cut {
    uint64_t             period    = 0;
    uint64_t             epoch     = 0;
    Timestamp            closed_at = 0;
    blockchain::KeyedRec root;
    std::vector<CutLeaf> leaves;
};

// The leaves of round `epoch` by the rules of sync.md §13.2, as the storage and
// the door know them now: a SUMMARY dated within the window, standing on its
// number (not aside as a rival), not from the future when it came, not off the
// owner's line, not from a branch with a fork whose line nobody named, come by
// `closed_at`. One per chain: the lowest node depth, then the lower node, then
// the lower block number.
Cut build_cut(const AggregatorStorage& storage, const BranchKeys& keys,
              uint64_t period, uint64_t epoch, Timestamp closed_at);

// The key of a chain in the cut: H(0x05 ‖ root_pubkey).
Hash cut_key(const UserId& chain) noexcept;

// The tree over a round's leaves — what the answers are read from.
blockchain::KeyedTree cut_tree(const Cut& cut);

// What the table keeps of a closed round (the period and number are its key):
// CBOR [closed_at, root, [[key, summary, chain] …]]. Throws: SerializationError.
std::vector<uint8_t> encode_cut(const Cut& cut);
Cut decode_cut(uint64_t period, uint64_t epoch, const std::vector<uint8_t>& bytes);

// ── The manifest of a summary (sync.md §13.10) ────────────────────────────────

// Taken only when the summary block is here and the tree over the manifest's
// entries gives that block's root: nobody can lay down another chain's list,
// or a wrong one, and nobody needs to take the aggregator's word for one.
enum class ManifestAdmission {
    stored,            // 200
    known,             // 200: the same list is here already
    too_large,         // 413: past kSummaryManifestMax — a case for splitting lists, not a higher cap
    unknown_summary,   // 404: no such summary block here
    rejected,          // 400: not a summary, does not read, does not give the root
};
constexpr std::size_t kSummaryManifestMax = 64 * 1024;   // about 800 branches

ManifestAdmission admit_summary_manifest(AggregatorStorage& storage, const Hash& summary,
                                         const std::vector<uint8_t>& bytes);

// ── The chain proof (sync.md §13.9) ───────────────────────────────────────────

// A block of another chain proved to the round's root, from the round's leaf,
// the summary's manifest and the branch's blocks here, with the key paths the
// door knows. nullopt and `why` in words: the chain is not in the round, no
// manifest, the block is newer than the summary, the blocks here fall short.
std::optional<blockchain::ChainProof> assemble_chain_proof(
    const AggregatorStorage& storage, const BranchKeys& keys, const Cut& cut,
    const blockchain::KeyedTree& tree, const UserId& chain, NodeIndex node, BlockIndex index,
    std::string& why);

} // namespace aggregator
