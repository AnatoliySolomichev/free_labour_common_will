#pragma once

// The cut (sync.md §13): the aggregator builds a keyed tree (blockchain.md
// §5.5) over the summaries of one round as it builds any of its views — the
// leaves are ordinary blocks it already carries — and signs nothing
// (sync.md §1). The reader checks its own path and samples.

#include "aggregator.h"
#include "branch_keys.h"

#include <blockchain/keyed_tree.h>

#include <cstdint>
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

} // namespace aggregator
