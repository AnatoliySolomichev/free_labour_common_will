#pragma once

// The chain proof (sync.md §13.9): one proof from a block to the planetary
// hash of a round, in three steps —
//
//   block ──(1)──► the branch's blocks root ──(2)──► the person's summary ──(3)──► the round's root
//
// (1) the Merkle tree over the branch's blocks (blockchain.md §5.6), (2) the
// person's keyed tree over the branches (blockchain.md §5.6), (3) the round's
// keyed tree over the summaries (sync.md §13.2). Whoever holds only the round's
// root checks someone's block by it, with neither the author's chain nor the
// round's tree.

#include "types.h"
#include "key_path.h"
#include "keyed_tree.h"
#include "merkle.h"

#include <optional>
#include <string>

namespace blockchain {

struct ChainProof {
    Block                  block;        // the block proved
    MerkleTree::Proof      in_branch;    // (1) block → the blocks root of its branch
    BranchState            branch;       //     the branch's state in the summary
    KeyedProof             in_person;    // (2) branch → the summary's root
    Block                  summary;      //     the SUMMARY block
    KeyedProof             in_cut;       // (3) summary → the round's root
    uint64_t               period = 0;
    uint64_t               epoch  = 0;
    std::optional<KeyPath> summary_path; // the key path of the summary's branch
    std::optional<KeyPath> block_path;   // the key path of the block's branch
};

// The first step that fails, or none.
enum class ChainProofFailure {
    none,
    not_a_summary,         // 1. the summary is not a SUMMARY block
    other_chain,           // 1. the block and the summary are of different chains
    other_branch,          // 2. the branch state is not of the block's node
    newer_than_summary,    // 2. the block came after the summary's tip of its branch
    branch_mismatch,       // 3. the block does not lead to the branch's blocks root
    person_mismatch,       // 4. the branch does not lead to the summary's root
    outside_window,        // 5. the summary is not dated within the round's window
    cut_mismatch,          // 6. the summary does not lead to the round's root
    summary_path_bad,      // 7. the summary's key path does not check, or leads elsewhere
    summary_signature_bad, // 7. the summary is not signed by the key at its place
    block_path_bad,        // 8. the block's key path does not check, or leads elsewhere
    block_signature_bad,   // 8. the block is not signed by the key at its place
};

struct ChainProofResult {
    ChainProofFailure failure = ChainProofFailure::none;
    bool summary_signature_checked = false;   // a summary path came with it, and checked
    bool block_signature_checked   = false;   // a block path came with it, and checked
    bool ok() const noexcept { return failure == ChainProofFailure::none; }
};

class ChainProofCheck {
public:
    ChainProofCheck() = delete;

    // Step by step, with no network and no storage; the first failing step is
    // the reason. What the proof shows: a block with this hash stood in its
    // author's branch when the author wrote the summary, and the summary came
    // into the round — the block existed by the round's close. Not that the
    // block has force: revocation, the owner's line, forks, a deal's window are
    // judged by the old rules (blockchain.md §6.7).
    static ChainProofResult verify(const ChainProof& proof, const KeyedRec& round_root) noexcept;

    static const char* failure_text(ChainProofFailure f) noexcept;

    // The cut's own numbers, which the core needs to check step (3) (sync.md §13):
    // the key of a chain in a round, H(0x05 ‖ root_pubkey), and a round's window
    // [E·P, (E+1)·P) — false when there is none in timestamps.
    static Hash cut_key(const UserId& chain) noexcept;
    static bool cut_window(uint64_t period, uint64_t epoch, Timestamp& from, Timestamp& to) noexcept;
};

} // namespace blockchain
