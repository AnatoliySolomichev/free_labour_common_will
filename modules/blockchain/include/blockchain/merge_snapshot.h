#pragma once

#include "types.h"

namespace blockchain {

// Accumulating participant snapshot of a merge packet (blockchain.md §6.5.1).
//
// Carries the in-block commitment as the packet grows through the DAG:
// merkle_root — the hierarchical root, parent = combine(child roots).
// The unique-participant counter that used to ride along was retired
// 2026-11-14 (blockchain.md §11.12, decision 3): nothing could check it.
//
// A fresh participant is a single-leaf snapshot; merging two packets unions them.
// The empty-branch case (a participant with no block-0, hence no ExternalRef) is
// intentionally not handled here — its leaf representation is an open question.
struct MergeSnapshot {
    Hash merkle_root;

    // Singleton snapshot for one participant contributing block `ref`.
    static MergeSnapshot leaf(const ExternalRef& ref);

    // Union of two packets: hierarchical Merkle combine.
    // Child order is canonicalised by root bytes, so merge is commutative:
    // both sides of a bilateral merge derive the same root.
    static MergeSnapshot merge(const MergeSnapshot& a, const MergeSnapshot& b);

    bool operator==(const MergeSnapshot& o) const noexcept {
        return merkle_root == o.merkle_root;
    }
    bool operator!=(const MergeSnapshot& o) const noexcept { return !(*this == o); }
};

} // namespace blockchain
