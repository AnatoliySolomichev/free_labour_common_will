#pragma once

// The cut — the planetary hash of a round (sync.md §13): a keyed tree
// (blockchain.md §5.5) over the summaries (blockchain.md §5.6) of every chain
// that checked in within one period. The aggregator builds it and signs
// nothing (sync.md §1); a reader checks what it is given here, with no
// network and no keys: the kind of block, the chain, the window, the path to
// the root. The summary's signature is checked apart, the way every block from
// an aggregator is.

#include <blockchain/keyed_tree.h>
#include <blockchain/types.h>

#include <cstdint>
#include <optional>
#include <vector>

namespace chainsync {

// A round: the period P in seconds and the round's number E = ⌊t / P⌋.
struct CutId {
    uint64_t period = 0;
    uint64_t epoch  = 0;
};

// The window of a round: [E·P, (E+1)·P). False — no such window in
// timestamps (a zero period, or numbers past them).
bool cut_window(CutId cut, blockchain::Timestamp& from, blockchain::Timestamp& to) noexcept;

// The round a time falls in, by period P (P > 0, t ≥ 0).
uint64_t cut_epoch_of(blockchain::Timestamp t, uint64_t period) noexcept;

// «The chain's summary is in the round».
struct CutPath {
    blockchain::Block      summary;
    blockchain::KeyedProof proof;
};

enum class CutCheck { ok, not_a_summary, wrong_chain, outside_window, path_mismatch };

// What a CutCheck means, in a few plain words.
const char* cut_check_text(CutCheck c) noexcept;

// The key of a chain in the cut: H(0x05 ‖ root_pubkey).
blockchain::Hash cut_key(const blockchain::UserId& chain) noexcept;

// The leaf of a chain: its key and the hash of its summary.
blockchain::KeyedEntry cut_entry(const blockchain::UserId& chain,
                                 const blockchain::Block& summary);

// The path checked without network and keys: a SUMMARY block whose payload
// reads, of this chain, dated within the round's window, whose leaf leads to
// the root by the path.
CutCheck check_cut_path(const CutPath& path, const blockchain::UserId& chain,
                        CutId cut, const blockchain::KeyedRec& root) noexcept;

// The same for a chain that is not in the round.
bool check_cut_absence(const blockchain::KeyedAbsence& absence,
                       const blockchain::UserId& chain,
                       const blockchain::KeyedRec& root) noexcept;

// ── What the aggregator answers (sync.md §13.4), deterministic CBOR ──────────
//
//   path:  [true, summary block, KeyedProof]  or  [false, KeyedAbsence]
//   at:    [summary block, KeyedProof]
//   node:  [node, left child, right child]
// The blocks, paths and nodes are their own Serializer encodings, as items.
// Decoding is strict; anything else throws SerializationError.

struct PathAnswer {
    std::optional<CutPath>                 in;    // the chain is in the round
    std::optional<blockchain::KeyedAbsence> out;  // or it is not
};

std::vector<uint8_t> encode_path_answer(const CutPath& in);
std::vector<uint8_t> encode_path_answer(const blockchain::KeyedAbsence& out);
PathAnswer           decode_path_answer(const uint8_t* data, size_t len);

std::vector<uint8_t> encode_at_answer(const CutPath& leaf);
CutPath              decode_at_answer(const uint8_t* data, size_t len);

struct NodeAnswer {
    blockchain::KeyedRec node, left, right;
};
std::vector<uint8_t> encode_node_answer(const NodeAnswer& a);
NodeAnswer           decode_node_answer(const uint8_t* data, size_t len);

} // namespace chainsync
