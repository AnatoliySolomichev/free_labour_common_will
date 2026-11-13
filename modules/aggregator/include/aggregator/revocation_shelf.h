#pragma once

// The revocation shelf (sync.md §7.2; blockchain.md §6.7 rule 8): what the
// aggregator takes onto it. Certificates teach the door which keys are revoked
// (sync.md §10.10), so the shelf must not fill with what teaches nothing — nor
// with what one stolen key can sign to keep an ancestor's word out
// (sync.md §10.11.1, решение участника 2026-11-12):
//
//  - only a certificate that checks (RevocationCert::verify) and belongs to the
//    chain it is brought for is taken;
//  - one record is one entry, whatever path it is packed with;
//  - the limit is per author of the records, not per chain: who is lower in
//    the tree cannot crowd out who is higher — a thief with a node's key fills
//    that node's shelf only;
//  - only records in force count against the limit (BranchKeys::in_force) and
//    only such are taken. A record that lost force — its author's key was
//    revoked and the record lies off the owner's line, or its author was born
//    off its parent's line — stays aside: it frees its place and comes back
//    by itself if the word that cut it is cut in turn, as a block's weight
//    does. What lies aside is bounded too: over the bound the newest goes —
//    a thief writes after the theft, and the owner's records waiting to come
//    back are mostly older;
//  - the chain has one limit over all its authors, aside and in force
//    together (решение участника 2026-11-13): a thief with a node's key may
//    give birth to authors below it, each with a shelf of its own. A new
//    record is learned first — a revocation that cuts a flood turns it aside
//    by itself — and then, over the limit, what lies aside goes, the newest
//    first; then records in force written below the new record's author, the
//    newest first. Nothing else: a record in force is pushed out only by one
//    whose author is an ancestor of its author, who could overrule it anyway.
//    With nothing to push out the record is not taken, and the answer names
//    the node most records in force are written at or below — the key to
//    revoke from above if it is not the owner's any more.
//
// Readers check every certificate again on their own, as before.

#include "aggregator.h"
#include "branch_keys.h"

#include <cstddef>
#include <string>
#include <vector>

namespace aggregator {

struct ShelfLimits {
    std::size_t in_force  = 64;      // records in force, per author
    std::size_t aside     = 64;      // records that lost force, per author
    std::size_t max_bytes = 32768;   // one certificate: a path of ≤ 32 nodes, their births, the block
    std::size_t per_chain = 256;     // every record of the chain, in force and aside
};

enum class Admission {
    stored,
    duplicate,           // this record is on the shelf already
    not_a_certificate,   // does not decode, or does not check
    another_chain,       // checks, but is not of the chain it was brought for
    not_in_force,        // blockchain.md §6.7 rules 6, 10 — see BranchKeys::in_force
    shelf_full,          // its author's shelf holds the limit of records in force
    chain_full,          // the chain holds its limit, and nothing may give way to this record
};

struct Admitted {
    Admission   result;
    std::string why;     // for the one who brought it; empty when taken
};

// Takes a certificate onto the shelf of `chain` — or says why not. What is
// taken is learned by `keys` at once and its arrival is noted
// (blockchain.md §11.10). Records that give way — the same author's aside
// beyond its bound, and over the chain's limit as above — are dropped on the
// way and forgotten by `keys`.
// Throws: StorageError.
Admitted admit_revocation(AggregatorStorage& storage, BranchKeys& keys, const UserId& chain,
                          const std::vector<uint8_t>& bytes, const ShelfLimits& limits = {});

} // namespace aggregator
