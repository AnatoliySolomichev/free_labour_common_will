#pragma once

// Whose blocks the aggregator takes (sync.md §10.10, решение участника
// 2026-10-17): a block must be signed by its branch — by the working key of its
// node, carried through the branch's key changes (blockchain.md §6.6), or by the
// replacement a revocation named (blockchain.md §6.7). Which keys those are the
// aggregator learns from the branch's key path (blockchain.md §7.5), checked
// signature by signature as it arrives. A filter, not a testimony: it keeps
// what nobody of that branch signed off the table, and every reader checks each
// block again on its own.
//
// Where claims conflict, the key nearer the root decides (blockchain.md §4.4,
// решение участника 2026-10-17), never the count of key changes: a path only
// replaces a known one by carrying it further; two diverging lines of the
// branch's own key changes are the same rank, and only a revocation by an
// ancestor settles them. Of several revocations of one branch the highest
// ancestor's wins among those whose records count (rule 10) — as in
// Validator::effective_revocation: a higher record that stops counting gives
// the word back to a lower one (sync.md §10.11.5). The branch's keys
// come in epochs (blockchain.md §6.7 rule 9): its own line, then each replacement a
// revocation named, with that key's own changes. A key of a revoked epoch
// signs only the owner's line up to the last valid block the revocation named
// (rule 12), whatever date a block claims: the owner's late uploads come in, the
// thief's do not. With no line named it signs nothing: a full stop. A revocation counts only if its own
// block is its author's (rule 10): a record written with a stolen ancestor key
// stops counting the moment that ancestor is revoked, both here at the door
// and in what the views show. Readers check every block again all the same.

#include "aggregator.h"

#include <blockchain/key_path.h>
#include <blockchain/revocation.h>

#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <utility>
#include <vector>

namespace aggregator {

class BranchKeys {
public:
    enum class Verdict {
        signed_by_branch,   // one of the branch's keys signed it
        unknown_branch,     // no key path of this branch has come yet
        foreign_signature,  // none of the branch's keys signed it
        revoked_key,        // a revoked key signed it off the owner's line,
                            // or its node's birth lies outside the owner's line (blockchain.md §11.2)
        before_birth,       // the branch's first block is dated before the node's birth
        no_replacement_block,  // a replacement key's block before (or instead of) its
                               // replacement block right after the line (blockchain.md §6.7 rule 9)
        place_taken,        // signed by a birth that came second to this place of the
                            // tree: the first stands until an ancestor names the
                            // parent's line (sync.md §10.11.3)
    };

    // Everything the storage already holds: key paths, key changes, revocations —
    // of the chains in `only`, when given.
    void load(const AggregatorStorage& storage, const std::set<UserId>* only = nullptr);

    // A key path, checked on the spot (KeyPathCert::verify). Returns the chain.
    // A path of another birth at a known place of the tree is kept beside the
    // first (sync.md §10.11.3), up to kPlaceAlternatives; beyond them it takes
    // the place of the newest one whose birth does not stand — only if its own
    // does. Which of them is in force: standing(). `storage` — where the
    // parent's line is walked.
    // Throws: SignatureError, ChainIntegrityError — a path that does not check.
    UserId learn_path(const KeyPath& kp, const AggregatorStorage* storage = nullptr);

    // Whether `kp` is the path in force at its place: its birth is the one
    // that stands. False for a path not kept, or kept beside another.
    bool stands(const KeyPath& kp, const AggregatorStorage* storage = nullptr) const;

    static constexpr std::size_t kPlaceAlternatives = 2;   // births kept per place

    // A key change of a known branch (blockchain.md §6.6): taken when it is the
    // next one, signed by the key its line signs with now — the branch's own
    // line, or, after a compromise, the replacement's.
    void learn_rotation(const Block& b);

    // A revocation certificate, checked on the spot (RevocationCert::verify).
    // Records of every ancestor are kept; the highest author whose records
    // count decides the branch — the revoked epoch signs only the owner's line
    // it named, and its replacement opens the next epoch (none: frozen).
    // A second record on a number of the author's branch is kept beside the
    // first (sync.md §10.11.3): which of them counts is the author's line to say.
    // Throws: SignatureError, ChainIntegrityError, RevocationError, SerializationError.
    void learn_revocation(const RevocationCertificate& cert);

    // `storage` — where the owner's line is walked (rule 10, for an author under
    // revocation); without it the block's number against the line's decides.
    Verdict check(const Block& b, const AggregatorStorage* storage = nullptr) const;

    // The births the chain's key paths carry (sync.md §10.11.7): every node
    // below the root on every path kept, with the BIRTH block that made it in
    // the parent's branch — each birth once, by node, a place's births in the
    // order they came. What the owner holds against their own tree: a birth
    // they did not make is a stolen parent key's.
    struct Birth {
        NodeIndex node = 0;
        BirthRef  birth;
    };
    std::vector<Birth> births(const UserId& chain) const;

    // The branch's path with every key change known — what a reader checks the
    // branch's blocks by: the one in force at its place, or the first if none
    // stands; nullopt when no path has come.
    std::optional<KeyPath> path(const UserId& chain, NodeIndex node,
                                const AggregatorStorage* storage = nullptr) const;

    // Whose a block is — for the views (blockchain.md §6.7 rules 5, 9, 10, 12): the owner's
    // (a key of an epoch not revoked, or on the owner's line named for it), not
    // the owner's (a revoked key off the line or under a full stop, or
    // a key no counting record gave the branch: one-sided records lose weight),
    // or unknown (nothing is known of this branch). A revocation record counts
    // only if its own block is its author's — the author itself may be under
    // revocation (rule 10), checked up to the root. The owner's line is walked
    // through `storage`; where its blocks are not there, the block's number
    // against the line's decides.
    enum class Whose { owner, not_owner, unknown };
    Whose whose(const Block& b, const AggregatorStorage& storage) const;

    // Whether a revocation record is in force now — for the shelf of its author
    // (sync.md §7.2; blockchain.md §6.7 rules 6, 10): every birth on the path to
    // the author stands, and the record is the author's own — the author is not
    // under revocation, or the record lies on the owner's line of the author's
    // branch. A record that is not may come back: the line is named or moved, or
    // the word that cut it turns out a thief's. `cert` has passed
    // RevocationCert::verify.
    // Throws: SignatureError, ChainIntegrityError, SerializationError — a path
    // that does not check.
    bool in_force(const RevocationCertificate& cert, const AggregatorStorage& storage) const;

    // A record dropped from the shelf: what the door remembers of it goes too,
    // so that it knows the same before a restart and after one.
    void forget_revocation(const RevocationCertificate& cert);

    // The records that decide a branch now: the REVOCATION blocks of the
    // highest ancestor whose records count (rule 10), in its branch order —
    // empty when none does. For the views that read revocations themselves
    // (deal finality, blockchain.md §11.10).
    std::vector<Block> deciding(const UserId& chain, NodeIndex node,
                                const AggregatorStorage& storage) const;

private:
    using Key = std::pair<UserId, NodeIndex>;
    struct Branch {
        KeyPath                path;   // root → node, with every key change known
        std::vector<PublicKey> own;    // its own line: the node key, then each change
    };
    // One record about a branch (blockchain.md §6.7).
    struct Record {
        BlockIndex               block = 0;
        PublicKey                revoked{};
        std::optional<PublicKey> replacement;
        std::optional<LastGood>  last_good;
        Block                    written;       // the REVOCATION block itself (rule 10)
        PublicKey                author_key{};  // its author's key at its place, from the certificate's path
        uint32_t                 depth = 0;     // its author's depth: one author per depth
    };
    // What is known of a branch's revocations: every ancestor's records, the
    // highest author first, each author's in its branch order — which of them
    // decide is counting()'s to say; and the replacement lines they opened —
    // each replacement, then its own changes.
    struct Revocation {
        std::vector<Record>                 records;
        std::vector<std::vector<PublicKey>> lines;
    };

    // The line a replacement continues after: the latest named for the epoch
    // the record that assigned it revoked.
    static std::optional<LastGood> line_for(const std::vector<Record>& records,
                                            const PublicKey& replacement,
                                            const std::vector<const std::vector<PublicKey>*>& epochs);
    // Whether a block of a replacement line stands (blockchain.md §6.7 rule 9): it
    // is that replacement's block, right after the line and naming a counting
    // record that assigned it; or that block stands here already, before it.
    static bool replacement_in_place(const Block& b, const PublicKey& replacement,
                                     const std::vector<Record>& records,
                                     const std::vector<const std::vector<PublicKey>*>& epochs,
                                     const AggregatorStorage* storage);

    // Whether a block a key of `epoch` signed may come in: the epoch is not
    // revoked, or the block is on the owner's line.
    static bool admits(const std::vector<Record>& records,
                       const std::vector<PublicKey>& epoch, const Block& b,
                       const AggregatorStorage* storage);

    // Whether every birth on a path stands: each one is its parent's block, and
    // a revocation of the parent cuts it like any other (blockchain.md §11.2).
    bool born(const KeyPath& path, const AggregatorStorage* storage, int depth) const;

    // The path in force at a place: the first, in the order they came, whose
    // births all stand — until an ancestor names the parent's line, the first
    // that came (sync.md §10.11.3). Null when every birth there is cut.
    const Branch* standing(const std::vector<Branch>& place, const AggregatorStorage* storage,
                           int depth) const;

    // whose(), under mu_: `own` — the branch's own line when its path has not
    // come (an author known only from a certificate).
    Whose whose_locked(const Block& b, const std::vector<PublicKey>* own,
                       const AggregatorStorage* storage, int depth) const;
    // The records of `rev` that decide: of the highest author whose records
    // count — their author not under revocation, or the record its author's
    // own (rule 10). Of two on one number of the author's branch — the first
    // that counts.
    std::vector<Record> counting(const UserId& chain, const Revocation& rev,
                                 const AggregatorStorage* storage, int depth) const;

    mutable std::mutex                   mu_;
    std::map<Key, std::vector<Branch>>   branches_;   // each place: its paths, in the order they came
    std::map<Key, Revocation>  revocations_;   // may come before the path
};

} // namespace aggregator
