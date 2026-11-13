#include "aggregator/branch_keys.h"

#include <blockchain/crypto.h>
#include <blockchain/errors.h>
#include <blockchain/serializer.h>

#include <algorithm>
#include <array>
#include <limits>

namespace aggregator {

namespace {

bool signed_by(const Block& block, const PublicKey& key) {
    Block to_verify     = block;
    to_verify.signature = Signature::null();
    const auto bytes    = Serializer::encode(to_verify);
    return Crypto::verify(bytes.data(), bytes.size(), block.signature, key);
}

} // namespace

namespace {

// The key changes of the path's own node, in branch order.
std::vector<const Block*> node_changes(const KeyPath& kp) {
    const NodeIndex node = KeyPathCert::node(kp);
    std::vector<const Block*> out;
    for (const Block& c : kp.changes)
        if (c.address.node_index == node) out.push_back(&c);
    return out;
}

// The branch's own line: the key its birth names, then each rotation — up to
// the first replacement block; replacements come from the revocations.
std::vector<PublicKey> own_line(const KeyPath& kp) {
    std::vector<PublicKey> line{KeyPathCert::nodes(kp).back().working_pubkey};
    for (const Block* c : node_changes(kp)) {
        if (c->type != BlockType::KEY_ROTATION || c->payload.size() < 32) break;
        PublicKey next{};
        std::copy(c->payload.begin(), c->payload.begin() + 32, next.bytes.begin());
        line.push_back(next);
    }
    return line;
}

// Whether two paths end at the same node: the same birth (or both at the root).
bool same_node(const KeyPath& a, const KeyPath& b) {
    if (a.births.empty() || b.births.empty())
        return a.births.empty() && b.births.empty() && a.root == b.root;
    return Crypto::hash_block(a.births.back()) == Crypto::hash_block(b.births.back());
}

} // namespace

namespace {

// Whether `b` lies on the owner's line ending at `line`: prev_hash back through
// the blocks kept here. Where they are not here, the number decides — up to
// the line's end the block is taken for the owner's (a filter, not a proof;
// readers walk the line themselves).
bool on_line(const AggregatorStorage* storage, const Block& b, const LastGood& line) {
    if (line.index == EMPTY_BRANCH_INDEX || b.address.block_index > line.index) return false;
    const Hash mine = Crypto::hash_block(b);
    if (b.address.block_index == line.index) return mine == line.hash;
    if (!storage) return true;                               // nothing to walk: by the number
    Hash at = line.hash;
    for (BlockIndex i = line.index; i > b.address.block_index; --i) {
        const auto step = storage->get_block_by_hash(at);
        if (!step) return true;                              // not here: by the number
        if (step->address.node_index != b.address.node_index ||
            step->address.block_index != i)
            return false;
        at = step->prev_hash;
    }
    return at == mine;
}

} // namespace

std::optional<LastGood> BranchKeys::line_for(const std::vector<Record>& records,
                                             const PublicKey& replacement,
                                             const std::vector<const std::vector<PublicKey>*>& epochs) {
    const Record* assigning = nullptr;                       // the last word on this replacement
    for (const Record& r : records)
        if (r.replacement && *r.replacement == replacement) assigning = &r;
    if (!assigning) return std::nullopt;
    std::vector<PublicKey> from{assigning->revoked};         // the epoch it took over from
    for (const auto* ep : epochs)
        if (std::find(ep->begin(), ep->end(), assigning->revoked) != ep->end()) from = *ep;
    std::optional<LastGood> line;
    for (const Record& r : records)
        if (std::find(from.begin(), from.end(), r.revoked) != from.end() && r.last_good)
            line = r.last_good;
    return line;
}

bool BranchKeys::replacement_in_place(const Block& b, const PublicKey& replacement,
                                      const std::vector<Record>& records,
                                      const std::vector<const std::vector<PublicKey>*>& epochs,
                                      const AggregatorStorage* storage) {
    const auto line = line_for(records, replacement, epochs);
    if (!line) return false;                                 // no line yet: the replacement waits
    const BlockIndex at = line->index == EMPTY_BRANCH_INDEX ? 0 : line->index + 1;
    if (b.type == BlockType::KEY_REPLACEMENT && b.address.block_index == at) {
        if (b.prev_hash != line->hash || !signed_by(b, replacement)) return false;
        ReplacementPayload p{};
        try {
            p = Serializer::decode_replacement_payload(b.payload.data(), b.payload.size());
        } catch (const std::exception&) { return false; }
        return std::any_of(records.begin(), records.end(), [&](const Record& r) {
            return r.replacement && *r.replacement == replacement &&
                   r.written.address == p.record_address &&
                   Crypto::hash_block(r.written) == p.record_hash;
        });
    }
    if (b.address.block_index <= at) return false;
    if (!storage) return true;                               // nothing to look in: by its word
    const auto k = storage->get_block({b.address.user_id, b.address.node_index, at});
    return k && k->type == BlockType::KEY_REPLACEMENT && k->prev_hash == line->hash &&
           signed_by(*k, replacement);
}

bool BranchKeys::admits(const std::vector<Record>& records, const std::vector<PublicKey>& epoch,
                        const Block& b, const AggregatorStorage* storage) {
    bool                    revoked = false;
    std::optional<LastGood> line;
    for (const Record& r : records) {
        if (std::find(epoch.begin(), epoch.end(), r.revoked) == epoch.end()) continue;
        revoked = true;
        if (r.last_good.has_value()) line = r.last_good;   // the latest word on the line
    }
    if (!revoked) return true;
    // Only the block's place decides, never the date its author wrote; a
    // revocation with no line named yet is a full stop.
    return line.has_value() && on_line(storage, b, *line);
}

UserId BranchKeys::learn_path(const KeyPath& kp, const AggregatorStorage* storage) {
    const UserId chain = KeyPathCert::verify(kp);   // throws on a path that does not check
    const Key    k{chain, KeyPathCert::node(kp)};
    std::lock_guard<std::mutex> lock(mu_);
    auto& place = branches_[k];
    for (Branch& known : place) {
        if (!same_node(kp, known.path)) continue;
        // The same birth: a line of key changes that parts from the known one
        // is a fork of the branch — the first stays, and an ancestor's
        // revocation decides. A path replaces the known one only by carrying
        // it further.
        const auto mine = node_changes(kp), theirs = node_changes(known.path);
        if (mine.size() <= theirs.size()) return chain;
        for (std::size_t i = 0; i < theirs.size(); ++i)
            if (Crypto::hash_block(*mine[i]) != Crypto::hash_block(*theirs[i])) return chain;
        known.path = kp;
        known.own  = own_line(kp);
        return chain;
    }
    // Another birth at the same place is a fork of the tree (blockchain.md
    // §9.6): kept beside the first, which stands until an ancestor names the
    // parent's line (sync.md §10.11.3).
    if (place.size() < kPlaceAlternatives) {
        place.push_back({kp, own_line(kp)});
        return chain;
    }
    // Full: a birth that stands takes the place of the newest that does not.
    if (!born(kp, storage, 0)) return chain;
    for (auto it = place.rbegin(); it != place.rend(); ++it)
        if (!born(it->path, storage, 0)) {
            *it = Branch{kp, own_line(kp)};
            return chain;
        }
    return chain;
}

bool BranchKeys::stands(const KeyPath& kp, const AggregatorStorage* storage) const {
    std::lock_guard<std::mutex> lock(mu_);
    const auto it = branches_.find({kp.root.structural_pubkey, KeyPathCert::node(kp)});
    if (it == branches_.end()) return false;
    const Branch* st = standing(it->second, storage, 0);
    return st && same_node(kp, st->path);
}

const BranchKeys::Branch* BranchKeys::standing(const std::vector<Branch>& place,
                                               const AggregatorStorage* storage,
                                               int depth) const {
    for (const Branch& br : place)
        if (born(br.path, storage, depth)) return &br;
    return nullptr;
}

void BranchKeys::learn_rotation(const Block& b) {
    if (b.type != BlockType::KEY_ROTATION || b.payload.size() < 32) return;
    const Key k{b.address.user_id, b.address.node_index};
    PublicKey next{};
    std::copy(b.payload.begin(), b.payload.begin() + 32, next.bytes.begin());
    std::lock_guard<std::mutex> lock(mu_);
    // A replacement's own key change carries that replacement's line on.
    if (const auto rev = revocations_.find(k); rev != revocations_.end())
        for (auto& line : rev->second.lines)
            if (signed_by(b, line.back())) {
                if (std::find(line.begin(), line.end(), next) == line.end()) line.push_back(next);
                return;
            }
    const auto it = branches_.find(k);
    if (it == branches_.end()) return;
    for (Branch& br : it->second) {                           // the birth whose key signed it
        const auto changes = node_changes(br.path);
        if (!changes.empty() && b.address.block_index <= changes.back()->address.block_index)
            continue;                                        // known already, or out of turn
        if (!changes.empty() && changes.back()->type != BlockType::KEY_ROTATION)
            continue;                                        // past a replacement: its line is the revocation's
        if (!signed_by(b, br.own.back())) continue;
        br.path.changes.push_back(b);
        br.own.push_back(next);
        return;
    }
}

void BranchKeys::learn_revocation(const RevocationCertificate& cert) {
    RevocationCert::verify(cert);   // throws on a certificate that does not check
    const auto     p     = RevocationCert::payload(cert);
    const Key      k{cert.block.address.user_id, p.revoked_node_index};
    const Record rec{cert.block.address.block_index, p.revoked_pubkey,
                     p.replacement_pubkey, p.last_good, cert.block,
                     KeyPathCert::key_at(cert.path, cert.block.address.node_index,
                                         cert.block.address.block_index),
                     node_depth(cert.block.address.node_index)};
    std::lock_guard<std::mutex> lock(mu_);
    auto& cur = revocations_[k];
    // Every ancestor's records are kept, the highest author first: a higher
    // author's records that stop counting (rule 10) give the word back to a
    // lower one, so nothing a lower one said may be lost. Each author's in its
    // block order — the earliest compromise, the latest word on the
    // replacement and on the line. Two records on one number are a fork of the
    // author's branch: both are kept, in the order they came, and counting()
    // takes the one that stands.
    const Hash mine   = Crypto::hash_block(rec.written);
    const auto before = [&](const Record& r) {
        return r.depth < rec.depth || (r.depth == rec.depth && r.block < rec.block);
    };
    auto pos = std::find_if_not(cur.records.begin(), cur.records.end(), before);
    for (; pos != cur.records.end() && pos->depth == rec.depth && pos->block == rec.block; ++pos)
        if (Crypto::hash_block(pos->written) == mine) return;          // known already
    cur.records.insert(pos, rec);
    if (rec.replacement.has_value() &&
        std::none_of(cur.lines.begin(), cur.lines.end(),
                     [&](const auto& l) { return l.front() == *rec.replacement; }))
        cur.lines.push_back({*rec.replacement});
}

BranchKeys::Verdict BranchKeys::check(const Block& b, const AggregatorStorage* storage) const {
    std::vector<std::vector<PublicKey>> epochs;   // the own line, then each replacement line
    std::vector<bool>                   replaced; // whether the epoch is a replacement line
    std::vector<Record>                 records;  // only those that count (rule 10)
    bool unheard = false;   // every birth at this place is cut, and no known one gave the key
    {
        std::lock_guard<std::mutex> lock(mu_);
        const Key  k{b.address.user_id, b.address.node_index};
        const auto br  = branches_.find(k);
        const auto rev = revocations_.find(k);
        if (br == branches_.end() && rev == revocations_.end()) return Verdict::unknown_branch;
        if (br != branches_.end()) {
            const Branch* st = standing(br->second, storage, 0);
            // Which birth of this place gave the key that signed it.
            const Branch* signer = nullptr;
            for (const Branch& alt : br->second)
                if (std::any_of(alt.own.begin(), alt.own.end(),
                                [&](const PublicKey& key) { return signed_by(b, key); })) {
                    signer = &alt;
                    break;
                }
            if (signer && signer != st)                      // a birth beside the one in force
                return born(signer->path, storage, 0) ? Verdict::place_taken : Verdict::revoked_key;
            if (!st) {
                // Every birth here is cut. A key of none of them may be of a
                // birth not heard of yet, which may stand: its path first.
                if (signer) return Verdict::revoked_key;
                unheard = true;
            } else {
                const auto& births = st->path.births;
                if (b.address.block_index == 0 && !births.empty() &&
                    b.timestamp_claimed < births.back().timestamp_claimed)
                    return Verdict::before_birth;
                epochs.push_back(st->own);
                replaced.push_back(false);
            }
        }
        if (rev != revocations_.end()) {
            records = counting(k.first, rev->second, storage, 0);
            for (const auto& line : rev->second.lines)
                if (std::any_of(records.begin(), records.end(), [&](const Record& r) {
                        return r.replacement && *r.replacement == line.front();
                    })) {
                    epochs.push_back(line);
                    replaced.push_back(true);
                }
        }
    }
    std::vector<const std::vector<PublicKey>*> all;
    for (const auto& e : epochs) all.push_back(&e);
    bool revoked = false, waiting = false;
    for (std::size_t i = 0; i < epochs.size(); ++i)
        for (const auto& key : epochs[i])
            if (signed_by(b, key)) {
                // A replacement starts with its block right after the line (rule 9).
                if (replaced[i] && !replacement_in_place(b, epochs[i].front(), records, all, storage)) {
                    waiting = true;
                    continue;
                }
                if (admits(records, epochs[i], b, storage)) return Verdict::signed_by_branch;
                revoked = true;
            }
    if (waiting) return Verdict::no_replacement_block;
    if (revoked) return Verdict::revoked_key;
    return unheard ? Verdict::unknown_branch : Verdict::foreign_signature;
}

std::vector<BranchKeys::Record> BranchKeys::counting(const UserId& chain, const Revocation& rev,
                                                     const AggregatorStorage* storage,
                                                     int depth) const {
    std::vector<Record>     out;
    std::optional<uint32_t> deciding;   // the highest author whose records count
    for (const Record& r : rev.records) {
        // The highest first: once one of its records counts, a lower author's
        // are not read (blockchain.md §4.4).
        if (deciding && r.depth != *deciding) break;
        // One number of the author's branch holds one record: of two that count
        // the one that came first stands, as with blocks (blockchain.md §6.7
        // rule 13) — until an ancestor names the author's line and the other
        // stops counting.
        if (!out.empty() && out.back().block == r.block) continue;
        const Key author{chain, r.written.address.node_index};
        bool      counts = !revocations_.count(author);   // not under revocation: as is
        if (!counts) {
            const std::vector<PublicKey> own{r.author_key};
            const auto br = branches_.find(author);
            counts = whose_locked(r.written, br != branches_.end() ? nullptr : &own, storage,
                                  depth + 1) == Whose::owner;
        }
        if (!counts) continue;
        deciding = r.depth;
        out.push_back(r);
    }
    return out;
}

bool BranchKeys::born(const KeyPath& kp, const AggregatorStorage* storage, int depth) const {
    const auto path = KeyPathCert::nodes(kp);
    for (std::size_t k = 0; k < kp.births.size() && k + 1 < path.size(); ++k) {
        const Block& birth = kp.births[k];
        if (!revocations_.count({birth.address.user_id, path[k].index})) continue;
        // The parent signs with its key in force at the birth's place (blockchain.md §11.2).
        const std::vector<PublicKey> own{
            KeyPathCert::key_at(kp, path[k].index, birth.address.block_index)};
        if (whose_locked(birth, &own, storage, depth + 1) == Whose::not_owner) return false;
    }
    return true;
}

BranchKeys::Whose BranchKeys::whose_locked(const Block& b, const std::vector<PublicKey>* own,
                                           const AggregatorStorage* storage, int depth) const {
    if (depth > 64) return Whose::unknown;                   // deeper than any tree
    const Key  k{b.address.user_id, b.address.node_index};
    const auto br  = branches_.find(k);
    const auto rev = revocations_.find(k);
    if (br == branches_.end() && rev == revocations_.end() && !own) return Whose::unknown;
    // `own` marks a check of a birth or a record: the path is being walked already.
    const Branch* st = br != branches_.end() ? standing(br->second, storage, depth) : nullptr;
    if (!own && br != branches_.end() && !st) return Whose::not_owner;
    std::vector<Record> records;
    if (rev != revocations_.end()) records = counting(k.first, rev->second, storage, depth);
    // The epochs: the own line, then each replacement a counting record named.
    std::vector<const std::vector<PublicKey>*> epochs;
    std::size_t                                own_lines = 0;
    if (st)       epochs.push_back(&st->own);
    else if (own) epochs.push_back(own);
    own_lines = epochs.size();
    if (rev != revocations_.end())
        for (const auto& line : rev->second.lines)
            if (std::any_of(records.begin(), records.end(), [&](const Record& r) {
                    return r.replacement && *r.replacement == line.front();
                }))
                epochs.push_back(&line);
    for (std::size_t i = 0; i < epochs.size(); ++i)
        for (const auto& key : *epochs[i]) {
            if (!signed_by(b, key)) continue;
            // A replacement's blocks are its owner's from its replacement block on (rule 9).
            if (i >= own_lines &&
                !replacement_in_place(b, epochs[i]->front(), records, epochs, storage))
                return Whose::not_owner;
            return admits(records, *epochs[i], b, storage) ? Whose::owner : Whose::not_owner;
        }
    return Whose::not_owner;   // a key no counting record gave this branch
}

BranchKeys::Whose BranchKeys::whose(const Block& b, const AggregatorStorage& storage) const {
    std::lock_guard<std::mutex> lock(mu_);
    return whose_locked(b, nullptr, &storage, 0);
}

std::vector<Block> BranchKeys::deciding(const UserId& chain, NodeIndex node,
                                        const AggregatorStorage& storage) const {
    std::lock_guard<std::mutex> lock(mu_);
    const auto rev = revocations_.find({chain, node});
    if (rev == revocations_.end()) return {};
    std::vector<Block> out;
    for (const Record& r : counting(chain, rev->second, &storage, 0)) out.push_back(r.written);
    return out;
}

bool BranchKeys::in_force(const RevocationCertificate& cert,
                          const AggregatorStorage& storage) const {
    const Key author{cert.block.address.user_id, cert.block.address.node_index};
    std::lock_guard<std::mutex> lock(mu_);
    // Rule 6: a node born off its parent's line is no author of anything.
    if (!born(cert.path, &storage, 0)) return false;
    // Rule 10, as counting() reads it: an author not under revocation — as is.
    if (!revocations_.count(author)) return true;
    const std::vector<PublicKey> own{
        KeyPathCert::key_at(cert.path, author.second, cert.block.address.block_index)};
    return whose_locked(cert.block, branches_.count(author) ? nullptr : &own, &storage, 1)
           == Whose::owner;
}

void BranchKeys::forget_revocation(const RevocationCertificate& cert) {
    RevocationPayload p{};
    try { p = RevocationCert::payload(cert); } catch (const std::exception&) { return; }
    const Hash gone = Crypto::hash_block(cert.block);
    std::lock_guard<std::mutex> lock(mu_);
    const auto it = revocations_.find({cert.block.address.user_id, p.revoked_node_index});
    if (it == revocations_.end()) return;
    auto& records = it->second.records;
    // A replacement line it opened stays while other records do: no record
    // names it any more, so it signs nothing — as after a restart, where it is
    // not opened at all.
    records.erase(std::remove_if(records.begin(), records.end(), [&](const Record& r) {
                      return r.written.address == cert.block.address &&
                             Crypto::hash_block(r.written) == gone;
                  }),
                  records.end());
    if (records.empty()) revocations_.erase(it);
}

std::vector<BranchKeys::Birth> BranchKeys::births(const UserId& chain) const {
    std::lock_guard<std::mutex> lock(mu_);
    std::vector<Birth>                                              out;
    std::set<std::pair<NodeIndex, std::array<uint8_t, 32>>>        seen;
    for (auto it = branches_.lower_bound({chain, 0});
         it != branches_.end() && it->first.first == chain; ++it)
        for (const Branch& br : it->second) {
            std::vector<Node> nodes;
            try { nodes = KeyPathCert::nodes(br.path); }   // checked when it came
            catch (const std::exception&) { continue; }
            for (const Node& n : nodes)
                if (!n.is_root() && seen.insert({n.index, n.birth.hash.bytes}).second)
                    out.push_back({n.index, n.birth});
        }
    std::stable_sort(out.begin(), out.end(),
                     [](const Birth& a, const Birth& b) { return a.node < b.node; });
    return out;
}

std::optional<KeyPath> BranchKeys::path(const UserId& chain, NodeIndex node,
                                        const AggregatorStorage* storage) const {
    std::lock_guard<std::mutex> lock(mu_);
    const auto it = branches_.find({chain, node});
    if (it == branches_.end() || it->second.empty()) return std::nullopt;
    const Branch* st = standing(it->second, storage, 0);
    return st ? st->path : it->second.front().path;
}

void BranchKeys::load(const AggregatorStorage& storage, const std::set<UserId>* only) {
    const auto wanted = [&](const UserId& chain) { return !only || only->count(chain) > 0; };
    // Revocations first: which birth stands at a place is their word, and a
    // path is kept or not by it (learn_path).
    for (const auto& chain : storage.all_revoked_chains()) {
        if (!wanted(chain)) continue;
        for (const auto& bytes : storage.get_revocation_bytes(chain)) {
            try {
                learn_revocation(Serializer::decode_revocation_cert(bytes.data(), bytes.size()));
            } catch (const std::exception&) {}
        }
    }
    // Paths in the order they came: of two births at one place the first
    // stands until an ancestor names the parent's line (sync.md §10.11.3).
    for (const auto& bytes : storage.all_keypath_bytes()) {
        try {
            const KeyPath kp = Serializer::decode_key_path(bytes.data(), bytes.size());
            if (wanted(kp.root.structural_pubkey)) learn_path(kp, &storage);
        } catch (const std::exception&) {}                   // stored before the filter: skip
    }
    // Key changes the paths did not carry, branch by branch, in order.
    std::map<Key, std::map<BlockIndex, Block>> rotations;
    for (const Hash& h : storage.all_block_hashes())
        if (const auto b = storage.get_block_by_hash(h);
            b && b->type == BlockType::KEY_ROTATION && wanted(b->address.user_id))
            rotations[{b->address.user_id, b->address.node_index}][b->address.block_index] = *b;
    for (const auto& [branch, blocks] : rotations) {
        (void)branch;
        for (const auto& [index, b] : blocks) {
            (void)index;
            learn_rotation(b);
        }
    }
}

} // namespace aggregator
