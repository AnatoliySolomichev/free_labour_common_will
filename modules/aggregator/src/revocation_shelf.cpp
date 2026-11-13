#include "aggregator/revocation_shelf.h"

#include <blockchain/crypto.h>
#include <blockchain/errors.h>
#include <blockchain/revocation.h>
#include <blockchain/serializer.h>

#include <algorithm>
#include <functional>
#include <map>
#include <mutex>
#include <optional>

namespace aggregator {

namespace {

using Cert  = std::optional<RevocationCertificate>;
using Entry = std::pair<AggregatorStorage::ShelfRecord, Cert>;

Cert decoded(const AggregatorStorage::ShelfRecord& r) {
    try {
        return Serializer::decode_revocation_cert(r.bytes.data(), r.bytes.size());
    } catch (const std::exception&) { return std::nullopt; }
}

void give_way(AggregatorStorage& storage, BranchKeys& keys, const UserId& chain, const Entry& e) {
    storage.drop_revocation(chain, e.first.author, e.first.record);
    if (e.second) keys.forget_revocation(*e.second);
}

// The deepest node more than half of the records in force are written at or
// below: where a flood comes from. None when that is the root itself.
std::optional<NodeIndex> flood_source(const std::vector<NodeIndex>& authors) {
    std::map<NodeIndex, std::size_t> under;
    for (const NodeIndex a : authors)
        for (const NodeIndex n : path_indices(a)) ++under[n];
    std::optional<NodeIndex> best;
    for (const auto& [n, count] : under)
        if (2 * count > authors.size() && (!best || node_depth(n) > node_depth(*best))) best = n;
    if (best && *best == 0) return std::nullopt;
    return best;
}

// Over the chain's limit, after the new record was learned: what lies aside
// gives way first, then what is in force but written below the new record's
// author — the newest first in each. Returns the refusal when that is not
// enough; nothing is dropped then.
std::optional<Admitted> make_room(AggregatorStorage& storage, BranchKeys& keys, const UserId& chain,
                                  NodeIndex author, const Hash& record, const ShelfLimits& limits,
                                  const std::function<bool(const RevocationCertificate&)>& in_force) {
    const std::size_t held = storage.revocations_in(chain);
    if (held <= limits.per_chain) return std::nullopt;
    std::vector<Entry>     aside, below;
    std::vector<NodeIndex> standing;   // the authors of the records in force, for the answer
    for (auto& r : storage.revocations_of(chain)) {
        if (r.author == author && r.record == record) continue;   // the one just taken
        Cert c = decoded(r);
        if (!c || !in_force(*c)) {
            aside.emplace_back(std::move(r), std::move(c));
            continue;
        }
        standing.push_back(r.author);
        if (is_ancestor(author, r.author)) below.emplace_back(std::move(r), std::move(c));
    }
    const auto newest_first = [](const Entry& a, const Entry& b) { return a.first.seq > b.first.seq; };
    std::sort(aside.begin(), aside.end(), newest_first);
    std::sort(below.begin(), below.end(), newest_first);
    const std::size_t need = held - limits.per_chain;
    if (aside.size() + below.size() < need) {
        std::string why = "the chain's shelf holds its " + std::to_string(limits.per_chain) +
                          " records: a new record takes the place only of one not in force or of "
                          "one written below its author";
        // A thief writes from the stolen node and from the nodes it gave birth
        // to: the first node on the way up that is the owner's is the stolen one.
        if (const auto src = flood_source(standing))
            why += "; most records in force are written by node " + std::to_string(*src) +
                   " or below it. The first node on the way from it to the root that is yours "
                   "has a stolen key: revoke it from above (blockchain.md §6.7)";
        return Admitted{Admission::chain_full, why};
    }
    std::size_t gone = 0;
    for (const auto* group : {&aside, &below})
        for (const Entry& e : *group) {
            if (gone == need) break;
            give_way(storage, keys, chain, e);
            ++gone;
        }
    return std::nullopt;
}

} // namespace

Admitted admit_revocation(AggregatorStorage& storage, BranchKeys& keys, const UserId& chain,
                          const std::vector<uint8_t>& bytes, const ShelfLimits& limits) {
    if (bytes.empty() || bytes.size() > limits.max_bytes)
        return {Admission::not_a_certificate, "bad size"};
    RevocationCertificate cert;
    try {
        cert = Serializer::decode_revocation_cert(bytes.data(), bytes.size());
    } catch (const std::exception& e) {
        return {Admission::not_a_certificate, e.what()};
    }
    const NodeIndex author = cert.block.address.node_index;
    const Hash      record = Crypto::hash_block(cert.block);

    // Counting and putting are one step: two certificates at once must not
    // both take the last place.
    static std::mutex            one_at_a_time;
    std::lock_guard<std::mutex> lock(one_at_a_time);

    // Known already — whatever path it comes with now. The hash covers the
    // block's address, so this is that very record of that very chain.
    if (storage.has_revocation(chain, author, record)) return {Admission::duplicate, ""};

    try {
        RevocationCert::verify(cert);
    } catch (const std::exception& e) {
        return {Admission::not_a_certificate, e.what()};
    }
    if (!(cert.block.address.user_id == chain))
        return {Admission::another_chain, "the certificate belongs to another chain"};

    const auto in_force = [&](const RevocationCertificate& c) {
        try { return keys.in_force(c, storage); } catch (const std::exception&) { return false; }
    };
    if (!in_force(cert))
        return {Admission::not_in_force,
                "the record is not in force: its author's key is revoked and the record lies "
                "off the owner's line, or its author was born off its parent's line "
                "(blockchain.md §6.7 rules 6, 10)"};

    // The author's shelf: what stands, and what lies aside — in arrival order.
    std::size_t        standing = 0;
    std::vector<Entry> aside;
    for (auto& r : storage.revocations_by(chain, author)) {
        Cert c = decoded(r);
        if (c && in_force(*c)) ++standing;
        else aside.emplace_back(std::move(r), std::move(c));
    }
    if (standing >= limits.in_force)
        return {Admission::shelf_full,
                "the shelf of node " + std::to_string(author) + " holds its " +
                std::to_string(limits.in_force) + " records in force"};
    for (; aside.size() > limits.aside; aside.pop_back())   // the newest gives way first
        give_way(storage, keys, chain, aside.back());

    if (!storage.put_revocation(chain, author, record, bytes)) return {Admission::duplicate, ""};
    try {
        keys.learn_revocation(cert);
    } catch (const std::exception&) {}   // it checked above

    // The chain's limit, with the new record known: a revocation that cuts a
    // flood turns it aside first, and the flood makes the room.
    if (auto refused = make_room(storage, keys, chain, author, record, limits, in_force)) {
        storage.drop_revocation(chain, author, record);
        keys.forget_revocation(cert);
        return *refused;
    }
    storage.note_arrival(record);
    return {Admission::stored, ""};
}

} // namespace aggregator
