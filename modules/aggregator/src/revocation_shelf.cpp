#include "aggregator/revocation_shelf.h"

#include <blockchain/crypto.h>
#include <blockchain/errors.h>
#include <blockchain/revocation.h>
#include <blockchain/serializer.h>

#include <mutex>
#include <optional>

namespace aggregator {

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

    // The author's shelf: what stands, and what lies aside — oldest first.
    std::size_t standing = 0;
    std::vector<std::pair<AggregatorStorage::ShelfRecord, std::optional<RevocationCertificate>>> aside;
    for (auto& r : storage.revocations_by(chain, author)) {
        std::optional<RevocationCertificate> c;
        try {
            c = Serializer::decode_revocation_cert(r.bytes.data(), r.bytes.size());
        } catch (const std::exception&) {}
        if (c && in_force(*c)) ++standing;
        else aside.emplace_back(std::move(r), std::move(c));
    }
    if (standing >= limits.in_force)
        return {Admission::shelf_full,
                "the shelf of node " + std::to_string(author) + " holds its " +
                std::to_string(limits.in_force) + " records in force"};
    for (std::size_t i = 0; i + limits.aside < aside.size(); ++i) {
        storage.drop_revocation(chain, author, aside[i].first.record);
        if (aside[i].second) keys.forget_revocation(*aside[i].second);
    }

    if (!storage.put_revocation(chain, author, record, bytes)) return {Admission::duplicate, ""};
    try {
        keys.learn_revocation(cert);
    } catch (const std::exception&) {}   // it checked above
    storage.note_arrival(record);
    return {Admission::stored, ""};
}

} // namespace aggregator
