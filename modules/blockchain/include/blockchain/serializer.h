#pragma once

#include "types.h"
#include "merge_snapshot.h"
#include "fraud.h"
#include "revocation.h"
#include "key_path.h"
#include "keyed_tree.h"
#include <cstdint>
#include <vector>

namespace blockchain {

// Deterministic CBOR encoding (RFC 8949 §4.2.1).
// Used internally by Crypto::hash_node / hash_block and for network exchange.
class Serializer {
public:
    Serializer() = delete;

    // Serialize to CBOR. Throws: SerializationError.
    static std::vector<uint8_t> encode(const Node& node);
    static std::vector<uint8_t> encode(const Block& block);
    static std::vector<uint8_t> encode(const BranchTipInfo& tip);
    static std::vector<uint8_t> encode(const BirthPayload& payload);
    static BirthPayload decode_birth_payload(const uint8_t* data, size_t len);
    static std::vector<uint8_t> encode(const ReplacementPayload& payload);
    static ReplacementPayload decode_replacement_payload(const uint8_t* data, size_t len);
    static std::vector<uint8_t> encode(const MergePayload& payload);
    static std::vector<uint8_t> encode(const ExternalRef& ref);
    static std::vector<uint8_t> encode(const MergeSnapshot& snapshot);
    static std::vector<uint8_t> encode(const FraudProofData& proof);
    static std::vector<uint8_t> encode(const RevocationPayload& payload);
    static std::vector<uint8_t> encode(const RevocationCertificate& cert);
    static std::vector<uint8_t> encode(const KeyPath& key_path);
    // Keyed tree (blockchain.md §5.5): a node is [bstr(32) hash, uint count],
    // the empty node is null; a path is an array of nodes; an absence is
    // [null | [bstr key, bstr(32) value], array of nodes].
    static std::vector<uint8_t> encode(const KeyedRec& rec);
    static std::vector<uint8_t> encode(const KeyedProof& proof);
    static std::vector<uint8_t> encode(const KeyedAbsence& absence);

    // Deserialize from CBOR. Throws: SerializationError on malformed input.
    static Node          decode_node         (const uint8_t* data, size_t len);
    static Block         decode_block        (const uint8_t* data, size_t len);
    static BranchTipInfo decode_tip          (const uint8_t* data, size_t len);
    static MergePayload  decode_merge_payload(const uint8_t* data, size_t len);
    static MergeSnapshot decode_snapshot     (const uint8_t* data, size_t len);
    static FraudProofData decode_fraud_proof (const uint8_t* data, size_t len);
    static RevocationPayload decode_revocation_payload(const uint8_t* data, size_t len);
    static RevocationCertificate decode_revocation_cert(const uint8_t* data, size_t len);
    static KeyPath       decode_key_path     (const uint8_t* data, size_t len);
    // One form per value: a node [hash, 0] and trailing bytes are refused.
    static KeyedRec      decode_keyed_rec    (const uint8_t* data, size_t len);
    static KeyedProof    decode_keyed_proof  (const uint8_t* data, size_t len);
    static KeyedAbsence  decode_keyed_absence(const uint8_t* data, size_t len);
};

} // namespace blockchain
