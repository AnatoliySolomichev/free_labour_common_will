#pragma once

#include "types.h"
#include "merge_snapshot.h"
#include "fraud.h"
#include "revocation.h"
#include "key_path.h"
#include "keyed_tree.h"
#include "summary.h"
#include "chain_proof.h"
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
    // The person's summary (blockchain.md §5.6): the SUMMARY payload is a map
    // {0: state hash, 1: branch count, 2?: [index, hash], 3?: [period, epoch,
    // root hash, count]}; a branch state is [node, tip_index, tip_hash,
    // blocks_root]; a manifest — the states by ascending node; a proof —
    // [state, path].
    static std::vector<uint8_t> encode(const SummaryPayload& payload);
    static std::vector<uint8_t> encode(const BranchState& state);
    static std::vector<uint8_t> encode_manifest(const std::vector<BranchState>& manifest);
    static std::vector<uint8_t> encode(const SummaryProof& proof);
    // The chain proof (sync.md §13.9): [block, Merkle path, branch state,
    // path in the person's tree, summary, path in the round, period, epoch,
    // summary key path | null, block key path | null].
    static std::vector<uint8_t> encode(const ChainProof& proof);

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
    // One form per value here too: keys in order, nothing unknown, nothing after.
    static SummaryPayload decode_summary_payload(const uint8_t* data, size_t len);
    static BranchState   decode_branch_state (const uint8_t* data, size_t len);
    static std::vector<BranchState> decode_manifest(const uint8_t* data, size_t len);
    static SummaryProof  decode_summary_proof(const uint8_t* data, size_t len);
    static ChainProof    decode_chain_proof  (const uint8_t* data, size_t len);
};

} // namespace blockchain
