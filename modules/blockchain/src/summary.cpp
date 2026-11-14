#include "blockchain/summary.h"
#include "blockchain/crypto.h"
#include "blockchain/errors.h"
#include "blockchain/merkle.h"
#include "blockchain/serializer.h"

#include <array>
#include <cstring>

namespace blockchain {
namespace {

constexpr uint8_t kBranchTag = 0x04;   // blockchain.md §10: the state of a branch

void put_be32(uint8_t* out, uint32_t v) noexcept {
    out[0] = static_cast<uint8_t>(v >> 24);
    out[1] = static_cast<uint8_t>(v >> 16);
    out[2] = static_cast<uint8_t>(v >> 8);
    out[3] = static_cast<uint8_t>(v);
}

} // namespace (anonymous)

Hash Summary::branch_value(const BranchState& s) noexcept {
    std::array<uint8_t, 1 + 4 + 4 + 32 + 32> buf{};
    buf[0] = kBranchTag;
    put_be32(buf.data() + 1, s.node);
    put_be32(buf.data() + 5, s.tip_index);
    std::memcpy(buf.data() + 9, s.tip_hash.bytes.data(), 32);
    std::memcpy(buf.data() + 41, s.blocks_root.bytes.data(), 32);
    return Crypto::hash(buf.data(), buf.size());
}

KeyedEntry Summary::branch_entry(const BranchState& s) {
    KeyedEntry e;
    e.key.resize(4);
    put_be32(e.key.data(), s.node);
    e.value = branch_value(s);
    return e;
}

KeyedRec Summary::state_of(const std::vector<BranchState>& manifest) {
    std::vector<KeyedEntry> entries;
    entries.reserve(manifest.size());
    for (const auto& s : manifest) entries.push_back(branch_entry(s));
    return KeyedTree(std::move(entries), kKeyBits).root();
}

Hash Summary::blocks_root(const std::vector<Block>& blocks) {
    std::vector<Hash> leaves;
    leaves.reserve(blocks.size());
    for (const Block& b : blocks)
        leaves.push_back(MerkleTree::leaf_hash(ExternalRef{b.address, Crypto::hash_block(b)}));
    return MerkleTree::root(leaves);
}

bool Summary::verify(const Block& summary, const SummaryProof& proof) noexcept {
    if (summary.type != BlockType::SUMMARY) return false;
    SummaryPayload p;
    try {
        p = Serializer::decode_summary_payload(summary.payload.data(), summary.payload.size());
    } catch (const std::exception&) {
        return false;
    }
    // The vertex enters its own summary as it stood right before it.
    if (proof.branch.node == summary.address.node_index) {
        if (summary.address.block_index == 0 ||
            proof.branch.tip_index != summary.address.block_index - 1 ||
            proof.branch.tip_hash != summary.prev_hash)
            return false;
    }
    try {
        return KeyedTree::verify(branch_entry(proof.branch), proof.path, p.state, kKeyBits);
    } catch (const std::exception&) {
        return false;
    }
}

} // namespace blockchain
