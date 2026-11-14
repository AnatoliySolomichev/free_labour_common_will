#include "blockchain/chain_proof.h"
#include "blockchain/crypto.h"
#include "blockchain/summary.h"
#include "blockchain/validator.h"

#include <array>
#include <limits>

namespace blockchain {

namespace {

constexpr uint8_t kChainTag = 0x05;   // blockchain.md §10: the key of a chain in the cut

// A key path checks, leads to `b`'s chain and branch, and the key in force at
// `b`'s place signed it.
enum class PathVerdict { ok, bad_path, bad_signature };

PathVerdict check_path(const KeyPath& path, const Block& b) noexcept {
    try {
        if (!(KeyPathCert::verify(path) == b.address.user_id) ||
            KeyPathCert::node(path) != b.address.node_index)
            return PathVerdict::bad_path;
        const PublicKey key = KeyPathCert::key_at(path, b.address.node_index, b.address.block_index);
        return block_signed_by(b, key) ? PathVerdict::ok : PathVerdict::bad_signature;
    } catch (const std::exception&) {
        return PathVerdict::bad_path;
    }
}

} // namespace (anonymous)

Hash ChainProofCheck::cut_key(const UserId& chain) noexcept {
    std::array<uint8_t, 33> buf{};
    buf[0] = kChainTag;
    std::copy(chain.bytes.begin(), chain.bytes.end(), buf.begin() + 1);
    return Crypto::hash(buf.data(), buf.size());
}

bool ChainProofCheck::cut_window(uint64_t period, uint64_t epoch, Timestamp& from,
                                 Timestamp& to) noexcept {
    constexpr uint64_t kMax = static_cast<uint64_t>(std::numeric_limits<Timestamp>::max());
    if (period == 0 || epoch >= kMax / period) return false;
    const uint64_t lo = epoch * period;
    if (lo > kMax - period) return false;
    from = static_cast<Timestamp>(lo);
    to   = static_cast<Timestamp>(lo + period);
    return true;
}

ChainProofResult ChainProofCheck::verify(const ChainProof& p, const KeyedRec& round_root) noexcept {
    ChainProofResult r;
    const auto fail = [&](ChainProofFailure f) {
        r.failure = f;
        r.summary_signature_checked = false;
        r.block_signature_checked   = false;
        return r;
    };
    // 1. The summary is a summary, of the block's chain.
    if (p.summary.type != BlockType::SUMMARY) return fail(ChainProofFailure::not_a_summary);
    if (!(p.block.address.user_id == p.summary.address.user_id))
        return fail(ChainProofFailure::other_chain);
    // 2. The branch is the block's, and the block is not newer than the summary.
    if (p.branch.node != p.block.address.node_index) return fail(ChainProofFailure::other_branch);
    if (p.block.address.block_index > p.branch.tip_index)
        return fail(ChainProofFailure::newer_than_summary);
    // 3. Step (1): the block → the branch's blocks root.
    try {
        const Hash leaf = MerkleTree::leaf_hash(ExternalRef{p.block.address, Crypto::hash_block(p.block)});
        if (!MerkleTree::verify(leaf, p.in_branch, p.branch.blocks_root))
            return fail(ChainProofFailure::branch_mismatch);
    } catch (const std::exception&) {
        return fail(ChainProofFailure::branch_mismatch);
    }
    // 4. Step (2): the branch → the summary's root.
    if (!Summary::verify(p.summary, SummaryProof{p.branch, p.in_person}))
        return fail(ChainProofFailure::person_mismatch);
    // 5. The summary is dated within the round.
    Timestamp from = 0, to = 0;
    if (!cut_window(p.period, p.epoch, from, to) || p.summary.timestamp_claimed < from ||
        p.summary.timestamp_claimed >= to)
        return fail(ChainProofFailure::outside_window);
    // 6. Step (3): the summary → the round's root.
    try {
        const Hash k = cut_key(p.summary.address.user_id);
        const KeyedEntry entry{std::vector<uint8_t>(k.bytes.begin(), k.bytes.end()),
                               Crypto::hash_block(p.summary)};
        if (!KeyedTree::verify(entry, p.in_cut, round_root, 256))
            return fail(ChainProofFailure::cut_mismatch);
    } catch (const std::exception&) {
        return fail(ChainProofFailure::cut_mismatch);
    }
    // 7, 8. The signatures, where the key paths came with the proof.
    if (p.summary_path) {
        const PathVerdict v = check_path(*p.summary_path, p.summary);
        if (v == PathVerdict::bad_path) return fail(ChainProofFailure::summary_path_bad);
        if (v == PathVerdict::bad_signature) return fail(ChainProofFailure::summary_signature_bad);
        r.summary_signature_checked = true;
    }
    if (p.block_path) {
        const PathVerdict v = check_path(*p.block_path, p.block);
        if (v == PathVerdict::bad_path) return fail(ChainProofFailure::block_path_bad);
        if (v == PathVerdict::bad_signature) return fail(ChainProofFailure::block_signature_bad);
        r.block_signature_checked = true;
    }
    return r;
}

const char* ChainProofCheck::failure_text(ChainProofFailure f) noexcept {
    switch (f) {
        case ChainProofFailure::none:                  return "it checks";
        case ChainProofFailure::not_a_summary:         return "the summary is not a summary block";
        case ChainProofFailure::other_chain:           return "the block and the summary are of different chains";
        case ChainProofFailure::other_branch:          return "the branch state is not of the block's branch";
        case ChainProofFailure::newer_than_summary:    return "the block is newer than the summary: it goes into a later round";
        case ChainProofFailure::branch_mismatch:       return "the block does not lead to its branch's blocks root";
        case ChainProofFailure::person_mismatch:       return "the branch does not lead to the summary's root";
        case ChainProofFailure::outside_window:        return "the summary is not dated within the round's window";
        case ChainProofFailure::cut_mismatch:          return "the summary does not lead to the round's root";
        case ChainProofFailure::summary_path_bad:      return "the summary's key path does not check or leads elsewhere";
        case ChainProofFailure::summary_signature_bad: return "the summary is not signed by the key at its place";
        case ChainProofFailure::block_path_bad:        return "the block's key path does not check or leads elsewhere";
        case ChainProofFailure::block_signature_bad:   return "the block is not signed by the key at its place";
    }
    return "unknown";
}

} // namespace blockchain
