#include "aggregator/cut.h"

#include <blockchain/crypto.h>
#include <blockchain/errors.h>
#include <blockchain/serializer.h>
#include <blockchain/summary.h>
#include <sync/cut.h>
#include <sync/wire_cbor.h>

#include <map>
#include <tuple>

namespace aggregator {

namespace {

constexpr std::size_t kKeyBits = 256;

// A fork of the branch that came by `closed_at`, its line named by none of the
// records that decide the branch (blockchain.md §6.7 rule 13).
bool unnamed_fork(const AggregatorStorage& storage, const BranchKeys& keys,
                  const UserId& chain, NodeIndex node, Timestamp closed_at) {
    bool forked = false;
    for (const auto& f : storage.forks(chain)) {
        if (f.address.node_index != node) continue;
        const auto came = storage.block_arrival(f.rival);
        if (!came || *came <= closed_at) { forked = true; break; }
    }
    if (!forked) return false;
    for (const Block& r : keys.deciding(chain, node, storage)) {
        try {
            if (Serializer::decode_revocation_payload(r.payload.data(), r.payload.size()).last_good)
                return false;
        } catch (const std::exception&) {}
    }
    return true;
}

std::vector<uint8_t> bytes32(const std::array<uint8_t, 32>& a) {
    return {a.begin(), a.end()};
}

void read32(chainsync::wire::CborReader& r, std::array<uint8_t, 32>& out) {
    const auto b = r.bstr();
    if (b.size() != 32) throw SerializationError("cut: a 32-byte field of another length");
    std::copy(b.begin(), b.end(), out.begin());
}

} // namespace

Hash cut_key(const UserId& chain) noexcept { return chainsync::cut_key(chain); }

Cut build_cut(const AggregatorStorage& storage, const BranchKeys& keys,
              uint64_t period, uint64_t epoch, Timestamp closed_at) {
    Cut out;
    out.period    = period;
    out.epoch     = epoch;
    out.closed_at = closed_at;
    Timestamp from = 0, to = 0;
    if (!chainsync::cut_window({period, epoch}, from, to)) return out;

    // The best summary of each chain: lowest node depth, lower node, lower number.
    using Rank = std::tuple<uint32_t, NodeIndex, BlockIndex>;
    std::map<UserId, std::pair<Rank, Hash>> best;
    for (const Hash& h : storage.all_block_hashes()) {
        const auto b = storage.get_block_by_hash(h);
        if (!b || b->type != BlockType::SUMMARY) continue;
        const Timestamp ts = b->timestamp_claimed;
        if (ts < from || ts >= to) continue;                                   // 1. the window
        const auto here = storage.get_block(b->address);
        if (!here || Crypto::hash_block(*here) != h) continue;                  // 2. not aside
        const auto came = storage.block_arrival(h);
        if (!came || *came < ts - kClockSlack) continue;                        // 3. not from the future
        if (*came > closed_at) continue;                                        // 6. came by the close
        if (keys.whose(*b, storage) == BranchKeys::Whose::not_owner) continue;  // 4. the owner's line
        const UserId&   chain = b->address.user_id;
        const NodeIndex node  = b->address.node_index;
        if (unnamed_fork(storage, keys, chain, node, closed_at)) continue;      // 5. no unnamed fork
        const Rank rank{node_depth(node), node, b->address.block_index};
        const auto it = best.find(chain);
        if (it == best.end() || rank < it->second.first) best[chain] = {rank, h};
    }
    for (const auto& [chain, v] : best) out.leaves.push_back(CutLeaf{cut_key(chain), v.second, chain});
    std::sort(out.leaves.begin(), out.leaves.end(),
              [](const CutLeaf& a, const CutLeaf& b) { return a.key.bytes < b.key.bytes; });
    out.root = cut_tree(out).root();
    return out;
}

blockchain::KeyedTree cut_tree(const Cut& cut) {
    std::vector<blockchain::KeyedEntry> entries;
    entries.reserve(cut.leaves.size());
    for (const CutLeaf& l : cut.leaves)
        entries.push_back(blockchain::KeyedEntry{bytes32(l.key.bytes), l.summary});
    return blockchain::KeyedTree(std::move(entries), kKeyBits);
}

std::vector<uint8_t> encode_cut(const Cut& cut) {
    namespace w = chainsync::wire;
    if (cut.closed_at < 0) throw SerializationError("cut: closed before 1970");
    std::vector<uint8_t> out;
    w::put_head(out, 4, 3);
    w::put_head(out, 0, static_cast<uint64_t>(cut.closed_at));
    const auto root = Serializer::encode(cut.root);
    out.insert(out.end(), root.begin(), root.end());
    w::put_head(out, 4, cut.leaves.size());
    for (const CutLeaf& l : cut.leaves) {
        w::put_head(out, 4, 3);
        w::put_bstr(out, bytes32(l.key.bytes));
        w::put_bstr(out, bytes32(l.summary.bytes));
        w::put_bstr(out, bytes32(l.chain.bytes));
    }
    return out;
}

Cut decode_cut(uint64_t period, uint64_t epoch, const std::vector<uint8_t>& bytes) {
    chainsync::wire::CborReader r{bytes.data(), bytes.size()};
    if (r.head(4) != 3) throw SerializationError("cut: expected [closed_at, root, leaves]");
    Cut out;
    out.period    = period;
    out.epoch     = epoch;
    out.closed_at = static_cast<Timestamp>(r.head(0));
    const size_t b = r.skip();
    out.root = Serializer::decode_keyed_rec(r.data + b, r.pos - b);
    const uint64_t n = r.head(4);
    if (n > bytes.size()) throw SerializationError("cut: too many leaves for its size");
    out.leaves.reserve(static_cast<size_t>(n));
    for (uint64_t i = 0; i < n; ++i) {
        if (r.head(4) != 3) throw SerializationError("cut: a leaf is [key, summary, chain]");
        CutLeaf l;
        read32(r, l.key.bytes);
        read32(r, l.summary.bytes);
        read32(r, l.chain.bytes);
        out.leaves.push_back(l);
    }
    r.expect_end();
    // What the table holds gives its root, or it is not what was written.
    if (cut_tree(out).root() != out.root)
        throw SerializationError("cut: the leaves kept do not give the root kept");
    return out;
}

ManifestAdmission admit_summary_manifest(AggregatorStorage& storage, const Hash& summary,
                                         const std::vector<uint8_t>& bytes) {
    if (bytes.size() > kSummaryManifestMax) return ManifestAdmission::too_large;
    const auto block = storage.get_block_by_hash(summary);
    if (!block) return ManifestAdmission::unknown_summary;
    if (block->type != BlockType::SUMMARY) return ManifestAdmission::rejected;
    try {
        const auto manifest = Serializer::decode_manifest(bytes.data(), bytes.size());
        const SummaryPayload p =
            Serializer::decode_summary_payload(block->payload.data(), block->payload.size());
        if (Summary::state_of(manifest) != p.state) return ManifestAdmission::rejected;
    } catch (const std::exception&) {
        return ManifestAdmission::rejected;
    }
    if (storage.put_summary_manifest(summary, bytes)) return ManifestAdmission::stored;
    return ManifestAdmission::known;
}

std::optional<blockchain::ChainProof> assemble_chain_proof(
    const AggregatorStorage& storage, const BranchKeys& keys, const Cut& cut,
    const blockchain::KeyedTree& tree, const UserId& chain, NodeIndex node, BlockIndex index,
    std::string& why) {
    const Hash key = cut_key(chain);
    const std::vector<uint8_t> k(key.bytes.begin(), key.bytes.end());
    auto in_cut = tree.prove(k);
    if (!in_cut) {
        why = "the chain is not in round " + std::to_string(cut.epoch);
        return std::nullopt;
    }
    const auto leaf = std::lower_bound(cut.leaves.begin(), cut.leaves.end(), key,
                                       [](const CutLeaf& l, const Hash& h) { return l.key.bytes < h.bytes; });
    const auto summary = storage.get_block_by_hash(leaf->summary);
    if (!summary) { why = "the round's summary of the chain is missing here"; return std::nullopt; }
    const auto bytes = storage.get_summary_manifest(leaf->summary);
    if (!bytes) {
        why = "no manifest of the chain's summary here: its author puts it with POST /summaries/<hash>";
        return std::nullopt;
    }
    const auto manifest = Serializer::decode_manifest(bytes->data(), bytes->size());
    const auto st = std::find_if(manifest.begin(), manifest.end(),
                                 [&](const BranchState& b) { return b.node == node; });
    if (st == manifest.end()) {
        why = "branch " + std::to_string(node) + " is not in the chain's summary";
        return std::nullopt;
    }
    if (index > st->tip_index) {
        why = "block #" + std::to_string(index) + " is newer than the summary (its tip of branch " +
              std::to_string(node) + " is #" + std::to_string(st->tip_index) + "): it goes into a later round";
        return std::nullopt;
    }
    std::vector<Hash> leaves;
    std::optional<Block> block;
    for (BlockIndex i = 0; i <= st->tip_index; ++i) {
        const auto b = storage.get_block({chain, node, i});
        if (!b) {
            why = "the blocks of branch " + std::to_string(node) + " up to the summary's #" +
                  std::to_string(st->tip_index) + " are not all here (#" + std::to_string(i) + " is missing)";
            return std::nullopt;
        }
        leaves.push_back(MerkleTree::leaf_hash(ExternalRef{b->address, Crypto::hash_block(*b)}));
        if (i == index) block = b;
    }
    if (MerkleTree::root(leaves) != st->blocks_root) {
        why = "the blocks of branch " + std::to_string(node) + " here are not the ones the summary names";
        return std::nullopt;
    }
    blockchain::ChainProof p;
    p.block     = *block;
    p.in_branch = MerkleTree::make_proof(leaves, index);
    p.branch    = *st;
    std::vector<blockchain::KeyedEntry> entries;
    for (const BranchState& b : manifest) entries.push_back(Summary::branch_entry(b));
    const blockchain::KeyedTree person(std::move(entries), Summary::kKeyBits);
    p.in_person = *person.prove(Summary::branch_entry(*st).key);
    p.summary   = *summary;
    p.in_cut    = std::move(*in_cut);
    p.period    = cut.period;
    p.epoch     = cut.epoch;
    p.summary_path = keys.path(chain, summary->address.node_index, &storage);
    p.block_path   = keys.path(chain, node, &storage);
    return p;
}

} // namespace aggregator
