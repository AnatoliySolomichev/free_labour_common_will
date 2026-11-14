#include "blockchain/blockchain.h"
#include "blockchain/crypto.h"
#include "blockchain/serializer.h"
#include "blockchain/errors.h"
#include "blockchain/key_path.h"
#include <algorithm>

namespace blockchain {
namespace {


// Build a signed block. signature covers the CBOR encoding with signature zeroed.
Block build_signed_block(const BlockAddress& addr, const Hash& prev_hash,
                         Timestamp ts, BlockType type,
                         std::vector<uint8_t> payload,
                         const SecretKey& signing_sec) {
    Block b{};
    b.address           = addr;
    b.prev_hash         = prev_hash;
    b.timestamp_claimed = ts;
    b.type              = type;
    b.payload           = std::move(payload);
    b.signature         = Signature::null();
    auto bytes          = Serializer::encode(b);
    b.signature         = Crypto::sign(bytes.data(), bytes.size(), signing_sec);
    return b;
}

} // anonymous namespace

Blockchain::Blockchain(IStorage& storage, Validator& validator)
    : storage_(storage), validator_(validator) {}

// ── Identity ──────────────────────────────────────────────────────────────────

Node Blockchain::create_identity(const KeyPair& root_keypair) {
    const UserId& uid = root_keypair.pub;
    if (storage_.has_node(uid, 0))
        throw InvalidArgumentError("identity already exists for this key");
    // The root has no parent: its record is signed by itself (blockchain.md §6.1).
    Node n{};
    n.index             = 0;
    n.structural_pubkey = root_keypair.pub;
    n.working_pubkey    = root_keypair.pub;   // MVP: structural == working
    n.birth             = BirthRef{};
    n.root_sig          = Signature::null();
    const auto bytes    = Serializer::encode(n);
    n.root_sig          = Crypto::sign(bytes.data(), bytes.size(), root_keypair.sec);
    storage_.put_node(uid, n);
    return n;
}

// ── Node tree ─────────────────────────────────────────────────────────────────

std::vector<Node> Blockchain::ensure_path(
    const UserId&                     user_id,
    NodeIndex                         leaf_index,
    std::function<KeyPair(NodeIndex)> key_for,
    Timestamp                         timestamp)
{
    // Branches may grow from any node of the tree (blockchain.md §3.2 v0.7);
    // only the heap index itself must be valid (depth ≤ 31).
    if (!is_valid_node(leaf_index))
        throw InvalidArgumentError("ensure_path: invalid node index (depth > 31)");
    if (!storage_.has_node(user_id, 0))
        throw NodeNotFoundError(0);

    auto indices = path_indices(leaf_index); // root → leaf, inclusive
    std::vector<Node> created;

    for (NodeIndex idx : indices) {
        if (storage_.has_node(user_id, idx)) continue;

        KeyPair kp         = key_for(idx);
        NodeIndex par_idx  = (idx - 1) / 2;
        KeyPair parent_kp  = key_for(par_idx);

        // Born by a block in the parent's branch (blockchain.md §11.2), wherever
        // that branch stands now; time there only goes forward (blockchain.md §9.4).
        ensure_branch_writable(user_id, par_idx, parent_kp.pub);
        const auto tip_opt = storage_.branch_tip_index(user_id, par_idx);
        const BlockIndex at = tip_opt.has_value() ? (*tip_opt + 1) : 0;
        Timestamp born = timestamp;
        if (tip_opt.has_value())
            born = std::max(born, storage_.get_block({user_id, par_idx, *tip_opt}).timestamp_claimed);
        const Block birth = build_signed_block(
            {user_id, par_idx, at}, branch_tip_hash(user_id, par_idx), born, BlockType::BIRTH,
            Serializer::encode(BirthPayload{idx, kp.pub, kp.pub}), parent_kp.sec);
        storage_.put_block(birth);

        // The node is what its birth says, signed once — by the parent, in the
        // birth block (решение участника 2026-11-02).
        Node n = node_born(birth);
        storage_.put_node(user_id, n);
        created.push_back(n);
    }
    return created;
}

Node Blockchain::get_node(const UserId& user_id, NodeIndex index) const {
    return storage_.get_node(user_id, index);
}

std::vector<Node> Blockchain::get_path(const UserId& user_id,
                                        NodeIndex leaf_index) const {
    auto indices = path_indices(leaf_index);
    std::vector<Node> path;
    path.reserve(indices.size());
    for (NodeIndex idx : indices)
        path.push_back(storage_.get_node(user_id, idx));
    return path;
}

// ── Branch helpers ────────────────────────────────────────────────────────────

Hash Blockchain::branch_tip_hash(const UserId& user_id,
                                  NodeIndex leaf_index) const {
    auto tip_opt = storage_.branch_tip_index(user_id, leaf_index);
    if (!tip_opt.has_value())   // block #0 grows from the birth (blockchain.md §5.3)
        return branch_origin(storage_.get_node(user_id, leaf_index));
    Block b = storage_.get_block({user_id, leaf_index, *tip_opt});
    return Crypto::hash_block(b);
}

// ── Block operations ──────────────────────────────────────────────────────────

void Blockchain::ensure_branch_writable(const UserId& user_id, NodeIndex node_index,
                                        const PublicKey& signing_pubkey) const {
    // Fast path: no revocation — nothing to enforce (the common case).
    if (!validator_.effective_revocation(user_id, node_index).has_value()) return;

    auto st = validator_.branch_revocation_status(user_id, node_index);
    if (st.state == BranchRevocationState::FROZEN)
        throw RevocationError(
            "branch is frozen by revocation — no replacement assigned (blockchain.md §6.7)");
    if (st.state == BranchRevocationState::REPLACED
        && st.next_key.has_value() && signing_pubkey != *st.next_key)
        throw RevocationError(
            "branch key was replaced by revocation; signing key is not the authorized one");
    if (st.awaiting_replacement)
        throw RevocationError(
            "the replacement key starts with its replacement block right after the owner's "
            "line — take_replacement first (blockchain.md §6.7 rule 9)");
    if (st.continuation_off_line)
        throw RevocationError(
            "this branch's replacement block stands off the owner's line in force: it cannot "
            "continue here (blockchain.md §6.7 rule 9)");
}

Block Blockchain::take_replacement(const UserId& user_id, NodeIndex node_index,
                                   const KeyPair& replacement, Timestamp timestamp) {
    const auto st = validator_.branch_revocation_status(user_id, node_index);
    if (!st.awaiting_replacement || !st.next_key.has_value() || *st.next_key != replacement.pub)
        throw RevocationError("take_replacement: no replacement awaits this key in this branch "
                              "(blockchain.md §6.7 rule 9)");
    if (!st.line.has_value())
        throw RevocationError("take_replacement: no line named yet — the replacement starts "
                              "right after the owner's last valid block (blockchain.md §6.7 rule 9)");
    const LastGood& line = *st.line;
    const auto tip = storage_.branch_tip_index(user_id, node_index);
    const Hash end = branch_tip_hash(user_id, node_index);
    const bool at_line = line.index == EMPTY_BRANCH_INDEX
        ? !tip.has_value() && end == line.hash
        : tip.has_value() && *tip == line.index && end == line.hash;
    if (!at_line)
        throw RevocationError("take_replacement: this copy of the branch does not end at the "
                              "owner's line (#" +
                              (line.index == EMPTY_BRANCH_INDEX ? std::string("none")
                                                                : std::to_string(line.index)) +
                              ") — the replacement block stands right after it "
                              "(blockchain.md §6.7 rule 9)");
    const auto record = validator_.replacement_record(user_id, node_index, replacement.pub);
    if (!record.has_value())
        throw RevocationError("take_replacement: the record that assigned this key is not here");

    // Time only goes forward in a branch (blockchain.md §9.4), from its birth.
    Timestamp ts = timestamp;
    if (tip.has_value())
        ts = std::max(ts, storage_.get_block({user_id, node_index, *tip}).timestamp_claimed);
    else if (node_index != 0) {
        const Node         n = storage_.get_node(user_id, node_index);
        const BlockAddress at{user_id, (node_index - 1) / 2, n.birth.index};
        const std::vector<Block> there = storage_.has_block(at)
                                             ? std::vector<Block>{storage_.get_block(at)}
                                             : storage_.external_blocks_at(at);
        for (const Block& birth : there)                     // the birth it names, of a fork too
            if (Crypto::hash_block(birth) == n.birth.hash) ts = std::max(ts, birth.timestamp_claimed);
    }
    Block k = build_signed_block(
        {user_id, node_index, tip.has_value() ? *tip + 1 : 0}, end, ts, BlockType::KEY_REPLACEMENT,
        Serializer::encode(ReplacementPayload{record->address, Crypto::hash_block(*record)}),
        replacement.sec);
    storage_.put_block(k);
    return k;
}

Block Blockchain::append_data_block(
    const UserId&        user_id,
    NodeIndex            leaf_index,
    std::vector<uint8_t> payload,
    const KeyPair&       working_keypair,
    Timestamp            timestamp)
{
    if (!is_valid_node(leaf_index))
        throw InvalidArgumentError("append_data_block: invalid node index (depth > 31)");
    ensure_branch_writable(user_id, leaf_index, working_keypair.pub);

    Hash prev_hash = branch_tip_hash(user_id, leaf_index);
    auto tip_opt   = storage_.branch_tip_index(user_id, leaf_index);
    BlockIndex idx = tip_opt.has_value() ? (*tip_opt + 1) : 0;

    Block b = build_signed_block(
        {user_id, leaf_index, idx}, prev_hash, timestamp,
        BlockType::DATA, std::move(payload), working_keypair.sec);
    storage_.put_block(b);
    return b;
}

Block Blockchain::append_stub_block(
    const UserId&  user_id,
    NodeIndex      leaf_index,
    const KeyPair& working_keypair,
    Timestamp      timestamp)
{
    // Empty CBOR array (0x80) = "zero records" (records.md §2): valid CBOR that
    // carries no user data. The block exists only for its structural / timing role.
    return append_data_block(user_id, leaf_index, {0x80}, working_keypair, timestamp);
}

Block Blockchain::rotate_key(
    const UserId&  user_id,
    NodeIndex      leaf_index,
    const KeyPair& old_working_keypair,
    const KeyPair& new_keypair,
    Timestamp      timestamp)
{
    ensure_branch_writable(user_id, leaf_index, old_working_keypair.pub);

    Hash prev_hash = branch_tip_hash(user_id, leaf_index);
    auto tip_opt   = storage_.branch_tip_index(user_id, leaf_index);
    BlockIndex idx = tip_opt.has_value() ? (*tip_opt + 1) : 0;

    // KEY_ROTATION payload: raw 32-byte new working pubkey.
    std::vector<uint8_t> payload(new_keypair.pub.bytes.begin(),
                                  new_keypair.pub.bytes.end());
    Block b = build_signed_block(
        {user_id, leaf_index, idx}, prev_hash, timestamp,
        BlockType::KEY_ROTATION, std::move(payload), old_working_keypair.sec);
    storage_.put_block(b);
    return b;
}

// ── The person's summary (blockchain.md §5.6) ─────────────────────────────────

std::vector<BranchState> Blockchain::branch_states(const UserId& user_id, NodeIndex vertex,
                                                   BlockIndex before) const {
    (void)storage_.get_node(user_id, vertex);              // NodeNotFoundError
    std::vector<NodeIndex> nodes;
    storage_.for_each_node([&](const UserId& chain, const Node& n) {
        if (chain == user_id) nodes.push_back(n.index);
        return true;
    });
    std::sort(nodes.begin(), nodes.end());
    nodes.erase(std::unique(nodes.begin(), nodes.end()), nodes.end());

    std::vector<BranchState> out;
    for (const NodeIndex node : nodes) {
        std::optional<BlockIndex> tip = storage_.branch_tip_index(user_id, node);
        if (node == vertex) {
            if (before == 0) continue;                      // the summary is its block #0
            tip = before - 1;                               // as it stood before the summary
        }
        if (!tip.has_value()) continue;                     // no block — no branch
        std::vector<Block> blocks;
        blocks.reserve(static_cast<std::size_t>(*tip) + 1);
        for (BlockIndex i = 0; i <= *tip; ++i) blocks.push_back(storage_.get_block({user_id, node, i}));
        BranchState s{};
        s.node        = node;
        s.tip_index   = *tip;
        s.tip_hash    = Crypto::hash_block(blocks.back());
        s.blocks_root = Summary::blocks_root(blocks);
        out.push_back(s);
    }
    return out;
}

Block Blockchain::write_summary(const UserId& user_id, NodeIndex vertex,
                                const KeyPair& working_keypair, Timestamp timestamp,
                                std::optional<SeenCut> seen_cut) {
    if (!is_valid_node(vertex))
        throw InvalidArgumentError("write_summary: invalid node index (depth > 31)");
    ensure_branch_writable(user_id, vertex, working_keypair.pub);

    const auto       tip  = storage_.branch_tip_index(user_id, vertex);
    const BlockIndex idx  = tip.has_value() ? *tip + 1 : 0;
    const Hash       prev = branch_tip_hash(user_id, vertex);
    const std::vector<BranchState> manifest = branch_states(user_id, vertex, idx);

    SummaryPayload p{};
    p.state = Summary::state_of(manifest);
    if (const auto last = last_summary(user_id, vertex))
        p.prev_summary = SummaryRef{last->address.block_index, Crypto::hash_block(*last)};
    p.seen_cut = seen_cut;

    // Time only goes forward in a branch (blockchain.md §9.4): the summary is
    // not dated before the block it follows, nor before the branch's birth. A
    // branch from the future writes its summary in the future too — and waits.
    Timestamp ts = timestamp;
    if (tip.has_value()) {
        ts = std::max(ts, storage_.get_block({user_id, vertex, *tip}).timestamp_claimed);
    } else if (vertex != 0) {
        const Node         n = storage_.get_node(user_id, vertex);
        const BlockAddress at{user_id, (vertex - 1) / 2, n.birth.index};
        if (storage_.has_block(at)) ts = std::max(ts, storage_.get_block(at).timestamp_claimed);
    }

    Block b = build_signed_block({user_id, vertex, idx}, prev, ts, BlockType::SUMMARY,
                                 Serializer::encode(p), working_keypair.sec);
    storage_.put_block(b);
    storage_.put_summary_manifest(b.address, manifest);
    return b;
}

std::optional<Block> Blockchain::last_summary(const UserId& user_id, NodeIndex vertex) const {
    const auto tip = storage_.branch_tip_index(user_id, vertex);
    if (!tip.has_value()) return std::nullopt;
    for (BlockIndex i = *tip + 1; i-- > 0;) {
        Block b = storage_.get_block({user_id, vertex, i});
        if (b.type == BlockType::SUMMARY) return b;
    }
    return std::nullopt;
}

SummaryProof Blockchain::prove_branch(const BlockAddress& summary_at, NodeIndex node) const {
    const Block b = storage_.get_block(summary_at);
    if (b.type != BlockType::SUMMARY)
        throw InvalidArgumentError("prove_branch: block #" + std::to_string(summary_at.block_index) +
                                   " is not a summary");
    const auto manifest = storage_.get_summary_manifest(summary_at);
    if (!manifest.has_value()) throw BlockNotFoundError(summary_at);
    const auto it = std::find_if(manifest->begin(), manifest->end(),
                                 [&](const BranchState& s) { return s.node == node; });
    if (it == manifest->end())
        throw InvalidArgumentError("prove_branch: branch " + std::to_string(node) +
                                   " is not in this summary");

    std::vector<KeyedEntry> entries;
    entries.reserve(manifest->size());
    for (const auto& s : *manifest) entries.push_back(Summary::branch_entry(s));
    const KeyedTree tree(std::move(entries), Summary::kKeyBits);
    const SummaryPayload p = Serializer::decode_summary_payload(b.payload.data(), b.payload.size());
    if (tree.root() != p.state)
        throw ChainIntegrityError("prove_branch: the manifest kept here does not give the "
                                  "summary's root");
    auto path = tree.prove(Summary::branch_entry(*it).key);
    return SummaryProof{*it, std::move(*path)};
}

MerkleTree::Proof Blockchain::prove_block(const BlockAddress& block_at,
                                          const BlockAddress& summary_at) const {
    (void)storage_.get_block(block_at);                          // BlockNotFoundError
    const Block s = storage_.get_block(summary_at);
    if (s.type != BlockType::SUMMARY || !(summary_at.user_id == block_at.user_id))
        throw InvalidArgumentError("prove_block: block #" + std::to_string(summary_at.block_index) +
                                   " is not a summary of the block's chain");
    const auto manifest = storage_.get_summary_manifest(summary_at);
    if (!manifest.has_value()) throw BlockNotFoundError(summary_at);
    const auto it = std::find_if(manifest->begin(), manifest->end(), [&](const BranchState& b) {
        return b.node == block_at.node_index;
    });
    if (it == manifest->end())
        throw InvalidArgumentError("prove_block: branch " + std::to_string(block_at.node_index) +
                                   " is not in this summary");
    if (block_at.block_index > it->tip_index)
        throw InvalidArgumentError("prove_block: block #" + std::to_string(block_at.block_index) +
                                   " is newer than the summary: it goes into a later round");
    std::vector<Hash> leaves;
    leaves.reserve(static_cast<std::size_t>(it->tip_index) + 1);
    for (BlockIndex i = 0; i <= it->tip_index; ++i) {
        const Block b = storage_.get_block({block_at.user_id, block_at.node_index, i});
        leaves.push_back(MerkleTree::leaf_hash(ExternalRef{b.address, Crypto::hash_block(b)}));
    }
    if (MerkleTree::root(leaves) != it->blocks_root)
        throw ChainIntegrityError("prove_block: the blocks here do not give the summary's root");
    return MerkleTree::make_proof(leaves, block_at.block_index);
}

PublicKey Blockchain::effective_working_pubkey(const UserId& user_id,
                                               NodeIndex node_index) const {
    // Rotations and replacement blocks alike (blockchain.md §6.6, blockchain.md §6.7 rule 9).
    return validator_.key_at(user_id, node_index, KeyPathCert::kNow);
}

Block Blockchain::revoke_node(
    const UserId&                   user_id,
    NodeIndex                       revoked_node_index,
    const std::optional<PublicKey>& replacement_pubkey,
    NodeIndex                       ancestor_index,
    const KeyPair&                  ancestor_keypair,
    Timestamp                       timestamp,
    const std::optional<Hash>&      last_good)
{
    if (revoked_node_index == 0)
        throw RevocationError("root cannot be revoked — it has no ancestor (blockchain.md §11.5)");
    if (!is_valid_node(revoked_node_index))
        throw InvalidArgumentError("revoke_node: invalid revoked node index");
    // Covers self-revocation: a key cannot revoke itself (blockchain.md §6.7 rule 2).
    if (!is_ancestor(ancestor_index, revoked_node_index))
        throw RevocationError("revocation author is not a strict ancestor of the revoked node");

    // The exact key being revoked: the key of the epoch in force — its lineage
    // tip. A replacement that has not written its block yet is no epoch here:
    // a new record for the same epoch overrides it (rule 3, "the last word"),
    // and the line it names stays this epoch's (rule 9).
    auto target_st = validator_.branch_revocation_status(user_id, revoked_node_index);
    PublicKey revoked_key = target_st.next_key.has_value() && !target_st.awaiting_replacement
        ? *target_st.next_key
        : target_st.current_key;

    // The owner names the line from their own copy of the branch (blockchain.md §6.7
    // rule 12): the last valid block must be one of its blocks.
    std::optional<LastGood> line;
    if (last_good.has_value() &&
        *last_good == branch_origin(storage_.get_node(user_id, revoked_node_index))) {
        line = LastGood{EMPTY_BRANCH_INDEX, *last_good};   // no valid block at all
    } else if (last_good.has_value()) {
        if (auto tip = storage_.branch_tip_index(user_id, revoked_node_index); tip.has_value())
            for (BlockIndex i = 0; i <= *tip && !line.has_value(); ++i)
                if (Crypto::hash_block(storage_.get_block({user_id, revoked_node_index, i}))
                    == *last_good)
                    line = LastGood{i, *last_good};
        if (!line.has_value())
            throw InvalidArgumentError(
                "revoke_node: last_good is not a block of the revoked branch in this storage");
    }
    // A replacement without a line named here keeps the line already in force,
    // so that the record its replacement block names carries it (rule 9).
    if (!line.has_value() && replacement_pubkey.has_value() && target_st.awaiting_replacement)
        line = target_st.line;
    else if (!line.has_value() && replacement_pubkey.has_value() &&
             target_st.state == BranchRevocationState::FROZEN)
        line = target_st.line;

    // The author branch itself must be writable with this keypair (it may have
    // been replaced by its own revocation — then only the replacement signs).
    auto author_st = validator_.branch_revocation_status(user_id, ancestor_index);
    if (author_st.state == BranchRevocationState::FROZEN)
        throw RevocationError("revoke_node: author branch is frozen by revocation");
    if (!author_st.next_key.has_value() || ancestor_keypair.pub != *author_st.next_key)
        throw InvalidArgumentError(
            "revoke_node: keypair does not match the ancestor branch working key");
    if (author_st.awaiting_replacement || author_st.continuation_off_line)
        throw RevocationError("revoke_node: the author's branch has not taken its replacement "
                              "key yet (blockchain.md §6.7 rule 9)");

    Hash prev_hash = branch_tip_hash(user_id, ancestor_index);
    auto tip_opt   = storage_.branch_tip_index(user_id, ancestor_index);
    BlockIndex idx = tip_opt.has_value() ? (*tip_opt + 1) : 0;

    RevocationPayload rp{};
    rp.revoked_node_index = revoked_node_index;
    rp.revoked_pubkey     = revoked_key;
    rp.replacement_pubkey = replacement_pubkey;
    rp.last_good          = line;

    Block b = build_signed_block(
        {user_id, ancestor_index, idx}, prev_hash, timestamp,
        BlockType::REVOCATION, Serializer::encode(rp), ancestor_keypair.sec);
    storage_.put_block(b);
    return b;
}

void Blockchain::restore_branch(const UserId& user_id, NodeIndex node_index,
                                const std::vector<Block>& blocks) {
    validator_.check_continuation(user_id, node_index, blocks);
    for (const Block& b : blocks) storage_.put_block(b);
}

Block Blockchain::get_block(const BlockAddress& address) const {
    return storage_.get_block(address);
}

std::vector<Block> Blockchain::get_branch(const UserId& user_id,
                                           NodeIndex leaf_index) const {
    auto tip_opt = storage_.branch_tip_index(user_id, leaf_index);
    if (!tip_opt.has_value()) return {};

    std::vector<Block> branch;
    branch.reserve(*tip_opt + 1);
    for (BlockIndex i = 0; i <= *tip_opt; ++i)
        branch.push_back(storage_.get_block({user_id, leaf_index, i}));
    return branch;
}

// ── Validation (delegates to Validator) ───────────────────────────────────────

void Blockchain::validate_path(const UserId& user_id, NodeIndex leaf_index) const {
    validator_.validate_path(user_id, leaf_index);
}

void Blockchain::validate_branch(const UserId& user_id, NodeIndex leaf_index) const {
    validator_.validate_branch(user_id, leaf_index);
}

} // namespace blockchain
