#include "blockchain/storage.h"
#include "blockchain/crypto.h"
#include "blockchain/serializer.h"
#include "blockchain/errors.h"
#include <lmdb.h>
#include <cstring>

namespace blockchain {
namespace {

// ── LMDB error helper ─────────────────────────────────────────────────────────

void lcheck(int rc, const char* op) {
    if (rc != MDB_SUCCESS)
        throw StorageError(std::string(op) + ": " + mdb_strerror(rc));
}

// ── Key encoding (raw bytes, big-endian integers for correct LMDB sort order) ─

void be32(uint8_t* p, uint32_t v) noexcept {
    p[0] = static_cast<uint8_t>(v >> 24);
    p[1] = static_cast<uint8_t>(v >> 16);
    p[2] = static_cast<uint8_t>(v >>  8);
    p[3] = static_cast<uint8_t>(v);
}

// Node key:  user_id (32 B) + node_index BE (4 B)  = 36 B
std::array<uint8_t, 36> node_key(const UserId& uid, NodeIndex ni) noexcept {
    std::array<uint8_t, 36> k;
    std::memcpy(k.data(), uid.bytes.data(), 32);
    be32(k.data() + 32, ni);
    return k;
}

// Block key: user_id (32 B) + node_index BE (4 B) + block_index BE (4 B) = 40 B
std::array<uint8_t, 40> block_key(const BlockAddress& addr) noexcept {
    std::array<uint8_t, 40> k;
    std::memcpy(k.data(), addr.user_id.bytes.data(), 32);
    be32(k.data() + 32, addr.node_index);
    be32(k.data() + 36, addr.block_index);
    return k;
}

} // namespace (anonymous)

// ── LmdbStorage::Impl ─────────────────────────────────────────────────────────

struct LmdbStorage::Impl {
    MDB_env* env             = nullptr;
    MDB_dbi  dbi_nodes       = 0;
    MDB_dbi  dbi_blocks      = 0;
    MDB_dbi  dbi_ext         = 0;
    MDB_dbi  dbi_snapshots   = 0;
    MDB_dbi  dbi_revocations = 0;
    MDB_dbi  dbi_ext_beside  = 0;   // address(40)‖seq(8) → CBOR(Block): forks of other chains
    MDB_dbi  dbi_node_beside = 0;   // node key(36)‖seq(8) → CBOR(Node): other births at a place
    MDB_dbi  dbi_summaries   = 0;   // address(40) → CBOR(manifest) of the summary there
};

// ── Transaction ───────────────────────────────────────────────────────────────

namespace {
class LmdbTransaction : public IStorage::Transaction {
public:
    explicit LmdbTransaction(MDB_txn* txn) : txn_(txn), done_(false) {}
    ~LmdbTransaction() override { if (!done_) mdb_txn_abort(txn_); }
    void commit() override {
        lcheck(mdb_txn_commit(txn_), "transaction commit");
        done_ = true;
    }
private:
    MDB_txn* txn_;
    bool     done_;
};
} // namespace

// ── Constructor / Destructor ──────────────────────────────────────────────────

LmdbStorage::LmdbStorage(std::filesystem::path db_path)
    : impl_(std::make_unique<Impl>())
{
    std::filesystem::create_directories(db_path);

    lcheck(mdb_env_create(&impl_->env),             "mdb_env_create");
    lcheck(mdb_env_set_maxdbs(impl_->env, 10),      "mdb_env_set_maxdbs");
    lcheck(mdb_env_set_mapsize(impl_->env, 1u << 30),"mdb_env_set_mapsize"); // 1 GiB
    lcheck(mdb_env_open(impl_->env, db_path.c_str(), 0, 0600), "mdb_env_open");

    MDB_txn* txn;
    lcheck(mdb_txn_begin(impl_->env, nullptr, 0, &txn), "open: txn_begin");
    int rc = 0;
    if ((rc = mdb_dbi_open(txn, "nodes",     MDB_CREATE, &impl_->dbi_nodes))     != MDB_SUCCESS ||
        (rc = mdb_dbi_open(txn, "blocks",    MDB_CREATE, &impl_->dbi_blocks))    != MDB_SUCCESS ||
        (rc = mdb_dbi_open(txn, "external",  MDB_CREATE, &impl_->dbi_ext))       != MDB_SUCCESS ||
        (rc = mdb_dbi_open(txn, "snapshots", MDB_CREATE, &impl_->dbi_snapshots)) != MDB_SUCCESS ||
        (rc = mdb_dbi_open(txn, "revocations", MDB_CREATE, &impl_->dbi_revocations)) != MDB_SUCCESS ||
        (rc = mdb_dbi_open(txn, "external_beside", MDB_CREATE, &impl_->dbi_ext_beside)) != MDB_SUCCESS ||
        (rc = mdb_dbi_open(txn, "nodes_beside", MDB_CREATE, &impl_->dbi_node_beside)) != MDB_SUCCESS ||
        (rc = mdb_dbi_open(txn, "summaries", MDB_CREATE, &impl_->dbi_summaries)) != MDB_SUCCESS) {
        mdb_txn_abort(txn);
        throw StorageError(std::string("mdb_dbi_open: ") + mdb_strerror(rc));
    }
    lcheck(mdb_txn_commit(txn), "open: txn_commit");
}

LmdbStorage::~LmdbStorage() {
    if (impl_ && impl_->env) {
        mdb_env_close(impl_->env);
        impl_->env = nullptr;
    }
}

LmdbStorage::LmdbStorage(LmdbStorage&&) noexcept = default;
LmdbStorage& LmdbStorage::operator=(LmdbStorage&&) noexcept = default;

// ── Nodes ─────────────────────────────────────────────────────────────────────

void LmdbStorage::put_node(const UserId& user_id, const Node& node) {
    auto k = node_key(user_id, node.index);
    auto v = Serializer::encode(node);
    MDB_val mk{k.size(), k.data()};
    MDB_val mv{v.size(), v.data()};

    MDB_txn* txn;
    lcheck(mdb_txn_begin(impl_->env, nullptr, 0, &txn), "put_node: begin");
    int rc = mdb_put(txn, impl_->dbi_nodes, &mk, &mv, MDB_NOOVERWRITE);
    if (rc == MDB_KEYEXIST) {
        mdb_txn_abort(txn);
        throw InvalidArgumentError(
            "put_node: node " + std::to_string(node.index) + " already exists");
    }
    if (rc != MDB_SUCCESS) { mdb_txn_abort(txn); lcheck(rc, "put_node: mdb_put"); }
    lcheck(mdb_txn_commit(txn), "put_node: commit");
}

Node LmdbStorage::get_node(const UserId& user_id, NodeIndex index) const {
    auto k = node_key(user_id, index);
    MDB_val mk{k.size(), k.data()};
    MDB_val mv{};

    MDB_txn* txn;
    lcheck(mdb_txn_begin(impl_->env, nullptr, MDB_RDONLY, &txn), "get_node: begin");
    int rc = mdb_get(txn, impl_->dbi_nodes, &mk, &mv);
    if (rc == MDB_NOTFOUND) { mdb_txn_abort(txn); throw NodeNotFoundError(index); }
    if (rc != MDB_SUCCESS)  { mdb_txn_abort(txn); lcheck(rc, "get_node: mdb_get"); }
    try {
        Node n = Serializer::decode_node(
            static_cast<const uint8_t*>(mv.mv_data), mv.mv_size);
        mdb_txn_abort(txn);
        return n;
    } catch (...) { mdb_txn_abort(txn); throw; }
}

bool LmdbStorage::has_node(const UserId& user_id, NodeIndex index) const noexcept {
    try {
        auto k = node_key(user_id, index);
        MDB_val mk{k.size(), k.data()};
        MDB_val mv{};
        MDB_txn* txn;
        if (mdb_txn_begin(impl_->env, nullptr, MDB_RDONLY, &txn) != MDB_SUCCESS)
            return false;
        int rc = mdb_get(txn, impl_->dbi_nodes, &mk, &mv);
        mdb_txn_abort(txn);
        return rc == MDB_SUCCESS;
    } catch (...) { return false; }
}

void LmdbStorage::for_each_node(
    std::function<bool(const UserId&, const Node&)> visitor) const
{
    MDB_txn* txn;
    lcheck(mdb_txn_begin(impl_->env, nullptr, MDB_RDONLY, &txn),
           "for_each_node: begin");

    MDB_cursor* cur;
    if (mdb_cursor_open(txn, impl_->dbi_nodes, &cur) != MDB_SUCCESS) {
        mdb_txn_abort(txn);
        throw StorageError("for_each_node: cursor_open failed");
    }

    MDB_val mk{}, mv{};
    int rc = mdb_cursor_get(cur, &mk, &mv, MDB_FIRST);
    while (rc == MDB_SUCCESS) {
        if (mk.mv_size == 36) {
            try {
                UserId chain{};
                std::memcpy(chain.bytes.data(), mk.mv_data, 32);
                Node n = Serializer::decode_node(
                    static_cast<const uint8_t*>(mv.mv_data), mv.mv_size);
                if (!visitor(chain, n)) break;
            } catch (const SerializationError&) {
                // skip malformed entries
            }
        }
        rc = mdb_cursor_get(cur, &mk, &mv, MDB_NEXT);
    }

    mdb_cursor_close(cur);
    mdb_txn_abort(txn);
}

// ── Blocks ────────────────────────────────────────────────────────────────────

// Revocation index (blockchain.md §6.7): revoked_node → 8-byte entries (author node BE4 +
// block index BE4), maintained inside the caller's write transaction for both
// own and external REVOCATION blocks. Malformed payload is skipped — the block
// stays stored, validators reject it later. Returns MDB_SUCCESS or an LMDB rc.
static int index_revocation_in_txn(MDB_txn* txn, MDB_dbi dbi_rev, const Block& block) {
    if (block.type != BlockType::REVOCATION) return MDB_SUCCESS;
    RevocationPayload rp;
    try {
        rp = Serializer::decode_revocation_payload(block.payload.data(),
                                                   block.payload.size());
    } catch (const SerializationError&) { return MDB_SUCCESS; }

    auto rk = node_key(block.address.user_id, rp.revoked_node_index);
    MDB_val rmk{rk.size(), rk.data()};
    MDB_val old{};
    std::vector<uint8_t> list;
    int grc = mdb_get(txn, dbi_rev, &rmk, &old);
    if (grc == MDB_SUCCESS)
        list.assign(static_cast<const uint8_t*>(old.mv_data),
                    static_cast<const uint8_t*>(old.mv_data) + old.mv_size);
    else if (grc != MDB_NOTFOUND) return grc;

    uint8_t entry[8];
    be32(entry,     block.address.node_index);
    be32(entry + 4, block.address.block_index);
    // Dedupe: the same address may arrive via put_block and put_external_block.
    for (size_t i = 0; i + 8 <= list.size(); i += 8)
        if (std::memcmp(list.data() + i, entry, 8) == 0) return MDB_SUCCESS;
    list.insert(list.end(), entry, entry + 8);

    MDB_val nmv{list.size(), list.data()};
    return mdb_put(txn, dbi_rev, &rmk, &nmv, 0);
}

void LmdbStorage::put_block(const Block& block) {
    auto k = block_key(block.address);
    auto v = Serializer::encode(block);
    MDB_val mk{k.size(), k.data()};
    MDB_val mv{v.size(), v.data()};

    MDB_txn* txn;
    lcheck(mdb_txn_begin(impl_->env, nullptr, 0, &txn), "put_block: begin");
    int rc = mdb_put(txn, impl_->dbi_blocks, &mk, &mv, MDB_NOOVERWRITE);
    if (rc == MDB_KEYEXIST) {
        mdb_txn_abort(txn);
        throw InvalidArgumentError("put_block: duplicate block address");
    }
    if (rc != MDB_SUCCESS) { mdb_txn_abort(txn); lcheck(rc, "put_block: mdb_put"); }

    int irc = index_revocation_in_txn(txn, impl_->dbi_revocations, block);
    if (irc != MDB_SUCCESS) { mdb_txn_abort(txn); lcheck(irc, "put_block: rev_index"); }

    lcheck(mdb_txn_commit(txn), "put_block: commit");
}

std::vector<BlockAddress> LmdbStorage::get_revocation_addresses(
    const UserId& user_id, NodeIndex revoked_node) const {
    auto rk = node_key(user_id, revoked_node);
    MDB_val mk{rk.size(), rk.data()};
    MDB_val mv{};

    MDB_txn* txn;
    lcheck(mdb_txn_begin(impl_->env, nullptr, MDB_RDONLY, &txn), "get_revocations: begin");
    int rc = mdb_get(txn, impl_->dbi_revocations, &mk, &mv);
    if (rc == MDB_NOTFOUND) { mdb_txn_abort(txn); return {}; }
    if (rc != MDB_SUCCESS)  { mdb_txn_abort(txn); lcheck(rc, "get_revocations: mdb_get"); }

    const auto* p = static_cast<const uint8_t*>(mv.mv_data);
    const size_t n = mv.mv_size / 8;
    std::vector<BlockAddress> out;
    out.reserve(n);
    for (size_t i = 0; i < n; ++i) {
        const uint8_t* e = p + i * 8;
        BlockAddress a{};
        a.user_id     = user_id;
        a.node_index  = (uint32_t(e[0]) << 24) | (uint32_t(e[1]) << 16)
                      | (uint32_t(e[2]) <<  8) |  uint32_t(e[3]);
        a.block_index = (uint32_t(e[4]) << 24) | (uint32_t(e[5]) << 16)
                      | (uint32_t(e[6]) <<  8) |  uint32_t(e[7]);
        out.push_back(a);
    }
    mdb_txn_abort(txn);
    return out;
}

Block LmdbStorage::get_block(const BlockAddress& address) const {
    auto k = block_key(address);
    MDB_val mk{k.size(), k.data()};
    MDB_val mv{};

    MDB_txn* txn;
    lcheck(mdb_txn_begin(impl_->env, nullptr, MDB_RDONLY, &txn), "get_block: begin");
    int rc = mdb_get(txn, impl_->dbi_blocks, &mk, &mv);
    if (rc == MDB_NOTFOUND) { mdb_txn_abort(txn); throw BlockNotFoundError(address); }
    if (rc != MDB_SUCCESS)  { mdb_txn_abort(txn); lcheck(rc, "get_block: mdb_get"); }
    try {
        Block b = Serializer::decode_block(
            static_cast<const uint8_t*>(mv.mv_data), mv.mv_size);
        mdb_txn_abort(txn);
        return b;
    } catch (...) { mdb_txn_abort(txn); throw; }
}

bool LmdbStorage::has_block(const BlockAddress& address) const noexcept {
    try {
        auto k = block_key(address);
        MDB_val mk{k.size(), k.data()};
        MDB_val mv{};
        MDB_txn* txn;
        if (mdb_txn_begin(impl_->env, nullptr, MDB_RDONLY, &txn) != MDB_SUCCESS)
            return false;
        int rc = mdb_get(txn, impl_->dbi_blocks, &mk, &mv);
        mdb_txn_abort(txn);
        return rc == MDB_SUCCESS;
    } catch (...) { return false; }
}

std::optional<BlockIndex> LmdbStorage::branch_tip_index(
    const UserId& user_id, NodeIndex leaf_index) const noexcept
{
    try {
        // Block keys are sorted as: user_id(32) | node_index_BE(4) | block_index_BE(4).
        // For a given (user_id, leaf_index) prefix, the last block has the highest
        // block_index.  We seek with the maximum possible block_index to land just
        // past the range, then step back one position.
        std::array<uint8_t, 36> prefix;
        std::memcpy(prefix.data(), user_id.bytes.data(), 32);
        be32(prefix.data() + 32, leaf_index);

        std::array<uint8_t, 40> seek_key;
        std::memcpy(seek_key.data(), prefix.data(), 36);
        seek_key[36] = seek_key[37] = seek_key[38] = seek_key[39] = 0xFF;

        MDB_txn* txn;
        if (mdb_txn_begin(impl_->env, nullptr, MDB_RDONLY, &txn) != MDB_SUCCESS)
            return std::nullopt;

        MDB_cursor* cur;
        if (mdb_cursor_open(txn, impl_->dbi_blocks, &cur) != MDB_SUCCESS) {
            mdb_txn_abort(txn); return std::nullopt;
        }

        MDB_val mk{seek_key.size(), seek_key.data()};
        MDB_val mv{};
        int rc = mdb_cursor_get(cur, &mk, &mv, MDB_SET_RANGE);
        if (rc == MDB_SUCCESS) {
            rc = mdb_cursor_get(cur, &mk, &mv, MDB_PREV); // step back from first key ≥ seek
        } else if (rc == MDB_NOTFOUND) {
            rc = mdb_cursor_get(cur, &mk, &mv, MDB_LAST); // seek past end → check last key
        }

        std::optional<BlockIndex> result;
        if (rc == MDB_SUCCESS && mk.mv_size == 40) {
            const auto* kd = static_cast<const uint8_t*>(mk.mv_data);
            if (std::memcmp(kd, prefix.data(), 36) == 0) {
                result = (static_cast<uint32_t>(kd[36]) << 24)
                       | (static_cast<uint32_t>(kd[37]) << 16)
                       | (static_cast<uint32_t>(kd[38]) <<  8)
                       |  static_cast<uint32_t>(kd[39]);
            }
        }

        mdb_cursor_close(cur);
        mdb_txn_abort(txn);
        return result;
    } catch (...) { return std::nullopt; }
}

// ── External blocks ───────────────────────────────────────────────────────────

void LmdbStorage::put_external_block(const Block& block) {
    auto k = block_key(block.address);
    auto v = Serializer::encode(block);
    MDB_val mk{k.size(), k.data()};
    MDB_val mv{v.size(), v.data()};

    MDB_txn* txn;
    lcheck(mdb_txn_begin(impl_->env, nullptr, 0, &txn), "put_external_block: begin");
    int rc = mdb_put(txn, impl_->dbi_ext, &mk, &mv, MDB_NOOVERWRITE);
    if (rc == MDB_KEYEXIST) {
        mdb_txn_abort(txn);
        throw InvalidArgumentError("put_external_block: duplicate");
    }
    if (rc != MDB_SUCCESS) { mdb_txn_abort(txn); lcheck(rc, "put_external_block: mdb_put"); }

    // Foreign REVOCATION blocks (imported certificates, blockchain.md §6.7 rule 8) feed the
    // same index, so effective_revocation works for partners' chains too.
    int irc = index_revocation_in_txn(txn, impl_->dbi_revocations, block);
    if (irc != MDB_SUCCESS) { mdb_txn_abort(txn); lcheck(irc, "put_external_block: rev_index"); }

    lcheck(mdb_txn_commit(txn), "put_external_block: commit");
}

Block LmdbStorage::get_external_block(const BlockAddress& address) const {
    auto k = block_key(address);
    MDB_val mk{k.size(), k.data()};
    MDB_val mv{};

    MDB_txn* txn;
    lcheck(mdb_txn_begin(impl_->env, nullptr, MDB_RDONLY, &txn), "get_external_block: begin");
    int rc = mdb_get(txn, impl_->dbi_ext, &mk, &mv);
    if (rc == MDB_NOTFOUND) { mdb_txn_abort(txn); throw BlockNotFoundError(address); }
    if (rc != MDB_SUCCESS)  { mdb_txn_abort(txn); lcheck(rc, "get_external_block: mdb_get"); }
    try {
        Block b = Serializer::decode_block(
            static_cast<const uint8_t*>(mv.mv_data), mv.mv_size);
        mdb_txn_abort(txn);
        return b;
    } catch (...) { mdb_txn_abort(txn); throw; }
}

bool LmdbStorage::has_external_block(const BlockAddress& address) const noexcept {
    try {
        auto k = block_key(address);
        MDB_val mk{k.size(), k.data()};
        MDB_val mv{};
        MDB_txn* txn;
        if (mdb_txn_begin(impl_->env, nullptr, MDB_RDONLY, &txn) != MDB_SUCCESS)
            return false;
        int rc = mdb_get(txn, impl_->dbi_ext, &mk, &mv);
        mdb_txn_abort(txn);
        return rc == MDB_SUCCESS;
    } catch (...) { return false; }
}

// ── Forks of other chains (sync.md §10.11.3) ─────────────────────────────────────

namespace {

// One entry beside a block or node: its key — prefix ‖ sequence — and value.
struct BesideEntry {
    std::vector<uint8_t> key;
    std::vector<uint8_t> value;
};

// Entries beside `prefix` in arrival order (the key carries the sequence).
std::vector<BesideEntry> beside_entries(MDB_txn* txn, MDB_dbi dbi, const uint8_t* prefix,
                                        std::size_t n) {
    std::vector<BesideEntry> out;
    MDB_cursor* cur;
    if (mdb_cursor_open(txn, dbi, &cur) != MDB_SUCCESS) return out;
    std::vector<uint8_t> from(prefix, prefix + n);
    from.resize(n + 8, 0);
    MDB_val mk{from.size(), from.data()}, mv{};
    for (int rc = mdb_cursor_get(cur, &mk, &mv, MDB_SET_RANGE);
         rc == MDB_SUCCESS && mk.mv_size == n + 8 && std::memcmp(mk.mv_data, prefix, n) == 0;
         rc = mdb_cursor_get(cur, &mk, &mv, MDB_NEXT))
        out.push_back({{static_cast<const uint8_t*>(mk.mv_data),
                        static_cast<const uint8_t*>(mk.mv_data) + mk.mv_size},
                       {static_cast<const uint8_t*>(mv.mv_data),
                        static_cast<const uint8_t*>(mv.mv_data) + mv.mv_size}});
    mdb_cursor_close(cur);
    return out;
}

std::vector<std::vector<uint8_t>> beside(MDB_txn* txn, MDB_dbi dbi, const uint8_t* prefix,
                                         std::size_t n) {
    std::vector<std::vector<uint8_t>> out;
    for (auto& e : beside_entries(txn, dbi, prefix, n)) out.push_back(std::move(e.value));
    return out;
}

// The next key beside `prefix`: prefix ‖ (the last sequence + 1), big-endian.
std::vector<uint8_t> beside_key(const uint8_t* prefix, std::size_t n,
                                const std::vector<BesideEntry>& there) {
    uint64_t last = 0;
    if (!there.empty())
        for (std::size_t i = 0; i < 8; ++i) last = (last << 8) | there.back().key[n + i];
    std::vector<uint8_t> k(prefix, prefix + n);
    const uint64_t seq = last + 1;
    for (int i = 7; i >= 0; --i) k.push_back(static_cast<uint8_t>(seq >> (8 * i)));
    return k;
}

// Room beside a full address or place: the newest entry that gives way goes,
// if the newcomer does not give way itself. Returns whether there is room.
template <class T, class Decode>
bool make_room(MDB_txn* txn, MDB_dbi dbi, std::vector<BesideEntry>& there, const T& newcomer,
               const std::function<bool(const T&)>& gives_way, Decode decode) {
    if (there.size() < IStorage::kBeside) return true;
    if (!gives_way || gives_way(newcomer)) return false;
    for (auto it = there.rbegin(); it != there.rend(); ++it) {
        std::optional<T> old;
        try { old = decode(it->value.data(), it->value.size()); }
        catch (const SerializationError&) {}
        if (old && !gives_way(*old)) continue;
        MDB_val k{it->key.size(), it->key.data()};
        if (mdb_del(txn, dbi, &k, nullptr) != MDB_SUCCESS) return false;
        there.erase(std::next(it).base());
        return true;
    }
    return false;
}

} // namespace

bool LmdbStorage::keep_external_block(const Block& block,
                                      const std::function<bool(const Block&)>& gives_way) {
    auto       k    = block_key(block.address);
    const auto v    = Serializer::encode(block);
    const Hash mine = Crypto::hash_block(block);
    MDB_val    mk{k.size(), k.data()}, there{};
    MDB_txn*   txn;
    lcheck(mdb_txn_begin(impl_->env, nullptr, 0, &txn), "keep_external_block: begin");
    int rc = mdb_get(txn, impl_->dbi_ext, &mk, &there);
    if (rc == MDB_NOTFOUND) {
        MDB_val mv{v.size(), const_cast<uint8_t*>(v.data())};
        rc = mdb_put(txn, impl_->dbi_ext, &mk, &mv, MDB_NOOVERWRITE);
    } else if (rc == MDB_SUCCESS) {
        // Taken: this very block, or one beside — nothing to do; another — beside.
        const auto same = [&](const uint8_t* p, std::size_t n) {
            try {
                return Crypto::hash_block(Serializer::decode_block(p, n)) == mine;
            } catch (const SerializationError&) { return false; }
        };
        if (same(static_cast<const uint8_t*>(there.mv_data), there.mv_size)) {
            mdb_txn_abort(txn);
            return false;
        }
        auto next = beside_entries(txn, impl_->dbi_ext_beside, k.data(), k.size());
        for (const auto& e : next)
            if (same(e.value.data(), e.value.size())) { mdb_txn_abort(txn); return false; }
        if (!make_room<Block>(txn, impl_->dbi_ext_beside, next, block, gives_way,
                              [](const uint8_t* p, std::size_t n) {
                                  return Serializer::decode_block(p, n);
                              })) {
            mdb_txn_abort(txn);
            return false;
        }
        auto    bk = beside_key(k.data(), k.size(), next);
        MDB_val bmk{bk.size(), bk.data()}, mv{v.size(), const_cast<uint8_t*>(v.data())};
        rc = mdb_put(txn, impl_->dbi_ext_beside, &bmk, &mv, MDB_NOOVERWRITE);
    }
    if (rc != MDB_SUCCESS) { mdb_txn_abort(txn); lcheck(rc, "keep_external_block: put"); }
    // A record beside another on one number feeds the same index entry: the
    // Validator reads every block at the address (blockchain.md §6.7 rule 8).
    const int irc = index_revocation_in_txn(txn, impl_->dbi_revocations, block);
    if (irc != MDB_SUCCESS) { mdb_txn_abort(txn); lcheck(irc, "keep_external_block: rev_index"); }
    lcheck(mdb_txn_commit(txn), "keep_external_block: commit");
    return true;
}

std::vector<Block> LmdbStorage::external_blocks_at(const BlockAddress& address) const {
    auto     k = block_key(address);
    MDB_val  mk{k.size(), k.data()}, mv{};
    MDB_txn* txn;
    lcheck(mdb_txn_begin(impl_->env, nullptr, MDB_RDONLY, &txn), "external_blocks_at: begin");
    std::vector<std::vector<uint8_t>> raw;
    const int rc = mdb_get(txn, impl_->dbi_ext, &mk, &mv);
    if (rc == MDB_SUCCESS)
        raw.emplace_back(static_cast<const uint8_t*>(mv.mv_data),
                         static_cast<const uint8_t*>(mv.mv_data) + mv.mv_size);
    else if (rc != MDB_NOTFOUND) { mdb_txn_abort(txn); lcheck(rc, "external_blocks_at: get"); }
    if (rc == MDB_SUCCESS)
        for (auto& b : beside(txn, impl_->dbi_ext_beside, k.data(), k.size())) raw.push_back(std::move(b));
    mdb_txn_abort(txn);
    std::vector<Block> out;
    for (const auto& r : raw) {
        try { out.push_back(Serializer::decode_block(r.data(), r.size())); }
        catch (const SerializationError&) {}
    }
    return out;
}

bool LmdbStorage::keep_node(const UserId& user_id, const Node& node,
                            const std::function<bool(const Node&)>& gives_way) {
    auto       k = node_key(user_id, node.index);
    const auto v = Serializer::encode(node);
    MDB_val    mk{k.size(), k.data()}, there{};
    MDB_txn*   txn;
    lcheck(mdb_txn_begin(impl_->env, nullptr, 0, &txn), "keep_node: begin");
    int rc = mdb_get(txn, impl_->dbi_nodes, &mk, &there);
    if (rc == MDB_NOTFOUND) {
        MDB_val mv{v.size(), const_cast<uint8_t*>(v.data())};
        rc = mdb_put(txn, impl_->dbi_nodes, &mk, &mv, MDB_NOOVERWRITE);
    } else if (rc == MDB_SUCCESS) {
        // Taken: the same birth — nothing to do; another birth — beside. The
        // root has no birth: there is one root per chain.
        const auto same = [&](const uint8_t* p, std::size_t n) {
            try {
                return Serializer::decode_node(p, n).birth == node.birth;
            } catch (const SerializationError&) { return false; }
        };
        if (node.index == 0 || same(static_cast<const uint8_t*>(there.mv_data), there.mv_size)) {
            mdb_txn_abort(txn);
            return false;
        }
        auto next = beside_entries(txn, impl_->dbi_node_beside, k.data(), k.size());
        for (const auto& e : next)
            if (same(e.value.data(), e.value.size())) { mdb_txn_abort(txn); return false; }
        if (!make_room<Node>(txn, impl_->dbi_node_beside, next, node, gives_way,
                             [](const uint8_t* p, std::size_t n) {
                                 return Serializer::decode_node(p, n);
                             })) {
            mdb_txn_abort(txn);
            return false;
        }
        auto    bk = beside_key(k.data(), k.size(), next);
        MDB_val bmk{bk.size(), bk.data()}, mv{v.size(), const_cast<uint8_t*>(v.data())};
        rc = mdb_put(txn, impl_->dbi_node_beside, &bmk, &mv, MDB_NOOVERWRITE);
    }
    if (rc != MDB_SUCCESS) { mdb_txn_abort(txn); lcheck(rc, "keep_node: put"); }
    lcheck(mdb_txn_commit(txn), "keep_node: commit");
    return true;
}

std::vector<Node> LmdbStorage::nodes_at(const UserId& user_id, NodeIndex index) const {
    auto     k = node_key(user_id, index);
    MDB_val  mk{k.size(), k.data()}, mv{};
    MDB_txn* txn;
    lcheck(mdb_txn_begin(impl_->env, nullptr, MDB_RDONLY, &txn), "nodes_at: begin");
    std::vector<std::vector<uint8_t>> raw;
    const int rc = mdb_get(txn, impl_->dbi_nodes, &mk, &mv);
    if (rc == MDB_SUCCESS)
        raw.emplace_back(static_cast<const uint8_t*>(mv.mv_data),
                         static_cast<const uint8_t*>(mv.mv_data) + mv.mv_size);
    else if (rc != MDB_NOTFOUND) { mdb_txn_abort(txn); lcheck(rc, "nodes_at: get"); }
    if (rc == MDB_SUCCESS)
        for (auto& n : beside(txn, impl_->dbi_node_beside, k.data(), k.size())) raw.push_back(std::move(n));
    mdb_txn_abort(txn);
    std::vector<Node> out;
    for (const auto& r : raw) {
        try { out.push_back(Serializer::decode_node(r.data(), r.size())); }
        catch (const SerializationError&) {}
    }
    return out;
}

void LmdbStorage::for_each_external_block(
    std::function<bool(const Block&)> visitor) const
{
    MDB_txn* txn;
    lcheck(mdb_txn_begin(impl_->env, nullptr, MDB_RDONLY, &txn),
           "for_each_external_block: begin");

    MDB_cursor* cur;
    if (mdb_cursor_open(txn, impl_->dbi_ext, &cur) != MDB_SUCCESS) {
        mdb_txn_abort(txn);
        throw StorageError("for_each_external_block: cursor_open failed");
    }

    MDB_val mk{}, mv{};
    int rc = mdb_cursor_get(cur, &mk, &mv, MDB_FIRST);
    while (rc == MDB_SUCCESS) {
        try {
            Block b = Serializer::decode_block(
                static_cast<const uint8_t*>(mv.mv_data), mv.mv_size);
            if (!visitor(b)) break;
        } catch (const SerializationError&) {
            // skip malformed entries
        }
        rc = mdb_cursor_get(cur, &mk, &mv, MDB_NEXT);
    }

    mdb_cursor_close(cur);
    mdb_txn_abort(txn);
}

// ── Merge snapshots ───────────────────────────────────────────────────────────

void LmdbStorage::put_snapshot(
    const UserId& user_id, NodeIndex leaf_index, const MergeSnapshot& snapshot)
{
    auto k = node_key(user_id, leaf_index);   // (user_id, leaf_index) — one per branch
    auto v = Serializer::encode(snapshot);
    MDB_val mk{k.size(), k.data()};
    MDB_val mv{v.size(), v.data()};

    MDB_txn* txn;
    lcheck(mdb_txn_begin(impl_->env, nullptr, 0, &txn), "put_snapshot: begin");
    // Overwrite allowed: a branch's snapshot grows with each merge.
    int rc = mdb_put(txn, impl_->dbi_snapshots, &mk, &mv, 0);
    if (rc != MDB_SUCCESS) { mdb_txn_abort(txn); lcheck(rc, "put_snapshot: mdb_put"); }
    lcheck(mdb_txn_commit(txn), "put_snapshot: commit");
}

std::optional<MergeSnapshot> LmdbStorage::get_snapshot(
    const UserId& user_id, NodeIndex leaf_index) const
{
    auto k = node_key(user_id, leaf_index);
    MDB_val mk{k.size(), k.data()};
    MDB_val mv{};

    MDB_txn* txn;
    lcheck(mdb_txn_begin(impl_->env, nullptr, MDB_RDONLY, &txn), "get_snapshot: begin");
    int rc = mdb_get(txn, impl_->dbi_snapshots, &mk, &mv);
    if (rc == MDB_NOTFOUND) { mdb_txn_abort(txn); return std::nullopt; }
    if (rc != MDB_SUCCESS)  { mdb_txn_abort(txn); lcheck(rc, "get_snapshot: mdb_get"); }
    try {
        MergeSnapshot s = Serializer::decode_snapshot(
            static_cast<const uint8_t*>(mv.mv_data), mv.mv_size);
        mdb_txn_abort(txn);
        return s;
    } catch (...) { mdb_txn_abort(txn); throw; }
}

// ── Summary manifests ─────────────────────────────────────────────────────────

void LmdbStorage::put_summary_manifest(const BlockAddress& summary_at,
                                       const std::vector<BranchState>& manifest) {
    auto k = block_key(summary_at);
    auto v = Serializer::encode_manifest(manifest);
    MDB_val mk{k.size(), k.data()};
    MDB_val mv{v.size(), v.data()};

    MDB_txn* txn;
    lcheck(mdb_txn_begin(impl_->env, nullptr, 0, &txn), "put_summary_manifest: begin");
    int rc = mdb_put(txn, impl_->dbi_summaries, &mk, &mv, 0);
    if (rc != MDB_SUCCESS) { mdb_txn_abort(txn); lcheck(rc, "put_summary_manifest: mdb_put"); }
    lcheck(mdb_txn_commit(txn), "put_summary_manifest: commit");
}

std::optional<std::vector<BranchState>> LmdbStorage::get_summary_manifest(
    const BlockAddress& summary_at) const {
    auto k = block_key(summary_at);
    MDB_val mk{k.size(), k.data()};
    MDB_val mv{};

    MDB_txn* txn;
    lcheck(mdb_txn_begin(impl_->env, nullptr, MDB_RDONLY, &txn), "get_summary_manifest: begin");
    int rc = mdb_get(txn, impl_->dbi_summaries, &mk, &mv);
    if (rc == MDB_NOTFOUND) { mdb_txn_abort(txn); return std::nullopt; }
    if (rc != MDB_SUCCESS)  { mdb_txn_abort(txn); lcheck(rc, "get_summary_manifest: mdb_get"); }
    try {
        auto m = Serializer::decode_manifest(static_cast<const uint8_t*>(mv.mv_data), mv.mv_size);
        mdb_txn_abort(txn);
        return m;
    } catch (...) { mdb_txn_abort(txn); throw; }
}

// ── Transactions ──────────────────────────────────────────────────────────────

std::unique_ptr<IStorage::Transaction> LmdbStorage::begin_write() {
    MDB_txn* txn;
    lcheck(mdb_txn_begin(impl_->env, nullptr, 0, &txn), "begin_write");
    return std::make_unique<LmdbTransaction>(txn);
}

} // namespace blockchain
