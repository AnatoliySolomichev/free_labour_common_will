#include "aggregator/aggregator.h"
#include "blockchain/serializer.h"
#include "blockchain/errors.h"
#include <lmdb.h>
#include <algorithm>
#include <array>
#include <atomic>
#include <cstring>
#include <limits>
#include <ctime>
#include <stdexcept>

namespace aggregator {
namespace {

// ── LMDB helpers ─────────────────────────────────────────────────────────────

void lcheck(int rc, const char* op) {
    if (rc != MDB_SUCCESS)
        throw StorageError(std::string(op) + ": " + mdb_strerror(rc));
}

void be32(uint8_t* p, uint32_t v) noexcept {
    p[0]=(v>>24)&0xFF; p[1]=(v>>16)&0xFF; p[2]=(v>>8)&0xFF; p[3]=v&0xFF;
}

// block_key: user_id(32) + node_index_BE(4) + block_index_BE(4) = 40 bytes
std::array<uint8_t,40> block_key(const BlockAddress& a) noexcept {
    std::array<uint8_t,40> k;
    std::memcpy(k.data(), a.user_id.bytes.data(), 32);
    be32(k.data()+32, a.node_index);
    be32(k.data()+36, a.block_index);
    return k;
}

BlockAddress block_key_to_address(const uint8_t* k) noexcept {
    BlockAddress a{};
    std::memcpy(a.user_id.bytes.data(), k, 32);
    a.node_index  = (uint32_t(k[32])<<24)|(uint32_t(k[33])<<16)
                  |(uint32_t(k[34])<<8)| uint32_t(k[35]);
    a.block_index = (uint32_t(k[36])<<24)|(uint32_t(k[37])<<16)
                  |(uint32_t(k[38])<<8)| uint32_t(k[39]);
    return a;
}

// Witness list encoding: N×40 raw bytes (one block_key per witness).
std::vector<uint8_t> encode_witnesses(const std::vector<BlockAddress>& ws) {
    std::vector<uint8_t> out(ws.size() * 40);
    for (std::size_t i = 0; i < ws.size(); ++i) {
        auto k = block_key(ws[i]);
        std::memcpy(out.data() + i*40, k.data(), 40);
    }
    return out;
}

std::vector<BlockAddress> decode_witnesses(const uint8_t* data, std::size_t len) {
    if (len % 40 != 0) throw SerializationError("witness list: length not multiple of 40");
    std::vector<BlockAddress> ws;
    ws.reserve(len / 40);
    for (std::size_t i = 0; i < len; i += 40)
        ws.push_back(block_key_to_address(data + i));
    return ws;
}

} // anonymous namespace

// ── Impl ──────────────────────────────────────────────────────────────────────

struct AggregatorStorage::Impl {
    MDB_env* env       = nullptr;
    MDB_dbi  dbi_blk   = 0; // blocks:      block_key  → CBOR(Block)
    MDB_dbi  dbi_hash  = 0; // hashes:      block_hash → block_key
    MDB_dbi  dbi_idea  = 0; // ideas:       payload_hash → N×40B witness list
    MDB_dbi  dbi_leaf  = 0; // snap_leaves: leaf_hash → opaque LeafRecord bytes
    MDB_dbi  dbi_comp  = 0; // snap_comps:  parent_root → left‖right (64B)
    MDB_dbi  dbi_rev   = 0; // revocation_shelf: chain(32)‖author(4)‖record hash(32) → seq(8)‖certificate
                            //   bytes; the one-byte key 0x00 → the last seq given out
    MDB_dbi  dbi_kpath = 0; // keypaths: signing_key(32)‖blake2b(bytes)(32) → node path bytes
    MDB_dbi  dbi_arr   = 0; // arrivals: block_hash → first seen here (int64, little-endian)
    MDB_dbi  dbi_fork  = 0; // forks:    block_hash → CBOR(Block), a rival at a taken address
    MDB_dbi  dbi_frk_br = 0; // branch_rival: chain(32)‖node(4) → the rival's block_hash
    MDB_dbi  dbi_kp_ord = 0; // keypath_order: signing_key‖hash(bytes) → seq(8); 0x00 → the last seq
    MDB_dbi  dbi_cut    = 0; // cuts: be64(period)‖be64(epoch) → a closed round (sync.md §13.3)
    MDB_dbi  dbi_sum    = 0; // summary_manifests: summary hash → its manifest (sync.md §13.10)
};

// ── Constructor / Destructor ──────────────────────────────────────────────────

namespace {
uint64_t fresh_instance_id() {
    static std::atomic<uint64_t> next{1};
    return next++;
}
} // namespace

AggregatorStorage::AggregatorStorage(std::filesystem::path db_path)
    : impl_(std::make_unique<Impl>())
    , instance_id_(fresh_instance_id())
{
    std::filesystem::create_directories(db_path);
    lcheck(mdb_env_create(&impl_->env),              "mdb_env_create");
    lcheck(mdb_env_set_maxdbs(impl_->env, 16),       "mdb_env_set_maxdbs");
    lcheck(mdb_env_set_mapsize(impl_->env, 1u<<30),  "mdb_env_set_mapsize");
    lcheck(mdb_env_open(impl_->env, db_path.c_str(), 0, 0600), "mdb_env_open");

    MDB_txn* txn;
    lcheck(mdb_txn_begin(impl_->env, nullptr, 0, &txn), "open txn");
    int rc = 0;
    if ((rc = mdb_dbi_open(txn, "blocks",      MDB_CREATE, &impl_->dbi_blk))  != MDB_SUCCESS ||
        (rc = mdb_dbi_open(txn, "hashes",      MDB_CREATE, &impl_->dbi_hash)) != MDB_SUCCESS ||
        (rc = mdb_dbi_open(txn, "ideas",       MDB_CREATE, &impl_->dbi_idea)) != MDB_SUCCESS ||
        (rc = mdb_dbi_open(txn, "snap_leaves", MDB_CREATE, &impl_->dbi_leaf)) != MDB_SUCCESS ||
        (rc = mdb_dbi_open(txn, "snap_comps",  MDB_CREATE, &impl_->dbi_comp)) != MDB_SUCCESS ||
        (rc = mdb_dbi_open(txn, "revocation_shelf", MDB_CREATE, &impl_->dbi_rev)) != MDB_SUCCESS ||
        (rc = mdb_dbi_open(txn, "keypaths",    MDB_CREATE, &impl_->dbi_kpath)) != MDB_SUCCESS ||
        (rc = mdb_dbi_open(txn, "arrivals",    MDB_CREATE, &impl_->dbi_arr))   != MDB_SUCCESS ||
        (rc = mdb_dbi_open(txn, "forks",       MDB_CREATE, &impl_->dbi_fork))  != MDB_SUCCESS ||
        (rc = mdb_dbi_open(txn, "branch_rival", MDB_CREATE, &impl_->dbi_frk_br)) != MDB_SUCCESS ||
        (rc = mdb_dbi_open(txn, "keypath_order", MDB_CREATE, &impl_->dbi_kp_ord)) != MDB_SUCCESS ||
        (rc = mdb_dbi_open(txn, "cuts",        MDB_CREATE, &impl_->dbi_cut))   != MDB_SUCCESS ||
        (rc = mdb_dbi_open(txn, "summary_manifests", MDB_CREATE, &impl_->dbi_sum)) != MDB_SUCCESS) {
        mdb_txn_abort(txn);
        throw StorageError(std::string("mdb_dbi_open: ") + mdb_strerror(rc));
    }
    lcheck(mdb_txn_commit(txn), "open commit");
}

AggregatorStorage::~AggregatorStorage() {
    if (impl_ && impl_->env) { mdb_env_close(impl_->env); impl_->env = nullptr; }
}

// ── add_block ─────────────────────────────────────────────────────────────────

namespace {

// branch_rival key: chain(32) ‖ node(4, BE).
std::array<uint8_t, 36> branch_key(const UserId& chain, NodeIndex node) noexcept {
    std::array<uint8_t, 36> k{};
    std::memcpy(k.data(), chain.bytes.data(), 32);
    be32(k.data() + 32, node);
    return k;
}

void put_arrival(MDB_txn* txn, MDB_dbi dbi, MDB_val* key) {
    const auto now = static_cast<int64_t>(std::time(nullptr));
    std::array<uint8_t, 8> le{};
    for (int i = 0; i < 8; ++i) le[i] = static_cast<uint8_t>(static_cast<uint64_t>(now) >> (8 * i));
    MDB_val av{le.size(), le.data()};
    const int rc = mdb_put(txn, dbi, key, &av, MDB_NOOVERWRITE);
    if (rc != MDB_SUCCESS && rc != MDB_KEYEXIST) { mdb_txn_abort(txn); lcheck(rc, "put arrival"); }
}

} // namespace

bool AggregatorStorage::add_block(const Block& block) {
    const Placed p = place_block(block);
    return p == Placed::in_place || p == Placed::rival;
}

std::optional<Hash> AggregatorStorage::rival_of(const UserId& chain, NodeIndex node) const {
    auto    bk = branch_key(chain, node);
    MDB_val mk{bk.size(), bk.data()}, mv{};
    MDB_txn* txn;
    lcheck(mdb_txn_begin(impl_->env, nullptr, MDB_RDONLY, &txn), "rival_of: begin");
    const int rc = mdb_get(txn, impl_->dbi_frk_br, &mk, &mv);
    std::optional<Hash> out;
    if (rc == MDB_SUCCESS && mv.mv_size == 32) {
        Hash h;
        std::memcpy(h.bytes.data(), mv.mv_data, 32);
        out = h;
    }
    mdb_txn_abort(txn);
    if (rc != MDB_SUCCESS && rc != MDB_NOTFOUND) lcheck(rc, "rival_of");
    return out;
}

AggregatorStorage::Placed AggregatorStorage::place_block(const Block& block) {
    Hash block_hash   = Crypto::hash_block(block);
    Hash payload_hash = Crypto::hash(block.payload.data(), block.payload.size());

    auto bk  = block_key(block.address);
    auto cbor = Serializer::encode(block);

    MDB_val mk_bk   {bk.size(),               bk.data()};
    MDB_val mk_bh   {block_hash.bytes.size(),  block_hash.bytes.data()};
    MDB_val mk_ph   {payload_hash.bytes.size(),payload_hash.bytes.data()};

    MDB_txn* txn;
    lcheck(mdb_txn_begin(impl_->env, nullptr, 0, &txn), "add_block: begin");

    // Check duplicate via hashes table.
    {
        MDB_val mv{};
        int rc = mdb_get(txn, impl_->dbi_hash, &mk_bh, &mv);
        if (rc == MDB_SUCCESS) { mdb_txn_abort(txn); return Placed::duplicate; } // already known
        if (rc != MDB_NOTFOUND) { mdb_txn_abort(txn); lcheck(rc, "add_block: hash check"); }
    }

    // Write block. A different block at a taken address is a fork of the
    // branch — evidence of a stolen key (blockchain.md §6.7 rule 13): the first stays in
    // place, the rival is kept aside by its hash, out of the indexes. One rival
    // per branch (sync.md §10.11.2): the fork is proven by it, and a branch
    // forked already takes no third block here.
    {
        MDB_val mv{cbor.size(), cbor.data()};
        int rc = mdb_put(txn, impl_->dbi_blk, &mk_bk, &mv, MDB_NOOVERWRITE);
        if (rc == MDB_KEYEXIST) {
            MDB_val known{};
            rc = mdb_get(txn, impl_->dbi_fork, &mk_bh, &known);
            if (rc == MDB_SUCCESS) { mdb_txn_abort(txn); return Placed::duplicate; } // the rival itself
            if (rc != MDB_NOTFOUND) { mdb_txn_abort(txn); lcheck(rc, "add_block: fork check"); }
            auto    brk = branch_key(block.address.user_id, block.address.node_index);
            MDB_val mk_br{brk.size(), brk.data()}, other{};
            rc = mdb_get(txn, impl_->dbi_frk_br, &mk_br, &other);
            if (rc == MDB_SUCCESS) { mdb_txn_abort(txn); return Placed::branch_forked; }
            if (rc != MDB_NOTFOUND) { mdb_txn_abort(txn); lcheck(rc, "add_block: branch rival"); }
            MDB_val fv{cbor.size(), cbor.data()};
            rc = mdb_put(txn, impl_->dbi_fork, &mk_bh, &fv, MDB_NOOVERWRITE);
            if (rc != MDB_SUCCESS) { mdb_txn_abort(txn); lcheck(rc, "add_block: put fork"); }
            MDB_val rv{block_hash.bytes.size(), block_hash.bytes.data()};
            rc = mdb_put(txn, impl_->dbi_frk_br, &mk_br, &rv, 0);
            if (rc != MDB_SUCCESS) { mdb_txn_abort(txn); lcheck(rc, "add_block: put branch rival"); }
            put_arrival(txn, impl_->dbi_arr, &mk_bh);
            lcheck(mdb_txn_commit(txn), "add_block: fork commit");
            return Placed::rival;
        }
        if (rc != MDB_SUCCESS)
            { mdb_txn_abort(txn); lcheck(rc, "add_block: put block"); }
    }

    // Write hash→block_key mapping.
    {
        MDB_val mv{bk.size(), bk.data()};
        int rc = mdb_put(txn, impl_->dbi_hash, &mk_bh, &mv, 0);
        if (rc != MDB_SUCCESS) { mdb_txn_abort(txn); lcheck(rc, "add_block: put hash"); }
    }

    // Update ideas: read existing witness list, append new address.
    {
        MDB_val mv{};
        std::vector<BlockAddress> witnesses;
        int rc = mdb_get(txn, impl_->dbi_idea, &mk_ph, &mv);
        if (rc == MDB_SUCCESS)
            witnesses = decode_witnesses(static_cast<const uint8_t*>(mv.mv_data), mv.mv_size);
        else if (rc != MDB_NOTFOUND)
            { mdb_txn_abort(txn); lcheck(rc, "add_block: get idea"); }

        witnesses.push_back(block.address);
        auto enc = encode_witnesses(witnesses);
        MDB_val new_mv{enc.size(), enc.data()};
        rc = mdb_put(txn, impl_->dbi_idea, &mk_ph, &new_mv, 0);
        if (rc != MDB_SUCCESS) { mdb_txn_abort(txn); lcheck(rc, "add_block: put idea"); }
    }

    // When it came: the block existed by then, whatever time it claims.
    {
        const auto now = static_cast<int64_t>(std::time(nullptr));
        std::array<uint8_t, 8> le{};
        for (int i = 0; i < 8; ++i) le[i] = static_cast<uint8_t>(static_cast<uint64_t>(now) >> (8 * i));
        MDB_val mv{le.size(), le.data()};
        const int rc = mdb_put(txn, impl_->dbi_arr, &mk_bh, &mv, MDB_NOOVERWRITE);
        if (rc != MDB_SUCCESS && rc != MDB_KEYEXIST)
            { mdb_txn_abort(txn); lcheck(rc, "add_block: put arrival"); }
    }

    lcheck(mdb_txn_commit(txn), "add_block: commit");
    return Placed::in_place;
}

// ── Queries ───────────────────────────────────────────────────────────────────

bool AggregatorStorage::has_block_hash(const Hash& bh) const noexcept {
    try {
        MDB_val mk{(bh.bytes.size()),
                   const_cast<uint8_t*>(bh.bytes.data())};
        MDB_val mv{};
        MDB_txn* txn;
        if (mdb_txn_begin(impl_->env, nullptr, MDB_RDONLY, &txn) != MDB_SUCCESS) return false;
        int rc = mdb_get(txn, impl_->dbi_hash, &mk, &mv);
        mdb_txn_abort(txn);
        return rc == MDB_SUCCESS;
    } catch (...) { return false; }
}

bool AggregatorStorage::has_block(const BlockAddress& addr) const noexcept {
    try {
        auto k  = block_key(addr);
        MDB_val mk{k.size(), k.data()}, mv{};
        MDB_txn* txn;
        if (mdb_txn_begin(impl_->env, nullptr, MDB_RDONLY, &txn) != MDB_SUCCESS) return false;
        int rc = mdb_get(txn, impl_->dbi_blk, &mk, &mv);
        mdb_txn_abort(txn);
        return rc == MDB_SUCCESS;
    } catch (...) { return false; }
}

std::optional<Block> AggregatorStorage::get_block(const BlockAddress& addr) const {
    auto k = block_key(addr);
    MDB_val mk{k.size(), k.data()}, mv{};
    MDB_txn* txn;
    lcheck(mdb_txn_begin(impl_->env, nullptr, MDB_RDONLY, &txn), "get_block: begin");
    int rc = mdb_get(txn, impl_->dbi_blk, &mk, &mv);
    if (rc == MDB_NOTFOUND) { mdb_txn_abort(txn); return std::nullopt; }
    if (rc != MDB_SUCCESS)  { mdb_txn_abort(txn); lcheck(rc, "get_block"); }
    try {
        Block b = Serializer::decode_block(static_cast<const uint8_t*>(mv.mv_data), mv.mv_size);
        mdb_txn_abort(txn);
        return b;
    } catch (...) { mdb_txn_abort(txn); throw; }
}

std::optional<Block> AggregatorStorage::get_block_by_hash(const Hash& bh) const {
    MDB_val mk{bh.bytes.size(), const_cast<uint8_t*>(bh.bytes.data())}, mv{};
    MDB_txn* txn;
    lcheck(mdb_txn_begin(impl_->env, nullptr, MDB_RDONLY, &txn), "get_by_hash: begin");
    int rc = mdb_get(txn, impl_->dbi_hash, &mk, &mv);
    if (rc == MDB_NOTFOUND) {
        // Not in place — perhaps a fork's rival, kept aside.
        rc = mdb_get(txn, impl_->dbi_fork, &mk, &mv);
        if (rc == MDB_NOTFOUND) { mdb_txn_abort(txn); return std::nullopt; }
        if (rc != MDB_SUCCESS)  { mdb_txn_abort(txn); lcheck(rc, "get_by_hash: fork lookup"); }
        Block rival = Serializer::decode_block(static_cast<const uint8_t*>(mv.mv_data), mv.mv_size);
        mdb_txn_abort(txn);
        return rival;
    }
    if (rc != MDB_SUCCESS)  { mdb_txn_abort(txn); lcheck(rc, "get_by_hash: hash lookup"); }
    BlockAddress addr = block_key_to_address(static_cast<const uint8_t*>(mv.mv_data));
    mdb_txn_abort(txn);
    return get_block(addr);
}

bool AggregatorStorage::swap_fork(const Hash& rival_hash) {
    MDB_txn* txn;
    lcheck(mdb_txn_begin(impl_->env, nullptr, 0, &txn), "swap_fork: begin");
    const auto fail = [&]() { mdb_txn_abort(txn); return false; };
    MDB_val mk_r{rival_hash.bytes.size(), const_cast<uint8_t*>(rival_hash.bytes.data())}, rv{};
    if (mdb_get(txn, impl_->dbi_fork, &mk_r, &rv) != MDB_SUCCESS) return fail();
    const std::vector<uint8_t> rival_cbor(static_cast<const uint8_t*>(rv.mv_data),
                                          static_cast<const uint8_t*>(rv.mv_data) + rv.mv_size);
    const Block rival = Serializer::decode_block(rival_cbor.data(), rival_cbor.size());
    auto        bk    = block_key(rival.address);
    MDB_val     mk_bk{bk.size(), bk.data()}, kv{};
    if (mdb_get(txn, impl_->dbi_blk, &mk_bk, &kv) != MDB_SUCCESS) return fail();
    const std::vector<uint8_t> kept_cbor(static_cast<const uint8_t*>(kv.mv_data),
                                         static_cast<const uint8_t*>(kv.mv_data) + kv.mv_size);
    const Block kept      = Serializer::decode_block(kept_cbor.data(), kept_cbor.size());
    Hash        kept_hash = Crypto::hash_block(kept);
    MDB_val     mk_k{kept_hash.bytes.size(), kept_hash.bytes.data()};

    const auto put = [&](MDB_dbi dbi, MDB_val* k, const void* data, std::size_t n, unsigned fl) {
        MDB_val v{n, const_cast<void*>(data)};
        const int rc = mdb_put(txn, dbi, k, &v, fl);
        if (rc != MDB_SUCCESS && rc != MDB_KEYEXIST) { mdb_txn_abort(txn); lcheck(rc, "swap_fork: put"); }
    };
    put(impl_->dbi_blk,  &mk_bk, rival_cbor.data(), rival_cbor.size(), 0);
    mdb_del(txn, impl_->dbi_fork, &mk_r, nullptr);
    put(impl_->dbi_fork, &mk_k, kept_cbor.data(), kept_cbor.size(), MDB_NOOVERWRITE);
    put(impl_->dbi_hash, &mk_r, bk.data(), bk.size(), 0);
    mdb_del(txn, impl_->dbi_hash, &mk_k, nullptr);

    // The payload index: this address now holds the rival's payload.
    const auto reindex = [&](const Block& b, bool add) {
        Hash ph = Crypto::hash(b.payload.data(), b.payload.size());
        MDB_val mk{ph.bytes.size(), ph.bytes.data()}, mv{};
        std::vector<BlockAddress> ws;
        if (mdb_get(txn, impl_->dbi_idea, &mk, &mv) == MDB_SUCCESS)
            ws = decode_witnesses(static_cast<const uint8_t*>(mv.mv_data), mv.mv_size);
        ws.erase(std::remove(ws.begin(), ws.end(), b.address), ws.end());
        if (add) ws.push_back(b.address);
        if (ws.empty()) { mdb_del(txn, impl_->dbi_idea, &mk, nullptr); return; }
        const auto enc = encode_witnesses(ws);
        put(impl_->dbi_idea, &mk, enc.data(), enc.size(), 0);
    };
    reindex(kept, false);
    reindex(rival, true);
    auto    brk = branch_key(rival.address.user_id, rival.address.node_index);
    MDB_val mk_br{brk.size(), brk.data()};
    put(impl_->dbi_frk_br, &mk_br, kept_hash.bytes.data(), kept_hash.bytes.size(), 0);
    lcheck(mdb_txn_commit(txn), "swap_fork: commit");
    instance_id_ = fresh_instance_id();
    return true;
}

bool AggregatorStorage::take_place(const Block& block) {
    const Hash b_hash = Crypto::hash_block(block);
    MDB_val    mk_b{b_hash.bytes.size(), const_cast<uint8_t*>(b_hash.bytes.data())};
    {
        MDB_txn* rtxn;
        lcheck(mdb_txn_begin(impl_->env, nullptr, MDB_RDONLY, &rtxn), "take_place: look");
        MDB_val    v{};
        const bool aside = mdb_get(rtxn, impl_->dbi_fork, &mk_b, &v) == MDB_SUCCESS;
        mdb_txn_abort(rtxn);
        if (aside) return swap_fork(b_hash);                  // the rival itself: a swap
    }
    MDB_txn* txn;
    lcheck(mdb_txn_begin(impl_->env, nullptr, 0, &txn), "take_place: begin");
    const auto fail = [&]() { mdb_txn_abort(txn); return false; };
    MDB_val    v{};
    if (mdb_get(txn, impl_->dbi_hash, &mk_b, &v) == MDB_SUCCESS) return fail();   // in place already
    auto    bk = block_key(block.address);
    MDB_val mk_bk{bk.size(), bk.data()}, kv{};
    if (mdb_get(txn, impl_->dbi_blk, &mk_bk, &kv) != MDB_SUCCESS) return fail();   // nothing to take from
    const std::vector<uint8_t> kept_cbor(static_cast<const uint8_t*>(kv.mv_data),
                                         static_cast<const uint8_t*>(kv.mv_data) + kv.mv_size);
    const Block kept      = Serializer::decode_block(kept_cbor.data(), kept_cbor.size());
    Hash        kept_hash = Crypto::hash_block(kept);
    MDB_val     mk_k{kept_hash.bytes.size(), kept_hash.bytes.data()};
    const auto  put = [&](MDB_dbi dbi, MDB_val* k, const void* data, std::size_t n, unsigned fl) {
        MDB_val val{n, const_cast<void*>(data)};
        const int rc = mdb_put(txn, dbi, k, &val, fl);
        if (rc != MDB_SUCCESS && rc != MDB_KEYEXIST) { mdb_txn_abort(txn); lcheck(rc, "take_place: put"); }
    };
    // The rival lying aside before goes: one per branch.
    auto    brk = branch_key(block.address.user_id, block.address.node_index);
    MDB_val mk_br{brk.size(), brk.data()}, old{};
    if (mdb_get(txn, impl_->dbi_frk_br, &mk_br, &old) == MDB_SUCCESS && old.mv_size == 32) {
        std::array<uint8_t, 32> gone{};
        std::memcpy(gone.data(), old.mv_data, 32);
        MDB_val mk_g{gone.size(), gone.data()};
        mdb_del(txn, impl_->dbi_fork, &mk_g, nullptr);
    }
    const auto cbor = Serializer::encode(block);
    put(impl_->dbi_blk, &mk_bk, cbor.data(), cbor.size(), 0);
    put(impl_->dbi_fork, &mk_k, kept_cbor.data(), kept_cbor.size(), MDB_NOOVERWRITE);
    put(impl_->dbi_frk_br, &mk_br, kept_hash.bytes.data(), kept_hash.bytes.size(), 0);
    put(impl_->dbi_hash, &mk_b, bk.data(), bk.size(), 0);
    mdb_del(txn, impl_->dbi_hash, &mk_k, nullptr);
    // The payload index: this address now holds the new block's payload.
    const auto reindex = [&](const Block& b, bool add) {
        Hash ph = Crypto::hash(b.payload.data(), b.payload.size());
        MDB_val mk{ph.bytes.size(), ph.bytes.data()}, mv{};
        std::vector<BlockAddress> ws;
        if (mdb_get(txn, impl_->dbi_idea, &mk, &mv) == MDB_SUCCESS)
            ws = decode_witnesses(static_cast<const uint8_t*>(mv.mv_data), mv.mv_size);
        ws.erase(std::remove(ws.begin(), ws.end(), b.address), ws.end());
        if (add) ws.push_back(b.address);
        if (ws.empty()) { mdb_del(txn, impl_->dbi_idea, &mk, nullptr); return; }
        const auto enc = encode_witnesses(ws);
        put(impl_->dbi_idea, &mk, enc.data(), enc.size(), 0);
    };
    reindex(kept, false);
    reindex(block, true);
    put_arrival(txn, impl_->dbi_arr, &mk_b);
    lcheck(mdb_txn_commit(txn), "take_place: commit");
    instance_id_ = fresh_instance_id();
    return true;
}

std::vector<UserId> AggregatorStorage::chains_with_forks() const {
    std::vector<UserId> out;
    MDB_txn* txn;
    lcheck(mdb_txn_begin(impl_->env, nullptr, MDB_RDONLY, &txn), "chains_with_forks: begin");
    MDB_cursor* cur;
    if (mdb_cursor_open(txn, impl_->dbi_frk_br, &cur) != MDB_SUCCESS) { mdb_txn_abort(txn); return out; }
    MDB_val k{}, v{};
    for (int rc = mdb_cursor_get(cur, &k, &v, MDB_FIRST); rc == MDB_SUCCESS;
         rc = mdb_cursor_get(cur, &k, &v, MDB_NEXT)) {
        if (k.mv_size != 36) continue;
        UserId c;
        std::memcpy(c.bytes.data(), k.mv_data, 32);
        if (out.empty() || !(out.back() == c)) out.push_back(c);   // keys sorted: one per chain
    }
    mdb_cursor_close(cur);
    mdb_txn_abort(txn);
    return out;
}

std::vector<AggregatorStorage::Fork> AggregatorStorage::forks(const UserId& chain) const {
    std::vector<Fork> out;
    MDB_txn* txn;
    lcheck(mdb_txn_begin(impl_->env, nullptr, MDB_RDONLY, &txn), "forks: begin");
    MDB_cursor* cur;
    if (mdb_cursor_open(txn, impl_->dbi_fork, &cur) != MDB_SUCCESS) { mdb_txn_abort(txn); return out; }
    MDB_val k{}, v{};
    std::vector<Block> rivals;
    for (int rc = mdb_cursor_get(cur, &k, &v, MDB_FIRST); rc == MDB_SUCCESS;
         rc = mdb_cursor_get(cur, &k, &v, MDB_NEXT)) {
        try {
            Block b = Serializer::decode_block(static_cast<const uint8_t*>(v.mv_data), v.mv_size);
            if (b.address.user_id == chain) rivals.push_back(std::move(b));
        } catch (const std::exception&) {}
    }
    mdb_cursor_close(cur);
    mdb_txn_abort(txn);
    for (const Block& r : rivals) {
        const auto kept = get_block(r.address);
        if (!kept) continue;
        out.push_back({r.address, Crypto::hash_block(*kept), Crypto::hash_block(r)});
    }
    return out;
}

std::vector<AggregatorStorage::Tip> AggregatorStorage::branch_tips(const UserId& chain) const {
    std::vector<Tip> out;
    MDB_txn* txn;
    lcheck(mdb_txn_begin(impl_->env, nullptr, MDB_RDONLY, &txn), "branch_tips: begin");
    MDB_cursor* cur;
    if (mdb_cursor_open(txn, impl_->dbi_blk, &cur) != MDB_SUCCESS) { mdb_txn_abort(txn); return out; }
    const auto in_chain = [&](const MDB_val& k) {
        return k.mv_size == 40 && std::memcmp(k.mv_data, chain.bytes.data(), 32) == 0;
    };
    // Block keys sort chain‖node‖number: a branch's first block, then a step back
    // from where the next branch would begin.
    std::array<uint8_t, 40> seek{};
    std::memcpy(seek.data(), chain.bytes.data(), 32);
    uint64_t from = 0;
    while (from <= 0xFFFFFFFFull) {
        be32(seek.data() + 32, static_cast<uint32_t>(from));
        be32(seek.data() + 36, 0);
        MDB_val k{seek.size(), seek.data()}, v{};
        if (mdb_cursor_get(cur, &k, &v, MDB_SET_RANGE) != MDB_SUCCESS || !in_chain(k)) break;
        const NodeIndex node = block_key_to_address(static_cast<const uint8_t*>(k.mv_data)).node_index;
        int rc = MDB_NOTFOUND;
        if (node < 0xFFFFFFFFu) {
            be32(seek.data() + 32, node + 1);
            MDB_val next{seek.size(), seek.data()};
            rc = mdb_cursor_get(cur, &next, &v, MDB_SET_RANGE);
            k = next;
        }
        rc = rc == MDB_SUCCESS ? mdb_cursor_get(cur, &k, &v, MDB_PREV)
                               : mdb_cursor_get(cur, &k, &v, MDB_LAST);
        if (rc == MDB_SUCCESS && in_chain(k)) {
            const BlockAddress last = block_key_to_address(static_cast<const uint8_t*>(k.mv_data));
            if (last.node_index == node) {
                try {
                    const Block b = Serializer::decode_block(static_cast<const uint8_t*>(v.mv_data), v.mv_size);
                    out.push_back({node, last.block_index, Crypto::hash_block(b)});
                } catch (const std::exception&) {}
            }
        }
        from = static_cast<uint64_t>(node) + 1;
    }
    mdb_cursor_close(cur);
    mdb_txn_abort(txn);
    return out;
}

std::vector<Hash> AggregatorStorage::all_block_hashes() const {
    std::vector<Hash> result;
    MDB_txn* txn;
    lcheck(mdb_txn_begin(impl_->env, nullptr, MDB_RDONLY, &txn), "all_hashes: begin");
    MDB_cursor* cur;
    if (mdb_cursor_open(txn, impl_->dbi_hash, &cur) != MDB_SUCCESS) {
        mdb_txn_abort(txn); return {};
    }
    MDB_val mk{}, mv{};
    while (mdb_cursor_get(cur, &mk, &mv, MDB_NEXT) == MDB_SUCCESS) {
        if (mk.mv_size == 32) {
            Hash h;
            std::memcpy(h.bytes.data(), mk.mv_data, 32);
            result.push_back(h);
        }
    }
    mdb_cursor_close(cur);
    mdb_txn_abort(txn);
    return result;
}


std::vector<IdeaInfo> AggregatorStorage::all_ideas() const {
    std::vector<IdeaInfo> result;
    MDB_txn* txn;
    lcheck(mdb_txn_begin(impl_->env, nullptr, MDB_RDONLY, &txn), "all_ideas: begin");
    MDB_cursor* cur;
    if (mdb_cursor_open(txn, impl_->dbi_idea, &cur) != MDB_SUCCESS) {
        mdb_txn_abort(txn); return {};
    }
    MDB_val mk{}, mv{};
    while (mdb_cursor_get(cur, &mk, &mv, MDB_NEXT) == MDB_SUCCESS) {
        if (mk.mv_size != 32) continue;
        IdeaInfo info{};
        std::memcpy(info.payload_hash.bytes.data(), mk.mv_data, 32);
        info.witnesses = decode_witnesses(
            static_cast<const uint8_t*>(mv.mv_data), mv.mv_size);
        result.push_back(std::move(info));
    }
    mdb_cursor_close(cur);
    mdb_txn_abort(txn);
    // Load payloads (separate read txns).
    for (auto& info : result) {
        if (!info.witnesses.empty()) {
            auto blk = get_block(info.witnesses[0]);
            if (blk) info.payload = blk->payload;
        }
    }
    return result;
}

std::optional<IdeaInfo> AggregatorStorage::get_idea(const Hash& ph) const {
    MDB_val mk{ph.bytes.size(), const_cast<uint8_t*>(ph.bytes.data())}, mv{};
    MDB_txn* txn;
    lcheck(mdb_txn_begin(impl_->env, nullptr, MDB_RDONLY, &txn), "get_idea: begin");
    int rc = mdb_get(txn, impl_->dbi_idea, &mk, &mv);
    if (rc == MDB_NOTFOUND) { mdb_txn_abort(txn); return std::nullopt; }
    if (rc != MDB_SUCCESS)  { mdb_txn_abort(txn); lcheck(rc, "get_idea"); }
    IdeaInfo info{};
    info.payload_hash = ph;
    info.witnesses = decode_witnesses(static_cast<const uint8_t*>(mv.mv_data), mv.mv_size);
    mdb_txn_abort(txn);
    if (!info.witnesses.empty()) {
        auto blk = get_block(info.witnesses[0]);
        if (blk) info.payload = blk->payload;
    }
    return info;
}

// ── Snapshot warehouse (sync.md §7.1) ─────────────────────────────────────────
//
// Generic 32-byte-key → opaque-bytes access shared by both tables.

namespace {

bool put_opaque(MDB_env* env, MDB_dbi dbi, const Hash& key,
                const std::vector<uint8_t>& bytes, const char* op) {
    MDB_val mk{key.bytes.size(), const_cast<uint8_t*>(key.bytes.data())};
    MDB_val mv{bytes.size(),     const_cast<uint8_t*>(bytes.data())};
    MDB_txn* txn;
    lcheck(mdb_txn_begin(env, nullptr, 0, &txn), op);
    int rc = mdb_put(txn, dbi, &mk, &mv, MDB_NOOVERWRITE);
    if (rc == MDB_KEYEXIST) { mdb_txn_abort(txn); return false; }   // first write wins
    if (rc != MDB_SUCCESS)  { mdb_txn_abort(txn); lcheck(rc, op); }
    lcheck(mdb_txn_commit(txn), op);
    return true;
}

std::optional<std::vector<uint8_t>> get_opaque(MDB_env* env, MDB_dbi dbi,
                                               const Hash& key, const char* op) {
    MDB_val mk{key.bytes.size(), const_cast<uint8_t*>(key.bytes.data())};
    MDB_val mv{};
    MDB_txn* txn;
    lcheck(mdb_txn_begin(env, nullptr, MDB_RDONLY, &txn), op);
    int rc = mdb_get(txn, dbi, &mk, &mv);
    if (rc == MDB_NOTFOUND) { mdb_txn_abort(txn); return std::nullopt; }
    if (rc != MDB_SUCCESS)  { mdb_txn_abort(txn); lcheck(rc, op); }
    std::vector<uint8_t> out(static_cast<const uint8_t*>(mv.mv_data),
                             static_cast<const uint8_t*>(mv.mv_data) + mv.mv_size);
    mdb_txn_abort(txn);
    return out;
}

std::vector<Hash> all_keys(MDB_env* env, MDB_dbi dbi, const char* op);

} // namespace

namespace {

std::array<uint8_t, 16> cut_db_key(uint64_t period, uint64_t epoch) {
    std::array<uint8_t, 16> k{};
    for (int i = 0; i < 8; ++i) {
        k[i]     = static_cast<uint8_t>(period >> (56 - 8 * i));
        k[8 + i] = static_cast<uint8_t>(epoch >> (56 - 8 * i));
    }
    return k;
}

uint64_t be64_at(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v = (v << 8) | p[i];
    return v;
}

} // namespace

bool AggregatorStorage::put_cut(uint64_t period, uint64_t epoch,
                                const std::vector<uint8_t>& bytes) {
    auto k = cut_db_key(period, epoch);
    MDB_val mk{k.size(), k.data()};
    MDB_val mv{bytes.size(), const_cast<uint8_t*>(bytes.data())};
    MDB_txn* txn;
    lcheck(mdb_txn_begin(impl_->env, nullptr, 0, &txn), "put_cut");
    int rc = mdb_put(txn, impl_->dbi_cut, &mk, &mv, MDB_NOOVERWRITE);
    if (rc == MDB_KEYEXIST) { mdb_txn_abort(txn); return false; }   // a closed round stays
    if (rc != MDB_SUCCESS)  { mdb_txn_abort(txn); lcheck(rc, "put_cut"); }
    lcheck(mdb_txn_commit(txn), "put_cut");
    return true;
}

std::optional<std::vector<uint8_t>> AggregatorStorage::get_cut(uint64_t period,
                                                              uint64_t epoch) const {
    auto k = cut_db_key(period, epoch);
    MDB_val mk{k.size(), k.data()};
    MDB_val mv{};
    MDB_txn* txn;
    lcheck(mdb_txn_begin(impl_->env, nullptr, MDB_RDONLY, &txn), "get_cut");
    int rc = mdb_get(txn, impl_->dbi_cut, &mk, &mv);
    if (rc == MDB_NOTFOUND) { mdb_txn_abort(txn); return std::nullopt; }
    if (rc != MDB_SUCCESS)  { mdb_txn_abort(txn); lcheck(rc, "get_cut"); }
    std::vector<uint8_t> out(static_cast<const uint8_t*>(mv.mv_data),
                             static_cast<const uint8_t*>(mv.mv_data) + mv.mv_size);
    mdb_txn_abort(txn);
    return out;
}

std::optional<uint64_t> AggregatorStorage::last_cut_epoch(uint64_t period) const {
    MDB_txn* txn;
    lcheck(mdb_txn_begin(impl_->env, nullptr, MDB_RDONLY, &txn), "last_cut_epoch");
    MDB_cursor* cur;
    if (mdb_cursor_open(txn, impl_->dbi_cut, &cur) != MDB_SUCCESS) {
        mdb_txn_abort(txn);
        return std::nullopt;
    }
    MDB_val mk{}, mv{};
    int rc = MDB_NOTFOUND;
    if (period == std::numeric_limits<uint64_t>::max()) {
        rc = mdb_cursor_get(cur, &mk, &mv, MDB_LAST);
    } else {
        auto k = cut_db_key(period + 1, 0);          // the first key past this period
        mk = MDB_val{k.size(), k.data()};
        rc = mdb_cursor_get(cur, &mk, &mv, MDB_SET_RANGE);
        rc = rc == MDB_SUCCESS ? mdb_cursor_get(cur, &mk, &mv, MDB_PREV)
                               : mdb_cursor_get(cur, &mk, &mv, MDB_LAST);
    }
    std::optional<uint64_t> out;
    if (rc == MDB_SUCCESS && mk.mv_size == 16) {
        const auto* p = static_cast<const uint8_t*>(mk.mv_data);
        if (be64_at(p) == period) out = be64_at(p + 8);
    }
    mdb_cursor_close(cur);
    mdb_txn_abort(txn);
    return out;
}

bool AggregatorStorage::put_summary_manifest(const Hash& summary,
                                             const std::vector<uint8_t>& bytes) {
    return put_opaque(impl_->env, impl_->dbi_sum, summary, bytes, "put_summary_manifest");
}

std::optional<std::vector<uint8_t>> AggregatorStorage::get_summary_manifest(const Hash& summary) const {
    return get_opaque(impl_->env, impl_->dbi_sum, summary, "get_summary_manifest");
}

std::vector<Hash> AggregatorStorage::all_summary_manifest_hashes() const {
    return all_keys(impl_->env, impl_->dbi_sum, "all_summary_manifests");
}

std::optional<Timestamp> AggregatorStorage::block_arrival(const Hash& block_hash) const {
    const auto v = get_opaque(impl_->env, impl_->dbi_arr, block_hash, "block_arrival");
    if (!v || v->size() != 8) return std::nullopt;
    uint64_t t = 0;
    for (int i = 7; i >= 0; --i) t = (t << 8) | (*v)[static_cast<std::size_t>(i)];
    return static_cast<Timestamp>(t);
}

void AggregatorStorage::note_arrival(const Hash& block_hash) {
    const auto now = static_cast<int64_t>(std::time(nullptr));
    std::vector<uint8_t> le(8);
    for (int i = 0; i < 8; ++i)
        le[static_cast<std::size_t>(i)] =
            static_cast<uint8_t>(static_cast<uint64_t>(now) >> (8 * i));
    put_opaque(impl_->env, impl_->dbi_arr, block_hash, le, "note_arrival");
}

namespace {

std::vector<Hash> all_keys(MDB_env* env, MDB_dbi dbi, const char* op) {
    std::vector<Hash> result;
    MDB_txn* txn;
    lcheck(mdb_txn_begin(env, nullptr, MDB_RDONLY, &txn), op);
    MDB_cursor* cur;
    if (mdb_cursor_open(txn, dbi, &cur) != MDB_SUCCESS) {
        mdb_txn_abort(txn); return {};
    }
    MDB_val mk{}, mv{};
    while (mdb_cursor_get(cur, &mk, &mv, MDB_NEXT) == MDB_SUCCESS) {
        if (mk.mv_size == 32) {
            Hash h;
            std::memcpy(h.bytes.data(), mk.mv_data, 32);
            result.push_back(h);
        }
    }
    mdb_cursor_close(cur);
    mdb_txn_abort(txn);
    return result;
}

} // anonymous namespace

bool AggregatorStorage::put_snapshot_leaf(const Hash& leaf_hash,
                                          const std::vector<uint8_t>& bytes) {
    return put_opaque(impl_->env, impl_->dbi_leaf, leaf_hash, bytes, "put_snap_leaf");
}

bool AggregatorStorage::put_snapshot_composition(const Hash& parent_root,
                                                 const std::vector<uint8_t>& bytes) {
    return put_opaque(impl_->env, impl_->dbi_comp, parent_root, bytes, "put_snap_comp");
}

std::optional<std::vector<uint8_t>>
AggregatorStorage::get_snapshot_leaf(const Hash& leaf_hash) const {
    return get_opaque(impl_->env, impl_->dbi_leaf, leaf_hash, "get_snap_leaf");
}

std::optional<std::vector<uint8_t>>
AggregatorStorage::get_snapshot_composition(const Hash& parent_root) const {
    return get_opaque(impl_->env, impl_->dbi_comp, parent_root, "get_snap_comp");
}

std::vector<Hash> AggregatorStorage::all_snapshot_leaf_hashes() const {
    return all_keys(impl_->env, impl_->dbi_leaf, "snap_leaf_manifest");
}

std::vector<Hash> AggregatorStorage::all_snapshot_composition_roots() const {
    return all_keys(impl_->env, impl_->dbi_comp, "snap_comp_manifest");
}

// ── Revocation shelf (sync.md §7.2; blockchain.md §6.7 rule 8) ────────────────
//
// The table "revocations" of older bases held opaque bytes by their content
// and is not opened any more: what lay there was never checked.

namespace {

constexpr std::size_t kShelfKey = 68;   // chain(32) ‖ author(4, BE) ‖ record hash(32)

std::array<uint8_t, kShelfKey> shelf_key(const UserId& chain, NodeIndex author,
                                         const Hash& record) noexcept {
    std::array<uint8_t, kShelfKey> k{};
    std::memcpy(k.data(), chain.bytes.data(), 32);
    be32(k.data() + 32, author);
    std::memcpy(k.data() + 36, record.bytes.data(), 32);
    return k;
}

void be64(uint8_t* p, uint64_t v) noexcept {
    for (int i = 0; i < 8; ++i) p[i] = static_cast<uint8_t>(v >> (8 * (7 - i)));
}
uint64_t rd64(const uint8_t* p) noexcept {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v = (v << 8) | p[i];
    return v;
}

// One entry of the shelf under the cursor; false for the counter and for
// anything that is not an entry.
bool shelf_entry(const MDB_val& mk, const MDB_val& mv, AggregatorStorage::ShelfRecord& out) {
    if (mk.mv_size != kShelfKey || mv.mv_size < 8) return false;
    const auto* k = static_cast<const uint8_t*>(mk.mv_data);
    const auto* v = static_cast<const uint8_t*>(mv.mv_data);
    out.author = (uint32_t(k[32]) << 24) | (uint32_t(k[33]) << 16) | (uint32_t(k[34]) << 8) | k[35];
    std::memcpy(out.record.bytes.data(), k + 36, 32);
    out.seq = rd64(v);
    out.bytes.assign(v + 8, v + mv.mv_size);
    return true;
}

// Every entry whose key starts with `prefix`, in arrival order.
std::vector<AggregatorStorage::ShelfRecord> shelf_scan(MDB_env* env, MDB_dbi dbi,
                                                       const uint8_t* prefix, std::size_t n) {
    std::vector<AggregatorStorage::ShelfRecord> out;
    MDB_txn* txn;
    lcheck(mdb_txn_begin(env, nullptr, MDB_RDONLY, &txn), "shelf_scan: begin");
    MDB_cursor* cur;
    if (mdb_cursor_open(txn, dbi, &cur) != MDB_SUCCESS) { mdb_txn_abort(txn); return out; }
    std::array<uint8_t, kShelfKey> from{};
    std::memcpy(from.data(), prefix, n);
    MDB_val mk{from.size(), from.data()}, mv{};
    for (int rc = mdb_cursor_get(cur, &mk, &mv, MDB_SET_RANGE);
         rc == MDB_SUCCESS && mk.mv_size >= n && std::memcmp(mk.mv_data, prefix, n) == 0;
         rc = mdb_cursor_get(cur, &mk, &mv, MDB_NEXT)) {
        AggregatorStorage::ShelfRecord r;
        if (shelf_entry(mk, mv, r)) out.push_back(std::move(r));
    }
    mdb_cursor_close(cur);
    mdb_txn_abort(txn);
    std::sort(out.begin(), out.end(),
              [](const auto& a, const auto& b) { return a.seq < b.seq; });
    return out;
}

} // namespace

bool AggregatorStorage::put_revocation(const UserId& chain, NodeIndex author, const Hash& record,
                                       const std::vector<uint8_t>& bytes) {
    auto key = shelf_key(chain, author, record);
    uint8_t counter = 0x00;
    MDB_val mk{key.size(), key.data()}, ck{1, &counter}, cv{};
    MDB_txn* txn;
    lcheck(mdb_txn_begin(impl_->env, nullptr, 0, &txn), "put_revocation: begin");
    uint64_t seq = 0;
    int rc = mdb_get(txn, impl_->dbi_rev, &ck, &cv);
    if (rc == MDB_SUCCESS && cv.mv_size == 8) seq = rd64(static_cast<const uint8_t*>(cv.mv_data));
    else if (rc != MDB_SUCCESS && rc != MDB_NOTFOUND) { mdb_txn_abort(txn); lcheck(rc, "put_revocation: seq"); }
    ++seq;

    std::vector<uint8_t> value(8 + bytes.size());
    be64(value.data(), seq);
    std::copy(bytes.begin(), bytes.end(), value.begin() + 8);
    MDB_val mv{value.size(), value.data()};
    rc = mdb_put(txn, impl_->dbi_rev, &mk, &mv, MDB_NOOVERWRITE);
    if (rc == MDB_KEYEXIST) { mdb_txn_abort(txn); return false; }
    if (rc != MDB_SUCCESS)  { mdb_txn_abort(txn); lcheck(rc, "put_revocation"); }
    std::array<uint8_t, 8> next{};
    be64(next.data(), seq);
    MDB_val nv{next.size(), next.data()};
    rc = mdb_put(txn, impl_->dbi_rev, &ck, &nv, 0);
    if (rc != MDB_SUCCESS)  { mdb_txn_abort(txn); lcheck(rc, "put_revocation: seq"); }
    lcheck(mdb_txn_commit(txn), "put_revocation: commit");
    return true;
}

bool AggregatorStorage::has_revocation(const UserId& chain, NodeIndex author,
                                       const Hash& record) const {
    auto key = shelf_key(chain, author, record);
    MDB_val mk{key.size(), key.data()}, mv{};
    MDB_txn* txn;
    lcheck(mdb_txn_begin(impl_->env, nullptr, MDB_RDONLY, &txn), "has_revocation: begin");
    const int rc = mdb_get(txn, impl_->dbi_rev, &mk, &mv);
    mdb_txn_abort(txn);
    if (rc != MDB_SUCCESS && rc != MDB_NOTFOUND) lcheck(rc, "has_revocation");
    return rc == MDB_SUCCESS;
}

bool AggregatorStorage::drop_revocation(const UserId& chain, NodeIndex author,
                                        const Hash& record) {
    auto key = shelf_key(chain, author, record);
    MDB_val mk{key.size(), key.data()};
    MDB_txn* txn;
    lcheck(mdb_txn_begin(impl_->env, nullptr, 0, &txn), "drop_revocation: begin");
    const int rc = mdb_del(txn, impl_->dbi_rev, &mk, nullptr);
    if (rc == MDB_NOTFOUND) { mdb_txn_abort(txn); return false; }
    if (rc != MDB_SUCCESS)  { mdb_txn_abort(txn); lcheck(rc, "drop_revocation"); }
    lcheck(mdb_txn_commit(txn), "drop_revocation: commit");
    instance_id_ = fresh_instance_id();
    return true;
}

std::vector<AggregatorStorage::ShelfRecord>
AggregatorStorage::revocations_by(const UserId& chain, NodeIndex author) const {
    std::array<uint8_t, 36> prefix{};
    std::memcpy(prefix.data(), chain.bytes.data(), 32);
    be32(prefix.data() + 32, author);
    return shelf_scan(impl_->env, impl_->dbi_rev, prefix.data(), prefix.size());
}

std::vector<AggregatorStorage::ShelfRecord>
AggregatorStorage::revocations_of(const UserId& chain) const {
    return shelf_scan(impl_->env, impl_->dbi_rev, chain.bytes.data(), 32);
}

std::size_t AggregatorStorage::revocations_in(const UserId& chain) const {
    std::size_t n = 0;
    MDB_txn* txn;
    lcheck(mdb_txn_begin(impl_->env, nullptr, MDB_RDONLY, &txn), "revocations_in: begin");
    MDB_cursor* cur;
    if (mdb_cursor_open(txn, impl_->dbi_rev, &cur) != MDB_SUCCESS) { mdb_txn_abort(txn); return 0; }
    std::array<uint8_t, kShelfKey> from{};
    std::memcpy(from.data(), chain.bytes.data(), 32);
    MDB_val mk{from.size(), from.data()}, mv{};
    for (int rc = mdb_cursor_get(cur, &mk, &mv, MDB_SET_RANGE);
         rc == MDB_SUCCESS && mk.mv_size == kShelfKey &&
         std::memcmp(mk.mv_data, chain.bytes.data(), 32) == 0;
         rc = mdb_cursor_get(cur, &mk, &mv, MDB_NEXT))
        ++n;
    mdb_cursor_close(cur);
    mdb_txn_abort(txn);
    return n;
}

std::vector<std::vector<uint8_t>>
AggregatorStorage::get_revocation_bytes(const UserId& chain) const {
    std::vector<std::vector<uint8_t>> result;
    for (auto& r : shelf_scan(impl_->env, impl_->dbi_rev, chain.bytes.data(), 32))
        result.push_back(std::move(r.bytes));
    return result;
}

std::vector<UserId> AggregatorStorage::all_revoked_chains() const {
    std::vector<UserId> result;
    MDB_txn* txn;
    lcheck(mdb_txn_begin(impl_->env, nullptr, MDB_RDONLY, &txn), "rev_manifest: begin");
    MDB_cursor* cur;
    if (mdb_cursor_open(txn, impl_->dbi_rev, &cur) != MDB_SUCCESS) {
        mdb_txn_abort(txn); return {};
    }
    MDB_val mk{}, mv{};
    while (mdb_cursor_get(cur, &mk, &mv, MDB_NEXT) == MDB_SUCCESS) {
        if (mk.mv_size != kShelfKey) continue;
        UserId c;
        std::memcpy(c.bytes.data(), mk.mv_data, 32);
        if (result.empty() || !(result.back() == c))   // keys sorted: dedupe run
            result.push_back(c);
    }
    mdb_cursor_close(cur);
    mdb_txn_abort(txn);
    return result;
}

// ── Key-path warehouse (sync.md §7.5; blockchain.md §7.5) ────────────────────

bool AggregatorStorage::put_keypath_bytes(const PublicKey& key,
                                          const std::vector<uint8_t>& bytes) {
    const Hash content = Crypto::hash(bytes.data(), bytes.size());
    std::array<uint8_t, 64> k{};
    std::memcpy(k.data(),      key.bytes.data(),     32);
    std::memcpy(k.data() + 32, content.bytes.data(), 32);

    MDB_val mk{k.size(),     k.data()};
    MDB_val mv{bytes.size(), const_cast<uint8_t*>(bytes.data())};
    MDB_txn* txn;
    lcheck(mdb_txn_begin(impl_->env, nullptr, 0, &txn), "put_keypath: begin");
    int rc = mdb_put(txn, impl_->dbi_kpath, &mk, &mv, MDB_NOOVERWRITE);
    if (rc == MDB_KEYEXIST) { mdb_txn_abort(txn); return false; }
    if (rc != MDB_SUCCESS)  { mdb_txn_abort(txn); lcheck(rc, "put_keypath"); }
    // The order it came in (sync.md §10.11.3).
    uint8_t  counter = 0x00;
    MDB_val  ck{1, &counter}, cv{};
    uint64_t seq = 0;
    rc = mdb_get(txn, impl_->dbi_kp_ord, &ck, &cv);
    if (rc == MDB_SUCCESS && cv.mv_size == 8)
        for (int i = 0; i < 8; ++i) seq = (seq << 8) | static_cast<const uint8_t*>(cv.mv_data)[i];
    ++seq;
    std::array<uint8_t, 8> be{};
    for (int i = 0; i < 8; ++i) be[i] = static_cast<uint8_t>(seq >> (8 * (7 - i)));
    MDB_val sv{be.size(), be.data()};
    rc = mdb_put(txn, impl_->dbi_kp_ord, &mk, &sv, 0);
    if (rc == MDB_SUCCESS) rc = mdb_put(txn, impl_->dbi_kp_ord, &ck, &sv, 0);
    if (rc != MDB_SUCCESS)  { mdb_txn_abort(txn); lcheck(rc, "put_keypath: order"); }
    lcheck(mdb_txn_commit(txn), "put_keypath: commit");
    return true;
}

std::vector<std::vector<uint8_t>> AggregatorStorage::all_keypath_bytes() const {
    std::vector<std::pair<uint64_t, std::vector<uint8_t>>> all;   // older bases: no order — 0
    MDB_txn* txn;
    lcheck(mdb_txn_begin(impl_->env, nullptr, MDB_RDONLY, &txn), "all_keypaths: begin");
    MDB_cursor* cur;
    if (mdb_cursor_open(txn, impl_->dbi_kpath, &cur) != MDB_SUCCESS) { mdb_txn_abort(txn); return {}; }
    MDB_val mk{}, mv{};
    while (mdb_cursor_get(cur, &mk, &mv, MDB_NEXT) == MDB_SUCCESS) {
        uint64_t seq = 0;
        MDB_val  sv{};
        if (mdb_get(txn, impl_->dbi_kp_ord, &mk, &sv) == MDB_SUCCESS && sv.mv_size == 8)
            for (int i = 0; i < 8; ++i) seq = (seq << 8) | static_cast<const uint8_t*>(sv.mv_data)[i];
        all.emplace_back(seq, std::vector<uint8_t>(static_cast<const uint8_t*>(mv.mv_data),
                                                   static_cast<const uint8_t*>(mv.mv_data) + mv.mv_size));
    }
    mdb_cursor_close(cur);
    mdb_txn_abort(txn);
    std::stable_sort(all.begin(), all.end(),
                     [](const auto& a, const auto& b) { return a.first < b.first; });
    std::vector<std::vector<uint8_t>> out;
    for (auto& [seq, bytes] : all) { (void)seq; out.push_back(std::move(bytes)); }
    return out;
}

std::vector<std::vector<uint8_t>>
AggregatorStorage::get_keypath_bytes(const PublicKey& key) const {
    std::vector<std::vector<uint8_t>> result;
    MDB_txn* txn;
    lcheck(mdb_txn_begin(impl_->env, nullptr, MDB_RDONLY, &txn), "get_keypaths: begin");
    MDB_cursor* cur;
    if (mdb_cursor_open(txn, impl_->dbi_kpath, &cur) != MDB_SUCCESS) {
        mdb_txn_abort(txn); return {};
    }
    std::array<uint8_t, 64> prefix{};
    std::memcpy(prefix.data(), key.bytes.data(), 32);
    MDB_val mk{prefix.size(), prefix.data()}, mv{};
    int rc = mdb_cursor_get(cur, &mk, &mv, MDB_SET_RANGE);
    while (rc == MDB_SUCCESS && mk.mv_size == 64 &&
           std::memcmp(mk.mv_data, key.bytes.data(), 32) == 0) {
        result.emplace_back(static_cast<const uint8_t*>(mv.mv_data),
                            static_cast<const uint8_t*>(mv.mv_data) + mv.mv_size);
        rc = mdb_cursor_get(cur, &mk, &mv, MDB_NEXT);
    }
    mdb_cursor_close(cur);
    mdb_txn_abort(txn);
    return result;
}

std::vector<PublicKey> AggregatorStorage::all_keypath_keys() const {
    std::vector<PublicKey> result;
    MDB_txn* txn;
    lcheck(mdb_txn_begin(impl_->env, nullptr, MDB_RDONLY, &txn), "kpath_manifest: begin");
    MDB_cursor* cur;
    if (mdb_cursor_open(txn, impl_->dbi_kpath, &cur) != MDB_SUCCESS) {
        mdb_txn_abort(txn); return {};
    }
    MDB_val mk{}, mv{};
    while (mdb_cursor_get(cur, &mk, &mv, MDB_NEXT) == MDB_SUCCESS) {
        if (mk.mv_size != 64) continue;
        PublicKey key;
        std::memcpy(key.bytes.data(), mk.mv_data, 32);
        if (result.empty() || !(result.back() == key))   // keys sorted: dedupe run
            result.push_back(key);
    }
    mdb_cursor_close(cur);
    mdb_txn_abort(txn);
    return result;
}

std::size_t AggregatorStorage::block_count() const noexcept {
    try {
        MDB_txn* txn;
        if (mdb_txn_begin(impl_->env, nullptr, MDB_RDONLY, &txn) != MDB_SUCCESS) return 0;
        MDB_stat st{};
        mdb_stat(txn, impl_->dbi_blk, &st);
        mdb_txn_abort(txn);
        return static_cast<std::size_t>(st.ms_entries);
    } catch (...) { return 0; }
}

std::size_t AggregatorStorage::revocation_count() const noexcept {
    try {
        MDB_txn* txn;
        if (mdb_txn_begin(impl_->env, nullptr, MDB_RDONLY, &txn) != MDB_SUCCESS) return 0;
        MDB_stat st{};
        mdb_stat(txn, impl_->dbi_rev, &st);
        uint8_t counter = 0x00;                       // the arrival counter is no record
        MDB_val ck{1, &counter}, cv{};
        const bool has_counter = mdb_get(txn, impl_->dbi_rev, &ck, &cv) == MDB_SUCCESS;
        mdb_txn_abort(txn);
        return static_cast<std::size_t>(st.ms_entries) - (has_counter ? 1 : 0);
    } catch (...) { return 0; }
}

std::size_t AggregatorStorage::idea_count() const noexcept {
    try {
        MDB_txn* txn;
        if (mdb_txn_begin(impl_->env, nullptr, MDB_RDONLY, &txn) != MDB_SUCCESS) return 0;
        MDB_stat st{};
        mdb_stat(txn, impl_->dbi_idea, &st);
        mdb_txn_abort(txn);
        return static_cast<std::size_t>(st.ms_entries);
    } catch (...) { return 0; }
}

} // namespace aggregator
