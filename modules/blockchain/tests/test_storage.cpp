#include "blockchain/storage.h"
#include "blockchain/errors.h"
#include <gtest/gtest.h>
#include <lmdb.h>
#include <algorithm>
#include <array>
#include <filesystem>

using namespace blockchain;

// ── Test fixture ──────────────────────────────────────────────────────────────

class StorageTest : public ::testing::Test {
protected:
    std::filesystem::path db_path_;
    std::unique_ptr<LmdbStorage> storage_;

    void SetUp() override {
        static int counter = 0;
        db_path_ = std::filesystem::temp_directory_path() /
                   ("bc_storage_test_" + std::to_string(++counter));
        std::filesystem::remove_all(db_path_);
        storage_ = std::make_unique<LmdbStorage>(db_path_);
    }

    void TearDown() override {
        storage_.reset();
        std::filesystem::remove_all(db_path_);
    }

    static UserId make_uid(uint8_t fill) {
        UserId u; u.bytes.fill(fill); return u;
    }
    static Hash make_hash(uint8_t fill) {
        Hash h; h.bytes.fill(fill); return h;
    }
    static Signature make_sig(uint8_t fill) {
        Signature s; s.bytes.fill(fill); return s;
    }

    static Node make_node(NodeIndex idx, uint8_t fill = 0xAB) {
        Node n{};
        n.index             = idx;
        n.structural_pubkey = make_uid(fill);
        n.working_pubkey    = make_uid(static_cast<uint8_t>(fill + 1));
        n.birth             = BirthRef{fill, make_hash(fill)};
        n.root_sig          = make_sig(fill);

        return n;
    }

    static Block make_block(const UserId& uid, NodeIndex ni, BlockIndex bi,
                            uint8_t payload_fill = 0x42) {
        Block b{};
        b.address.user_id    = uid;
        b.address.node_index  = ni;
        b.address.block_index = bi;
        b.prev_hash           = make_hash(static_cast<uint8_t>(bi == 0 ? 0x00 : bi - 1));
        b.timestamp_claimed   = 1'700'000'000LL + bi;
        b.type                = BlockType::DATA;
        b.payload             = {payload_fill};
        b.signature           = make_sig(payload_fill);
        return b;
    }

};

// ── Node CRUD ─────────────────────────────────────────────────────────────────

TEST_F(StorageTest, PutAndGetNode) {
    auto uid = make_uid(0x01);
    Node n   = make_node(0);
    storage_->put_node(uid, n);

    Node got = storage_->get_node(uid, 0);
    EXPECT_EQ(got, n);
}

TEST_F(StorageTest, HasNodeTrue) {
    auto uid = make_uid(0x01);
    storage_->put_node(uid, make_node(0));
    EXPECT_TRUE(storage_->has_node(uid, 0));
}

TEST_F(StorageTest, HasNodeFalse) {
    auto uid = make_uid(0x01);
    EXPECT_FALSE(storage_->has_node(uid, 99));
}

TEST_F(StorageTest, GetNodeNotFound) {
    auto uid = make_uid(0x01);
    EXPECT_THROW(storage_->get_node(uid, 0), NodeNotFoundError);
    try { storage_->get_node(uid, 0); }
    catch (const NodeNotFoundError& e) { EXPECT_EQ(e.missing_index(), 0u); }
}

TEST_F(StorageTest, PutNodeDuplicateThrows) {
    auto uid = make_uid(0x01);
    storage_->put_node(uid, make_node(0));
    EXPECT_THROW(storage_->put_node(uid, make_node(0)), InvalidArgumentError);
}

TEST_F(StorageTest, MultipleNodesDifferentIndex) {
    auto uid = make_uid(0x01);
    storage_->put_node(uid, make_node(0));
    storage_->put_node(uid, make_node(1));
    storage_->put_node(uid, make_node(2));

    EXPECT_EQ(storage_->get_node(uid, 0).index, 0u);
    EXPECT_EQ(storage_->get_node(uid, 1).index, 1u);
    EXPECT_EQ(storage_->get_node(uid, 2).index, 2u);
}

TEST_F(StorageTest, NodeIsolatedByUser) {
    auto uid1 = make_uid(0x01);
    auto uid2 = make_uid(0x02);
    storage_->put_node(uid1, make_node(0));

    // uid2 doesn't have node 0
    EXPECT_FALSE(storage_->has_node(uid2, 0));
    EXPECT_THROW(storage_->get_node(uid2, 0), NodeNotFoundError);
}

// ── Block CRUD ────────────────────────────────────────────────────────────────

TEST_F(StorageTest, PutAndGetBlock) {
    auto uid = make_uid(0x01);
    Block b  = make_block(uid, 5, 0);
    storage_->put_block(b);

    Block got = storage_->get_block(b.address);
    EXPECT_EQ(got.address,    b.address);
    EXPECT_EQ(got.prev_hash,  b.prev_hash);
    EXPECT_EQ(got.type,       b.type);
    EXPECT_EQ(got.payload,    b.payload);
    EXPECT_EQ(got.signature,  b.signature);
}

TEST_F(StorageTest, HasBlockTrue) {
    auto uid = make_uid(0x01);
    Block b  = make_block(uid, 5, 0);
    storage_->put_block(b);
    EXPECT_TRUE(storage_->has_block(b.address));
}

TEST_F(StorageTest, HasBlockFalse) {
    BlockAddress addr{make_uid(0x01), 5, 0};
    EXPECT_FALSE(storage_->has_block(addr));
}

TEST_F(StorageTest, GetBlockNotFound) {
    BlockAddress addr{make_uid(0x01), 5, 0};
    EXPECT_THROW(storage_->get_block(addr), BlockNotFoundError);
}

TEST_F(StorageTest, PutBlockDuplicateThrows) {
    auto uid = make_uid(0x01);
    Block b  = make_block(uid, 5, 0);
    storage_->put_block(b);
    EXPECT_THROW(storage_->put_block(b), InvalidArgumentError);
}

// ── branch_tip_index ──────────────────────────────────────────────────────────

TEST_F(StorageTest, BranchTipEmptyBranch) {
    auto uid = make_uid(0x01);
    EXPECT_EQ(storage_->branch_tip_index(uid, 5), std::nullopt);
}

TEST_F(StorageTest, BranchTipSingleBlock) {
    auto uid = make_uid(0x01);
    storage_->put_block(make_block(uid, 5, 0));
    EXPECT_EQ(storage_->branch_tip_index(uid, 5), std::optional<BlockIndex>(0));
}

TEST_F(StorageTest, BranchTipMultipleBlocks) {
    auto uid = make_uid(0x01);
    for (BlockIndex i = 0; i <= 4; ++i)
        storage_->put_block(make_block(uid, 5, i));
    EXPECT_EQ(storage_->branch_tip_index(uid, 5), std::optional<BlockIndex>(4));
}

TEST_F(StorageTest, BranchTipIsolatedByNode) {
    auto uid = make_uid(0x01);
    storage_->put_block(make_block(uid, 3, 0));
    storage_->put_block(make_block(uid, 3, 1));
    storage_->put_block(make_block(uid, 7, 0));

    EXPECT_EQ(storage_->branch_tip_index(uid, 3), std::optional<BlockIndex>(1));
    EXPECT_EQ(storage_->branch_tip_index(uid, 7), std::optional<BlockIndex>(0));
    EXPECT_EQ(storage_->branch_tip_index(uid, 9), std::nullopt);
}

TEST_F(StorageTest, BranchTipIsolatedByUser) {
    auto uid1 = make_uid(0x01);
    auto uid2 = make_uid(0x02);
    storage_->put_block(make_block(uid1, 5, 0));
    storage_->put_block(make_block(uid1, 5, 1));
    storage_->put_block(make_block(uid2, 5, 0));

    EXPECT_EQ(storage_->branch_tip_index(uid1, 5), std::optional<BlockIndex>(1));
    EXPECT_EQ(storage_->branch_tip_index(uid2, 5), std::optional<BlockIndex>(0));
}

// ── External blocks ───────────────────────────────────────────────────────────

TEST_F(StorageTest, PutAndGetExternalBlock) {
    auto uid = make_uid(0x02); // different user
    Block b  = make_block(uid, 3, 0);
    storage_->put_external_block(b);

    EXPECT_TRUE(storage_->has_external_block(b.address));
    Block got = storage_->get_external_block(b.address);
    EXPECT_EQ(got.address, b.address);
}

TEST_F(StorageTest, ExternalBlockNotFound) {
    BlockAddress addr{make_uid(0x02), 3, 0};
    EXPECT_THROW(storage_->get_external_block(addr), BlockNotFoundError);
}

TEST_F(StorageTest, ExternalBlockDuplicateThrows) {
    auto uid = make_uid(0x02);
    Block b  = make_block(uid, 3, 0);
    storage_->put_external_block(b);
    EXPECT_THROW(storage_->put_external_block(b), InvalidArgumentError);
}

// ── Merge snapshots ───────────────────────────────────────────────────────────

TEST_F(StorageTest, SnapshotAbsentReturnsNullopt) {
    EXPECT_FALSE(storage_->get_snapshot(make_uid(0x01), 0x7FFF'FFFFu).has_value());
}

TEST_F(StorageTest, SnapshotRoundTripAndOverwrite) {
    auto uid = make_uid(0x01);
    const NodeIndex leaf = 0x7FFF'FFFFu;

    ExternalRef ra{BlockAddress{uid, leaf, 0}, make_hash(0x10)};
    MergeSnapshot s1 = MergeSnapshot::leaf(ra);
    storage_->put_snapshot(uid, leaf, s1);

    auto got = storage_->get_snapshot(uid, leaf);
    ASSERT_TRUE(got.has_value());
    EXPECT_EQ(*got, s1);
    EXPECT_EQ(got->merkle_root, s1.merkle_root);

    // Overwrite with a grown snapshot.
    ExternalRef rb{BlockAddress{make_uid(0x02), leaf, 0}, make_hash(0x20)};
    MergeSnapshot s2 = MergeSnapshot::merge(s1, MergeSnapshot::leaf(rb));
    storage_->put_snapshot(uid, leaf, s2);

    auto got2 = storage_->get_snapshot(uid, leaf);
    ASSERT_TRUE(got2.has_value());
    EXPECT_EQ(*got2, s2);
    EXPECT_NE(*got2, s1);
}

// A snapshot kept before 2026-11-14 is a two-key map: the root and 2048
// register bytes of the retired counter (blockchain.md §11.12). People have
// such records in their snapshots table; they read as the root alone.
TEST_F(StorageTest, SnapshotOfTheOldFormInTheTableReads) {
    const UserId uid = make_uid(0x01);
    const NodeIndex leaf = 0x7FFF'FFFFu;
    const Hash root = make_hash(0x5C);

    std::vector<uint8_t> old = {0xA2, 0x00, 0x58, 0x20};
    old.insert(old.end(), root.bytes.begin(), root.bytes.end());
    old.push_back(0x01);
    old.push_back(0x59); old.push_back(0x08); old.push_back(0x00);   // bstr(2048)
    old.insert(old.end(), 2048, 0x28);

    // Put the old bytes into the table the way an old build did.
    storage_.reset();
    {
        MDB_env* env = nullptr;
        ASSERT_EQ(mdb_env_create(&env), MDB_SUCCESS);
        ASSERT_EQ(mdb_env_set_maxdbs(env, 32), MDB_SUCCESS);
        ASSERT_EQ(mdb_env_set_mapsize(env, 1u << 30), MDB_SUCCESS);
        ASSERT_EQ(mdb_env_open(env, db_path_.c_str(), 0, 0600), MDB_SUCCESS);
        MDB_txn* txn = nullptr;
        ASSERT_EQ(mdb_txn_begin(env, nullptr, 0, &txn), MDB_SUCCESS);
        MDB_dbi dbi = 0;
        ASSERT_EQ(mdb_dbi_open(txn, "snapshots", MDB_CREATE, &dbi), MDB_SUCCESS);
        std::array<uint8_t, 36> k{};                  // user_id ‖ be32(node)
        std::copy(uid.bytes.begin(), uid.bytes.end(), k.begin());
        k[32] = static_cast<uint8_t>(leaf >> 24); k[33] = static_cast<uint8_t>(leaf >> 16);
        k[34] = static_cast<uint8_t>(leaf >> 8);  k[35] = static_cast<uint8_t>(leaf);
        MDB_val mk{k.size(), k.data()};
        MDB_val mv{old.size(), old.data()};
        ASSERT_EQ(mdb_put(txn, dbi, &mk, &mv, 0), MDB_SUCCESS);
        ASSERT_EQ(mdb_txn_commit(txn), MDB_SUCCESS);
        mdb_env_close(env);
    }
    storage_ = std::make_unique<LmdbStorage>(db_path_);

    const auto got = storage_->get_snapshot(uid, leaf);
    ASSERT_TRUE(got.has_value());
    EXPECT_EQ(got->merkle_root, root);

    // Writing it back stores the new form; it reads the same.
    storage_->put_snapshot(uid, leaf, *got);
    EXPECT_EQ(storage_->get_snapshot(uid, leaf), got);
}

// ── Persistence ───────────────────────────────────────────────────────────────

TEST_F(StorageTest, PersistenceAcrossReopen) {
    auto uid = make_uid(0x01);
    storage_->put_node(uid, make_node(0));
    storage_->put_block(make_block(uid, 5, 0));

    // Close and reopen
    storage_.reset();
    storage_ = std::make_unique<LmdbStorage>(db_path_);

    EXPECT_TRUE(storage_->has_node(uid, 0));
    EXPECT_EQ(storage_->get_node(uid, 0).index, 0u);
    EXPECT_TRUE(storage_->has_block(BlockAddress{uid, 5, 0}));
}
