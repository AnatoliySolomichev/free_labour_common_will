// Forks of another chain at a reader (sync.md §10.11.3): two blocks on one
// address of a branch, two births at one place of the tree — a thief's and the
// owner's. The reader keeps both, in the order they came, and the owner's line
// says which counts — not the order of arrival alone.

#include "blockchain/blockchain.h"
#include "blockchain/crypto.h"
#include "blockchain/key_path.h"
#include "blockchain/revocation.h"
#include "blockchain/serializer.h"
#include "blockchain/storage.h"
#include "blockchain/validator.h"

#include <gtest/gtest.h>

#include <filesystem>
#include <map>
#include <optional>

using namespace blockchain;

namespace {

constexpr NodeIndex kLeaf   = 0x7FFF'FFFFu;
constexpr NodeIndex kParent = (kLeaf - 1) / 2;
constexpr NodeIndex kGrand  = (kParent - 1) / 2;

std::filesystem::path tmp(const std::string& name) {
    return std::filesystem::temp_directory_path() / ("bc_forks_" + name);
}

// A chain as its owner keeps it; a copy — the same keys over a copy of the
// base — is what a thief walks away with.
struct Chain {
    std::filesystem::path        dir;
    std::unique_ptr<LmdbStorage> storage;
    std::unique_ptr<Validator>   validator;
    std::unique_ptr<Blockchain>  bc;
    std::map<NodeIndex, KeyPair> keys;
    UserId                       uid{};
    Timestamp                    now = 1'800'000'000;

    explicit Chain(const std::string& name) : dir(tmp(name)) {
        std::filesystem::remove_all(dir);
        std::filesystem::create_directories(dir);
        open();
        for (NodeIndex idx : path_indices(kLeaf)) keys[idx] = Crypto::generate_keypair();
        uid = keys.at(0).pub;
        bc->create_identity(keys.at(0));
        bc->ensure_path(uid, kLeaf, [&](NodeIndex idx) { return keys.at(idx); });
    }
    Chain(Chain& of, const std::string& name) : dir(tmp(name)), keys(of.keys), uid(of.uid), now(of.now) {
        std::filesystem::remove_all(dir);
        of.close();
        std::filesystem::copy(of.dir, dir, std::filesystem::copy_options::recursive);
        of.open();
        open();
    }
    ~Chain() {
        close();
        std::filesystem::remove_all(dir);
    }
    void open() {
        storage   = std::make_unique<LmdbStorage>(dir / "db");
        validator = std::make_unique<Validator>(*storage);
        bc        = std::make_unique<Blockchain>(*storage, *validator);
    }
    void close() {
        bc.reset();
        validator.reset();
        storage.reset();
    }
    Block stop(NodeIndex node, NodeIndex author, const KeyPair& with) {
        return bc->revoke_node(uid, node, std::nullopt, author, with, ++now);
    }
    Block replace(NodeIndex node, NodeIndex author, const KeyPair& with, const KeyPair& next) {
        return bc->revoke_node(uid, node, next.pub, author, with, ++now, bc->branch_tip_hash(uid, node));
    }
    RevocationCertificate cert(const Block& record) const {
        return RevocationCert::build(*storage, record.address);
    }
    // A birth at `child` with `kc`; the parent signs with `parent_key`, if given.
    KeyPath give_birth(NodeIndex child, const KeyPair& kc,
                       const std::optional<KeyPair>& parent_key = std::nullopt) {
        const NodeIndex parent = (child - 1) / 2;
        bc->ensure_path(uid, child, [&](NodeIndex i) {
            return i == child ? kc : (i == parent && parent_key) ? *parent_key : keys.at(i);
        }, ++now);
        return KeyPathCert::build(*storage, uid, child);
    }
};

// Someone who reads the chain: its own base, what it imports — as `bc revoke
// fetch` and a merge do.
struct Reader {
    std::filesystem::path        dir;
    std::unique_ptr<LmdbStorage> storage;
    std::unique_ptr<Validator>   validator;

    explicit Reader(const std::string& name) : dir(tmp(name)) {
        std::filesystem::remove_all(dir);
        storage   = std::make_unique<LmdbStorage>(dir);
        validator = std::make_unique<Validator>(*storage);
    }
    ~Reader() {
        validator.reset();
        storage.reset();
        std::filesystem::remove_all(dir);
    }
    void path(const UserId& chain, const KeyPath& kp) {
        for (const Node& n : KeyPathCert::nodes(kp)) storage->keep_node(chain, n);
        for (const auto* blocks : {&kp.births, &kp.changes, &kp.records})
            for (const Block& b : *blocks) storage->keep_external_block(b);
    }
    void cert(const RevocationCertificate& c) {
        RevocationCert::verify(c);
        path(c.block.address.user_id, c.path);
        storage->keep_external_block(c.block);
    }
};

Block data_block(const UserId& uid, NodeIndex node, BlockIndex index, uint8_t fill) {
    Block b{};
    b.address           = {uid, node, index};
    b.prev_hash         = Hash{};
    b.timestamp_claimed = 1'800'000'000 + index;
    b.type              = BlockType::DATA;
    b.payload           = {fill};
    b.signature         = Signature::null();
    return b;
}

} // namespace

// Чужой блок на занятом адресе и второе рождение на занятом месте не пропадают:
// первый остаётся на месте, следующие — рядом, в порядке прихода.
TEST(Forks, TheStorageKeepsTheSecondBeside) {
    Reader         r("storage");
    LmdbStorage&   s = *r.storage;
    const UserId   chain = Crypto::generate_keypair().pub;
    const Block    a = data_block(chain, kLeaf, 3, 0x01), b = data_block(chain, kLeaf, 3, 0x02);
    EXPECT_TRUE(s.keep_external_block(a));
    EXPECT_FALSE(s.keep_external_block(a));
    EXPECT_TRUE(s.keep_external_block(b));
    EXPECT_FALSE(s.keep_external_block(b));
    EXPECT_EQ(s.get_external_block(a.address).payload, a.payload);   // первый на месте
    const auto at = s.external_blocks_at(a.address);
    ASSERT_EQ(at.size(), 2u);
    EXPECT_EQ(at[0].payload, a.payload);
    EXPECT_EQ(at[1].payload, b.payload);
    for (uint8_t i = 0; i < IStorage::kBeside + 2; ++i)
        s.keep_external_block(data_block(chain, kLeaf, 3, static_cast<uint8_t>(0x10 + i)));
    EXPECT_EQ(s.external_blocks_at(a.address).size(), 1 + IStorage::kBeside);

    Node n1{}, n2{};
    n1.index = n2.index = kLeaf;
    n1.working_pubkey = Crypto::generate_keypair().pub;
    n2.working_pubkey = Crypto::generate_keypair().pub;
    n1.birth = BirthRef{4, Crypto::hash(n1.working_pubkey.bytes.data(), 32)};
    n2.birth = BirthRef{5, Crypto::hash(n2.working_pubkey.bytes.data(), 32)};
    EXPECT_TRUE(s.keep_node(chain, n1));
    EXPECT_FALSE(s.keep_node(chain, n1));
    EXPECT_TRUE(s.keep_node(chain, n2));
    EXPECT_EQ(s.get_node(chain, kLeaf).birth, n1.birth);
    const auto nodes = s.nodes_at(chain, kLeaf);
    ASSERT_EQ(nodes.size(), 2u);
    EXPECT_EQ(nodes[1].birth, n2.birth);
}

// Вор ключом родителя занял номер, на который потом встала запись хозяина
// (sync.md §10.11.3). Читатель хранит обе. Пока у него только записи вора, они
// в силе; запись хозяина приносит в своём пути слово деда — блок замены
// родителя называет его, — и тогда в силе она. Раньше вторая запись на номере
// молча пропадала, и отозванный ключ потомка для читателя снова был в силе.
TEST(Forks, OfTwoRecordsOnOneNumberTheOneInForceCounts) {
    Chain   owner("record");
    Chain   thief(owner, "record_thief");
    const KeyPair p1 = Crypto::generate_keypair(), c1 = Crypto::generate_keypair();
    const Block x1 = thief.stop(kLeaf, kParent, thief.keys.at(kParent));     // №1 у родителя
    const Block x2 = thief.stop(kLeaf, kParent, thief.keys.at(kParent));     // №2 — тот самый номер
    owner.replace(kParent, kGrand, owner.keys.at(kGrand), p1);
    owner.bc->take_replacement(owner.uid, kParent, p1, ++owner.now);         // №1: блок замены
    const Block mine = owner.replace(kLeaf, kParent, p1, c1);                // №2: запись хозяина
    ASSERT_EQ(mine.address, x2.address);

    Reader r("record_reader");
    r.cert(thief.cert(x1));
    r.cert(thief.cert(x2));
    auto st = r.validator->effective_revocation(owner.uid, kLeaf);
    ASSERT_TRUE(st.has_value());                                              // стоп вора
    EXPECT_FALSE(st->replacement_pubkey.has_value());
    EXPECT_EQ(st->latest, x2.address);

    r.cert(owner.cert(mine));                                                 // рядом с записью вора
    EXPECT_EQ(r.storage->external_blocks_at(mine.address).size(), 2u);
    st = r.validator->effective_revocation(owner.uid, kLeaf);
    ASSERT_TRUE(st.has_value());
    ASSERT_TRUE(st->replacement_pubkey.has_value());
    EXPECT_EQ(*st->replacement_pubkey, c1.pub);
    EXPECT_EQ(st->latest, mine.address);
    const auto rec = r.validator->replacement_record(owner.uid, kLeaf, c1.pub);
    ASSERT_TRUE(rec.has_value());
    EXPECT_EQ(Crypto::hash_block(*rec), Crypto::hash_block(mine));           // та самая, не вора
}

// Два рождения на одном месте дерева (sync.md §10.11.3): пока предок не назвал
// линию родителя, в силе пришедшее первым — у каждого читателя своё; потом —
// то, что на линии, или рождение новым ключом родителя после его блока замены.
TEST(Forks, OfTwoBirthsAtOnePlaceTheOneOnTheParentsLineStands) {
    Chain           owner("birth");
    Chain           thief(owner, "birth_thief");
    Chain           thief2(owner, "birth_thief2");
    const NodeIndex child  = kLeaf + 1;                    // второе место у родителя
    const Hash      p_last = owner.bc->branch_tip_hash(owner.uid, kParent);
    const KeyPair   kt = Crypto::generate_keypair(), kt2 = Crypto::generate_keypair();
    const KeyPair   kd = Crypto::generate_keypair(), p1 = Crypto::generate_keypair();
    const KeyPath   tp  = thief.give_birth(child, kt);
    const KeyPath   tp2 = thief2.give_birth(child, kt2);
    owner.bc->revoke_node(owner.uid, kParent, p1.pub, kGrand, owner.keys.at(kGrand), ++owner.now, p_last);
    owner.bc->take_replacement(owner.uid, kParent, p1, ++owner.now);
    const KeyPath dp = owner.give_birth(child, kd, p1);    // путь несёт слово деда

    for (const bool first : {true, false}) {               // слова нет: в силе пришедшее первым
        Reader r(first ? "birth_r1" : "birth_r2");
        r.path(owner.uid, first ? tp : tp2);
        r.path(owner.uid, first ? tp2 : tp);
        const auto st = r.validator->standing_node(owner.uid, child);
        ASSERT_TRUE(st.has_value());
        EXPECT_EQ(st->working_pubkey, first ? kt.pub : kt2.pub);
    }

    Reader r("birth_reader");
    r.path(owner.uid, tp);
    r.path(owner.uid, dp);
    ASSERT_EQ(r.storage->nodes_at(owner.uid, child).size(), 2u);
    const auto st = r.validator->standing_node(owner.uid, child);
    ASSERT_TRUE(st.has_value());
    EXPECT_EQ(st->working_pubkey, kd.pub);                 // рождение новым ключом родителя
    EXPECT_TRUE(r.validator->node_invalidated_by_revocation(owner.uid, child));   // на месте — вора
    r.path(owner.uid, KeyPathCert::build(*owner.storage, owner.uid, kLeaf));
    const auto leaf = r.validator->standing_node(owner.uid, kLeaf);
    ASSERT_TRUE(leaf.has_value());                         // лист родился до кражи: стоит
    EXPECT_EQ(leaf->working_pubkey, owner.keys.at(kLeaf).pub);
}
