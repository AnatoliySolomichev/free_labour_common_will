// The revocation shelf (sync.md §7.2, sync.md §10.11.1): what the aggregator
// takes onto it. Only a certificate that checks; one record — one entry; a
// limit per author of the records; what lost force frees its place and is not
// taken anew.

#include "aggregator/branch_keys.h"
#include "aggregator/revocation_shelf.h"
#include "aggregator/server.h"

#include <blockchain/blockchain.h>
#include <blockchain/crypto.h>
#include <blockchain/revocation.h>
#include <blockchain/serializer.h>
#include <blockchain/storage.h>
#include <blockchain/validator.h>

#include <gtest/gtest.h>
#include <httplib.h>

#include <filesystem>
#include <map>
#include <thread>

using namespace aggregator;
using namespace blockchain;

namespace {

constexpr NodeIndex kLeaf   = 0x7FFF'FFFFu;
constexpr NodeIndex kParent = (kLeaf - 1) / 2;
constexpr NodeIndex kGrand  = (kParent - 1) / 2;
constexpr NodeIndex kGreat  = (kGrand - 1) / 2;
constexpr NodeIndex kLeaf2  = kLeaf + 2;            // a leaf of another parent
constexpr NodeIndex kQ      = (kLeaf2 - 1) / 2;     // the parent's sibling: the same grandfather
static_assert((kQ - 1) / 2 == kGrand && kQ != kParent, "Q is the parent's sibling");

std::filesystem::path tmp(const std::string& name) {
    return std::filesystem::temp_directory_path() / ("bc_shelf_" + name);
}

// A chain as a client keeps it: nodes root → leaf, one branch. A copy of it —
// the same keys over a copy of the base — is what a thief walks away with.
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

    Hash tip(NodeIndex node) const { return bc->branch_tip_hash(uid, node); }
    // The second subtree: Q born in the grandfather's branch, a leaf in Q's.
    void grow_q() {
        for (NodeIndex idx : path_indices(kLeaf2))
            if (!keys.count(idx)) keys[idx] = Crypto::generate_keypair();
        bc->ensure_path(uid, kLeaf2, [&](NodeIndex idx) { return keys.at(idx); });
    }
    // A record of `author` about `node`: a stop, or a replacement with a line.
    Block stop(NodeIndex node, NodeIndex author, const KeyPair& with) {
        return bc->revoke_node(uid, node, std::nullopt, author, with, ++now);
    }
    Block replace(NodeIndex node, NodeIndex author, const KeyPair& with, const KeyPair& next) {
        return bc->revoke_node(uid, node, next.pub, author, with, ++now, tip(node));
    }
    std::vector<uint8_t> cert(const Block& record) const {
        return Serializer::encode(RevocationCert::build(*storage, record.address));
    }
    RevocationCertificate certificate(const Block& record) const {
        return RevocationCert::build(*storage, record.address);
    }
};

// An aggregator's base with the door's memory over it.
struct Table {
    std::filesystem::path              dir;
    std::unique_ptr<AggregatorStorage> storage;
    BranchKeys                         keys;

    explicit Table(const std::string& name) : dir(tmp(name)) {
        std::filesystem::remove_all(dir);
        storage = std::make_unique<AggregatorStorage>(dir);
    }
    ~Table() {
        storage.reset();
        std::filesystem::remove_all(dir);
    }
    Admission take(const Chain& of, const std::vector<uint8_t>& bytes, const ShelfLimits& limits = {}) {
        return admit_revocation(*storage, keys, of.uid, bytes, limits).result;
    }
};

// A live aggregator on `port` over `storage`, peering with `peers`.
struct Live {
    AggregatorServer server;
    std::thread      thread;
    httplib::Client  cli;
    Live(AggregatorStorage& storage, uint16_t port, std::vector<std::string> peers = {})
        : server(storage, port, std::move(peers), std::chrono::seconds(1)),
          thread([this] { server.run(); }),
          cli("127.0.0.1:" + std::to_string(port)) {
        for (int i = 0; i < 100; ++i) {
            if (auto res = cli.Get("/stats"); res && res->status == 200) return;
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
        }
    }
    ~Live() {
        server.stop();
        thread.join();
    }
};

std::string hex(const std::array<uint8_t, 32>& a) {
    static const char* digits = "0123456789abcdef";
    std::string out;
    for (const auto byte : a) {
        out += digits[byte >> 4];
        out += digits[byte & 15];
    }
    return out;
}
std::string str(const std::vector<uint8_t>& v) { return {v.begin(), v.end()}; }

} // namespace

// Мусор и чужое на полку не попадают: раньше склад брал любые байты, и 256
// таких закрывали цепи публикацию настоящего отзыва.
TEST(RevocationShelf, OnlyACertificateThatChecksIsTaken) {
    Chain a("checks_a"), b("checks_b");
    Table t("checks");
    const auto junk = [](const std::string& s) { return std::vector<uint8_t>(s.begin(), s.end()); };
    EXPECT_EQ(t.take(a, junk("junk-0001")), Admission::not_a_certificate);
    EXPECT_EQ(t.take(a, {}), Admission::not_a_certificate);
    EXPECT_EQ(t.take(a, std::vector<uint8_t>(40000, 'x')), Admission::not_a_certificate);

    const Block rec  = a.stop(kLeaf, kParent, a.keys.at(kParent));
    auto        bent = a.cert(rec);
    bent[bent.size() / 2] ^= 0x01;                       // one bit off: does not check
    EXPECT_EQ(t.take(a, bent), Admission::not_a_certificate);
    // A certificate of another chain checks — and is not of this chain.
    EXPECT_EQ(t.take(a, b.cert(b.stop(kLeaf, kParent, b.keys.at(kParent)))), Admission::another_chain);
    EXPECT_TRUE(t.storage->all_revoked_chains().empty());

    EXPECT_EQ(t.storage->revocation_count(), 0u);
    EXPECT_EQ(t.take(a, a.cert(rec)), Admission::stored);
    EXPECT_EQ(t.take(a, a.cert(rec)), Admission::duplicate);
    ASSERT_EQ(t.storage->get_revocation_bytes(a.uid).size(), 1u);
    EXPECT_EQ(t.storage->revocation_count(), 1u);
    EXPECT_EQ(t.storage->all_revoked_chains(), std::vector<UserId>{a.uid});
    EXPECT_TRUE(t.storage->block_arrival(Crypto::hash_block(rec)).has_value());
}

// Одна запись — одно место, с каким бы путём её ни принесли: путь автора
// растёт со сменами его ключа, а запись та же.
TEST(RevocationShelf, OneRecordIsOneEntryWhateverPathItComesWith) {
    Chain a("one_entry");
    Table t("one_entry");
    const Block rec   = a.stop(kLeaf, kParent, a.keys.at(kParent));
    const auto  first = a.cert(rec);
    a.bc->rotate_key(a.uid, kParent, a.keys.at(kParent), Crypto::generate_keypair(), ++a.now);
    const auto longer = a.cert(rec);
    ASSERT_NE(first, longer);
    EXPECT_NO_THROW(RevocationCert::verify(a.certificate(rec)));
    EXPECT_EQ(t.take(a, first), Admission::stored);
    EXPECT_EQ(t.take(a, longer), Admission::duplicate);
    EXPECT_EQ(t.storage->get_revocation_bytes(a.uid).size(), 1u);
}

// У каждого автора записей своя полка: кто ниже по дереву, не мешает тому, кто
// выше. Полка родителя полна — запись деда всё равно встаёт.
TEST(RevocationShelf, EveryAuthorHasAShelfOfItsOwn) {
    Chain             a("own_shelf");
    Table             t("own_shelf");
    const ShelfLimits limits{3, 3, 32768};
    for (int i = 0; i < 3; ++i)
        EXPECT_EQ(t.take(a, a.cert(a.stop(kLeaf, kParent, a.keys.at(kParent))), limits),
                  Admission::stored);
    EXPECT_EQ(t.take(a, a.cert(a.stop(kLeaf, kParent, a.keys.at(kParent))), limits),
              Admission::shelf_full);
    EXPECT_EQ(t.take(a, a.cert(a.stop(kLeaf, kGrand, a.keys.at(kGrand))), limits), Admission::stored);
    EXPECT_EQ(t.storage->revocations_by(a.uid, kParent).size(), 3u);
    EXPECT_EQ(t.storage->revocations_by(a.uid, kGrand).size(), 1u);
}

// Вор с ключом родителя заполнил полку родителя. Дед назвал линию: записи
// вора вне её, полку не занимают, новых таких полка не берёт. Родитель с
// ключом замены кладёт свои.
TEST(RevocationShelf, WhatLostForceFreesItsPlaceAndIsNotTakenAnew) {
    Chain             owner("lost_force");
    Chain             thief(owner, "lost_force_thief");
    Table             t("lost_force");
    const ShelfLimits limits{3, 3, 32768};
    std::vector<RevocationCertificate> stolen;
    for (int i = 0; i < 3; ++i) {
        const Block x = thief.stop(kLeaf, kParent, thief.keys.at(kParent));
        stolen.push_back(thief.certificate(x));
        EXPECT_EQ(t.take(thief, thief.cert(x), limits), Admission::stored);
    }
    const Block extra = thief.stop(kLeaf, kParent, thief.keys.at(kParent));
    EXPECT_EQ(t.take(thief, thief.cert(extra), limits), Admission::shelf_full);
    for (const auto& c : stolen) EXPECT_TRUE(t.keys.in_force(c, *t.storage));

    // The grandfather: the parent's line ends at its last own block, then P₁.
    const KeyPair p1  = Crypto::generate_keypair();
    const Block   cut = owner.replace(kParent, kGrand, owner.keys.at(kGrand), p1);
    EXPECT_EQ(t.take(owner, owner.cert(cut), limits), Admission::stored);
    for (const auto& c : stolen) EXPECT_FALSE(t.keys.in_force(c, *t.storage));
    EXPECT_EQ(t.take(thief, thief.cert(extra), limits), Admission::not_in_force);

    t.storage->add_block(owner.bc->take_replacement(owner.uid, kParent, p1, ++owner.now));
    for (int i = 0; i < 3; ++i) {
        const Block mine = owner.stop(kLeaf, kParent, p1);
        EXPECT_EQ(t.take(owner, owner.cert(mine), limits), Admission::stored);
        EXPECT_TRUE(t.keys.in_force(owner.certificate(mine), *t.storage));
    }
    EXPECT_EQ(t.take(owner, owner.cert(owner.stop(kLeaf, kParent, p1)), limits),
              Admission::shelf_full);
    EXPECT_EQ(t.storage->revocations_by(owner.uid, kParent).size(), 6u);   // три в запасе, три в силе
}

// Запас тоже ограничен: сверх него уходит самое новое, и из памяти входа тоже.
// Вор пишет после кражи, а записи хозяина, ждущие возврата, обычно старше.
TEST(RevocationShelf, TheNewestOfWhatLiesAsideGoesFirst) {
    Chain             owner("aside");
    Chain             thief(owner, "aside_thief");
    Table             t("aside");
    const ShelfLimits limits{3, 1, 32768};
    std::vector<Block> stolen;
    for (int i = 0; i < 3; ++i) {
        stolen.push_back(thief.stop(kLeaf, kParent, thief.keys.at(kParent)));
        ASSERT_EQ(t.take(thief, thief.cert(stolen.back()), limits), Admission::stored);
    }
    const KeyPair p1 = Crypto::generate_keypair();
    ASSERT_EQ(t.take(owner, owner.cert(owner.replace(kParent, kGrand, owner.keys.at(kGrand), p1)), limits),
              Admission::stored);
    EXPECT_EQ(t.storage->revocations_by(owner.uid, kParent).size(), 3u);   // пока никто не пришёл
    t.storage->add_block(owner.bc->take_replacement(owner.uid, kParent, p1, ++owner.now));
    const Block mine = owner.stop(kLeaf, kParent, p1);
    ASSERT_EQ(t.take(owner, owner.cert(mine), limits), Admission::stored);

    const auto left = t.storage->revocations_by(owner.uid, kParent);
    ASSERT_EQ(left.size(), 2u);
    EXPECT_EQ(left[0].record, Crypto::hash_block(stolen[0]));              // старшая из трёх
    EXPECT_EQ(left[1].record, Crypto::hash_block(mine));
    EXPECT_FALSE(t.storage->has_revocation(owner.uid, kParent, Crypto::hash_block(stolen[2])));
}

// Запись, потерявшая силу, возвращается сама, когда слово, которое её отрезало,
// отрезано в свой черёд — как возвращается вес блока. Вор с ключом деда назвал
// родителю пустую линию; прадед отрезал запись вора.
TEST(RevocationShelf, ARecordComesBackWhenTheWordThatCutItIsCut) {
    Chain owner("comes_back");
    Chain thief(owner, "comes_back_thief");
    Table t("comes_back");
    const Block mine = owner.stop(kLeaf, kParent, owner.keys.at(kParent));
    const auto  cert = owner.certificate(mine);
    ASSERT_EQ(t.take(owner, owner.cert(mine)), Admission::stored);
    EXPECT_TRUE(t.keys.in_force(cert, *t.storage));

    // The thief's copy of the parent's branch ends at its birth of the leaf:
    // the line it names leaves the owner's record off.
    const KeyPair px    = Crypto::generate_keypair();
    const Block   false_line = thief.replace(kParent, kGrand, thief.keys.at(kGrand), px);
    ASSERT_EQ(t.take(thief, thief.cert(false_line)), Admission::stored);
    EXPECT_FALSE(t.keys.in_force(cert, *t.storage));
    EXPECT_EQ(t.storage->revocations_by(owner.uid, kParent).size(), 1u);   // лежит, где лежала

    const KeyPair g1 = Crypto::generate_keypair();
    ASSERT_EQ(t.take(owner, owner.cert(owner.replace(kGrand, kGreat, owner.keys.at(kGreat), g1))),
              Admission::stored);
    EXPECT_TRUE(t.keys.in_force(cert, *t.storage));
    EXPECT_FALSE(t.keys.in_force(thief.certificate(false_line), *t.storage));
}

// После перезапуска вход знает то же, что до него: полка отдаёт записи в
// порядке прихода, а не в порядке ключей базы. Раньше запись хозяина на
// номере, занятом вором, отбрасывалась, а после перезапуска исход был случаен
// (sync.md §10.11.3).
TEST(RevocationShelf, TheDoorKnowsTheSameAfterARestart) {
    for (int round = 0; round < 5; ++round) {
        const std::string name = "restart_" + std::to_string(round);
        Chain owner(name);
        Chain thief(owner, name + "_thief");
        const KeyPair p1 = Crypto::generate_keypair(), c1 = Crypto::generate_keypair();
        // The thief takes the number the owner's next record will stand on: №2
        // of the parent's branch, after the replacement block on №1.
        thief.stop(kLeaf, kParent, thief.keys.at(kParent));
        const Block squat = thief.stop(kLeaf, kParent, thief.keys.at(kParent));
        const Block cut   = owner.replace(kParent, kGrand, owner.keys.at(kGrand), p1);
        const Block k     = owner.bc->take_replacement(owner.uid, kParent, p1, ++owner.now);
        const Block mine  = owner.replace(kLeaf, kParent, p1, c1);
        ASSERT_EQ(mine.address.block_index, squat.address.block_index);
        const Block kc    = owner.bc->take_replacement(owner.uid, kLeaf, c1, ++owner.now);

        std::vector<std::vector<uint8_t>> came;
        BranchKeys::Verdict               before{};
        {
            Table t(name);
            t.storage->add_block(k);
            for (const auto& bytes : {thief.cert(squat), owner.cert(cut), owner.cert(mine)}) {
                ASSERT_EQ(t.take(owner, bytes), Admission::stored);
                came.push_back(bytes);
            }
            before = t.keys.check(kc, t.storage.get());
            // The thief's record took the number first, but lies off the
            // parent's line: the owner's record on that number is the one that counts.
            EXPECT_EQ(before, BranchKeys::Verdict::signed_by_branch);
            EXPECT_EQ(t.storage->get_revocation_bytes(owner.uid), came);

            t.storage.reset();                                   // the aggregator restarts
            t.storage = std::make_unique<AggregatorStorage>(t.dir);
            EXPECT_EQ(t.storage->get_revocation_bytes(owner.uid), came);
            BranchKeys again;
            again.load(*t.storage);
            EXPECT_EQ(again.check(kc, t.storage.get()), before) << "round " << round;
        }
    }
}

// То же по HTTP: мусор — 400, чужая цепь — 400, запись вне линии автора — 403,
// настоящий сертификат — принят, повтор — duplicate.
TEST(RevocationShelf, TheDoorAnswersWhatItRefusedAndWhy) {
    Chain owner("http");
    Chain thief(owner, "http_thief");
    Chain other("http_other");
    const auto db = tmp("http_db");
    std::filesystem::remove_all(db);
    {
        AggregatorStorage storage(db);
        Live              agg(storage, 18971);
        const auto post = [&](const Chain& of, const std::string& body) {
            return agg.cli.Post("/revocations/" + hex(of.uid.bytes), body, "application/cbor");
        };
        auto res = post(owner, "junk-0001");
        ASSERT_TRUE(res);
        EXPECT_EQ(res->status, 400);
        EXPECT_NE(res->body.find("does not check"), std::string::npos);
        res = post(owner, std::string(40000, 'x'));
        ASSERT_TRUE(res);
        EXPECT_EQ(res->status, 400);
        res = post(owner, str(other.cert(other.stop(kLeaf, kParent, other.keys.at(kParent)))));
        ASSERT_TRUE(res);
        EXPECT_EQ(res->status, 400);
        EXPECT_NE(res->body.find("another chain"), std::string::npos);
        auto list = agg.cli.Get("/revocations/" + hex(owner.uid.bytes));
        ASSERT_TRUE(list && list->status == 200);
        EXPECT_EQ(static_cast<uint8_t>(list->body[0]), 0x80u);            // array(0): мусора нет
        auto man = agg.cli.Get("/revocations/manifest");
        ASSERT_TRUE(man && man->status == 200);
        EXPECT_EQ(man->body.find(hex(owner.uid.bytes)), std::string::npos);

        const Block squat = thief.stop(kLeaf, kParent, thief.keys.at(kParent));
        const Block cut   = owner.replace(kParent, kGrand, owner.keys.at(kGrand), Crypto::generate_keypair());
        res = post(owner, str(owner.cert(cut)));
        ASSERT_TRUE(res);
        EXPECT_EQ(res->status, 200);
        EXPECT_NE(res->body.find("stored"), std::string::npos);
        res = post(owner, str(owner.cert(cut)));
        ASSERT_TRUE(res);
        EXPECT_NE(res->body.find("duplicate"), std::string::npos);
        res = post(owner, str(thief.cert(squat)));
        ASSERT_TRUE(res);
        EXPECT_EQ(res->status, 403);
        EXPECT_NE(res->body.find("not in force"), std::string::npos);

        list = agg.cli.Get("/revocations/" + hex(owner.uid.bytes));
        ASSERT_TRUE(list && list->status == 200);
        EXPECT_EQ(static_cast<uint8_t>(list->body[0]), 0x81u);            // array(1)
        man = agg.cli.Get("/revocations/manifest");
        ASSERT_TRUE(man && man->status == 200);
        EXPECT_NE(man->body.find(hex(owner.uid.bytes)), std::string::npos);
    }
    std::filesystem::remove_all(db);
}

// Между агрегаторами — та же дверь: сосед отдаёт сертификат, и он проходит
// проверку здесь, прежде чем лечь на полку.
TEST(RevocationShelf, AggregatorsPassCertificatesThroughTheSameDoor) {
    Chain      owner("gossip");
    const auto db_a = tmp("gossip_a"), db_b = tmp("gossip_b");
    std::filesystem::remove_all(db_a);
    std::filesystem::remove_all(db_b);
    {
        AggregatorStorage storage_a(db_a), storage_b(db_b);
        Live              agg_a(storage_a, 18972);
        const Block       rec = owner.stop(kLeaf, kParent, owner.keys.at(kParent));
        const auto res = agg_a.cli.Post("/revocations/" + hex(owner.uid.bytes), str(owner.cert(rec)),
                                        "application/cbor");
        ASSERT_TRUE(res && res->status == 200);
        Live agg_b(storage_b, 18973, {"http://127.0.0.1:18972"});
        bool arrived = false;
        for (int i = 0; i < 100 && !arrived; ++i) {
            arrived = storage_b.has_revocation(owner.uid, kParent, Crypto::hash_block(rec));
            if (!arrived) std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
        EXPECT_TRUE(arrived) << "the certificate did not come to the peer within 10s";
    }
    std::filesystem::remove_all(db_a);
    std::filesystem::remove_all(db_b);
}

// Две записи на одном номере ветки автора — развилка этой ветки. Пока линию
// автора никто не назвал, действует пришедшая первой — в каком бы порядке они
// ни пришли, как с блоками (blockchain.md §6.7, правило 13).
TEST(RevocationShelf, OfTwoRecordsOnOneNumberTheFirstStandsUntilALineIsNamed) {
    for (const bool owner_first : {true, false}) {
        const std::string name = owner_first ? "two_first" : "two_second";
        Chain owner(name);
        Chain thief(owner, name + "_thief");
        Table t(name);
        const KeyPair mine = Crypto::generate_keypair(), theirs = Crypto::generate_keypair();
        const Block r_owner = owner.replace(kLeaf, kParent, owner.keys.at(kParent), mine);
        const Block r_thief = thief.replace(kLeaf, kParent, thief.keys.at(kParent), theirs);
        ASSERT_EQ(r_owner.address, r_thief.address);
        const Block k_owner = owner.bc->take_replacement(owner.uid, kLeaf, mine, ++owner.now);
        const Block k_thief = thief.bc->take_replacement(thief.uid, kLeaf, theirs, ++thief.now);
        t.keys.learn_path(KeyPathCert::build(*owner.storage, owner.uid, kLeaf));
        ASSERT_EQ(t.take(owner, owner_first ? owner.cert(r_owner) : thief.cert(r_thief)), Admission::stored);
        ASSERT_EQ(t.take(owner, owner_first ? thief.cert(r_thief) : owner.cert(r_owner)), Admission::stored);
        EXPECT_EQ(t.storage->revocations_by(owner.uid, kParent).size(), 2u);   // обе лежат
        const auto first = BranchKeys::Verdict::signed_by_branch;
        EXPECT_EQ(t.keys.check(k_owner, t.storage.get()) == first, owner_first);
        EXPECT_EQ(t.keys.check(k_thief, t.storage.get()) == first, !owner_first);
    }
}

// Общий предел цепи (решение участника 2026-11-13): запись в силе уступает
// место только записи предка своего автора — он и так вправе её перекрыть.
// Запись из соседнего поддерева никого не вытесняет; ответ называет узел,
// под которым пишется большинство записей.
TEST(RevocationShelf, OnlyAnAncestorsRecordPushesOutARecordInForce) {
    Chain a("chain_limit");
    a.grow_q();
    Table             t("chain_limit");
    const ShelfLimits limits{64, 64, 32768, 3};
    const Block q1 = a.stop(kLeaf2, kQ, a.keys.at(kQ));
    const Block p1 = a.stop(kLeaf, kParent, a.keys.at(kParent));
    const Block p2 = a.stop(kLeaf, kParent, a.keys.at(kParent));
    for (const Block* r : {&q1, &p1, &p2}) ASSERT_EQ(t.take(a, a.cert(*r), limits), Admission::stored);

    // Q is no ancestor of the parent, nor the parent of itself: nothing gives way.
    const Block q2 = a.stop(kLeaf2, kQ, a.keys.at(kQ));
    const auto  no = admit_revocation(*t.storage, t.keys, a.uid, a.cert(q2), limits);
    EXPECT_EQ(no.result, Admission::chain_full);
    EXPECT_NE(no.why.find("node " + std::to_string(kParent) + " or below"), std::string::npos) << no.why;
    EXPECT_FALSE(t.storage->has_revocation(a.uid, kQ, Crypto::hash_block(q2)));
    EXPECT_EQ(t.keys.deciding(a.uid, kLeaf2, *t.storage).size(), 1u);     // и вход его забыл
    EXPECT_EQ(t.take(a, a.cert(a.stop(kLeaf, kParent, a.keys.at(kParent))), limits),
              Admission::chain_full);

    // The grandfather stands above both: the newest record below it gives way.
    const Block g = a.stop(kLeaf, kGrand, a.keys.at(kGrand));
    EXPECT_EQ(t.take(a, a.cert(g), limits), Admission::stored);
    EXPECT_EQ(t.storage->revocations_in(a.uid), 3u);
    EXPECT_FALSE(t.storage->has_revocation(a.uid, kParent, Crypto::hash_block(p2)));
    EXPECT_TRUE(t.storage->has_revocation(a.uid, kParent, Crypto::hash_block(p1)));
    EXPECT_TRUE(t.storage->has_revocation(a.uid, kQ, Crypto::hash_block(q1)));
}

// Вор с ключом родителя забил общий предел записями в силе. Хозяин режет его
// отзывом деда: запись деда сначала узнаётся, записи вора теряют силу и сами
// уступают место. Честная запись из соседнего поддерева не тронута, а
// следующая честная встаёт на место записи вора.
TEST(RevocationShelf, WhatLostForceGivesWayFirstWhenTheChainIsFull) {
    Chain owner("chain_cure");
    owner.grow_q();
    Chain             thief(owner, "chain_cure_thief");
    Table             t("chain_cure");
    const ShelfLimits limits{64, 64, 32768, 3};
    const Block x1 = thief.stop(kLeaf, kParent, thief.keys.at(kParent));
    const Block x2 = thief.stop(kLeaf, kParent, thief.keys.at(kParent));
    ASSERT_EQ(t.take(thief, thief.cert(x1), limits), Admission::stored);
    ASSERT_EQ(t.take(thief, thief.cert(x2), limits), Admission::stored);
    // The owner's record came last: the newest in force, and below the grandfather too.
    const Block q1 = owner.stop(kLeaf2, kQ, owner.keys.at(kQ));
    ASSERT_EQ(t.take(owner, owner.cert(q1), limits), Admission::stored);

    const Block q2 = owner.stop(kLeaf2, kQ, owner.keys.at(kQ));
    EXPECT_EQ(t.take(owner, owner.cert(q2), limits), Admission::chain_full);

    const Block cut = owner.replace(kParent, kGrand, owner.keys.at(kGrand), Crypto::generate_keypair());
    EXPECT_EQ(t.take(owner, owner.cert(cut), limits), Admission::stored);
    EXPECT_TRUE(t.storage->has_revocation(owner.uid, kQ, Crypto::hash_block(q1)));
    EXPECT_FALSE(t.storage->has_revocation(owner.uid, kParent, Crypto::hash_block(x2)));
    EXPECT_TRUE(t.storage->has_revocation(owner.uid, kParent, Crypto::hash_block(x1)));
    EXPECT_FALSE(t.keys.in_force(thief.certificate(x1), *t.storage));

    EXPECT_EQ(t.take(owner, owner.cert(q2), limits), Admission::stored);
    EXPECT_FALSE(t.storage->has_revocation(owner.uid, kParent, Crypto::hash_block(x1)));
    EXPECT_EQ(t.storage->revocations_in(owner.uid), 3u);
    EXPECT_TRUE(t.keys.in_force(owner.certificate(q2), *t.storage));
}
