// Whose blocks the aggregator takes (sync.md §10.10): only those signed by
// their own branch — the node's working key, carried through the branch's key
// changes, or a replacement a revocation named. The branch's keys come from its
// key path, checked on arrival.

#include "aggregator/branch_keys.h"
#include "aggregator/recognition.h"
#include "aggregator/server.h"

#include <blockchain/blockchain.h>
#include <blockchain/crypto.h>
#include <blockchain/merge_session.h>
#include <blockchain/serializer.h>
#include <blockchain/storage.h>
#include <blockchain/validator.h>

#include <gtest/gtest.h>
#include <httplib.h>

#include <filesystem>
#include <map>
#include <set>
#include <thread>

using namespace aggregator;
using namespace blockchain;

namespace {

constexpr NodeIndex kLeaf = 0x7FFF'FFFFu;

// A chain of its own, as a client keeps it: nodes root → leaf, one branch.
struct Chain {
    std::filesystem::path        dir;
    std::unique_ptr<LmdbStorage> storage;
    std::unique_ptr<Validator>   validator;
    std::unique_ptr<Blockchain>  bc;
    std::map<NodeIndex, KeyPair> keys;
    UserId                       uid{};
    Timestamp                    now = 1'800'000'000;

    explicit Chain(const std::string& name) {
        dir = std::filesystem::temp_directory_path() / ("bc_branch_keys_" + name);
        std::filesystem::remove_all(dir);
        std::filesystem::create_directories(dir);
        open();
        for (NodeIndex idx : path_indices(kLeaf)) keys[idx] = Crypto::generate_keypair();
        uid = keys.at(0).pub;
        bc->create_identity(keys.at(0));
        bc->ensure_path(uid, kLeaf, [&](NodeIndex idx) { return keys.at(idx); });
    }
    // A copy with the same keys over a copy of the base: what a thief walks away with.
    Chain(Chain& of, const std::string& name)
        : dir(std::filesystem::temp_directory_path() / ("bc_branch_keys_" + name)),
          keys(of.keys), uid(of.uid), now(of.now) {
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
    // A birth at `child` with `kc`; the parent signs with `parent_key`, if given.
    KeyPath give_birth(NodeIndex child, const KeyPair& kc,
                       const std::optional<KeyPair>& parent_key = std::nullopt) {
        const NodeIndex parent = (child - 1) / 2;
        bc->ensure_path(uid, child, [&](NodeIndex i) {
            return i == child ? kc : (i == parent && parent_key) ? *parent_key : keys.at(i);
        }, ++now);
        return KeyPathCert::build(*storage, uid, child);
    }

    Block write(const KeyPair& kp) {
        return bc->append_data_block(uid, kLeaf, {0x80}, kp, ++now);
    }
    // The leaf takes its replacement key: the replacement block right after the
    // line (blockchain.md §6.7 rule 9).
    Block take(const KeyPair& kp) { return bc->take_replacement(uid, kLeaf, kp, ++now); }
    Hash  origin() const { return storage->get_node(uid, kLeaf).birth.hash; }
    KeyPath path() const { return KeyPathCert::build(*storage, uid, kLeaf); }
    // A block of the leaf put by hand — a fork the own chain would not write.
    Block craft(BlockIndex idx, const Hash& prev, BlockType type, std::vector<uint8_t> payload,
                const KeyPair& kp) {
        Block b{};
        b.address           = {uid, kLeaf, idx};
        b.prev_hash         = prev;
        b.timestamp_claimed = ++now;
        b.type              = type;
        b.payload           = std::move(payload);
        b.signature         = Signature::null();
        const auto bytes    = Serializer::encode(b);
        b.signature         = Crypto::sign(bytes.data(), bytes.size(), kp.sec);
        return b;
    }
    Block replacement_block(BlockIndex idx, const Hash& prev, const Block& record, const KeyPair& kp) {
        return craft(idx, prev, BlockType::KEY_REPLACEMENT,
                     Serializer::encode(ReplacementPayload{record.address, Crypto::hash_block(record)}),
                     kp);
    }
};

// Whether two paths end at the same birth.
bool same_birth(const KeyPath& a, const KeyPath& b) {
    if (a.births.empty() || b.births.empty()) return a.births.empty() && b.births.empty();
    return Crypto::hash_block(a.births.back()) == Crypto::hash_block(b.births.back());
}

// The block signed again by `kp`.
Block resigned(Block b, const KeyPair& kp) {
    b.signature = Signature::null();
    const auto bytes = Serializer::encode(b);
    b.signature = Crypto::sign(bytes.data(), bytes.size(), kp.sec);
    return b;
}

// The same block, signed by someone else.
Block forged(Block b) {
    const KeyPair stranger = Crypto::generate_keypair();
    b.signature = Signature::null();
    const auto bytes = Serializer::encode(b);
    b.signature = Crypto::sign(bytes.data(), bytes.size(), stranger.sec);
    return b;
}

std::string cbor(const Block& b) {
    const auto bytes = Serializer::encode(b);
    return {reinterpret_cast<const char*>(bytes.data()), bytes.size()};
}
std::string cbor(const KeyPath& kp) {
    const auto bytes = Serializer::encode(kp);
    return {reinterpret_cast<const char*>(bytes.data()), bytes.size()};
}

std::string hex(const std::array<uint8_t, 32>& a) {
    static const char* digits = "0123456789abcdef";
    std::string out;
    for (const auto byte : a) {
        out += digits[byte >> 4];
        out += digits[byte & 15];
    }
    return out;
}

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
    int status(httplib::Result res) { return res ? res->status : -1; }
};

} // namespace

// Без пути ветка неизвестна; с проверенным путём — её блоки свои, а подписанное
// чужим ключом — нет.
TEST(BranchKeys, ABranchIsKnownByItsPath) {
    Chain       a("path");
    const Block b = a.write(a.keys.at(kLeaf));
    BranchKeys  keys;
    EXPECT_EQ(keys.check(b), BranchKeys::Verdict::unknown_branch);
    EXPECT_EQ(keys.learn_path(a.path()), a.uid);
    EXPECT_EQ(keys.check(b), BranchKeys::Verdict::signed_by_branch);
    EXPECT_EQ(keys.check(forged(b)), BranchKeys::Verdict::foreign_signature);
    ASSERT_TRUE(keys.path(a.uid, kLeaf).has_value());
    EXPECT_FALSE(keys.path(a.uid, 0).has_value());
}

// Путь, который не сходится, не учит ничему: звено подписано не родителем.
TEST(BranchKeys, APathThatDoesNotCheckIsRefused) {
    Chain   a("bad_path");
    KeyPath kp = a.path();
    const KeyPair stranger = Crypto::generate_keypair();
    kp.births.back().payload = Serializer::encode(BirthPayload{kLeaf, stranger.pub, stranger.pub});
    BranchKeys keys;
    EXPECT_THROW(keys.learn_path(kp), std::exception);
    EXPECT_EQ(keys.check(a.write(a.keys.at(kLeaf))), BranchKeys::Verdict::unknown_branch);
}

// Смена ключа (blockchain.md §6.6): блоки после неё подписаны новым ключом и
// принимаются, когда пришло само звено смены — или путь, который его несёт.
TEST(BranchKeys, AKeyChangeCarriesTheBranch) {
    Chain         a("rotation");
    BranchKeys    keys;
    keys.learn_path(a.path());
    const KeyPair fresh   = Crypto::generate_keypair();
    const Block   rotated = a.bc->rotate_key(a.uid, kLeaf, a.keys.at(kLeaf), fresh, ++a.now);
    const Block   after   = a.write(fresh);
    EXPECT_EQ(keys.check(rotated), BranchKeys::Verdict::signed_by_branch);   // прежним ключом
    EXPECT_EQ(keys.check(after), BranchKeys::Verdict::foreign_signature);
    keys.learn_rotation(rotated);
    EXPECT_EQ(keys.check(after), BranchKeys::Verdict::signed_by_branch);
    EXPECT_EQ(keys.path(a.uid, kLeaf)->changes.size(), 1u);

    BranchKeys fresh_keys;                                   // путь со сменой — то же самое
    fresh_keys.learn_path(a.path());
    EXPECT_EQ(fresh_keys.check(after), BranchKeys::Verdict::signed_by_branch);
}

// Замена из отзыва (blockchain.md §6.7): предок, ключ которого выше, решает за
// ветку — после момента компрометации подписывает только названная им замена,
// а написанное старым ключом до того остаётся.
TEST(BranchKeys, AfterTheCompromiseOnlyTheReplacementSigns) {
    Chain           a("revocation");
    BranchKeys      keys;
    keys.learn_path(a.path());
    const KeyPair&  old         = a.keys.at(kLeaf);
    const Block     before      = a.write(old);
    const KeyPair   replacement = Crypto::generate_keypair();
    const NodeIndex parent      = (kLeaf - 1) / 2;
    const Block     rev = a.bc->revoke_node(a.uid, kLeaf, replacement.pub, parent,
                                            a.keys.at(parent), ++a.now,
                                            Crypto::hash_block(before));
    const Block taken  = a.take(replacement);
    const Block after  = a.write(replacement);
    const Block stolen = resigned(after, old);               // старым ключом после компрометации
                                                             // (своя цепь такого и не напишет)
    EXPECT_EQ(keys.check(after), BranchKeys::Verdict::foreign_signature);
    EXPECT_EQ(keys.check(stolen), BranchKeys::Verdict::signed_by_branch);   // отзыва ещё не слышно
    keys.learn_revocation(RevocationCert::build(*a.storage, rev.address));
    EXPECT_EQ(keys.check(taken), BranchKeys::Verdict::signed_by_branch);
    EXPECT_EQ(keys.check(after), BranchKeys::Verdict::signed_by_branch);
    EXPECT_EQ(keys.check(stolen), BranchKeys::Verdict::revoked_key);
    EXPECT_EQ(keys.check(before), BranchKeys::Verdict::signed_by_branch);
}

// Замена начинается с блока замены сразу за линией (blockchain.md §6.7 правило 9):
// на входе блок нового ключа не проходит, пока этого блока нет на месте, и сам
// блок замены не на своём месте не проходит.
TEST(BranchKeys, AReplacementStartsWithItsBlockAtTheDoor) {
    Chain             a("replacement_block");
    const auto        db = std::filesystem::temp_directory_path() / "bc_branch_keys_replacement_db";
    std::filesystem::remove_all(db);
    {
        AggregatorStorage storage(db);
        const NodeIndex   parent = (kLeaf - 1) / 2;
        const Block       b0     = a.write(a.keys.at(kLeaf));
        storage.add_block(b0);
        const KeyPair     repl   = Crypto::generate_keypair();
        const Block       rev    = a.bc->revoke_node(a.uid, kLeaf, repl.pub, parent,
                                                     a.keys.at(parent), ++a.now,
                                                     Crypto::hash_block(b0));
        const Block taken = a.take(repl);
        const Block after = a.write(repl);
        BranchKeys keys;
        keys.learn_path(a.path());
        keys.learn_revocation(RevocationCert::build(*a.storage, rev.address));

        EXPECT_EQ(keys.check(after, &storage), BranchKeys::Verdict::no_replacement_block);
        const Block elsewhere = a.replacement_block(5, Crypto::hash_block(after), rev, repl);
        EXPECT_EQ(keys.check(elsewhere, &storage), BranchKeys::Verdict::no_replacement_block);
        EXPECT_EQ(keys.check(taken, &storage), BranchKeys::Verdict::signed_by_branch);
        storage.add_block(taken);
        EXPECT_EQ(keys.check(after, &storage), BranchKeys::Verdict::signed_by_branch);
        EXPECT_EQ(keys.whose(after, storage), BranchKeys::Whose::owner);
    }
    std::filesystem::remove_all(db);
}

// Повторная кража (blockchain.md §6.7 правило 9): украли и замену. Ключи ветки идут
// эпохами — блоки первой замены до её компрометации остаются, после — нет,
// дальше подписывает вторая замена.
TEST(BranchKeys, ASecondTheftKeepsTheFirstReplacementsBlocks) {
    Chain           a("second_theft");
    const NodeIndex parent = (kLeaf - 1) / 2;
    const KeyPair   k1     = Crypto::generate_keypair();
    const Block     b0     = a.write(a.keys.at(kLeaf));
    const Block     r1     = a.bc->revoke_node(a.uid, kLeaf, k1.pub, parent,
                                               a.keys.at(parent), ++a.now,
                                               Crypto::hash_block(b0));
    a.take(k1);
    const Block by_k1      = a.write(k1);
    const KeyPair k2       = Crypto::generate_keypair();
    const Block r2         = a.bc->revoke_node(a.uid, kLeaf, k2.pub, parent,
                                               a.keys.at(parent), ++a.now,
                                               Crypto::hash_block(by_k1));
    a.take(k2);
    const Block by_k2      = a.write(k2);
    const Block stolen_k1  = resigned(by_k2, k1);            // вор с K1 после компрометации

    BranchKeys keys;
    keys.learn_path(a.path());
    keys.learn_revocation(RevocationCert::build(*a.storage, r1.address));
    keys.learn_revocation(RevocationCert::build(*a.storage, r2.address));
    EXPECT_EQ(keys.check(by_k1), BranchKeys::Verdict::signed_by_branch);
    EXPECT_EQ(keys.check(by_k2), BranchKeys::Verdict::signed_by_branch);
    EXPECT_EQ(keys.check(stolen_k1), BranchKeys::Verdict::revoked_key);
}

// Граница по блоку (blockchain.md §6.7 правило 12): свои блоки хозяин выложил поздно, уже
// после отзыва, — они на его линии и проходят; блок отозванного ключа за
// названной границей — нет.
TEST(BranchKeys, TheOwnersLateBlocksOnTheNamedLineComeIn) {
    Chain           a("late_line");
    const NodeIndex parent = (kLeaf - 1) / 2;
    const KeyPair&  old    = a.keys.at(kLeaf);
    const Block     b0     = a.write(old);
    const Block     b1     = a.write(old);
    const Block     b2     = a.write(old);
    const KeyPair   k1     = Crypto::generate_keypair();
    const Block     rev    = a.bc->revoke_node(a.uid, kLeaf, k1.pub, parent, a.keys.at(parent),
                                               ++a.now, Crypto::hash_block(b1));

    BranchKeys keys;
    keys.learn_path(a.path());
    keys.learn_revocation(RevocationCert::build(*a.storage, rev.address));
    EXPECT_EQ(keys.check(b0), BranchKeys::Verdict::signed_by_branch);
    EXPECT_EQ(keys.check(b1), BranchKeys::Verdict::signed_by_branch);
    EXPECT_EQ(keys.check(b2), BranchKeys::Verdict::revoked_key);
}

// Развилка (blockchain.md §6.7 правило 13): второй блок на занятом адресе агрегатор не
// теряет — первый остаётся на месте, соперник лежит в стороне по отпечатку и
// виден в GET /forks/<цепь>; его смена ключа не выучивается.
TEST(BranchKeys, AForkIsKeptAsEvidence) {
    Chain a("fork");
    const auto db = std::filesystem::temp_directory_path() / "bc_branch_keys_fork_db";
    std::filesystem::remove_all(db);
    const KeyPair& kp    = a.keys.at(kLeaf);
    const Block    first = a.write(kp);
    Block rival          = first;                            // тот же адрес, другое содержимое
    rival.payload        = {0x81, 0x01};
    rival                = resigned(rival, kp);
    {
        AggregatorStorage storage(db);
        Live          agg(storage, 18969);
        const KeyPath path = a.path();
        ASSERT_EQ(agg.status(agg.cli.Post("/keypaths/" + hex(KeyPathCert::signer_key(path).bytes),
                                          cbor(path), "application/cbor")),
                  200);
        auto res = agg.cli.Post("/blocks", cbor(first), "application/cbor");
        ASSERT_TRUE(res && res->status == 200);
        EXPECT_NE(res->body.find("accepted"), std::string::npos);
        res = agg.cli.Post("/blocks", cbor(rival), "application/cbor");
        ASSERT_TRUE(res && res->status == 200);
        EXPECT_NE(res->body.find("\"fork\""), std::string::npos);
        res = agg.cli.Post("/blocks", cbor(rival), "application/cbor");
        ASSERT_TRUE(res && res->status == 200);
        EXPECT_NE(res->body.find("duplicate"), std::string::npos);

        const auto forks = storage.forks(a.uid);
        ASSERT_EQ(forks.size(), 1u);
        EXPECT_EQ(forks[0].address, first.address);
        EXPECT_EQ(forks[0].kept, Crypto::hash_block(first));
        EXPECT_EQ(forks[0].rival, Crypto::hash_block(rival));
        const auto by_hash = storage.get_block_by_hash(Crypto::hash_block(rival));
        ASSERT_TRUE(by_hash.has_value());
        EXPECT_EQ(by_hash->payload, rival.payload);
        const auto in_place = storage.get_block(first.address);
        ASSERT_TRUE(in_place.has_value());
        EXPECT_EQ(in_place->payload, first.payload);

        const auto got = agg.cli.Get("/forks/" + hex(a.uid.bytes));
        ASSERT_TRUE(got && got->status == 200);
        EXPECT_NE(got->body.find("\"node\":" + std::to_string(kLeaf)), std::string::npos);
        EXPECT_NE(got->body.find(hex(Crypto::hash_block(rival).bytes)), std::string::npos);
    }
    std::filesystem::remove_all(db);
}

// Улика развилки идёт и между агрегаторами (sync.md §10.10): соперник лежит в
// стороне и в манифест блоков не входит — сосед спрашивает развилки цепи отдельно
// и проводит соперника через ту же дверь.
TEST(BranchKeys, AggregatorsPassTheEvidenceOfAFork) {
    Chain      a("fork_gossip");
    const auto db_a = std::filesystem::temp_directory_path() / "bc_branch_keys_fork_gossip_a";
    const auto db_b = std::filesystem::temp_directory_path() / "bc_branch_keys_fork_gossip_b";
    std::filesystem::remove_all(db_a);
    std::filesystem::remove_all(db_b);
    const KeyPair& kp    = a.keys.at(kLeaf);
    const Block    first = a.write(kp);
    Block rival          = first;
    rival.payload        = {0x81, 0x01};
    rival                = resigned(rival, kp);
    {
        AggregatorStorage storage_a(db_a), storage_b(db_b);
        Live              agg_a(storage_a, 18976);
        const KeyPath     path = a.path();
        ASSERT_EQ(agg_a.status(agg_a.cli.Post("/keypaths/" + hex(KeyPathCert::signer_key(path).bytes),
                                              cbor(path), "application/cbor")),
                  200);
        ASSERT_EQ(agg_a.status(agg_a.cli.Post("/blocks", cbor(first), "application/cbor")), 200);
        ASSERT_EQ(agg_a.status(agg_a.cli.Post("/blocks", cbor(rival), "application/cbor")), 200);
        ASSERT_EQ(storage_a.forks(a.uid).size(), 1u);
        const auto man = agg_a.cli.Get("/forks/manifest");
        ASSERT_TRUE(man && man->status == 200);
        EXPECT_NE(man->body.find(hex(a.uid.bytes)), std::string::npos);

        Live agg_b(storage_b, 18977, {"http://127.0.0.1:18976"});
        bool seen = false;
        for (int i = 0; i < 100 && !seen; ++i) {
            seen = !storage_b.forks(a.uid).empty();
            if (!seen) std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
        EXPECT_TRUE(seen) << "the fork did not come to the peer within 10s";
    }
    std::filesystem::remove_all(db_a);
    std::filesystem::remove_all(db_b);
}

// Развилка, где на месте блок вора, а в стороне блок хозяина: агрегатор меняет их
// местами (blockchain.md §6.7 правила 9, 12) — витрины читают то, что стоит.
TEST(BranchKeys, ASwapPutsTheOwnersRivalInPlace) {
    Chain      a("swap");
    const auto db = std::filesystem::temp_directory_path() / "bc_branch_keys_swap_db";
    std::filesystem::remove_all(db);
    {
        AggregatorStorage storage(db);
        const KeyPair&    kp    = a.keys.at(kLeaf);
        const Block       owner = a.write(kp);
        Block thief   = owner;                                // тот же номер — первым пришёл вор
        thief.payload = {0x81, 0x01};
        thief         = resigned(thief, kp);
        ASSERT_TRUE(storage.add_block(thief));
        ASSERT_TRUE(storage.add_block(owner));                // хозяин — в сторону
        const uint64_t before = storage.instance_id();
        ASSERT_TRUE(storage.swap_fork(Crypto::hash_block(owner)));
        EXPECT_NE(storage.instance_id(), before);             // витрины пересчитают
        EXPECT_EQ(storage.get_block(owner.address)->payload, owner.payload);
        const auto forks = storage.forks(a.uid);
        ASSERT_EQ(forks.size(), 1u);
        EXPECT_EQ(forks[0].kept, Crypto::hash_block(owner));
        EXPECT_EQ(forks[0].rival, Crypto::hash_block(thief));
        EXPECT_EQ(storage.get_block_by_hash(Crypto::hash_block(thief))->payload, thief.payload);
        EXPECT_FALSE(storage.swap_fork(Crypto::hash_block(owner)));   // уже на месте
    }
    std::filesystem::remove_all(db);
}

// Один соперник на ветку (sync.md §10.11.2): развилка доказана первым, третий
// блок той же ветки — на любом номере — не берётся.
TEST(BranchKeys, ABranchKeepsOneRival) {
    Chain      a("one_rival");
    const auto db = std::filesystem::temp_directory_path() / "bc_branch_keys_one_rival_db";
    std::filesystem::remove_all(db);
    {
        AggregatorStorage storage(db);
        const KeyPair&    kp = a.keys.at(kLeaf);
        const Block       b0 = a.write(kp);
        const Block       b1 = a.write(kp);
        Block r0 = b0, r0b = b0, r1 = b1;                     // вор: другие блоки на тех же номерах
        r0.payload  = {0x81, 0x01};
        r0b.payload = {0x81, 0x02};
        r1.payload  = {0x81, 0x03};
        r0 = resigned(r0, kp), r0b = resigned(r0b, kp), r1 = resigned(r1, kp);
        using P = AggregatorStorage::Placed;
        EXPECT_EQ(storage.place_block(b0), P::in_place);
        EXPECT_EQ(storage.place_block(b1), P::in_place);
        EXPECT_EQ(storage.place_block(r0), P::rival);
        EXPECT_EQ(storage.place_block(r0), P::duplicate);
        EXPECT_EQ(storage.place_block(r0b), P::branch_forked);   // тот же номер
        EXPECT_EQ(storage.place_block(r1), P::branch_forked);    // другой номер той же ветки
        ASSERT_EQ(storage.forks(a.uid).size(), 1u);
        EXPECT_EQ(storage.rival_of(a.uid, kLeaf), std::optional<Hash>(Crypto::hash_block(r0)));
        EXPECT_FALSE(storage.get_block_by_hash(Crypto::hash_block(r0b)).has_value());
        EXPECT_FALSE(storage.get_block_by_hash(Crypto::hash_block(r1)).has_value());
    }
    std::filesystem::remove_all(db);
}

// Вор пришёл первым и положил ещё и соперника. Блок хозяина — третий: отказ 409.
// Предок назвал линию — блок хозяина на ней встаёт на место, вытесненный блок вора
// ложится в сторону уликой, прежний соперник убран (sync.md §10.11.2).
TEST(BranchKeys, TheOwnersBlockOnTheNamedLineTakesItsPlace) {
    Chain      a("take_place");
    const auto db = std::filesystem::temp_directory_path() / "bc_branch_keys_take_place_db";
    std::filesystem::remove_all(db);
    {
        AggregatorStorage storage(db);
        Live              agg(storage, 18974);
        const KeyPath path = a.path();
        ASSERT_EQ(agg.status(agg.cli.Post("/keypaths/" + hex(KeyPathCert::signer_key(path).bytes),
                                          cbor(path), "application/cbor")),
                  200);
        const KeyPair& kp = a.keys.at(kLeaf);
        const Block    b2 = a.write(kp);
        const Block    b3 = a.write(kp);                      // хозяин пишет у себя
        Block x3 = b3, x3b = b3;                              // вор: на номер b3 — первым
        x3.payload  = {0x81, 0x01};
        x3b.payload = {0x81, 0x02};
        x3 = resigned(x3, kp), x3b = resigned(x3b, kp);
        const auto post = [&](const Block& b) { return agg.cli.Post("/blocks", cbor(b), "application/cbor"); };
        ASSERT_EQ(agg.status(post(b2)), 200);
        ASSERT_EQ(agg.status(post(x3)), 200);
        auto res = post(x3b);
        ASSERT_TRUE(res && res->status == 200);
        EXPECT_NE(res->body.find("\"in_place\":false"), std::string::npos);
        res = post(b3);
        ASSERT_TRUE(res);
        EXPECT_EQ(res->status, 409);
        EXPECT_NE(res->body.find("branch forked"), std::string::npos);

        const NodeIndex parent = (kLeaf - 1) / 2;
        const Block line = a.bc->revoke_node(a.uid, kLeaf, std::nullopt, parent, a.keys.at(parent),
                                             ++a.now, Crypto::hash_block(b3));
        const auto cert = Serializer::encode(RevocationCert::build(*a.storage, line.address));
        ASSERT_EQ(agg.status(agg.cli.Post("/revocations/" + hex(a.uid.bytes),
                                          std::string(cert.begin(), cert.end()), "application/cbor")),
                  200);
        res = post(b3);
        ASSERT_TRUE(res && res->status == 200);
        EXPECT_NE(res->body.find("\"in_place\":true"), std::string::npos);
        EXPECT_EQ(Crypto::hash_block(*storage.get_block(b3.address)), Crypto::hash_block(b3));
        const auto forks = storage.forks(a.uid);
        ASSERT_EQ(forks.size(), 1u);
        EXPECT_EQ(forks[0].rival, Crypto::hash_block(x3));   // улика — вытесненный
        EXPECT_FALSE(storage.get_block_by_hash(Crypto::hash_block(x3b)).has_value());
        EXPECT_EQ(agg.status(post(x3b)), 403);                // вне линии — на входе
    }
    std::filesystem::remove_all(db);
}

// Два рождения на одном месте дерева (sync.md §10.11.3): пока предок не назвал
// линию родителя, стоит пришедшее первым; потом — то, что на линии. Блок второго
// рождения до того получает «место занято», а не «чужая подпись». После
// перезапуска — то же: пути читаются в порядке прихода, отзывы — до них.
TEST(BranchKeys, OfTwoBirthsAtOnePlaceTheFirstStandsUntilTheParentsLineIsNamed) {
    Chain           owner("place");
    Chain           thief(owner, "place_thief");
    const NodeIndex parent = (kLeaf - 1) / 2;
    const NodeIndex grand  = (parent - 1) / 2;
    const NodeIndex child  = kLeaf + 1;                    // второе место у родителя
    const Hash      p_last = owner.bc->branch_tip_hash(owner.uid, parent);
    const KeyPair   kt = Crypto::generate_keypair(), kd = Crypto::generate_keypair();
    const KeyPair   p1 = Crypto::generate_keypair();
    const KeyPath   tp = thief.give_birth(child, kt);      // вор: ключом родителя
    const Block     t0 = thief.bc->append_data_block(thief.uid, child, {0x80}, kt, ++thief.now);
    const Block cut = owner.bc->revoke_node(owner.uid, parent, p1.pub, grand, owner.keys.at(grand),
                                            ++owner.now, p_last);
    const Block k   = owner.bc->take_replacement(owner.uid, parent, p1, ++owner.now);
    const KeyPath dp = owner.give_birth(child, kd, p1);    // хозяин: новым ключом родителя
    const Block   d0 = owner.bc->append_data_block(owner.uid, child, {0x80}, kd, ++owner.now);
    const auto    db = std::filesystem::temp_directory_path() / "bc_branch_keys_place_db";
    std::filesystem::remove_all(db);
    {
        AggregatorStorage storage(db);
        storage.add_block(k);
        using V = BranchKeys::Verdict;
        BranchKeys keys;
        keys.learn_path(tp, &storage);
        keys.learn_path(dp, &storage);
        EXPECT_EQ(keys.check(t0, &storage), V::signed_by_branch);
        EXPECT_EQ(keys.check(d0, &storage), V::place_taken);
        EXPECT_TRUE(keys.stands(tp, &storage));
        EXPECT_FALSE(keys.stands(dp, &storage));
        keys.learn_revocation(RevocationCert::build(*owner.storage, cut.address));
        EXPECT_EQ(keys.check(t0, &storage), V::revoked_key);
        EXPECT_EQ(keys.check(d0, &storage), V::signed_by_branch);
        EXPECT_TRUE(keys.stands(dp, &storage));
        EXPECT_EQ(keys.whose(d0, storage), BranchKeys::Whose::owner);
        EXPECT_EQ(keys.whose(t0, storage), BranchKeys::Whose::not_owner);
        ASSERT_TRUE(keys.path(owner.uid, child, &storage).has_value());
        EXPECT_TRUE(same_birth(*keys.path(owner.uid, child, &storage), dp));

        // После перезапуска: сперва без слова предка, потом с ним.
        storage.put_keypath_bytes(KeyPathCert::signer_key(tp), Serializer::encode(tp));
        storage.put_keypath_bytes(KeyPathCert::signer_key(dp), Serializer::encode(dp));
        BranchKeys before;
        before.load(storage);
        EXPECT_EQ(before.check(t0, &storage), V::signed_by_branch);
        EXPECT_EQ(before.check(d0, &storage), V::place_taken);
        const auto cert = RevocationCert::build(*owner.storage, cut.address);
        storage.put_revocation(owner.uid, grand, Crypto::hash_block(cut), Serializer::encode(cert));
        BranchKeys after;
        after.load(storage);
        EXPECT_EQ(after.check(t0, &storage), V::revoked_key);
        EXPECT_EQ(after.check(d0, &storage), V::signed_by_branch);
    }
    std::filesystem::remove_all(db);
}

// Мест у одного узла — два. Вор успел положить два рождения, и путь хозяина до
// слова предка не держится. После слова оба рождения вора отрезаны: блок хозяина
// получает 428 — «дайте путь», и путь хозяина встаёт на место младшего из них.
TEST(BranchKeys, AStandingBirthTakesThePlaceOfOneThatIsCut) {
    Chain           owner("place_full");
    Chain           thief1(owner, "place_full_t1");
    Chain           thief2(owner, "place_full_t2");
    const NodeIndex parent = (kLeaf - 1) / 2;
    const NodeIndex grand  = (parent - 1) / 2;
    const NodeIndex child  = kLeaf + 1;
    const Hash      p_last = owner.bc->branch_tip_hash(owner.uid, parent);
    const KeyPath   tp1 = thief1.give_birth(child, Crypto::generate_keypair());
    const KeyPath   tp2 = thief2.give_birth(child, Crypto::generate_keypair());
    const KeyPair   p1 = Crypto::generate_keypair(), kd = Crypto::generate_keypair();
    const Block cut = owner.bc->revoke_node(owner.uid, parent, p1.pub, grand, owner.keys.at(grand),
                                            ++owner.now, p_last);
    const Block   k  = owner.bc->take_replacement(owner.uid, parent, p1, ++owner.now);
    const KeyPath dp = owner.give_birth(child, kd, p1);
    const Block   d0 = owner.bc->append_data_block(owner.uid, child, {0x80}, kd, ++owner.now);
    const auto    db = std::filesystem::temp_directory_path() / "bc_branch_keys_place_full_db";
    std::filesystem::remove_all(db);
    {
        AggregatorStorage storage(db);
        storage.add_block(k);
        using V = BranchKeys::Verdict;
        BranchKeys keys;
        keys.learn_path(tp1, &storage);
        keys.learn_path(tp2, &storage);
        keys.learn_path(dp, &storage);                       // третьему места нет
        EXPECT_EQ(keys.check(d0, &storage), V::foreign_signature);
        keys.learn_revocation(RevocationCert::build(*owner.storage, cut.address));
        EXPECT_EQ(keys.check(d0, &storage), V::unknown_branch);   // дайте путь
        keys.learn_path(dp, &storage);
        EXPECT_TRUE(keys.stands(dp, &storage));
        EXPECT_EQ(keys.check(d0, &storage), V::signed_by_branch);
        EXPECT_FALSE(keys.stands(tp2, &storage));

        // После перезапуска: отзывы читаются раньше путей, и путь хозяина встаёт сразу.
        for (const KeyPath* kp : {&tp1, &tp2, &dp})
            storage.put_keypath_bytes(KeyPathCert::signer_key(*kp), Serializer::encode(*kp));
        const auto cert = RevocationCert::build(*owner.storage, cut.address);
        storage.put_revocation(owner.uid, grand, Crypto::hash_block(cut), Serializer::encode(cert));
        BranchKeys again;
        again.load(storage);
        EXPECT_EQ(again.check(d0, &storage), V::signed_by_branch);
    }
    std::filesystem::remove_all(db);
}

// Чей блок — для витрин (blockchain.md §6.7 правила 5, 12): до названного последнего
// верного блока — хозяина, после — нет, блоки замены — хозяина.
TEST(BranchKeys, WhoseFollowsTheOwnersLine) {
    Chain      a("whose_line");
    const auto db = std::filesystem::temp_directory_path() / "bc_branch_keys_whose_line_db";
    std::filesystem::remove_all(db);
    {
        AggregatorStorage storage(db);
        const NodeIndex   parent = (kLeaf - 1) / 2;
        const KeyPair&    old    = a.keys.at(kLeaf);
        const Block       b0     = a.write(old);
        const Block       b1     = a.write(old);
        const Block       b2     = a.write(old);
        for (const Block& b : {b0, b1}) storage.add_block(b);
        const KeyPair k1  = Crypto::generate_keypair();
        const Block   rev = a.bc->revoke_node(a.uid, kLeaf, k1.pub, parent, a.keys.at(parent),
                                              ++a.now, Crypto::hash_block(b1));
        // The owner's copy elsewhere goes on right after B1; this one holds B2.
        const Block taken = a.replacement_block(2, Crypto::hash_block(b1), rev, k1);
        const Block after = a.craft(3, Crypto::hash_block(taken), BlockType::DATA, {0x80}, k1);
        storage.add_block(taken);
        BranchKeys  keys;
        keys.learn_path(a.path());
        keys.learn_revocation(RevocationCert::build(*a.storage, rev.address));
        EXPECT_EQ(keys.whose(taken, storage), BranchKeys::Whose::owner);
        EXPECT_EQ(keys.whose(b0, storage), BranchKeys::Whose::owner);
        EXPECT_EQ(keys.whose(b1, storage), BranchKeys::Whose::owner);
        EXPECT_EQ(keys.whose(b2, storage), BranchKeys::Whose::not_owner);
        EXPECT_EQ(keys.whose(after, storage), BranchKeys::Whose::owner);
        EXPECT_EQ(keys.whose(forged(after), storage), BranchKeys::Whose::not_owner);
    }
    std::filesystem::remove_all(db);
}

// Без названной линии — по времени (blockchain.md §6.7 правило 5): одностороннее после
// момента компрометации веса не имеет.
TEST(BranchKeys, AStopLeavesEveryBlockInQuestion) {
    Chain      a("whose_stop");
    const auto db = std::filesystem::temp_directory_path() / "bc_branch_keys_whose_stop_db";
    std::filesystem::remove_all(db);
    {
        AggregatorStorage storage(db);
        const NodeIndex   parent = (kLeaf - 1) / 2;
        const KeyPair&    old    = a.keys.at(kLeaf);
        const Block       b0     = a.write(old);
        const Block       b1     = a.write(old);
        const Block rev = a.bc->revoke_node(a.uid, kLeaf, std::nullopt,
                                            parent, a.keys.at(parent), ++a.now);
        BranchKeys keys;
        keys.learn_path(a.path());
        keys.learn_revocation(RevocationCert::build(*a.storage, rev.address));
        EXPECT_EQ(keys.whose(b0, storage), BranchKeys::Whose::not_owner);
        EXPECT_EQ(keys.check(b0), BranchKeys::Verdict::revoked_key);

        const Block line = a.bc->revoke_node(a.uid, kLeaf, std::nullopt, parent,
                                             a.keys.at(parent), ++a.now, Crypto::hash_block(b0));
        keys.learn_revocation(RevocationCert::build(*a.storage, line.address));
        EXPECT_EQ(keys.whose(b0, storage), BranchKeys::Whose::owner);
        EXPECT_EQ(keys.whose(b1, storage), BranchKeys::Whose::not_owner);
    }
    std::filesystem::remove_all(db);
}

// Дыра на входе: блок вора с ранней датой за концом линии не проходит. Дата в
// блоке ничего не решает, только его место.
TEST(BranchKeys, AnEarlyDateDoesNotPassTheLine) {
    Chain           a("early_date");
    const NodeIndex parent = (kLeaf - 1) / 2;
    const Block     b0     = a.write(a.keys.at(kLeaf));
    Block           late   = a.write(a.keys.at(kLeaf));
    const Block     rev    = a.bc->revoke_node(a.uid, kLeaf, std::nullopt, parent,
                                               a.keys.at(parent), ++a.now, Crypto::hash_block(b0));
    late.timestamp_claimed = 1;
    BranchKeys keys;
    keys.learn_path(a.path());
    keys.learn_revocation(RevocationCert::build(*a.storage, rev.address));
    EXPECT_EQ(keys.check(resigned(late, a.keys.at(kLeaf))), BranchKeys::Verdict::revoked_key);
    EXPECT_EQ(keys.check(b0), BranchKeys::Verdict::signed_by_branch);
}

// Правило 10 на агрегаторе: вор с ключом родителя «отзывает» замену и
// назначает свою; пока родителя не отозвали, это работает. Дед отзывает
// родителя и называет его последний верный блок — подложная запись лежит вне
// линии родителя и не считается: блоки хозяина снова его, вора — ничьи.
TEST(BranchKeys, AStolenParentsRecordDoesNotCount) {
    Chain      a("whose_rule10");
    const auto db = std::filesystem::temp_directory_path() / "bc_branch_keys_whose_rule10_db";
    std::filesystem::remove_all(db);
    {
        AggregatorStorage storage(db);
        const NodeIndex   parent = (kLeaf - 1) / 2;
        const NodeIndex   grand  = (parent - 1) / 2;
        const KeyPair     k1     = Crypto::generate_keypair();
        const Block r1 = a.bc->revoke_node(a.uid, kLeaf, k1.pub, parent, a.keys.at(parent),
                                           ++a.now, a.origin());
        const Block k1_block = a.take(k1);
        const Block by_k1    = a.write(k1);
        storage.add_block(k1_block);
        // The thief with the parent's key names a line before BY_K1 and its own key.
        const KeyPair kx   = Crypto::generate_keypair();
        const Block hijack = a.bc->revoke_node(a.uid, kLeaf, kx.pub, parent, a.keys.at(parent),
                                               ++a.now, Crypto::hash_block(k1_block));
        const Block kx_block = a.replacement_block(1, Crypto::hash_block(k1_block), hijack, kx);
        const Block by_kx    = a.craft(2, Crypto::hash_block(kx_block), BlockType::DATA, {0x80}, kx);
        storage.add_block(kx_block);

        BranchKeys keys;
        keys.learn_path(a.path());
        keys.learn_revocation(RevocationCert::build(*a.storage, r1.address));
        keys.learn_revocation(RevocationCert::build(*a.storage, hijack.address));
        EXPECT_EQ(keys.whose(by_kx, storage), BranchKeys::Whose::owner);       // пока работает
        EXPECT_EQ(keys.whose(by_k1, storage), BranchKeys::Whose::not_owner);
        EXPECT_EQ(keys.check(by_kx, &storage), BranchKeys::Verdict::signed_by_branch);
        EXPECT_EQ(keys.check(by_k1, &storage), BranchKeys::Verdict::revoked_key);

        const Block g = a.bc->revoke_node(a.uid, parent, std::nullopt, grand, a.keys.at(grand),
                                          ++a.now, Crypto::hash_block(r1));
        keys.learn_revocation(RevocationCert::build(*a.storage, g.address));
        // И на входе: блок хозяина снова проходит, блок вора — нет.
        EXPECT_EQ(keys.check(by_k1, &storage), BranchKeys::Verdict::signed_by_branch);
        EXPECT_EQ(keys.check(by_kx, &storage), BranchKeys::Verdict::foreign_signature);
        EXPECT_EQ(keys.whose(by_k1, storage), BranchKeys::Whose::owner);
        EXPECT_EQ(keys.whose(by_kx, storage), BranchKeys::Whose::not_owner);
    }
    std::filesystem::remove_all(db);
}

// Из двух отзывов одной ветки решает тот, чей автор ближе к корню
// (blockchain.md §4.4) — в каком бы порядке они ни пришли.
TEST(BranchKeys, TheHigherAncestorDecides) {
    Chain           a("two_revocations");
    const NodeIndex parent = (kLeaf - 1) / 2;
    const NodeIndex grand  = (parent - 1) / 2;
    const KeyPair   low    = Crypto::generate_keypair();
    const KeyPair   high   = Crypto::generate_keypair();
    const Block rev_low  = a.bc->revoke_node(a.uid, kLeaf, low.pub, parent,
                                             a.keys.at(parent), ++a.now, a.origin());
    const Block rev_high = a.bc->revoke_node(a.uid, kLeaf, high.pub, grand,
                                             a.keys.at(grand), ++a.now, a.origin());
    a.take(high);
    const Block by_high = a.write(high);
    const Block by_low  = resigned(by_high, low);            // своя цепь его уже не напишет
    for (const bool high_first : {false, true}) {
        BranchKeys keys;
        keys.learn_path(a.path());
        const auto cert_low  = RevocationCert::build(*a.storage, rev_low.address);
        const auto cert_high = RevocationCert::build(*a.storage, rev_high.address);
        keys.learn_revocation(high_first ? cert_high : cert_low);
        keys.learn_revocation(high_first ? cert_low : cert_high);
        EXPECT_EQ(keys.check(by_high), BranchKeys::Verdict::signed_by_branch);
        EXPECT_EQ(keys.check(by_low), BranchKeys::Verdict::foreign_signature);
    }
}

// Из записей нескольких предков решает самый высокий из тех, чьи записи
// считаются (правило 10), — как у клиента (Validator::effective_revocation).
// Родитель заменил ключ потомка; вор ключом деда остановил потомка; прадед
// отрезал запись вора. Слово снова за родителем, и после перезапуска тоже
// (sync.md §10.11.5). Раньше запись родителя пропадала из памяти входа.
TEST(BranchKeys, AHigherRecordThatStopsCountingGivesTheWordBack) {
    Chain           a("word_back");
    const NodeIndex parent = (kLeaf - 1) / 2;
    const NodeIndex grand  = (parent - 1) / 2;
    const NodeIndex great  = (grand - 1) / 2;
    const auto      db     = std::filesystem::temp_directory_path() / "bc_branch_keys_word_back_db";
    std::filesystem::remove_all(db);
    {
        AggregatorStorage storage(db);
        const Block   b0  = a.write(a.keys.at(kLeaf));
        const KeyPair c1  = Crypto::generate_keypair();
        const Block   r_p = a.bc->revoke_node(a.uid, kLeaf, c1.pub, parent, a.keys.at(parent),
                                              ++a.now, Crypto::hash_block(b0));
        const Block   k   = a.take(c1);
        // The old key past the line: what the thief with it would write.
        const Block   old = a.craft(k.address.block_index, Crypto::hash_block(b0), BlockType::DATA,
                                    {0x80}, a.keys.at(kLeaf));
        const Hash    g_last = a.bc->branch_tip_hash(a.uid, grand);
        const Block   r_g    = a.bc->revoke_node(a.uid, kLeaf, std::nullopt, grand,
                                                 a.keys.at(grand), ++a.now);
        const Block   r_gg   = a.bc->revoke_node(a.uid, grand, Crypto::generate_keypair().pub, great,
                                                 a.keys.at(great), ++a.now, g_last);
        storage.add_block(b0);
        storage.add_block(k);
        const auto cert = [&](const Block& r) { return RevocationCert::build(*a.storage, r.address); };

        BranchKeys keys;
        keys.learn_path(a.path());
        keys.learn_revocation(cert(r_p));
        EXPECT_EQ(keys.check(k, &storage), BranchKeys::Verdict::signed_by_branch);
        EXPECT_EQ(keys.check(old, &storage), BranchKeys::Verdict::revoked_key);
        keys.learn_revocation(cert(r_g));                    // стоп ключом деда
        EXPECT_EQ(keys.check(k, &storage), BranchKeys::Verdict::foreign_signature);
        EXPECT_EQ(keys.deciding(a.uid, kLeaf, storage).size(), 1u);
        keys.learn_revocation(cert(r_gg));                   // прадед: запись деда вне его линии
        EXPECT_FALSE(keys.in_force(cert(r_g), storage));
        EXPECT_TRUE(keys.in_force(cert(r_p), storage));
        EXPECT_EQ(keys.check(k, &storage), BranchKeys::Verdict::signed_by_branch);
        EXPECT_EQ(keys.check(old, &storage), BranchKeys::Verdict::revoked_key);
        const auto now_deciding = keys.deciding(a.uid, kLeaf, storage);
        ASSERT_EQ(now_deciding.size(), 1u);
        EXPECT_EQ(Crypto::hash_block(now_deciding[0]), Crypto::hash_block(r_p));

        for (const bool lower_last : {false, true}) {       // после перезапуска, в любом порядке
            BranchKeys again;
            again.learn_path(a.path());
            const std::vector<const Block*> order = lower_last
                ? std::vector<const Block*>{&r_gg, &r_g, &r_p}
                : std::vector<const Block*>{&r_p, &r_g, &r_gg};
            for (const Block* r : order) again.learn_revocation(cert(*r));
            EXPECT_EQ(again.check(k, &storage), BranchKeys::Verdict::signed_by_branch);
            EXPECT_EQ(again.check(old, &storage), BranchKeys::Verdict::revoked_key);
        }
    }
    std::filesystem::remove_all(db);
}

// Число смен ключа ничего не решает: линия смен, что расходится с известной, —
// развилка ветки того же ранга, сколько бы звеньев в ней ни было; её ключи не
// подписывают, пока предок не рассудит отзывом. Продолжение известной линии —
// новость, его берут.
TEST(BranchKeys, ALongerDivergingLineDoesNotWin) {
    Chain         a("fork");
    const KeyPair k1 = Crypto::generate_keypair();
    a.bc->rotate_key(a.uid, kLeaf, a.keys.at(kLeaf), k1, ++a.now);
    BranchKeys keys;
    keys.learn_path(a.path());                               // известная линия: K0 → K1
    // Чужая линия от того же K0: K0 → K2 → K3 — на звено длиннее.
    const KeyPath known = a.path();
    const KeyPair k2 = Crypto::generate_keypair();
    const KeyPair k3 = Crypto::generate_keypair();
    Block r1 = known.changes.front();
    std::copy(k2.pub.bytes.begin(), k2.pub.bytes.end(), r1.payload.begin());
    r1 = resigned(r1, a.keys.at(kLeaf));
    Block r2 = r1;
    r2.address.block_index += 1;
    r2.prev_hash = Crypto::hash_block(r1);
    std::copy(k3.pub.bytes.begin(), k3.pub.bytes.end(), r2.payload.begin());
    r2 = resigned(r2, k2);
    KeyPath diverging = known;
    diverging.changes = {r1, r2};
    ASSERT_EQ(KeyPathCert::verify(diverging), a.uid);       // сама по себе она сходится
    keys.learn_path(diverging);
    EXPECT_EQ(keys.check(a.write(k3)), BranchKeys::Verdict::foreign_signature);
    EXPECT_EQ(keys.check(a.write(k1)), BranchKeys::Verdict::signed_by_branch);
    EXPECT_EQ(keys.path(a.uid, kLeaf)->changes.size(), 1u);

    const KeyPair k4 = Crypto::generate_keypair();           // продолжение известной — берут
    a.bc->rotate_key(a.uid, kLeaf, k1, k4, ++a.now);
    keys.learn_path(a.path());
    EXPECT_EQ(keys.check(a.write(k4)), BranchKeys::Verdict::signed_by_branch);
}

// Вживую (sync.md §10.10): блок неизвестной ветки — «дайте путь» (428), путь
// проверяется на входе, после него блок принят, подделка — нет (403), а путь
// ветки читатель берёт по её адресу.
TEST(BranchKeys, TheAggregatorTakesOnlyBlocksSignedByTheirBranch) {
    Chain a("server");
    const auto db = std::filesystem::temp_directory_path() / "bc_branch_keys_server_db";
    std::filesystem::remove_all(db);
    const Block b = a.write(a.keys.at(kLeaf));
    {
        AggregatorStorage storage(db);
        {
            Live          agg(storage, 18960);
            const KeyPath kp      = a.path();
            const auto    key_hex = hex(KeyPathCert::signer_key(kp).bytes);
            EXPECT_EQ(agg.status(agg.cli.Post("/blocks", cbor(b), "application/cbor")), 428);
            EXPECT_EQ(agg.status(agg.cli.Post("/keypaths/" + std::string(64, 'a'), cbor(kp),
                                              "application/cbor")),
                      400);                                  // путь ведёт к другому ключу
            EXPECT_EQ(agg.status(agg.cli.Post("/keypaths/" + key_hex, "garbage",
                                              "application/cbor")),
                      400);
            EXPECT_EQ(agg.status(agg.cli.Post("/keypaths/" + key_hex, cbor(kp),
                                              "application/cbor")),
                      200);
            EXPECT_EQ(agg.status(agg.cli.Post("/blocks", cbor(b), "application/cbor")), 200);
            EXPECT_EQ(agg.status(agg.cli.Post("/blocks", cbor(forged(a.write(a.keys.at(kLeaf)))),
                                              "application/cbor")),
                      403);

            const auto got = agg.cli.Get("/keypaths/branch/" + hex(a.uid.bytes) + "/" +
                                         std::to_string(kLeaf));
            ASSERT_TRUE(got && got->status == 200);
            const KeyPath back = Serializer::decode_key_path(
                reinterpret_cast<const uint8_t*>(got->body.data()), got->body.size());
            EXPECT_EQ(KeyPathCert::verify(back), a.uid);
            EXPECT_EQ(agg.status(agg.cli.Get("/keypaths/branch/" + hex(a.uid.bytes) + "/0")),
                      404);
        }
        // Перезапуск помнит выученное: ключи веток собираются из хранилища.
        BranchKeys reloaded;
        reloaded.load(storage);
        EXPECT_EQ(reloaded.check(b), BranchKeys::Verdict::signed_by_branch);
    }
    std::filesystem::remove_all(db);
}

// Между агрегаторами то же правило: путь приходит раньше блоков и проверяется,
// блок своей ветки переходит, подделка, лежащая у соседа, — нет.
TEST(BranchKeys, AggregatorsPassOnlySignedBlocks) {
    Chain a("gossip");
    const auto db_a = std::filesystem::temp_directory_path() / "bc_branch_keys_gossip_a";
    const auto db_b = std::filesystem::temp_directory_path() / "bc_branch_keys_gossip_b";
    std::filesystem::remove_all(db_a);
    std::filesystem::remove_all(db_b);
    const Block good = a.write(a.keys.at(kLeaf));
    const Block fake = forged(a.write(a.keys.at(kLeaf)));
    {
        AggregatorStorage storage_a(db_a), storage_b(db_b);
        Live agg_a(storage_a, 18961);
        const KeyPath kp = a.path();
        ASSERT_EQ(agg_a.status(agg_a.cli.Post("/keypaths/" + hex(KeyPathCert::signer_key(kp).bytes),
                                              cbor(kp), "application/cbor")),
                  200);
        ASSERT_EQ(agg_a.status(agg_a.cli.Post("/blocks", cbor(good), "application/cbor")), 200);
        ASSERT_TRUE(storage_a.add_block(fake));              // лежит у соседа мимо фильтра
        Live agg_b(storage_b, 18962, {"http://127.0.0.1:18961"});
        bool arrived = false;
        for (int i = 0; i < 100 && !arrived; ++i) {
            arrived = storage_b.has_block_hash(Crypto::hash_block(good));
            if (!arrived) std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
        EXPECT_TRUE(arrived) << "a signed block did not pass within 10s";
        EXPECT_FALSE(storage_b.has_block_hash(Crypto::hash_block(fake)));
    }
    std::filesystem::remove_all(db_a);
    std::filesystem::remove_all(db_b);
}

// Сводка человека (blockchain.md §5.6) — блок как блок: подпись ветки при
// входе, выдача по адресу, переход к соседу; с чужой подписью — 403.
TEST(BranchKeys, ASummaryIsTakenGivenAndPassedLikeAnyBlock) {
    Chain a("summary");
    const auto db_a = std::filesystem::temp_directory_path() / "bc_branch_keys_summary_a";
    const auto db_b = std::filesystem::temp_directory_path() / "bc_branch_keys_summary_b";
    std::filesystem::remove_all(db_a);
    std::filesystem::remove_all(db_b);
    const Block b0 = a.write(a.keys.at(kLeaf));
    const Block s  = a.bc->write_summary(a.uid, kLeaf, a.keys.at(kLeaf), ++a.now);
    ASSERT_EQ(s.type, BlockType::SUMMARY);
    {
        AggregatorStorage storage_a(db_a), storage_b(db_b);
        Live agg_a(storage_a, 18978);
        const KeyPath kp = a.path();
        ASSERT_EQ(agg_a.status(agg_a.cli.Post("/keypaths/" + hex(KeyPathCert::signer_key(kp).bytes),
                                              cbor(kp), "application/cbor")),
                  200);
        ASSERT_EQ(agg_a.status(agg_a.cli.Post("/blocks", cbor(b0), "application/cbor")), 200);
        EXPECT_EQ(agg_a.status(agg_a.cli.Post("/blocks", cbor(forged(s)), "application/cbor")), 403);
        EXPECT_EQ(agg_a.status(agg_a.cli.Post("/blocks", cbor(s), "application/cbor")), 200);

        const auto got = agg_a.cli.Get("/blocks/" + hex(a.uid.bytes) + "/" + std::to_string(kLeaf) +
                                       "/" + std::to_string(s.address.block_index));
        ASSERT_TRUE(got && got->status == 200);
        EXPECT_EQ(got->body, cbor(s));

        Live agg_b(storage_b, 18979, {"http://127.0.0.1:18978"});
        bool arrived = false;
        for (int i = 0; i < 100 && !arrived; ++i) {
            arrived = storage_b.has_block_hash(Crypto::hash_block(s));
            if (!arrived) std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
        EXPECT_TRUE(arrived) << "the summary did not pass to the neighbour within 10s";
    }
    std::filesystem::remove_all(db_a);
    std::filesystem::remove_all(db_b);
}

// Настоящее слияние двух цепей на столе: половина инициатора `a`, ответ `b`.
struct MergedPair {
    Block a0, b0, half, answer;
};
MergedPair merged(Chain& a, Chain& b, AggregatorStorage& storage) {
    for (Chain* c : {&a, &b}) {
        const KeyPath kp = c->path();
        storage.put_keypath_bytes(KeyPathCert::signer_key(kp), Serializer::encode(kp));
    }
    const Block a0 = a.write(a.keys.at(kLeaf));
    const Block b0 = b.write(b.keys.at(kLeaf));
    MergeSession sa(*a.storage, *a.validator), sb(*b.storage, *b.validator);
    const auto   ta = sa.prepare_tip(a.uid, kLeaf);
    const auto   tb = sb.prepare_tip(b.uid, kLeaf);
    const auto   na = sa.snapshot_for(a.uid, kLeaf);
    const auto   nb = sb.snapshot_for(b.uid, kLeaf);
    const Block half = sa.write_half(ta, tb, nb, a.keys.at(kLeaf), ++a.now, 1);
    const Block answer =
        sb.write_half(tb, MergeSession::tip_after(ta, half), na, b.keys.at(kLeaf), ++b.now, 1);
    for (const Block* blk : {&a0, &b0, &half, &answer}) storage.add_block(*blk);
    return {a0, b0, half, answer};
}

// Отзыв с линией: `chain` помечает всё после блока `last` чужим.
void revoke_after(Chain& chain, const Block& last, AggregatorStorage& storage) {
    const NodeIndex parent = (kLeaf - 1) / 2;
    const Block     rev    = chain.bc->revoke_node(chain.uid, kLeaf, Crypto::generate_keypair().pub, parent,
                                                   chain.keys.at(parent), ++chain.now,
                                                   Crypto::hash_block(last));
    storage.put_revocation(chain.uid, rev.address.node_index, Crypto::hash_block(rev),
                           Serializer::encode(RevocationCert::build(*chain.storage, rev.address)));
}

// Кто закрепил блок (sync.md §10.11.4): половина инициатора — словом отвечающего,
// блок перед ответом — словом инициатора; время — время слияния. Агрегатор
// отдаёт это по ветке, и хозяин без своей копии узнаёт свои блоки по тем, с кем
// сливался сам.
TEST(BranchKeys, AMergeTellsWhoFixedTheBlock) {
    Chain      a("fixing_a"), b("fixing_b");
    const auto db = std::filesystem::temp_directory_path() / "bc_branch_keys_fixing_db";
    std::filesystem::remove_all(db);
    {
        AggregatorStorage storage(db);
        const MergedPair  m     = merged(a, b, storage);
        const auto        deals = read_deals(storage);
        const auto        fa    = deals.fixings.find({a.uid, kLeaf});
        ASSERT_NE(fa, deals.fixings.end());
        ASSERT_EQ(fa->second.size(), 1u);
        EXPECT_EQ(fa->second[0].index, m.half.address.block_index);
        EXPECT_EQ(fa->second[0].by, b.uid.bytes);
        EXPECT_EQ(fa->second[0].at, m.half.timestamp_claimed);
        const auto fb = deals.fixings.find({b.uid, kLeaf});
        ASSERT_NE(fb, deals.fixings.end());
        EXPECT_EQ(fb->second[0].index, m.b0.address.block_index);
        EXPECT_EQ(fb->second[0].by, a.uid.bytes);

        Live agg(storage, 18975);
        const auto res = agg.cli.Get("/witnessed/" + hex(a.uid.bytes) + "/" + std::to_string(kLeaf));
        ASSERT_TRUE(res && res->status == 200);
        EXPECT_NE(res->body.find("\"index\":" + std::to_string(m.half.address.block_index)),
                  std::string::npos);
        EXPECT_NE(res->body.find(hex(b.uid.bytes)), std::string::npos);
    }
    std::filesystem::remove_all(db);
}

// Слияние — два блока, по одному в ветке каждой стороны (blockchain.md §6.4):
// слово каждой стоит на своём месте, и отзыв режет его по этому месту. Ответ
// вора перестаёт что-либо закреплять, как только хозяин провёл линию мимо него.
TEST(BranchKeys, AThiefsAnswerFixesNothing) {
    Chain      a("answer_a"), b("answer_b");
    const auto db = std::filesystem::temp_directory_path() / "bc_branch_keys_answer_db";
    std::filesystem::remove_all(db);
    {
        AggregatorStorage storage(db);
        const MergedPair  m     = merged(a, b, storage);
        const auto        fixed = [&] {
            return read_deals(storage).witnessed(a.uid, kLeaf, m.half.address.block_index);
        };
        ASSERT_EQ(fixed(), std::optional<int64_t>(m.half.timestamp_claimed));
        EXPECT_EQ(read_deals(storage).witnessed(b.uid, kLeaf, m.b0.address.block_index),
                  std::optional<int64_t>(m.half.timestamp_claimed));

        revoke_after(b, m.b0, storage);                  // ответ — за концом линии хозяина
        EXPECT_EQ(fixed(), std::nullopt);
        EXPECT_EQ(read_deals(storage).witnessed(b.uid, kLeaf, m.b0.address.block_index),
                  std::nullopt);
    }
    std::filesystem::remove_all(db);
}

// Половина инициатора, написанная вором, — то же: ответ честного партнёра на неё
// ничего не закрепляет, хозяин от неё отрёкся.
TEST(BranchKeys, AThiefsHalfFixesNothing) {
    Chain      a("half_a"), b("half_b");
    const auto db = std::filesystem::temp_directory_path() / "bc_branch_keys_half_db";
    std::filesystem::remove_all(db);
    {
        AggregatorStorage storage(db);
        const MergedPair  m = merged(a, b, storage);
        revoke_after(a, m.a0, storage);
        EXPECT_EQ(read_deals(storage).witnessed(b.uid, kLeaf, m.b0.address.block_index),
                  std::nullopt);
    }
    std::filesystem::remove_all(db);
}

// Отзыв не трогает то, что хозяин оставил на своей линии: ответ на ней стоит.
TEST(BranchKeys, AnAnswerOnTheOwnersLineStands) {
    Chain      a("line_a"), b("line_b");
    const auto db = std::filesystem::temp_directory_path() / "bc_branch_keys_line_db";
    std::filesystem::remove_all(db);
    {
        AggregatorStorage storage(db);
        const MergedPair  m = merged(a, b, storage);
        revoke_after(b, m.answer, storage);
        EXPECT_EQ(read_deals(storage).witnessed(a.uid, kLeaf, m.half.address.block_index),
                  std::optional<int64_t>(m.half.timestamp_claimed));
    }
    std::filesystem::remove_all(db);
}

// ── Рождение узла блоком в ветке родителя (blockchain.md §11.2) ──────────────

// Подложный потомок: вор с ключом родителя рождает узел, ставит раннюю дату, но
// блок рождения лежит за линией хозяина. Отзыв режет его по месту, дата не спасает.
TEST(BranchKeys, AFakeChildDiesWithItsBirth) {
    Chain a("birth_fake");
    const NodeIndex parent = (kLeaf - 1) / 2;
    const NodeIndex child  = kLeaf + 1;                  // второе место у родителя
    const Block     last   = a.storage->get_block({a.uid, parent, 0});
    KeyPair kc = Crypto::generate_keypair();
    a.bc->ensure_path(a.uid, child,
                      [&](NodeIndex i) { return i == child ? kc : a.keys.at(i); }, 5);
    const Block fake = a.bc->append_data_block(a.uid, child, {0x80}, kc, ++a.now);

    BranchKeys keys;
    keys.learn_path(KeyPathCert::build(*a.storage, a.uid, child));
    EXPECT_EQ(keys.check(fake), BranchKeys::Verdict::signed_by_branch);

    const NodeIndex grand = (parent - 1) / 2;
    const Block     rev   = a.bc->revoke_node(a.uid, parent, Crypto::generate_keypair().pub,
                                              grand, a.keys.at(grand), ++a.now,
                                              Crypto::hash_block(last));
    keys.learn_revocation(RevocationCert::build(*a.storage, rev.address));
    EXPECT_EQ(keys.check(fake), BranchKeys::Verdict::revoked_key);
    // Настоящий потомок на линии хозяина стоит.
    const Block real = a.write(a.keys.at(kLeaf));
    keys.learn_path(a.path());
    EXPECT_EQ(keys.check(real), BranchKeys::Verdict::signed_by_branch);
}

// Ветка не старше своего рождения; путь без последнего рождения ведёт к родителю.
TEST(BranchKeys, ABranchIsNotOlderThanItsBirth) {
    Chain   a("birth_time");
    KeyPath kp = a.path();
    BranchKeys keys;
    Block   b{};
    b.address = {a.uid, kLeaf, 0};
    b.prev_hash = Crypto::hash_block(kp.births.back());   // block #0 grows from the birth
    b.timestamp_claimed = -1;
    b.type = BlockType::DATA;
    b.payload = {0x80};
    keys.learn_path(kp);
    EXPECT_EQ(keys.check(resigned(b, a.keys.at(kLeaf))), BranchKeys::Verdict::before_birth);
    // Without its last birth the path is simply the parent's: nodes are what
    // the births say (решение участника 2026-11-02).
    kp.births.pop_back();
    EXPECT_EQ(KeyPathCert::verify(kp), a.uid);
    EXPECT_EQ(KeyPathCert::node(kp), (kLeaf - 1) / 2);
}

// Дерево цепи по путям (sync.md §10.11.7): каждый узел ниже корня со своим
// рождением, один раз; второе рождение на месте — после первого; чужой цепи
// здесь нет. Так хозяин видит узел, рождённый украденным ключом родителя.
TEST(BranchKeys, BirthsListEveryNodeThePathsCarry) {
    Chain           owner("births");
    Chain           thief(owner, "births_thief");
    Chain           other("births_other");
    const NodeIndex child = kLeaf + 1;                     // свободное место у родителя
    const KeyPath   tp    = thief.give_birth(child, Crypto::generate_keypair());   // вор — первым
    const KeyPath   dp    = owner.give_birth(child, Crypto::generate_keypair());   // хозяин — вторым

    BranchKeys keys;
    EXPECT_TRUE(keys.births(owner.uid).empty());
    keys.learn_path(owner.path());
    keys.learn_path(other.path());
    auto births = keys.births(owner.uid);
    ASSERT_EQ(births.size(), 31u);                         // все узлы пути, кроме корня
    for (const auto& b : births)
        EXPECT_EQ(b.birth, owner.storage->get_node(owner.uid, b.node).birth) << b.node;

    keys.learn_path(tp);
    keys.learn_path(dp);
    births = keys.births(owner.uid);
    EXPECT_EQ(births.size(), 33u);                         // 31 общих и два рождения на месте
    std::set<std::pair<NodeIndex, std::array<uint8_t, 32>>> once;
    for (const auto& b : births) {
        EXPECT_NE(b.node, 0u);
        EXPECT_TRUE(once.insert({b.node, b.birth.hash.bytes}).second) << "дважды: " << b.node;
    }
    std::map<NodeIndex, std::vector<BirthRef>> at;
    for (const auto& b : births) at[b.node].push_back(b.birth);
    ASSERT_EQ(at[child].size(), 2u);                       // в порядке прихода
    EXPECT_EQ(at[child][0].hash, Crypto::hash_block(tp.births.back()));
    EXPECT_EQ(at[child][1].hash, Crypto::hash_block(dp.births.back()));
    EXPECT_EQ(keys.births(other.uid).size(), 31u);
}

// Последний блок каждой ветки цепи (sync.md §10.11.7): по нему хозяин видит
// блоки после своего последнего — с пропуском номеров тоже; чужой цепи нет.
TEST(AggregatorStorage, BranchTipsAreTheLastBlockOfEachBranch) {
    Chain      owner("tips");
    Chain      other("tips_other");
    const auto db = std::filesystem::temp_directory_path() / "bc_branch_keys_tips_db";
    std::filesystem::remove_all(db);
    {
        AggregatorStorage storage(db);
        EXPECT_TRUE(storage.branch_tips(owner.uid).empty());
        const auto put_all = [&](Chain& c) {
            for (NodeIndex idx : path_indices(kLeaf)) {
                const auto tip = c.storage->branch_tip_index(c.uid, idx);
                if (!tip) continue;
                for (BlockIndex i = 0; i <= *tip; ++i) storage.add_block(c.storage->get_block({c.uid, idx, i}));
            }
        };
        const Block w1 = owner.write(owner.keys.at(kLeaf));
        const Block w2 = owner.write(owner.keys.at(kLeaf));
        put_all(owner);
        put_all(other);
        auto tips = storage.branch_tips(owner.uid);
        ASSERT_EQ(tips.size(), 32u);                       // рождения в ветках предков и лист
        for (const auto& t : tips) {
            const auto mine = owner.storage->branch_tip_index(owner.uid, t.node);
            ASSERT_TRUE(mine.has_value()) << t.node;
            EXPECT_EQ(t.index, *mine) << t.node;
            EXPECT_EQ(t.hash, Crypto::hash_block(owner.storage->get_block({owner.uid, t.node, t.index})));
        }
        EXPECT_EQ(tips.back().node, kLeaf);
        EXPECT_EQ(tips.back().hash, Crypto::hash_block(w2));

        // Блок вора через пропуск номеров — он и последний.
        const Block far = owner.craft(10, Crypto::hash_block(w2), BlockType::DATA, {0x80},
                                      owner.keys.at(kLeaf));
        storage.add_block(far);
        tips = storage.branch_tips(owner.uid);
        EXPECT_EQ(tips.back().node, kLeaf);
        EXPECT_EQ(tips.back().index, 10u);
        EXPECT_EQ(tips.back().hash, Crypto::hash_block(far));
        EXPECT_EQ(storage.branch_tips(other.uid).size(), 31u);   // её лист пуст
        (void)w1;
    }
    std::filesystem::remove_all(db);
}
