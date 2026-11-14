#include "user_ctx.h"

#include <gtest/gtest.h>

using namespace blockchain;
using chainsync::MergeDialogue;
using sync_tests::LEAF;
using sync_tests::UserCtx;
using sync_tests::pump;

class MergeDialogueTest : public ::testing::Test {
protected:
    std::filesystem::path    base_dir_;
    std::unique_ptr<UserCtx> alice_;
    std::unique_ptr<UserCtx> bob_;

    void SetUp() override {
        static int cnt = 0;
        base_dir_ = std::filesystem::temp_directory_path()
                  / ("sync_dialogue_" + std::to_string(++cnt));
        std::filesystem::create_directories(base_dir_);
        alice_ = std::make_unique<UserCtx>(base_dir_, 1);
        bob_   = std::make_unique<UserCtx>(base_dir_, 2);
    }

    void TearDown() override {
        alice_.reset(); bob_.reset();
        std::filesystem::remove_all(base_dir_);
    }
};

// ── Happy path ────────────────────────────────────────────────────────────────

TEST_F(MergeDialogueTest, FullMergeLeavesAHalfInEachBranch) {
    alice_->append_block(0xAA, 1'000LL);
    bob_->append_block(0xBB, 1'000LL);
    Block bob_b0 = bob_->bc->get_block({bob_->root_kp.pub, LEAF, 0});

    MergeDialogue a = alice_->dialogue(2'000LL);
    MergeDialogue b = bob_->dialogue(2'000LL);
    pump(a, b);

    ASSERT_TRUE(a.done()) << a.error();
    ASSERT_TRUE(b.done()) << b.error();
    ASSERT_TRUE(a.merge_block().has_value());
    ASSERT_TRUE(b.merge_block().has_value());

    // Her half takes his tip; his half takes hers itself (blockchain.md §6.4).
    const MergePayload half = UserCtx::payload_of(*a.merge_block());
    EXPECT_EQ(half.partner_last_address, bob_b0.address);
    EXPECT_EQ(half.partner_last_hash, Crypto::hash_block(bob_b0));
    const MergePayload answer = UserCtx::payload_of(*b.merge_block());
    EXPECT_EQ(answer.partner_last_address, a.merge_block()->address);
    EXPECT_EQ(answer.partner_last_hash, Crypto::hash_block(*a.merge_block()));
    EXPECT_EQ(half.merge_timestamp, 2'000LL);
    EXPECT_EQ(answer.merge_timestamp, 2'000LL);
    // No snapshot travels or is committed (blockchain.md §11.12).
    EXPECT_EQ(a.merge_block()->payload[0], 0xA3);
    EXPECT_EQ(b.merge_block()->payload[0], 0xA3);

    // Partner data imported on both sides.
    EXPECT_TRUE(bob_->storage->has_node(alice_->root_kp.pub, LEAF));
    EXPECT_TRUE(alice_->storage->has_external_block(bob_b0.address));
}

// A second merge goes on from the first: Alice's next half stands after her
// first, and Carol's answer takes it.
TEST_F(MergeDialogueTest, ASecondMergeGoesOnFromTheFirst) {
    auto carol = std::make_unique<UserCtx>(base_dir_, 3);
    alice_->append_block(0xAA, 1'000LL);
    bob_->append_block(0xBB, 1'000LL);
    carol->append_block(0xCC, 1'000LL);

    MergeDialogue a1 = alice_->dialogue(2'000LL);
    MergeDialogue b1 = bob_->dialogue(2'000LL);
    pump(a1, b1);
    ASSERT_TRUE(a1.done()) << a1.error();

    MergeDialogue a2 = alice_->dialogue(3'000LL);
    MergeDialogue c2 = carol->dialogue(3'000LL);
    pump(a2, c2);
    ASSERT_TRUE(a2.done()) << a2.error();
    ASSERT_TRUE(c2.done()) << c2.error();

    EXPECT_EQ(a2.merge_block()->address.block_index, a1.merge_block()->address.block_index + 1);
    EXPECT_EQ(a2.merge_block()->prev_hash, Crypto::hash_block(*a1.merge_block()));
    const MergePayload answer = UserCtx::payload_of(*c2.merge_block());
    EXPECT_EQ(answer.partner_last_hash, Crypto::hash_block(*a2.merge_block()));
}

// Four chains in two rounds: the round-2 halves take the round-1 halves of
// the other pair — the chains are linked by hashes.
TEST_F(MergeDialogueTest, FourChainsMergeInTwoRounds) {
    auto carol = std::make_unique<UserCtx>(base_dir_, 3);
    auto dave  = std::make_unique<UserCtx>(base_dir_, 4);
    alice_->append_block(0xAA, 1'000LL);
    bob_->append_block(0xBB, 1'000LL);
    carol->append_block(0xCC, 1'000LL);
    dave->append_block(0xDD, 1'000LL);

    MergeDialogue a1 = alice_->dialogue(2'000LL);
    MergeDialogue b1 = bob_->dialogue(2'000LL);
    pump(a1, b1);
    MergeDialogue c1 = carol->dialogue(2'000LL);
    MergeDialogue d1 = dave->dialogue(2'000LL);
    pump(c1, d1);
    ASSERT_TRUE(a1.done() && b1.done() && c1.done() && d1.done());

    MergeDialogue a2 = alice_->dialogue(3'000LL);
    MergeDialogue c2 = carol->dialogue(3'000LL);
    pump(a2, c2);
    ASSERT_TRUE(a2.done()) << a2.error();
    ASSERT_TRUE(c2.done()) << c2.error();
    // Alice's round-2 half took Carol's round-1 half — her tip then.
    EXPECT_EQ(UserCtx::payload_of(*a2.merge_block()).partner_last_hash,
              Crypto::hash_block(*c1.merge_block()));
}

// Two branches of the SAME chain merge (blockchain.md §5.3): a branch of a high
// node and the leaf branch, each half in its own branch.
TEST_F(MergeDialogueTest, InternalMergeOfOwnBranches) {
    alice_->append_block(0xAA, 1'000LL);

    // Second branch on node 5 (depth 2, path 0 → 2 → 5).
    for (NodeIndex idx : path_indices(5))
        if (!alice_->path_keys.count(idx))
            alice_->path_keys[idx] = Crypto::generate_keypair();
    alice_->bc->ensure_path(alice_->root_kp.pub, 5,
                            [&](NodeIndex i) { return alice_->path_keys.at(i); });
    alice_->bc->append_data_block(alice_->root_kp.pub, 5, {0x05},
                                  alice_->path_keys.at(5), 1'000LL);

    MergeSession vertex_session(*alice_->storage, *alice_->validator);
    MergeDialogue vertex(vertex_session,
                         chainsync::MergeConfig{alice_->root_kp.pub, 5,
                                                alice_->path_keys.at(5), 2'000LL});
    MergeDialogue leaf = alice_->dialogue(2'000LL);
    pump(vertex, leaf);

    ASSERT_TRUE(vertex.done()) << vertex.error();
    ASSERT_TRUE(leaf.done()) << leaf.error();
    EXPECT_EQ(vertex.merge_block()->address.node_index, 5u);
    EXPECT_EQ(leaf.merge_block()->address.node_index, LEAF);
    EXPECT_EQ(UserCtx::payload_of(*leaf.merge_block()).partner_last_hash,
              Crypto::hash_block(*vertex.merge_block()));
}

// ── Message flow shape (documents the wire sequence) ──────────────────────────

TEST_F(MergeDialogueTest, MessageFlowSequence) {
    alice_->append_block(0x01, 1'000LL);
    bob_->append_block(0x02, 1'000LL);

    MergeDialogue a = alice_->dialogue(2'000LL);
    MergeDialogue b = bob_->dialogue(2'000LL);

    auto offer = a.start();
    ASSERT_EQ(offer.size(), 1u);                          // OFFER

    auto accept = b.on_message(offer[0].data(), offer[0].size());
    ASSERT_EQ(accept.size(), 1u);                         // ACCEPT

    auto half = a.on_message(accept[0].data(), accept[0].size());
    ASSERT_EQ(half.size(), 1u);                           // HALF

    auto answer = b.on_message(half[0].data(), half[0].size());
    ASSERT_EQ(answer.size(), 1u);                         // ANSWER
    EXPECT_TRUE(b.done());

    EXPECT_TRUE(a.on_message(answer[0].data(), answer[0].size()).empty());
    EXPECT_TRUE(a.done());
    EXPECT_TRUE(b.done());

    // Messages after DONE are ignored, the dialogue stays completed.
    EXPECT_TRUE(a.on_message(offer[0].data(), offer[0].size()).empty());
    EXPECT_TRUE(a.done());
}

// ── Failure paths ─────────────────────────────────────────────────────────────

TEST_F(MergeDialogueTest, EmptyOwnBranchFailsToStart) {
    bob_->append_block(0x02, 1'000LL);
    MergeDialogue a = alice_->dialogue(2'000LL);   // Alice has no blocks
    EXPECT_TRUE(a.start().empty());
    EXPECT_TRUE(a.failed());
    EXPECT_FALSE(a.error().empty());
}

TEST_F(MergeDialogueTest, EmptyResponderBranchFailsAndInitiatorStalls) {
    alice_->append_block(0x01, 1'000LL);           // Bob has no blocks
    MergeDialogue a = alice_->dialogue(2'000LL);
    MergeDialogue b = bob_->dialogue(2'000LL);
    pump(a, b);
    EXPECT_TRUE(b.failed());
    // Alice never hears back — a stalled attempt, not a failure (blockchain.md §11.4).
    EXPECT_FALSE(a.done());
    EXPECT_FALSE(a.failed());
    EXPECT_EQ(a.state(), MergeDialogue::State::WAIT_ACCEPT);
}

TEST_F(MergeDialogueTest, GarbageAndTamperedMessagesFail) {
    alice_->append_block(0x01, 1'000LL);
    bob_->append_block(0x02, 1'000LL);

    {   // junk bytes
        MergeDialogue b = bob_->dialogue(2'000LL);
        const std::vector<uint8_t> junk{0x00, 0x01, 0x02};
        EXPECT_TRUE(b.on_message(junk.data(), junk.size()).empty());
        EXPECT_TRUE(b.failed());
    }
    {   // tampered OFFER (corrupt a byte inside the payload)
        MergeDialogue a = alice_->dialogue(2'000LL);
        MergeDialogue b = bob_->dialogue(2'000LL);
        auto offer = a.start();
        ASSERT_EQ(offer.size(), 1u);
        offer[0][offer[0].size() / 2] ^= 0xFF;
        b.on_message(offer[0].data(), offer[0].size());
        EXPECT_TRUE(b.failed());
    }
}

// Envelope version 4 since 2026-11-14: no snapshot (blockchain.md §11.12). A
// message of version 3 — a client from before, whose offer carries a snapshot —
// fails the dialogue with a reason; so does version 2.
TEST_F(MergeDialogueTest, AnOlderVersionFailsWithAReason) {
    alice_->append_block(0x01, 1'000LL);
    bob_->append_block(0x02, 1'000LL);
    MergeDialogue a = alice_->dialogue(2'000LL);
    auto offer = a.start();
    ASSERT_EQ(offer.size(), 1u);
    ASSERT_GE(offer[0].size(), 2u);
    EXPECT_EQ(offer[0][0], 0x83);                 // array(3)
    EXPECT_EQ(offer[0][1], 0x04);                 // version 4

    for (uint8_t version : {0x03, 0x02}) {
        std::vector<uint8_t> old = offer[0];
        old[1] = version;
        MergeDialogue b = bob_->dialogue(2'000LL);
        EXPECT_TRUE(b.on_message(old.data(), old.size()).empty());
        EXPECT_TRUE(b.failed());
        EXPECT_NE(b.error().find("unsupported version"), std::string::npos) << b.error();
    }
}

TEST_F(MergeDialogueTest, OfferToAnotherInitiatorFails) {
    alice_->append_block(0x01, 1'000LL);
    bob_->append_block(0x02, 1'000LL);
    MergeDialogue a = alice_->dialogue(2'000LL);
    MergeDialogue b = bob_->dialogue(2'000LL);
    auto offer_a = a.start();
    auto offer_b = b.start();
    ASSERT_EQ(offer_b.size(), 1u);
    // Both sides initiated: an OFFER is not valid in WAIT_ACCEPT.
    a.on_message(offer_b[0].data(), offer_b[0].size());
    EXPECT_TRUE(a.failed());
}

// Часы сторон разошлись больше допуска (blockchain.md §9.4): ответчик не отвечает
// на половину инициатора — время в ней не «сейчас» по его часам. Половина
// остаётся блоком без ответа и ничего не закрепляет.
TEST_F(MergeDialogueTest, ClocksTooFarApartDoNotAnswer) {
    alice_->append_block(0x01, 1'000LL);
    bob_->append_block(0x02, 1'000LL);
    MergeDialogue a = alice_->dialogue(2'000LL);
    MergeDialogue b = bob_->dialogue(2'000LL + blockchain::kClockSlack + 1);
    pump(a, b);
    EXPECT_FALSE(a.done());
    EXPECT_TRUE(b.failed());
    EXPECT_FALSE(b.merge_block().has_value());
}

// С веткой из будущего не сливаются: она ждёт, пока время её догонит.
TEST_F(MergeDialogueTest, ABranchFromTheFutureWaits) {
    alice_->append_block(0x01, 1'000LL);
    bob_->append_block(0x02, 1'000'000LL);           // Боб «убежал вперёд»
    MergeDialogue a = alice_->dialogue(2'000LL);
    MergeDialogue b = bob_->dialogue(2'000LL);
    pump(a, b);
    EXPECT_TRUE(a.failed());
    EXPECT_FALSE(a.merge_block().has_value());
}

// Ответ, изменённый в пути, — не ответ на эту половину.
TEST_F(MergeDialogueTest, TamperedAnswerFails) {
    alice_->append_block(0x01, 1'000LL);
    bob_->append_block(0x02, 1'000LL);
    MergeDialogue a = alice_->dialogue(2'000LL);
    MergeDialogue b = bob_->dialogue(2'000LL);

    auto offer  = a.start();
    auto accept = b.on_message(offer[0].data(), offer[0].size());
    auto half   = a.on_message(accept[0].data(), accept[0].size());
    auto answer = b.on_message(half[0].data(), half[0].size());
    ASSERT_EQ(answer.size(), 1u);

    answer[0][answer[0].size() / 2] ^= 0xFF;         // inside the block's payload
    a.on_message(answer[0].data(), answer[0].size());
    EXPECT_TRUE(a.failed());
    EXPECT_FALSE(a.done());
}

// Сменённый ключ слиянию не помеха: половина — блок ветки и подписана как любой
// её блок, а отдельной подписи над чужим хешем, которую надо было бы сверять с
// ключом партнёра, больше нет.
TEST_F(MergeDialogueTest, AKeyChangeDoesNotStopAMerge) {
    alice_->append_block(0x01, 1'000LL);
    bob_->append_block(0x02, 1'000LL);
    const KeyPair next = Crypto::generate_keypair();
    alice_->bc->rotate_key(alice_->root_kp.pub, LEAF, alice_->leaf_kp, next, 1'500LL);
    alice_->leaf_kp = next;
    MergeDialogue a = alice_->dialogue(2'000LL);
    MergeDialogue b = bob_->dialogue(2'000LL);
    pump(a, b);
    EXPECT_TRUE(a.done()) << a.error();
    EXPECT_TRUE(b.done()) << b.error();
}

// Ветка ответчика ушла вперёд, пока шёл диалог: половина инициатора взяла уже не
// вершину. Ответа нет: он встал бы не за той вершиной.
TEST_F(MergeDialogueTest, AResponderWhoseBranchMovedOnDoesNotAnswer) {
    alice_->append_block(0x01, 1'000LL);
    bob_->append_block(0x02, 1'000LL);
    MergeDialogue a = alice_->dialogue(2'000LL);
    MergeDialogue b = bob_->dialogue(2'000LL);

    auto offer  = a.start();
    auto accept = b.on_message(offer[0].data(), offer[0].size());
    auto half   = a.on_message(accept[0].data(), accept[0].size());
    bob_->append_block(0x03, 1'500LL);

    EXPECT_TRUE(b.on_message(half[0].data(), half[0].size()).empty());
    EXPECT_TRUE(b.failed());
    EXPECT_FALSE(b.merge_block().has_value());
}

// Отозванная ветка говорит об этом сразу, а не после чужой половины.
TEST_F(MergeDialogueTest, AFrozenResponderRefusesBeforeTheInitiatorWrites) {
    alice_->append_block(0x01, 1'000LL);
    bob_->append_block(0x02, 1'000LL);
    bob_->bc->revoke_node(bob_->root_kp.pub, LEAF, std::nullopt, 0, bob_->root_kp, 1'500LL);
    MergeDialogue a = alice_->dialogue(2'000LL);
    MergeDialogue b = bob_->dialogue(2'000LL);
    pump(a, b);
    EXPECT_TRUE(b.failed());
    EXPECT_FALSE(a.merge_block().has_value());
}
