#pragma once

#include <blockchain/merge_session.h>
#include <blockchain/types.h>

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace chainsync {

// Per-side parameters of one merge attempt. Each side uses its own clock.
struct MergeConfig {
    blockchain::UserId    user_id;
    blockchain::NodeIndex leaf_index;
    blockchain::KeyPair   working_keypair;
    blockchain::Timestamp merge_timestamp;
};

// One bilateral merge as a transport-agnostic state machine (sync.md §6).
//
// Wraps the blockchain::MergeSession protocol (blockchain.md §6.4: prepare_tip →
// verify_partner_tip → write_half → check_partner_half) into opaque byte
// messages, replacing the manual hex relay in the CLI. Any carrier that can
// deliver byte blobs between the two parties in order can run it; delivery,
// activity timeouts and retries are the transport's concern (sync.md §10.2) — a
// stalled dialogue is simply abandoned: an unanswered half fixes nothing.
//
// Wire flow (messages are deterministic-CBOR envelopes, see merge_dialogue.cpp):
//
//   initiator                         responder
//   start()      ── OFFER  {tip}  ──►  on_message
//   on_message   ◄─ ACCEPT {tip}  ──
//                ── HALF   {half} ──►  on_message
//   on_message   ◄─ ANSWER {half} ──
//
// The initiator writes its half first; the responder answers only after
// reading it (MergeSession::check_partner_half): it takes the tip we sent, at a
// time within kClockSlack of our clock. The answer is the responder's half,
// which takes the initiator's half itself: each side's word stands in its own
// branch, and nothing travels beside the blocks. No side merges with a tip from
// the future (MergeSession::check_partner_time). Each side then imports the
// partner's path and tip. No snapshot travels since 2026-11-14
// (blockchain.md §11.12): who is covered, the cut tells (sync.md §13).
//
// Failure semantics: start()/on_message never throw — any malformed message,
// protocol violation or failed verification moves the dialogue to FAILED (see
// error()) and it stops responding. A failure after write_half leaves the half
// in the branch: an unanswered half is an ordinary block that fixes nothing
// (blockchain.md §5.2).
class MergeDialogue {
public:
    using Messages = std::vector<std::vector<uint8_t>>;

    enum class State : uint8_t {
        IDLE,         // nothing happened yet; responder stays here until OFFER
        WAIT_ACCEPT,  // initiator sent OFFER
        WAIT_HALF,    // responder sent ACCEPT, awaiting the initiator's half
        WAIT_ANSWER,  // initiator wrote its half and sent it
        DONE,
        FAILED,
    };

    // session must outlive the dialogue.
    MergeDialogue(blockchain::MergeSession& session, MergeConfig config);

    // Initiator entry point: returns the OFFER to deliver to the partner.
    // Only valid once, from IDLE. Empty result means the dialogue FAILED
    // (e.g. own branch is empty, blockchain.md §6.4).
    Messages start() noexcept;

    // Feed one received message; returns the messages to send back (possibly
    // none). Messages after DONE/FAILED are ignored.
    Messages on_message(const uint8_t* data, size_t len) noexcept;

    State state()  const noexcept { return state_; }
    bool  done()   const noexcept { return state_ == State::DONE; }
    bool  failed() const noexcept { return state_ == State::FAILED; }

    // Why the dialogue failed; empty unless failed().
    const std::string& error() const noexcept { return error_; }

    // Own half of the merge, in the branch; to be taken as the merge once done().
    const std::optional<blockchain::Block>& merge_block() const noexcept {
        return merge_block_;
    }

private:
    Messages handle_offer (const std::vector<uint8_t>& payload);
    Messages handle_accept(const std::vector<uint8_t>& payload);
    Messages handle_half  (const std::vector<uint8_t>& payload);
    Messages handle_answer(const std::vector<uint8_t>& payload);

    void accept_partner(const std::vector<uint8_t>& payload);
    void finish();                    // partner data in, DONE
    void fail(const std::string& why) noexcept;

    blockchain::MergeSession& session_;
    MergeConfig               config_;

    State       state_ = State::IDLE;
    std::string error_;

    blockchain::BranchTipInfo own_tip_;
    blockchain::BranchTipInfo partner_tip_;

    std::optional<blockchain::Block> merge_block_;
};

} // namespace chainsync
