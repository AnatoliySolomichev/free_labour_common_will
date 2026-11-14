#pragma once

#include "aggregator.h"
#include "branch_keys.h"
#include "cut.h"
#include "revocation_shelf.h"
#include "own_chain.h"
#include <chrono>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <vector>
#include <atomic>
#include <thread>

namespace aggregator {

// The cut's rounds (sync.md §13.1): the period, the grace after a round's
// window before it closes, and the clock it closes by — the aggregator's own,
// a local policy, not protocol time (sync.md §4.1).
struct CutConfig {
    uint64_t                   period = 86'400;
    uint64_t                   grace  = 0;   // 0 → period / 8
    std::function<Timestamp()> clock;        // empty → std::time
};

// ── AggregatorServer ──────────────────────────────────────────────────────────
//
// HTTP server exposing the aggregator API + background sync thread.
//
// Routes:
//   POST /blocks                  — submit a block (CBOR body)
//   GET  /ideas                   — all ideas (JSON)
//   GET  /ideas/{hash_hex}        — single idea (JSON)
//   GET  /blocks/{uid}/{ni}/{bi}  — single block (CBOR body)
//   GET  /sync/manifest           — list of known block hashes (JSON)
//   GET  /sync/block/{hash_hex}   — single block for peer sync (CBOR)
//   POST /dialogue/{uid}          — queue an opaque relay envelope (sync.md §4.1)
//   GET  /dialogue/{uid}/inbox    — drain the mailbox: CBOR array(bstr envelope)
//   GET  /cut/latest              — the last closed round of the cut and the open one
//   GET  /cut/{P}/{E}             — a closed round: root, count, closed_at, the peers' roots
//   GET  /cut/{P}/{E}/path/{uid}  — the chain's path or its absence (CBOR, sync.md §13.4)
//   GET  /cut/{P}/{E}/at/{index}  — the leaf at a place and its path (CBOR)
//   GET  /cut/{P}/{E}/node/{bits} — the node at a key prefix and its children (CBOR)
//
// The dialogue mailbox is a dumb pipe: entries are stored and returned as raw
// bytes, never parsed or signed (sync.md §1). In-memory only — a lost envelope
// merely stalls a merge dialogue, which the DAG tolerates (blockchain.md
// §11.4). Entries expire after mailbox_ttl of sitting unread; a full mailbox
// (kMailboxCap) answers 429 — quota policy is open (sync.md §10.7).
//
// Sync:
//   Every sync_interval the server pulls new blocks from each peer by:
//   1. GET peer/sync/manifest → list of hashes
//   2. For each unknown hash: GET peer/sync/block/{hash} → Block → add_block()
//   then closes the rounds of the cut whose time has come and asks the peers
//   for their roots of the rounds it closed (sync.md §13.3).

class AggregatorServer {
public:
    // own_chain_dir: when non-empty, the server maintains its own chain there
    // and publishes signed DailyAggregate blocks (GET /economy/rates,
    // records.md §11.2); empty → the rates endpoint answers 501.
    // catalog_dir: directory of catalog JSON files (docs/catalogs) served at
    // GET /catalog (records.md §8.7); empty → the catalog endpoints answer 501.
    AggregatorServer(AggregatorStorage& storage,
                     uint16_t           port,
                     std::vector<std::string> peer_urls,
                     std::chrono::seconds     sync_interval,
                     std::chrono::seconds     mailbox_ttl   = std::chrono::seconds(3600),
                     std::filesystem::path    own_chain_dir = {},
                     std::filesystem::path    catalog_dir   = {},
                     CutConfig                cut           = CutConfig{});

    static constexpr std::size_t kMailboxCap       = 1024;  // envelopes per recipient
    // The revocation shelf has its own limits, per author of the records:
    // ShelfLimits in revocation_shelf.h (sync.md §7.2).
    static constexpr std::size_t kKeyPathsPerKeyCap      = 8;      // claims per signing key
    static constexpr std::size_t kKeyPathMaxBytes        = 65536;  // path ≤ 32 nodes, births, key changes
    // After a long stop, the rounds closed late are the last ones only.
    static constexpr uint64_t    kCutBackfill            = 8;
    // Closed rounds kept ready in memory, their trees built.
    static constexpr std::size_t kCutsKept               = 8;

    ~AggregatorServer();

    // Blocking. Returns when stop() is called.
    void run();
    void stop();

private:
    void setup_routes();
    void start_sync_thread();
    void sync_loop();
    void sync_with_peer(const std::string& peer_url);

    AggregatorStorage&       storage_;
    uint16_t                 port_;
    std::vector<std::string> peers_;
    std::chrono::seconds     sync_interval_;
    std::atomic<bool>        running_{false};
    std::thread              sync_thread_;

    // Dialogue mailboxes: recipient uid (hex) → queued raw envelopes.
    struct MailboxEntry {
        std::string                           bytes;
        std::chrono::steady_clock::time_point queued_at;
    };
    std::mutex                                    mailbox_mutex_;
    std::map<std::string, std::vector<MailboxEntry>> mailboxes_;
    std::chrono::seconds                          mailbox_ttl_;

    std::unique_ptr<OwnChain> own_chain_;   // null → no rates publication
    std::mutex                rates_mutex_;

    std::filesystem::path     catalog_dir_; // empty → catalog endpoints answer 501

    // Whose blocks are taken (sync.md §10.10): the keys of every branch whose
    // path has come — rebuilt from the storage on start.
    BranchKeys                keys_;

    // The cut (sync.md §13). A closed round lies in the table and, the last
    // few, in memory with their trees and what the peers said of them.
    struct CutState;
    CutConfig                 cut_;
    std::mutex                cut_mutex_;
    std::map<uint64_t, std::shared_ptr<CutState>> cuts_;
    std::mutex                sync_mutex_;          // one pass of sync at a time
    std::atomic<Timestamp>    last_sync_done_{0};   // by the cut's clock

    Timestamp cut_now() const;
    uint64_t  cut_grace() const noexcept;
    // Closes the rounds whose time has come: after a pass of sync with the
    // peers, if none ran since the round's time; each once, into the table.
    void close_due_cuts();
    std::shared_ptr<CutState> closed_cut(uint64_t epoch);
    void ask_peers_about_cuts();
    void sync_all_peers();

    struct Impl; // holds httplib::Server (keeps httplib out of this header)
    std::unique_ptr<Impl> impl_;
};

} // namespace aggregator
