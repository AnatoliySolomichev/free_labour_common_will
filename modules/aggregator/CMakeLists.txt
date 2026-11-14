cmake_minimum_required(VERSION 3.16)

find_package(PkgConfig REQUIRED)
pkg_check_modules(LMDB REQUIRED lmdb)

# ── Library ───────────────────────────────────────────────────────────────────

add_library(aggregator
    src/aggregator.cpp
    src/server.cpp
    src/economy_view.cpp
    src/footprint_view.cpp
    src/discovery_view.cpp
    src/attestation_view.cpp
    src/deal_view.cpp
    src/match_view.cpp
    src/profile_view.cpp
    src/rates_view.cpp
    src/cloud_view.cpp
    src/rent_map.cpp
    src/resource_view.cpp
    src/axis_ledger.cpp
    src/own_chain.cpp
    src/recognition.cpp
    src/branch_keys.cpp
    src/revocation_shelf.cpp
    src/finality.cpp
    src/notes_view.cpp
    src/cut.cpp
)

target_include_directories(aggregator
    PUBLIC  include
    PRIVATE ${LMDB_INCLUDE_DIRS}
)

# sync: the cut's key, its window and the wire of its answers are one with
# the reader's (sync.md §13).
target_link_libraries(aggregator
    PUBLIC  blockchain
            sync
    PRIVATE records
            httplib
            ${LMDB_LIBRARIES}
)

target_compile_options(aggregator PRIVATE -Wall -Wextra)

# ── Server executable ─────────────────────────────────────────────────────────

add_executable(aggregator_server src/main.cpp)
target_link_libraries(aggregator_server PRIVATE aggregator)

# ── Measurement tool (not a test: it reads the sim-year journal) ──────────────
# The record of the ИР-021 measurements decisions rest on — see its header.

add_executable(aggregator_measure_indep tools/measure_indep.cpp)
target_link_libraries(aggregator_measure_indep PRIVATE aggregator records)
target_compile_options(aggregator_measure_indep PRIVATE -Wall -Wextra)

# ── Tests ─────────────────────────────────────────────────────────────────────

enable_testing()
find_package(GTest REQUIRED)

add_executable(aggregator_tests
    tests/test_aggregator.cpp
    tests/test_relay.cpp
    tests/test_economy_view.cpp
    tests/test_footprint_view.cpp
    tests/test_settlement.cpp
    tests/test_discovery_view.cpp
    tests/test_attestation_view.cpp
    tests/test_deal_view.cpp
    tests/test_match_view.cpp
    tests/test_profile_view.cpp
    tests/test_rates_view.cpp
    tests/test_cloud_view.cpp
    tests/test_rent_map.cpp
    tests/test_resource_view.cpp
    tests/test_axis_ledger.cpp
    tests/test_tls_smoke.cpp
    tests/test_branch_keys.cpp
    tests/test_revocation_shelf.cpp
    tests/test_finality.cpp
    tests/test_notes_view.cpp
    tests/test_cut.cpp
)

target_link_libraries(aggregator_tests PRIVATE
    aggregator
    records
    httplib
    GTest::gtest_main
)

target_compile_options(aggregator_tests PRIVATE -Wall -Wextra)

add_test(NAME aggregator_tests COMMAND aggregator_tests)
