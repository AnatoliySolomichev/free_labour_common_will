cmake_minimum_required(VERSION 3.16)

# ── Library ───────────────────────────────────────────────────────────────────

add_library(sync
    src/merge_dialogue.cpp
    src/dialogue_channel.cpp
    src/cut.cpp
)

target_include_directories(sync
    PUBLIC  include
)

target_link_libraries(sync
    PUBLIC  blockchain
    PRIVATE httplib
)

target_compile_options(sync PRIVATE -Wall -Wextra -Wpedantic)

# ── Tests ─────────────────────────────────────────────────────────────────────

enable_testing()
find_package(GTest REQUIRED)

add_executable(sync_tests
    tests/test_merge_dialogue.cpp
    tests/test_dialogue_channel.cpp
    tests/test_cut.cpp
)

# aggregator + httplib: only for the live-relay end-to-end test.
target_link_libraries(sync_tests PRIVATE
    sync
    aggregator
    httplib
    GTest::gtest_main
)

target_compile_options(sync_tests PRIVATE -Wall -Wextra)

add_test(NAME sync_tests COMMAND sync_tests)
