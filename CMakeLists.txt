cmake_minimum_required(VERSION 3.16)
project(xmpp_auth VERSION 0.1.0 LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

option(XA_WARNINGS "Enable compiler warnings" ON)
option(XA_WARNINGS_AS_ERRORS "Treat compiler warnings as errors" OFF)
option(XA_BUILD_TESTS "Build the test suite" ON)

set(XMPP_I18N_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../xmpp-i18n"
    CACHE PATH "Path to the xmpp-i18n source tree")
set(XMPP_SQLITE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../xmpp-sqlite"
    CACHE PATH "Path to the xmpp-sqlite source tree")
set(XMPP_CRYPTO_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../xmpp-crypto"
    CACHE PATH "Path to the xmpp-crypto source tree")
set(OP_HASHTABLE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../op_hashtable"
    CACHE PATH "Path to the op_hashtable source tree")
set(XMPP_REGIONQ_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../regionq"
    CACHE PATH "Path to the regionq source tree")
if(NOT TARGET xmpp_i18n)
    set(XI_BUILD_TESTS OFF)
    add_subdirectory("${XMPP_I18N_DIR}" "${CMAKE_BINARY_DIR}/xmpp-i18n")
endif()
if(NOT TARGET xmpp_sqlite)
    set(XS_BUILD_TESTS OFF)
    add_subdirectory("${XMPP_SQLITE_DIR}" "${CMAKE_BINARY_DIR}/xmpp-sqlite")
endif()
if(NOT TARGET xmpp_crypto)
    set(XC_BUILD_TESTS OFF)
    add_subdirectory("${XMPP_CRYPTO_DIR}" "${CMAKE_BINARY_DIR}/xmpp-crypto")
endif()
if(NOT TARGET op_hashtable)
    set(OH_BUILD_TESTS OFF)
    add_subdirectory("${OP_HASHTABLE_DIR}" "${CMAKE_BINARY_DIR}/op_hashtable")
endif()
set(XMPP_PLATFORM_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../xmpp-platform"
    CACHE PATH "Path to the xmpp-platform source tree")
if(NOT TARGET xmpp_platform)
    set(XP_BUILD_TESTS OFF)
    add_subdirectory("${XMPP_PLATFORM_DIR}" "${CMAKE_BINARY_DIR}/xmpp-platform")
endif()
if(NOT TARGET regionq)
    set(RQ_BUILD_TESTS OFF)
    add_subdirectory("${XMPP_REGIONQ_DIR}" "${CMAKE_BINARY_DIR}/regionq")
endif()

function(xa_enable_warnings target)
    if(XA_WARNINGS)
        if(MSVC)
            target_compile_options(${target} PRIVATE /W4)
        else()
            target_compile_options(${target} PRIVATE -Wall -Wextra -Wpedantic)
        endif()
    endif()
    if(XA_WARNINGS_AS_ERRORS)
        if(MSVC)
            target_compile_options(${target} PRIVATE /WX)
        else()
            target_compile_options(${target} PRIVATE -Werror)
        endif()
    endif()
endfunction()

if(NOT WIN32)
    find_package(Threads REQUIRED)
endif()

add_library(xmpp_auth STATIC
    src/xa_util.c
    src/catalogue.c
    src/sync.c
    src/random.c
    src/scram.c
    src/token.c
    src/policy.c
    src/policy_cache.c
    src/authz.c
    src/domains.c
    src/settings.c
    src/accounts.c
    src/roles.c
    src/overlays.c
    src/sqlite/xa_sqlite.c
    src/sqlite/xa_sqlite_policy.c
    src/sqlite/xa_sqlite_admin.c
    src/sqlite/xa_sqlite_roles.c
    src/sqlite/xa_sqlite_overlays.c
    src/sqlite/xa_sqlite_invitations.c
    src/invitations.c
    src/auth_helpers.c
    src/audit.c
    src/audit_detail.c
    src/sqlite/xa_sqlite_auth.c
    src/sqlite/xa_sqlite_audit.c)
target_include_directories(xmpp_auth PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:include>)
target_include_directories(xmpp_auth PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_link_libraries(xmpp_auth PRIVATE xmpp_sqlite xmpp_i18n xmpp_crypto op_hashtable xmpp_platform regionq)
if(NOT WIN32)
    target_link_libraries(xmpp_auth PRIVATE Threads::Threads)
endif()
if(WIN32)
    target_link_libraries(xmpp_auth PRIVATE bcrypt)
endif()
xa_enable_warnings(xmpp_auth)

if(XA_BUILD_TESTS)
    enable_testing()
    # Test-only seams (allocation-failure injection and shared refcount probe)
    # are compiled into the library only for test builds.
    target_compile_definitions(xmpp_auth PRIVATE XA_TESTING)

    add_executable(test_catalogue tests/test_catalogue.c)
    target_link_libraries(test_catalogue PRIVATE xmpp_auth)
    target_include_directories(test_catalogue PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/tests)
    add_test(NAME xa_catalogue COMMAND test_catalogue)

    add_executable(test_store_open tests/test_store_open.c tests/test_util.c)
    target_link_libraries(test_store_open PRIVATE xmpp_auth xmpp_sqlite xmpp_platform)
    target_include_directories(test_store_open PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/tests
        ${CMAKE_CURRENT_SOURCE_DIR}/src)
    if(NOT WIN32)
        target_link_libraries(test_store_open PRIVATE Threads::Threads)
    endif()
    add_test(NAME xa_store_open COMMAND test_store_open)

    add_executable(test_crypto tests/test_crypto.c)
    target_link_libraries(test_crypto PRIVATE xmpp_auth)
    target_include_directories(test_crypto PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/tests
        ${CMAKE_CURRENT_SOURCE_DIR}/src)
    add_test(NAME xa_crypto COMMAND test_crypto)

    add_executable(test_policy_eval tests/test_policy_eval.c tests/test_util.c tests/fixture.c)
    target_link_libraries(test_policy_eval PRIVATE xmpp_auth xmpp_sqlite)
    target_include_directories(test_policy_eval PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/tests
        ${CMAKE_CURRENT_SOURCE_DIR}/src)
    target_compile_definitions(test_policy_eval PRIVATE XA_TESTING)
    if(NOT WIN32)
        target_link_libraries(test_policy_eval PRIVATE Threads::Threads)
    endif()
    add_test(NAME xa_policy_eval COMMAND test_policy_eval)

    add_executable(test_domains_settings
        tests/test_domains_settings.c tests/test_util.c tests/fixture.c)
    target_link_libraries(test_domains_settings PRIVATE xmpp_auth xmpp_sqlite)
    target_include_directories(test_domains_settings PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/tests
        ${CMAKE_CURRENT_SOURCE_DIR}/src)
    if(NOT WIN32)
        target_link_libraries(test_domains_settings PRIVATE Threads::Threads)
    endif()
    add_test(NAME xa_domains_settings COMMAND test_domains_settings)

    add_executable(test_accounts tests/test_accounts.c tests/test_util.c tests/fixture.c)
    target_link_libraries(test_accounts PRIVATE xmpp_auth xmpp_sqlite)
    target_include_directories(test_accounts PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/tests
        ${CMAKE_CURRENT_SOURCE_DIR}/src)
    if(NOT WIN32)
        target_link_libraries(test_accounts PRIVATE Threads::Threads)
    endif()
    add_test(NAME xa_accounts COMMAND test_accounts)

    add_executable(test_roles tests/test_roles.c tests/test_util.c tests/fixture.c)
    target_link_libraries(test_roles PRIVATE xmpp_auth xmpp_sqlite)
    target_include_directories(test_roles PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/tests
        ${CMAKE_CURRENT_SOURCE_DIR}/src)
    if(NOT WIN32)
        target_link_libraries(test_roles PRIVATE Threads::Threads)
    endif()
    add_test(NAME xa_roles COMMAND test_roles)

    add_executable(test_sanctions tests/test_sanctions.c tests/test_util.c tests/fixture.c)
    target_link_libraries(test_sanctions PRIVATE xmpp_auth xmpp_sqlite)
    target_include_directories(test_sanctions PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/tests
        ${CMAKE_CURRENT_SOURCE_DIR}/src)
    if(NOT WIN32)
        target_link_libraries(test_sanctions PRIVATE Threads::Threads)
    endif()
    add_test(NAME xa_sanctions COMMAND test_sanctions)

    add_executable(xa_process_helper tests/helpers/xa_process_helper.c)
    target_link_libraries(xa_process_helper PRIVATE xmpp_auth)

    add_executable(test_cache_freshness tests/test_cache_freshness.c tests/test_util.c)
    target_link_libraries(test_cache_freshness PRIVATE xmpp_auth xmpp_sqlite)
    target_include_directories(test_cache_freshness PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/tests
        ${CMAKE_CURRENT_SOURCE_DIR}/src)
    target_compile_definitions(test_cache_freshness PRIVATE
        XA_HELPER_PATH="$<TARGET_FILE:xa_process_helper>")
    add_dependencies(test_cache_freshness xa_process_helper)
    if(NOT WIN32)
        target_link_libraries(test_cache_freshness PRIVATE Threads::Threads)
    endif()
    add_test(NAME xa_cache_freshness COMMAND test_cache_freshness)

    add_executable(test_invitations
        tests/test_invitations.c tests/test_util.c tests/fixture.c)
    target_link_libraries(test_invitations PRIVATE xmpp_auth xmpp_sqlite xmpp_platform)
    target_include_directories(test_invitations PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/tests
        ${CMAKE_CURRENT_SOURCE_DIR}/src)
    if(NOT WIN32)
        target_link_libraries(test_invitations PRIVATE Threads::Threads)
    endif()
    add_test(NAME xa_invitations COMMAND test_invitations)

    add_executable(test_auth_helpers
        tests/test_auth_helpers.c tests/test_util.c tests/fixture.c)
    target_link_libraries(test_auth_helpers PRIVATE xmpp_auth xmpp_sqlite)
    target_include_directories(test_auth_helpers PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/tests
        ${CMAKE_CURRENT_SOURCE_DIR}/src)
    if(NOT WIN32)
        target_link_libraries(test_auth_helpers PRIVATE Threads::Threads)
    endif()
    add_test(NAME xa_auth_helpers COMMAND test_auth_helpers)

    add_executable(test_canonicalize tests/test_canonicalize.c tests/test_util.c tests/fixture.c)
    target_link_libraries(test_canonicalize PRIVATE xmpp_auth xmpp_sqlite)
    target_include_directories(test_canonicalize PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/tests
        ${CMAKE_CURRENT_SOURCE_DIR}/src)
    if(NOT WIN32)
        target_link_libraries(test_canonicalize PRIVATE Threads::Threads)
    endif()
    add_test(NAME xa_canonicalize COMMAND test_canonicalize)

    add_executable(test_audit tests/test_audit.c tests/test_util.c tests/fixture.c)
    target_link_libraries(test_audit PRIVATE xmpp_auth xmpp_sqlite)
    target_include_directories(test_audit PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/tests
        ${CMAKE_CURRENT_SOURCE_DIR}/src)
    if(NOT WIN32)
        target_link_libraries(test_audit PRIVATE Threads::Threads)
    endif()
    add_test(NAME xa_audit COMMAND test_audit)

    add_executable(test_audit_sweep
        tests/test_audit_sweep.c tests/test_util.c tests/fixture.c)
    target_link_libraries(test_audit_sweep PRIVATE xmpp_auth xmpp_sqlite)
    target_include_directories(test_audit_sweep PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/tests
        ${CMAKE_CURRENT_SOURCE_DIR}/src)
    if(NOT WIN32)
        target_link_libraries(test_audit_sweep PRIVATE Threads::Threads)
    endif()
    add_test(NAME xa_audit_sweep COMMAND test_audit_sweep)

    add_executable(test_internal tests/test_internal.c)
    target_link_libraries(test_internal PRIVATE xmpp_auth)
    target_include_directories(test_internal PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/tests
        ${CMAKE_CURRENT_SOURCE_DIR}/src)
    add_test(NAME xa_internal COMMAND test_internal)

    add_executable(test_xa_regionq_link tests/test_xa_regionq_link.c)
    target_link_libraries(test_xa_regionq_link PRIVATE xmpp_auth regionq)
    add_test(NAME xa_regionq_link COMMAND test_xa_regionq_link)

    foreach(xa_test_target IN ITEMS
        test_catalogue test_store_open test_crypto test_policy_eval
        test_domains_settings test_accounts test_roles test_sanctions
        xa_process_helper test_cache_freshness test_invitations
        test_auth_helpers test_canonicalize test_audit test_audit_sweep
        test_internal test_xa_regionq_link)
        xa_enable_warnings(${xa_test_target})
    endforeach()
endif()
