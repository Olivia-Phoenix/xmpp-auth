cmake_minimum_required(VERSION 3.16)
project(xmpp_auth VERSION 0.1.0 LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

option(XA_WARNINGS "Enable compiler warnings" ON)
option(XA_WARNINGS_AS_ERRORS "Treat compiler warnings as errors" OFF)
option(XA_BUILD_TESTS "Build the test suite" ON)

if(XA_WARNINGS)
    if(MSVC)
        add_compile_options(/W4)
    else()
        add_compile_options(-Wall -Wextra -Wpedantic)
    endif()
endif()

if(XA_WARNINGS_AS_ERRORS)
    if(MSVC)
        add_compile_options(/WX)
    else()
        add_compile_options(-Werror)
    endif()
endif()

add_library(xmpp_auth STATIC
    src/xa_util.c
    src/catalogue.c)
target_include_directories(xmpp_auth PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:include>)
target_include_directories(xmpp_auth PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src)

if(XA_BUILD_TESTS)
    enable_testing()

    add_executable(test_catalogue tests/test_catalogue.c)
    target_link_libraries(test_catalogue PRIVATE xmpp_auth)
    target_include_directories(test_catalogue PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/tests)
    add_test(NAME xa_catalogue COMMAND test_catalogue)
endif()
