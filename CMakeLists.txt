# Copyright (C) 2026 Manoel Augusto de Souza Serafim - Core Labs
# SPDX-License-Identifier: AGPL-3.0-or-later

cmake_minimum_required(VERSION 3.25)

if(NOT DEFINED CMAKE_C_COMPILER AND NOT DEFINED ENV{CC})
    set(CMAKE_C_COMPILER clang)
endif()
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

project(SLB9670
    VERSION     0.1.0
    LANGUAGES   C
    DESCRIPTION "Bare-metal C11 SPI driver for Infineon OPTIGA TPM SLB 9670"
)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

set(SOURCE_DIR  ${CMAKE_SOURCE_DIR}/source)
set(INCLUDE_DIR ${CMAKE_SOURCE_DIR}/include)
set(TEST_DIR    ${CMAKE_SOURCE_DIR}/test)

set(PROJECT_COMMON_WARNINGS
    -Wall
    -Wextra
    -Werror
    -pedantic
    -Waddress
    -Warray-bounds
    -Wcast-align
    -Wcast-qual
    -Wbad-function-cast
    -Wconversion
    -Wdouble-promotion
    -Wformat=2
    -Wimplicit-function-declaration
    -Wimplicit-fallthrough
    -Wmissing-declarations
    -Wmissing-prototypes
    -Wnull-dereference
    -Wpointer-arith
    -Wsign-compare
    -Wstrict-aliasing
    -Wstrict-overflow=2
    -Wstrict-prototypes
    -Wswitch-default
    -Wswitch-enum
    -Wundef
    -Wuninitialized
    -Wunused-macros
    -Wunused-variable
    -Wvla
    -Wfloat-equal
    -Wcast-function-type
    -Wold-style-definition
)

if(CMAKE_C_COMPILER_ID MATCHES "Clang")
    set(PROJECT_COMPILER_WARNINGS
        -Wmissing-variable-declarations
        -Wreserved-identifier
        -Wcomma
        -Wassign-enum
        -Wshadow-all
        -Wunreachable-code-aggressive
        -Wunreachable-code
        -Wmissing-noreturn
        -Wdisabled-macro-expansion
        -Wextra-semi
        -Wnewline-eof
        -Wshift-sign-overflow
        -Wloop-analysis
    )
    set(PROJECT_COMPILER_FLAGS
        -fno-gnu-keywords
    )
else()
    set(PROJECT_COMPILER_WARNINGS
        -Wshadow
        -Wlogical-op
        -Wduplicated-cond
        -Wduplicated-branches
    )
    set(PROJECT_COMPILER_FLAGS "")
endif()

set(PROJECT_WARNINGS
    ${PROJECT_COMMON_WARNINGS}
    ${PROJECT_COMPILER_WARNINGS}
)

set(PROJECT_COMPILE_OPTIONS
    -std=c11
    ${PROJECT_COMPILER_FLAGS}
    -fsigned-char
    -fno-short-enums
    -fno-strict-aliasing
    -fwrapv
    -fno-delete-null-pointer-checks
    -fno-strict-overflow
    -fno-common
    -fno-exceptions
    -fno-unwind-tables
    -fno-asynchronous-unwind-tables
    -fdiagnostics-show-option
)

file(GLOB_RECURSE SOURCES_C CONFIGURE_DEPENDS ${SOURCE_DIR}/*.c)
file(GLOB_RECURSE HEADERS   CONFIGURE_DEPENDS ${INCLUDE_DIR}/*.h)

if(SOURCES_C)
    add_library(slb9670 STATIC ${SOURCES_C})
    target_include_directories(slb9670 PUBLIC ${INCLUDE_DIR})
    target_compile_options(slb9670 PRIVATE
        -ffreestanding
        -O2
        ${PROJECT_COMPILE_OPTIONS}
        ${PROJECT_WARNINGS}
    )
endif()

enable_testing()

file(GLOB_RECURSE TEST_SRCS_C CONFIGURE_DEPENDS ${TEST_DIR}/*.c)
if(TEST_SRCS_C AND SOURCES_C)
    add_executable(test_runner ${TEST_SRCS_C})
    target_include_directories(test_runner PRIVATE ${INCLUDE_DIR} ${TEST_DIR})
    target_compile_options(test_runner PRIVATE
        -O2
        ${PROJECT_COMPILE_OPTIONS}
        -Wall -Wextra -Werror -pedantic
    )
    target_link_libraries(test_runner PRIVATE slb9670)
    add_test(NAME slb9670_unit_tests COMMAND test_runner)
endif()

find_program(UNCRUSTIFY_EXE NAMES uncrustify)
if(UNCRUSTIFY_EXE AND SOURCES_C)
    add_custom_target(uncrustify
        COMMAND ${UNCRUSTIFY_EXE}
            -c ${CMAKE_SOURCE_DIR}/.uncrustify.cfg
            --replace --no-backup
            ${SOURCES_C} ${HEADERS}
        WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
        COMMENT "Formatting sources with uncrustify"
        VERBATIM
    )
endif()

find_program(CPPCHECK_EXE NAMES cppcheck)
if(CPPCHECK_EXE AND SOURCES_C)
    add_custom_target(cppcheck
        COMMAND ${CPPCHECK_EXE}
            --language=c --std=c11
            --force -q
            --enable=all
            --inline-suppr
            --error-exitcode=1
            --template=gcc
            --suppress=checkersReport
            --suppress=unusedFunction
            -I ${INCLUDE_DIR}
            -I ${SOURCE_DIR}/slb9670
            ${SOURCES_C}
        WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
        COMMENT "Running cppcheck static analysis"
        VERBATIM
    )
endif()

find_program(DOXYGEN_EXE NAMES doxygen)
if(DOXYGEN_EXE)
    add_custom_target(docs
        COMMAND ${DOXYGEN_EXE} ${CMAKE_SOURCE_DIR}/Doxyfile
        WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
        COMMENT "Generating documentation with Doxygen"
        VERBATIM
    )
endif()
