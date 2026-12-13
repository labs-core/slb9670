/**
 * @file      macro.h
 * @brief     Compiler attribute and abstraction macros.
 * @details   Defines attribute macros for function inlining, noinline,
 *            noreturn, volatile semantics, and compile-time parameter
 *            discard across GCC and Clang toolchains.
 *
 * @copyright (C) 2026 Manoel Augusto de Souza Serafim - Core Labs
 *            All rights reserved.
 *
 * @author    Manoel Serafim
 * @email     manoel.serafim@proton.me
 * @github    https://github.com/manoel-serafim
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#ifndef SLB9670_MACRO_H_
#define SLB9670_MACRO_H_

/**
 * @brief      Force the compiler to always inline the decorated function.
 * @details    Mandates inlining on performance-critical marshaling and
 *             bit-manipulation helpers. Includes @c inline as required by
 *             GCC/Clang when using @c always_inline.
 */
#define SLB9670_ATTR_INLINE inline __attribute__((always_inline))

/**
 * @brief      Prevent the compiler from inlining the decorated function.
 * @details    Applied to functions whose call sites must remain distinct in
 *             the binary to bound code-size growth in constrained targets.
 */
#define SLB9670_ATTR_NOINLINE __attribute__((noinline))

/**
 * @brief      Volatile qualifier to prevent compiler dead-store elimination.
 * @details    Used for zeroization of sensitive security parameters (SSPs)
 *             such as authorization values, keys, and command/response buffers.
 */
#define SLB9670_ATTR_VOLATILE volatile

/**
 * @brief      Indicates to the compiler that the decorated function does not return.
 * @details    Applied to safety-critical fault handlers and fatal error traps.
 */
#define SLB9670_ATTR_NORETURN _Noreturn

/**
 * @brief      Explicitly suppress unused-parameter diagnostics.
 */
#define SLB9670_UNUSED(x) ((void) (x))

#endif /* SLB9670_MACRO_H_ */
