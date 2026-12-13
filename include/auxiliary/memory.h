/**
 * @file      memory.h
 * @brief     Auxiliary bare-metal memory primitives.
 * @details   Declares freestanding memory copy, fill, volatile zeroization,
 *            and constant-time comparison operations without requiring libc.
 *
 * @copyright (C) 2026 Manoel Augusto de Souza Serafim - Core Labs
 *            All rights reserved.
 *
 * @author    Manoel Serafim
 * @email     manoel.serafim@proton.me
 * @github    https://github.com/manoel-serafim
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#ifndef SLB9670_AUX_MEMORY_H_
#define SLB9670_AUX_MEMORY_H_

#include "standard/types.h"

/**
 * @brief      Copy @p length bytes from @p source to @p destination.
 * @details    Freestanding byte-wise copy for non-overlapping regions.
 *
 * @param[out] destination Target buffer (must be non-NULL when @p length > 0).
 * @param[in]  source      Source buffer (must be non-NULL when @p length > 0).
 * @param[in]  length      Number of bytes to copy.
 */
void SLB9670_AUX_MEMORY_copy(uint8_t * restrict destination,
                             const uint8_t * restrict source,
                             uint32_t length);

/**
 * @brief      Fill @p length bytes of @p destination with @p value.
 *
 * @param[out] destination Target buffer (must be non-NULL when @p length > 0).
 * @param[in]  value       Byte value to write.
 * @param[in]  length      Number of bytes to fill.
 */
void SLB9670_AUX_MEMORY_set(uint8_t *destination,
                            uint8_t value,
                            uint32_t length);

/**
 * @brief      Zeroize @p length bytes of @p destination using volatile stores.
 * @details    Prevents dead-store elimination by optimizing compilers so that
 *             sensitive security parameters (keys, auth secrets, command
 *             buffers) are reliably cleared prior to returning.
 *
 * @see        ISO/IEC 19790:2012 Section 7.9.7
 *
 * @param[out] destination Target buffer to zeroize.
 * @param[in]  length      Number of bytes to clear.
 */
void SLB9670_AUX_MEMORY_zeroize(void *destination,
                                uint32_t length);

/**
 * @brief      Constant-time equality comparison over @p length bytes.
 * @details    Accumulates bitwise XOR differences across all bytes without
 *             short-circuiting, avoiding timing side channels when comparing
 *             digests or authorization values.
 *
 * @param[in]  lhs    First buffer.
 * @param[in]  rhs    Second buffer.
 * @param[in]  length Number of bytes to compare.
 * @return     0 if all bytes match, non-zero otherwise.
 */
uint32_t SLB9670_AUX_MEMORY_compare_ct(const uint8_t *lhs,
                                       const uint8_t *rhs,
                                       uint32_t length);

#endif /* SLB9670_AUX_MEMORY_H_ */
