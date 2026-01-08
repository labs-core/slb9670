/**
 * @file      memory.c
 * @brief     Freestanding bare-metal memory primitives.
 * @details   Implements deterministic byte copy, fill, volatile zeroization,
 *            and constant-time comparison without depending on C standard
 *            library routines.
 *
 * @copyright (C) Core Labs
 *            All rights reserved.
 *
 * @author    Manoel Serafim
 * @email     manoel.serafim@proton.me
 * @github    https://github.com/manoel-serafim
 * SPDX-License-Identifier: GPL-3.0
 */

#include "auxiliary/memory.h"
#include "define.h"
#include "macro.h"
#include "standard/types.h"

SLB9670_ATTR_NOINLINE
void SLB9670_AUX_MEMORY_copy(uint8_t * restrict destination,
                             const uint8_t * restrict source,
                             const uint32_t length)
{
    uint32_t idx;

    if ((destination == NULL) || (source == NULL))
    {
        return;
    }

    for (idx = 0U; idx < length; ++idx)
    {
        destination[idx] = source[idx];
    }
}

SLB9670_ATTR_NOINLINE
void SLB9670_AUX_MEMORY_set(uint8_t *destination,
                            const uint8_t value,
                            const uint32_t length)
{
    uint32_t idx;

    if (destination == NULL)
    {
        return;
    }

    for (idx = 0U; idx < length; ++idx)
    {
        destination[idx] = value;
    }
}

SLB9670_ATTR_NOINLINE
void SLB9670_AUX_MEMORY_zeroize(void *destination,
                                const uint32_t length)
{
    SLB9670_ATTR_VOLATILE uint8_t *ptr = (SLB9670_ATTR_VOLATILE uint8_t *) destination;
    uint32_t idx;

    if (ptr == NULL)
    {
        return;
    }

    for (idx = 0U; idx < length; ++idx)
    {
        ptr[idx] = 0U;
    }
}

SLB9670_ATTR_NOINLINE
uint32_t SLB9670_AUX_MEMORY_compare_ct(const uint8_t *lhs,
                                       const uint8_t *rhs,
                                       const uint32_t length)
{
    uint32_t diff = 0U;
    uint32_t idx;

    if ((lhs == NULL) || (rhs == NULL))
    {
        return 1U;
    }

    for (idx = 0U; idx < length; ++idx)
    {
        diff |= (uint32_t) (lhs[idx] ^ rhs[idx]);
    }

    return diff;
}
