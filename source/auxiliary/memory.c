/**
 * @file      memory.c
 * @brief     Freestanding bare-metal memory primitives.
 * @details   Implements word-accelerated deterministic copy, fill, volatile
 *            zeroization, and constant-time comparison without depending on C
 *            standard library routines.
 *
 * @optimization [OPT-S_1] Aligned 32-bit word loops with 4x (16-byte) unrolled
 *               bulk strides reduce bus cycles and loop-control overhead by up
 *               to 4x on 32-bit embedded targets (ARM, RISC-V, TriCore) while
 *               preserving arbitrary byte alignment via a tight tail loop.
 *
 * @copyright (C) 2026 Manoel Augusto de Souza Serafim - Core Labs
 *            All rights reserved.
 *
 * @author    Manoel Serafim
 * @email     manoel.serafim@proton.me
 * @github    https://github.com/manoel-serafim
 * SPDX-License-Identifier: AGPL-3.0-or-later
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
    register uint32_t rem = length;

    if ((destination == NULL) || (source == NULL) || (rem == 0U))
    {
        return;
    }

    /**
     * @internal
     * @optimization [OPT-S_1] Word-width 16-byte / 4-byte fast path when both
     *               pointers share 4-byte alignment.
     */
    if (((((uintptr_t) destination) | ((uintptr_t) source)) & 3U) == 0U)
    {
        uint32_t * restrict dw = (uint32_t *) __builtin_assume_aligned(destination, sizeof(uint32_t));
        const uint32_t * restrict sw = (const uint32_t *) __builtin_assume_aligned(source, sizeof(uint32_t));

        while (rem >= 16U)
        {
            dw[0U] = sw[0U];
            dw[1U] = sw[1U];
            dw[2U] = sw[2U];
            dw[3U] = sw[3U];
            dw += 4U;
            sw += 4U;
            rem -= 16U;
        }

        while (rem >= 4U)
        {
            *dw++ = *sw++;
            rem -= 4U;
        }

        destination = (uint8_t *) dw;
        source = (const uint8_t *) sw;
    }

    while (rem > 0U)
    {
        *destination++ = *source++;
        --rem;
    }
}

SLB9670_ATTR_NOINLINE
void SLB9670_AUX_MEMORY_set(uint8_t *destination,
                            const uint8_t value,
                            const uint32_t length)
{
    register uint32_t rem = length;

    if ((destination == NULL) || (rem == 0U))
    {
        return;
    }

    if ((((uintptr_t) destination) & 3U) == 0U)
    {
        register uint32_t word = (uint32_t) value * 0x01010101UL;
        uint32_t *dw = (uint32_t *) __builtin_assume_aligned(destination, sizeof(uint32_t));

        while (rem >= 16U)
        {
            dw[0U] = word;
            dw[1U] = word;
            dw[2U] = word;
            dw[3U] = word;
            dw += 4U;
            rem -= 16U;
        }

        while (rem >= 4U)
        {
            *dw++ = word;
            rem -= 4U;
        }

        destination = (uint8_t *) dw;
    }

    while (rem > 0U)
    {
        *destination++ = value;
        --rem;
    }
}

SLB9670_ATTR_NOINLINE
void SLB9670_AUX_MEMORY_zeroize(void *destination,
                                const uint32_t length)
{
    register uint32_t rem = length;
    uint8_t *raw = (uint8_t *) destination;
    SLB9670_ATTR_VOLATILE uint8_t *ptr = (SLB9670_ATTR_VOLATILE uint8_t *) raw;

    if ((raw == NULL) || (rem == 0U))
    {
        return;
    }

    /**
     * @internal
     * @optimization [OPT-S_1] Volatile 32-bit word zeroization with 16-byte
     *               unrolled stride; prevents dead-store elimination per
     *               FIPS 140-3 Section 9.7 while reducing bus writes 4x.
     */
    while ((rem > 0U) && ((((uintptr_t) raw) & 3U) != 0U))
    {
        *ptr++ = 0U;
        ++raw;
        --rem;
    }

    if (rem >= 4U)
    {
        SLB9670_ATTR_VOLATILE uint32_t *dw =
            (SLB9670_ATTR_VOLATILE uint32_t *) __builtin_assume_aligned(raw, sizeof(uint32_t));

        while (rem >= 16U)
        {
            dw[0U] = 0UL;
            dw[1U] = 0UL;
            dw[2U] = 0UL;
            dw[3U] = 0UL;
            dw += 4U;
            rem -= 16U;
        }

        while (rem >= 4U)
        {
            *dw++ = 0UL;
            rem -= 4U;
        }

        ptr = (SLB9670_ATTR_VOLATILE uint8_t *) dw;
    }

    while (rem > 0U)
    {
        *ptr++ = 0U;
        --rem;
    }
}

SLB9670_ATTR_NOINLINE
uint32_t SLB9670_AUX_MEMORY_compare_ct(const uint8_t *lhs,
                                       const uint8_t *rhs,
                                       const uint32_t length)
{
    register uint32_t diff = 0U;
    register uint32_t rem = length;

    if ((lhs == NULL) || (rhs == NULL))
    {
        return 1U;
    }

    if (((((uintptr_t) lhs) | ((uintptr_t) rhs)) & 3U) == 0U)
    {
        const uint32_t *lw = (const uint32_t *) __builtin_assume_aligned(lhs, sizeof(uint32_t));
        const uint32_t *rw = (const uint32_t *) __builtin_assume_aligned(rhs, sizeof(uint32_t));

        while (rem >= 4U)
        {
            diff |= (*lw++ ^ *rw++);
            rem -= 4U;
        }

        lhs = (const uint8_t *) lw;
        rhs = (const uint8_t *) rw;
    }

    while (rem > 0U)
    {
        diff |= (uint32_t) (*lhs++ ^ *rhs++);
        --rem;
    }

    return diff;
}
