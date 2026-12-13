/**
 * @file      slb9670.c
 * @brief     SLB 9670 device lifecycle and shared read-only lookup tables.
 * @details   Defines shared @c .rodata lookup tables (@c SLB9670_LOCALITY_BASE,
 *            @c SLB9670_DIGEST_SIZE, @c SLB9670_BIT_MASK) and implements
 *            hardware reset sequencing, locality 0 bring-up, DID/VID probing,
 *            and secure context teardown.
 *
 * @copyright (C) 2026 Manoel Augusto de Souza Serafim - Core Labs
 *            All rights reserved.
 *
 * @author    Manoel Serafim
 * @email     manoel.serafim@proton.me
 * @github    https://github.com/manoel-serafim
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#include "slb9670/slb9670.h"
#include "auxiliary/memory.h"
#include "define.h"

/**
 * @brief        Precomputed 24-bit SPI PTP locality base addresses (0..4).
 * @optimization [OPT-S_0] O(1) array indexing replaces runtime bit shifts.
 */
const uint32_t SLB9670_LOCALITY_BASE[SLB9670_LOCALITY_MAX + 1U] = {
    0x00D40000UL,
    0x00D41000UL,
    0x00D42000UL,
    0x00D43000UL,
    0x00D44000UL
};

/**
 * @brief        Direct @c TPM_ALG_ID -> digest byte length lookup table.
 * @optimization [OPT-S_0] Replaces switch/function dispatch with 14-byte LUT.
 */
const uint8_t SLB9670_DIGEST_SIZE[SLB9670_DIGEST_SIZE_TABLE_LEN] = {
    [SLB9670_ALG_SHA1] = SLB9670_SHA1_DIGEST_SIZE,
    [SLB9670_ALG_SHA256] = SLB9670_SHA256_DIGEST_SIZE,
    [SLB9670_ALG_SHA384] = SLB9670_SHA384_DIGEST_SIZE,
    [SLB9670_ALG_SHA512] = SLB9670_SHA512_DIGEST_SIZE
};

/**
 * @brief        Direct 3-bit index -> single-bit byte mask lookup table.
 * @optimization [OPT-S_0] Replaces variable bit shifts in PCR selection.
 */
const uint8_t SLB9670_BIT_MASK[8U] = {
    0x01U, 0x02U, 0x04U, 0x08U, 0x10U, 0x20U, 0x40U, 0x80U
};

slb9670_status_t SLB9670_hardware_reset(const slb9670_context_t *ctx)
{
    if (ctx == NULL)
    {
        return SLB9670_ERR_NULL_PTR;
    }

    if (ctx->ops.reset_set == NULL)
    {
        return SLB9670_OK;
    }

    ctx->ops.reset_set(ctx->user_ctx, 0U);
    if (ctx->ops.delay_us != NULL)
    {
        ctx->ops.delay_us(ctx->user_ctx, SLB9670_RESET_PULSE_US_DEF);
    }

    ctx->ops.reset_set(ctx->user_ctx, 1U);
    if (ctx->ops.delay_us != NULL)
    {
        ctx->ops.delay_us(ctx->user_ctx, SLB9670_BOOT_DELAY_US_DEF);
    }

    return SLB9670_OK;
}

slb9670_status_t SLB9670_init(slb9670_context_t *ctx,
                              const slb9670_spi_ops_t *ops,
                              void *user_ctx)
{
    slb9670_status_t status;

    if ((ctx == NULL) || (ops == NULL) ||
        (ops->transfer == NULL) || (ops->cs_assert == NULL) || (ops->cs_deassert == NULL))
    {
        return SLB9670_ERR_NULL_PTR;
    }

    SLB9670_AUX_MEMORY_zeroize(ctx, (uint32_t) sizeof(*ctx));

    ctx->ops = *ops;
    ctx->user_ctx = user_ctx;
    ctx->locality = 0U;
    ctx->loc_base = SLB9670_LOCALITY_BASE[0U];

    status = SLB9670_hardware_reset(ctx);
    if (status != SLB9670_OK)
    {
        return status;
    }

    status = SLB9670_TIS_request_locality(ctx, 0U);
    if (status != SLB9670_OK)
    {
        return status;
    }

    status = SLB9670_TIS_probe(ctx, NULL, NULL);
    if (status != SLB9670_OK)
    {
        (void) SLB9670_TIS_relinquish_locality(ctx, 0U);
        return status;
    }

    ctx->initialized = 1U;
    return SLB9670_OK;
}

slb9670_status_t SLB9670_deinit(slb9670_context_t *ctx)
{
    slb9670_status_t status = SLB9670_OK;

    if (ctx == NULL)
    {
        return SLB9670_ERR_NULL_PTR;
    }

    if (ctx->initialized != 0U)
    {
        status = SLB9670_TIS_relinquish_locality(ctx, ctx->locality);
    }

    SLB9670_AUX_MEMORY_zeroize(ctx, (uint32_t) sizeof(*ctx));
    return status;
}

uint32_t SLB9670_last_tpm_rc(const slb9670_context_t *ctx)
{
    if (ctx == NULL)
    {
        return SLB9670_TPM_RC_FAILURE;
    }

    return ctx->last_tpm_rc;
}
