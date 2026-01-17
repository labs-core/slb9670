/**
 * @file      slb9670.c
 * @brief     SLB 9670 device lifecycle (reset, init, deinit, diagnostics).
 * @details   Implements top-level initialization, hardware reset sequencing,
 *            locality 0 bring-up, DID/VID probing, and secure context teardown.
 *
 * @copyright (C) Core Labs
 *            All rights reserved.
 *
 * @author    Manoel Serafim
 * @email     manoel.serafim@proton.me
 * @github    https://github.com/manoel-serafim
 * SPDX-License-Identifier: GPL-3.0
 */

#include "slb9670/slb9670.h"
#include "auxiliary/memory.h"
#include "define.h"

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
