/**
 * @file      tis.c
 * @brief     TIS/PTP FIFO state-machine implementation for the SLB 9670.
 * @details   Implements locality request/relinquish/seize, status polling,
 *            burst-count aware FIFO command transmission, response reception,
 *            and DID/VID/TPM2-family verification per TCG PC Client PTP v1.05.
 *
 * @see       TCG PC Client PTP Specification v1.05 Section 5.5
 *
 * @copyright (C) Core Labs
 *            All rights reserved.
 *
 * @author    Manoel Serafim
 * @email     manoel.serafim@proton.me
 * @github    https://github.com/manoel-serafim
 * SPDX-License-Identifier: GPL-3.0
 */

#include "slb9670/tis.h"
#include "auxiliary/endian.h"
#include "define.h"
#include "macro.h"
#include "slb9670/registers.h"
#include "slb9670/set.h"

/**
 * @internal
 * @brief Compute polling iteration ceiling from a millisecond timeout budget.
 */
static SLB9670_ATTR_INLINE uint32_t SLB9670_TIS_timeout_iters(const uint32_t timeout_ms)
{
    uint32_t iters = (timeout_ms * 1000U) / SLB9670_POLL_INTERVAL_US_DEF;

    return (iters > 0U) ? iters : 1U;
}

/**
 * @internal
 * @brief Invoke optional platform microsecond delay callback.
 */
static SLB9670_ATTR_INLINE void SLB9670_TIS_poll_delay(const slb9670_context_t *ctx)
{
    if (ctx->ops.delay_us != NULL)
    {
        ctx->ops.delay_us(ctx->user_ctx, SLB9670_POLL_INTERVAL_US_DEF);
    }
}

/**
 * @internal
 * @brief Poll @c TPM_STS until @c burstCount is non-zero or short timeout expires.
 */
static slb9670_status_t SLB9670_TIS_wait_burst_count(const slb9670_context_t *ctx,
                                                     uint32_t *burst_out)
{
    uint32_t max_iters = SLB9670_TIS_timeout_iters(SLB9670_TIMEOUT_SHORT_MS_DEF);
    uint32_t iter;
    uint32_t sts = 0U;
    uint32_t burst;
    slb9670_status_t status;

    for (iter = 0U; iter < max_iters; ++iter)
    {
        status = SLB9670_TIS_read_status(ctx, &sts);
        if (status != SLB9670_OK)
        {
            return status;
        }

        burst = (sts & SLB9670_STS_BURST_COUNT_MASK) >> SLB9670_STS_BURST_COUNT_SHIFT;
        if (burst > 0U)
        {
            *burst_out = burst;
            return SLB9670_OK;
        }

        SLB9670_TIS_poll_delay(ctx);
    }

    return SLB9670_ERR_TIMEOUT;
}

/**
 * @internal
 * @brief Poll @c TPM_STS until @p mask bits equal @p expected or timeout expires.
 */
static slb9670_status_t SLB9670_TIS_wait_status_bits(const slb9670_context_t *ctx,
                                                     const uint32_t mask,
                                                     const uint32_t expected,
                                                     const uint32_t timeout_ms,
                                                     uint32_t *sts_out)
{
    uint32_t max_iters = SLB9670_TIS_timeout_iters(timeout_ms);
    uint32_t iter;
    uint32_t sts = 0U;
    slb9670_status_t status;

    for (iter = 0U; iter < max_iters; ++iter)
    {
        status = SLB9670_TIS_read_status(ctx, &sts);
        if (status != SLB9670_OK)
        {
            return status;
        }

        if ((sts & mask) == expected)
        {
            if (sts_out != NULL)
            {
                *sts_out = sts;
            }
            return SLB9670_OK;
        }

        SLB9670_TIS_poll_delay(ctx);
    }

    return SLB9670_ERR_TIMEOUT;
}

slb9670_status_t SLB9670_TIS_request_locality(slb9670_context_t *ctx,
                                              const uint8_t locality)
{
    uint32_t addr;
    uint32_t max_iters;
    uint32_t iter;
    uint8_t access = 0U;
    slb9670_status_t status;

    if (ctx == NULL)
    {
        return SLB9670_ERR_NULL_PTR;
    }

    if (locality > SLB9670_LOCALITY_MAX)
    {
        return SLB9670_ERR_INVALID_ARG;
    }

    addr = SLB9670_REG_ADDR(locality, SLB9670_REG_ACCESS);

    status = SLB9670_SPI_read_u8(&ctx->ops, ctx->user_ctx, addr, &access);
    if (status != SLB9670_OK)
    {
        return status;
    }

    if ((access & (SLB9670_ACCESS_VALID | SLB9670_ACCESS_ACTIVE_LOCALITY)) ==
        (SLB9670_ACCESS_VALID | SLB9670_ACCESS_ACTIVE_LOCALITY))
    {
        ctx->locality = locality;
        return SLB9670_OK;
    }

    status = SLB9670_SPI_write_u8(&ctx->ops, ctx->user_ctx, addr, SLB9670_ACCESS_REQUEST_USE);
    if (status != SLB9670_OK)
    {
        return status;
    }

    max_iters = SLB9670_TIS_timeout_iters(SLB9670_TIMEOUT_SHORT_MS_DEF);
    for (iter = 0U; iter < max_iters; ++iter)
    {
        status = SLB9670_SPI_read_u8(&ctx->ops, ctx->user_ctx, addr, &access);
        if (status != SLB9670_OK)
        {
            return status;
        }

        if ((access & (SLB9670_ACCESS_VALID | SLB9670_ACCESS_ACTIVE_LOCALITY)) ==
            (SLB9670_ACCESS_VALID | SLB9670_ACCESS_ACTIVE_LOCALITY))
        {
            ctx->locality = locality;
            return SLB9670_OK;
        }

        SLB9670_TIS_poll_delay(ctx);
    }

    return SLB9670_ERR_LOCALITY;
}

slb9670_status_t SLB9670_TIS_relinquish_locality(slb9670_context_t *ctx,
                                                 const uint8_t locality)
{
    uint32_t addr;

    if (ctx == NULL)
    {
        return SLB9670_ERR_NULL_PTR;
    }

    if (locality > SLB9670_LOCALITY_MAX)
    {
        return SLB9670_ERR_INVALID_ARG;
    }

    addr = SLB9670_REG_ADDR(locality, SLB9670_REG_ACCESS);

    return SLB9670_SPI_write_u8(&ctx->ops, ctx->user_ctx, addr, SLB9670_ACCESS_ACTIVE_LOCALITY);
}

slb9670_status_t SLB9670_TIS_seize_locality(slb9670_context_t *ctx,
                                            const uint8_t locality)
{
    uint32_t addr;
    uint32_t max_iters;
    uint32_t iter;
    uint8_t access = 0U;
    slb9670_status_t status;

    if (ctx == NULL)
    {
        return SLB9670_ERR_NULL_PTR;
    }

    if ((locality == 0U) || (locality > SLB9670_LOCALITY_MAX))
    {
        return SLB9670_ERR_INVALID_ARG;
    }

    addr = SLB9670_REG_ADDR(locality, SLB9670_REG_ACCESS);

    status = SLB9670_SPI_write_u8(&ctx->ops, ctx->user_ctx, addr, SLB9670_ACCESS_SEIZE);
    if (status != SLB9670_OK)
    {
        return status;
    }

    max_iters = SLB9670_TIS_timeout_iters(SLB9670_TIMEOUT_SHORT_MS_DEF);
    for (iter = 0U; iter < max_iters; ++iter)
    {
        status = SLB9670_SPI_read_u8(&ctx->ops, ctx->user_ctx, addr, &access);
        if (status != SLB9670_OK)
        {
            return status;
        }

        if ((access & (SLB9670_ACCESS_VALID | SLB9670_ACCESS_ACTIVE_LOCALITY)) ==
            (SLB9670_ACCESS_VALID | SLB9670_ACCESS_ACTIVE_LOCALITY))
        {
            ctx->locality = locality;
            return SLB9670_OK;
        }

        SLB9670_TIS_poll_delay(ctx);
    }

    return SLB9670_ERR_LOCALITY;
}

slb9670_status_t SLB9670_TIS_read_status(const slb9670_context_t *ctx,
                                         uint32_t *sts_out)
{
    uint32_t addr;

    if ((ctx == NULL) || (sts_out == NULL))
    {
        return SLB9670_ERR_NULL_PTR;
    }

    addr = SLB9670_REG_ADDR(ctx->locality, SLB9670_REG_STS);

    return SLB9670_SPI_read_u32(&ctx->ops, ctx->user_ctx, addr, sts_out);
}

slb9670_status_t SLB9670_TIS_set_command_ready(const slb9670_context_t *ctx)
{
    uint32_t addr;
    uint32_t sts = 0U;
    slb9670_status_t status;

    if (ctx == NULL)
    {
        return SLB9670_ERR_NULL_PTR;
    }

    status = SLB9670_TIS_read_status(ctx, &sts);
    if (status != SLB9670_OK)
    {
        return status;
    }

    if ((sts & SLB9670_STS_COMMAND_READY) != 0U)
    {
        return SLB9670_OK;
    }

    addr = SLB9670_REG_ADDR(ctx->locality, SLB9670_REG_STS);
    status = SLB9670_SPI_write_u8(&ctx->ops, ctx->user_ctx, addr, (uint8_t) SLB9670_STS_COMMAND_READY);
    if (status != SLB9670_OK)
    {
        return status;
    }

    return SLB9670_TIS_wait_status_bits(ctx,
                                        SLB9670_STS_COMMAND_READY,
                                        SLB9670_STS_COMMAND_READY,
                                        SLB9670_TIMEOUT_SHORT_MS_DEF,
                                        NULL);
}

slb9670_status_t SLB9670_TIS_probe(slb9670_context_t *ctx,
                                   uint32_t *did_vid_out,
                                   uint8_t *rid_out)
{
    uint32_t did_vid = 0U;
    uint32_t intf_cap = 0U;
    uint32_t intf_id = 0U;
    uint32_t sts = 0U;
    uint8_t rid = 0U;
    slb9670_status_t status;

    if (ctx == NULL)
    {
        return SLB9670_ERR_NULL_PTR;
    }

    status = SLB9670_SPI_read_u32(&ctx->ops,
                                  ctx->user_ctx,
                                  SLB9670_REG_ADDR(ctx->locality, SLB9670_REG_DID_VID),
                                  &did_vid);
    if (status != SLB9670_OK)
    {
        return status;
    }

    status = SLB9670_SPI_read_u8(&ctx->ops,
                                 ctx->user_ctx,
                                 SLB9670_REG_ADDR(ctx->locality, SLB9670_REG_RID),
                                 &rid);
    if (status != SLB9670_OK)
    {
        return status;
    }

    status = SLB9670_SPI_read_u32(&ctx->ops,
                                  ctx->user_ctx,
                                  SLB9670_REG_ADDR(ctx->locality, SLB9670_REG_INTF_CAPABILITY),
                                  &intf_cap);
    if (status != SLB9670_OK)
    {
        return status;
    }

    status = SLB9670_SPI_read_u32(&ctx->ops,
                                  ctx->user_ctx,
                                  SLB9670_REG_ADDR(ctx->locality, SLB9670_REG_INTERFACE_ID),
                                  &intf_id);
    if (status != SLB9670_OK)
    {
        return status;
    }

    status = SLB9670_TIS_read_status(ctx, &sts);
    if (status != SLB9670_OK)
    {
        return status;
    }

    ctx->did_vid = did_vid;
    ctx->revision_id = rid;
    ctx->intf_capability = intf_cap;
    ctx->interface_id = intf_id;

    if (did_vid_out != NULL)
    {
        *did_vid_out = did_vid;
    }
    if (rid_out != NULL)
    {
        *rid_out = rid;
    }

#ifdef SLB9670_VERIFY_DID_VID_DEF
    if (did_vid != SLB9670_DID_VID_EXPECTED)
    {
        return SLB9670_ERR_DEVICE_ID;
    }
#endif /* SLB9670_VERIFY_DID_VID_DEF */

    if (((sts & SLB9670_STS_FAMILY_MASK) >> SLB9670_STS_FAMILY_SHIFT) != SLB9670_STS_FAMILY_TPM2)
    {
        return SLB9670_ERR_TPM_FAMILY;
    }

    return SLB9670_OK;
}

slb9670_status_t SLB9670_TIS_send_command(const slb9670_context_t *ctx,
                                          const uint8_t *cmd,
                                          const uint32_t cmd_len)
{
    uint32_t fifo_addr;
    uint32_t sts_addr;
    uint32_t offset = 0U;
    uint32_t burst = 0U;
    uint32_t chunk;
    uint32_t sts = 0U;
    slb9670_status_t status;

    if ((ctx == NULL) || (cmd == NULL))
    {
        return SLB9670_ERR_NULL_PTR;
    }

    if (cmd_len < 10U)
    {
        return SLB9670_ERR_INVALID_ARG;
    }

    status = SLB9670_TIS_set_command_ready(ctx);
    if (status != SLB9670_OK)
    {
        return status;
    }

    fifo_addr = SLB9670_REG_ADDR(ctx->locality, SLB9670_REG_DATA_FIFO);
    sts_addr = SLB9670_REG_ADDR(ctx->locality, SLB9670_REG_STS);

    /**
     * @internal
     * @ref   TCG PC Client PTP v1.05 Section 5.5.2.5
     * @brief Write bytes [0 .. cmd_len - 2] respecting TPM_STS.burstCount,
     *        leaving the final byte to verify Expect transitions 1 -> 0.
     */
    while (offset < (cmd_len - 1U))
    {
        status = SLB9670_TIS_wait_burst_count(ctx, &burst);
        if (status != SLB9670_OK)
        {
            return status;
        }

        chunk = (cmd_len - 1U) - offset;
        if (chunk > burst)
        {
            chunk = burst;
        }
        if (chunk > SLB9670_SPI_MAX_XFER_SIZE)
        {
            chunk = SLB9670_SPI_MAX_XFER_SIZE;
        }

        status = SLB9670_SPI_write_bytes(&ctx->ops, ctx->user_ctx, fifo_addr, &cmd[offset], chunk);
        if (status != SLB9670_OK)
        {
            return status;
        }

        offset += chunk;
    }

    status = SLB9670_TIS_wait_status_bits(ctx,
                                          SLB9670_STS_VALID,
                                          SLB9670_STS_VALID,
                                          SLB9670_TIMEOUT_SHORT_MS_DEF,
                                          &sts);
    if (status != SLB9670_OK)
    {
        return status;
    }

    if ((sts & SLB9670_STS_DATA_EXPECT) == 0U)
    {
        return SLB9670_ERR_PROTOCOL;
    }

    status = SLB9670_SPI_write_bytes(&ctx->ops, ctx->user_ctx, fifo_addr, &cmd[cmd_len - 1U], 1U);
    if (status != SLB9670_OK)
    {
        return status;
    }

    status = SLB9670_TIS_wait_status_bits(ctx,
                                          SLB9670_STS_VALID,
                                          SLB9670_STS_VALID,
                                          SLB9670_TIMEOUT_SHORT_MS_DEF,
                                          &sts);
    if (status != SLB9670_OK)
    {
        return status;
    }

    if ((sts & SLB9670_STS_DATA_EXPECT) != 0U)
    {
        return SLB9670_ERR_PROTOCOL;
    }

    return SLB9670_SPI_write_u8(&ctx->ops, ctx->user_ctx, sts_addr, (uint8_t) SLB9670_STS_TPM_GO);
}

slb9670_status_t SLB9670_TIS_recv_response(slb9670_context_t *ctx,
                                           uint8_t *rsp,
                                           const uint32_t rsp_cap,
                                           uint32_t *rsp_len_out)
{
    uint32_t fifo_addr;
    uint32_t sts_addr;
    uint32_t expected_len;
    uint32_t offset = 0U;
    uint32_t burst = 0U;
    uint32_t chunk;
    slb9670_status_t status;

    if ((ctx == NULL) || (rsp == NULL) || (rsp_len_out == NULL))
    {
        return SLB9670_ERR_NULL_PTR;
    }

    if (rsp_cap < 10U)
    {
        return SLB9670_ERR_BUFFER_SMALL;
    }

    status = SLB9670_TIS_wait_status_bits(ctx,
                                          SLB9670_STS_VALID | SLB9670_STS_DATA_AVAIL,
                                          SLB9670_STS_VALID | SLB9670_STS_DATA_AVAIL,
                                          SLB9670_TIMEOUT_LONG_MS_DEF,
                                          NULL);
    if (status != SLB9670_OK)
    {
        return status;
    }

    fifo_addr = SLB9670_REG_ADDR(ctx->locality, SLB9670_REG_DATA_FIFO);
    sts_addr = SLB9670_REG_ADDR(ctx->locality, SLB9670_REG_STS);

    /* Read mandatory 10-byte TPM 2.0 response header first. */
    while (offset < 10U)
    {
        status = SLB9670_TIS_wait_burst_count(ctx, &burst);
        if (status != SLB9670_OK)
        {
            return status;
        }

        chunk = 10U - offset;
        if (chunk > burst)
        {
            chunk = burst;
        }

        status = SLB9670_SPI_read_bytes(&ctx->ops, ctx->user_ctx, fifo_addr, &rsp[offset], chunk);
        if (status != SLB9670_OK)
        {
            return status;
        }

        offset += chunk;
    }

    expected_len = SLB9670_AUX_ENDIAN_load_be32(&rsp[2U]);
    if (expected_len < 10U)
    {
        return SLB9670_ERR_PROTOCOL;
    }

    if (expected_len > rsp_cap)
    {
        (void) SLB9670_SPI_write_u8(&ctx->ops, ctx->user_ctx, sts_addr, (uint8_t) SLB9670_STS_COMMAND_READY);
        return SLB9670_ERR_BUFFER_SMALL;
    }

    while (offset < expected_len)
    {
        status = SLB9670_TIS_wait_burst_count(ctx, &burst);
        if (status != SLB9670_OK)
        {
            return status;
        }

        chunk = expected_len - offset;
        if (chunk > burst)
        {
            chunk = burst;
        }
        if (chunk > SLB9670_SPI_MAX_XFER_SIZE)
        {
            chunk = SLB9670_SPI_MAX_XFER_SIZE;
        }

        status = SLB9670_SPI_read_bytes(&ctx->ops, ctx->user_ctx, fifo_addr, &rsp[offset], chunk);
        if (status != SLB9670_OK)
        {
            return status;
        }

        offset += chunk;
    }

    ctx->last_tpm_rc = SLB9670_AUX_ENDIAN_load_be32(&rsp[6U]);
    *rsp_len_out = expected_len;

    /* Return TPM to commandReady/idle state. */
    status = SLB9670_SPI_write_u8(&ctx->ops, ctx->user_ctx, sts_addr, (uint8_t) SLB9670_STS_COMMAND_READY);
    if (status != SLB9670_OK)
    {
        return status;
    }

    return SLB9670_OK;
}

slb9670_status_t SLB9670_TIS_transceive(slb9670_context_t *ctx,
                                        const uint8_t *cmd,
                                        const uint32_t cmd_len,
                                        uint8_t *rsp,
                                        const uint32_t rsp_cap,
                                        uint32_t *rsp_len_out)
{
    slb9670_status_t status;

    status = SLB9670_TIS_send_command(ctx, cmd, cmd_len);
    if (status != SLB9670_OK)
    {
        return status;
    }

    return SLB9670_TIS_recv_response(ctx, rsp, rsp_cap, rsp_len_out);
}
