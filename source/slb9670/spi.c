/**
 * @file      spi.c
 * @brief     Bare-metal SPI PTP transport implementation for SLB 9670.
 * @details   Implements TCG PC Client PTP SPI framing (4-byte header,
 *            MISO bit-0 wait-state polling, and bounded 1..64-byte transfers)
 *            with zero heap allocation and explicit little-endian register
 *            deserialization.
 *
 * @optimization [OPT-S_3] Unified chunked read/write engine eliminates duplicate
 *               SPI loop bodies, caches the 24-bit PTP address header across
 *               64-byte bursts, and hoists HAL function pointers out of loops.
 *
 * @see       TCG PC Client PTP Specification v1.05 Section 6.4.6
 *
 * @copyright (C) 2026 Manoel Augusto de Souza Serafim - Core Labs
 *            All rights reserved.
 *
 * @author    Manoel Serafim
 * @email     manoel.serafim@proton.me
 * @github    https://github.com/manoel-serafim
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#include "slb9670/spi.h"
#include "auxiliary/endian.h"
#include "define.h"
#include "macro.h"
#include "slb9670/registers.h"

/**
 * @internal
 * @brief        Shared chunked SPI PTP read/write engine.
 * @optimization [OPT-S_3] Pre-populates header bytes [1..3] once before the
 *               burst loop and hoists HAL callbacks to avoid repeated pointer
 *               loads across multi-chunk FIFO transfers.
 */
static SLB9670_ATTR_NOINLINE slb9670_status_t SLB9670_SPI_rw_loop(const slb9670_spi_ops_t *ops,
                                                                  void *user_ctx,
                                                                  const uint8_t rw_flag,
                                                                  const uint32_t address,
                                                                  const uint8_t *tx_data,
                                                                  uint8_t *rx_data,
                                                                  const uint32_t length)
{
    uint8_t tx_hdr[SLB9670_SPI_HEADER_SIZE];
    uint8_t rx_hdr[SLB9670_SPI_HEADER_SIZE];
    const uint8_t wait_tx = 0x00U;
    uint8_t wait_rx = 0x00U;
    register uint32_t rem = length;
    register uint32_t chunk;
    register uint32_t wait_count;
    int32_t(*const xfer)(void *, const uint8_t *, uint8_t *, uint32_t) = ops->transfer;
    void(*const cs_lo)(void *) = ops->cs_assert;
    void(*const cs_hi)(void *) = ops->cs_deassert;
    slb9670_status_t status = SLB9670_OK;

    /* Address bytes [1..3] are invariant across all 64-byte chunks of a FIFO burst. */
    SLB9670_AUX_ENDIAN_store_be24(&tx_hdr[1U], address);

    while (rem > 0U)
    {
        chunk = (rem > SLB9670_SPI_MAX_XFER_SIZE) ? SLB9670_SPI_MAX_XFER_SIZE : rem;
        tx_hdr[0U] = (uint8_t) (rw_flag | ((chunk - 1U) & 0x3FU));

        cs_lo(user_ctx);

        if (xfer(user_ctx, tx_hdr, rx_hdr, SLB9670_SPI_HEADER_SIZE) != 0)
        {
            status = SLB9670_ERR_SPI_IO;
        }
        else if ((rx_hdr[3U] & SLB9670_SPI_WAIT_READY_BIT) == 0U)
        {
            status = SLB9670_ERR_SPI_WAIT;
            for (wait_count = 0U; wait_count < SLB9670_SPI_MAX_WAIT_STATES_DEF; ++wait_count)
            {
                if (xfer(user_ctx, &wait_tx, &wait_rx, 1U) != 0)
                {
                    status = SLB9670_ERR_SPI_IO;
                    break;
                }
                if ((wait_rx & SLB9670_SPI_WAIT_READY_BIT) != 0U)
                {
                    status = SLB9670_OK;
                    break;
                }
            }
        }
        else
        {
            /* Wait state not asserted; ready immediately. */
        }

        if (status == SLB9670_OK)
        {
            if (xfer(user_ctx, tx_data, rx_data, chunk) != 0)
            {
                status = SLB9670_ERR_SPI_IO;
            }
        }

        cs_hi(user_ctx);

        if (status != SLB9670_OK)
        {
            return status;
        }

        if (tx_data != NULL)
        {
            tx_data += chunk;
        }
        if (rx_data != NULL)
        {
            rx_data += chunk;
        }
        rem -= chunk;
    }

    return SLB9670_OK;
}

slb9670_status_t SLB9670_SPI_read_bytes(const slb9670_spi_ops_t *ops,
                                        void *user_ctx,
                                        const uint32_t address,
                                        uint8_t *data,
                                        const uint32_t length)
{
    if ((ops == NULL) || (data == NULL) ||
        (ops->transfer == NULL) || (ops->cs_assert == NULL) || (ops->cs_deassert == NULL))
    {
        return SLB9670_ERR_NULL_PTR;
    }

    if (length == 0U)
    {
        return SLB9670_ERR_INVALID_ARG;
    }

    return SLB9670_SPI_rw_loop(ops, user_ctx, SLB9670_SPI_READ_BIT, address, NULL, data, length);
}

slb9670_status_t SLB9670_SPI_write_bytes(const slb9670_spi_ops_t *ops,
                                         void *user_ctx,
                                         const uint32_t address,
                                         const uint8_t *data,
                                         const uint32_t length)
{
    if ((ops == NULL) || (data == NULL) ||
        (ops->transfer == NULL) || (ops->cs_assert == NULL) || (ops->cs_deassert == NULL))
    {
        return SLB9670_ERR_NULL_PTR;
    }

    if (length == 0U)
    {
        return SLB9670_ERR_INVALID_ARG;
    }

    return SLB9670_SPI_rw_loop(ops, user_ctx, SLB9670_SPI_WRITE_BIT, address, data, NULL, length);
}

slb9670_status_t SLB9670_SPI_read_u8(const slb9670_spi_ops_t *ops,
                                     void *user_ctx,
                                     const uint32_t address,
                                     uint8_t *value)
{
    return SLB9670_SPI_read_bytes(ops, user_ctx, address, value, 1U);
}

slb9670_status_t SLB9670_SPI_write_u8(const slb9670_spi_ops_t *ops,
                                      void *user_ctx,
                                      const uint32_t address,
                                      const uint8_t value)
{
    uint8_t byte_val = value;

    return SLB9670_SPI_write_bytes(ops, user_ctx, address, &byte_val, 1U);
}

slb9670_status_t SLB9670_SPI_read_u32(const slb9670_spi_ops_t *ops,
                                      void *user_ctx,
                                      const uint32_t address,
                                      uint32_t *value)
{
    uint8_t raw[4U];
    slb9670_status_t status;

    if (value == NULL)
    {
        return SLB9670_ERR_NULL_PTR;
    }

    status = SLB9670_SPI_read_bytes(ops, user_ctx, address, raw, 4U);
    if (status == SLB9670_OK)
    {
        *value = SLB9670_AUX_ENDIAN_load_le32(raw);
    }

    return status;
}

slb9670_status_t SLB9670_SPI_write_u32(const slb9670_spi_ops_t *ops,
                                       void *user_ctx,
                                       const uint32_t address,
                                       const uint32_t value)
{
    uint8_t raw[4U];

    SLB9670_AUX_ENDIAN_store_le32(raw, value);

    return SLB9670_SPI_write_bytes(ops, user_ctx, address, raw, 4U);
}
