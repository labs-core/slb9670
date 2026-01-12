/**
 * @file      spi.c
 * @brief     Bare-metal SPI PTP transport implementation for SLB 9670.
 * @details   Implements TCG PC Client PTP SPI framing (4-byte header,
 *            MISO bit-0 wait-state polling, and bounded 1..64-byte transfers)
 *            with zero heap allocation and explicit little-endian register
 *            deserialization.
 *
 * @see       TCG PC Client PTP Specification v1.05 Section 6.4.6
 *
 * @copyright (C) Core Labs
 *            All rights reserved.
 *
 * @author    Manoel Serafim
 * @email     manoel.serafim@proton.me
 * @github    https://github.com/manoel-serafim
 * SPDX-License-Identifier: GPL-3.0
 */

#include "slb9670/spi.h"
#include "auxiliary/endian.h"
#include "define.h"
#include "macro.h"
#include "slb9670/registers.h"

/**
 * @internal
 * @brief      Execute a single bounded (1..64 byte) SPI PTP frame transfer.
 * @details    Asserts CS#, sends the 4-byte PTP header while inspecting MISO
 *             bit 0 on byte 3 for wait-state insertion, polls wait-state bytes
 *             until the SLB 9670 signals ready, transfers the payload, and
 *             deasserts CS# unconditionally before returning.
 *
 * @param[in]  ops      Platform SPI callback table.
 * @param[in]  user_ctx Opaque platform context.
 * @param[in]  is_read  Non-zero for read transaction, 0 for write.
 * @param[in]  address  24-bit SPI PTP register address.
 * @param[in]  tx_data  Write payload (non-NULL iff @p is_read == 0).
 * @param[out] rx_data  Read payload (non-NULL iff @p is_read != 0).
 * @param[in]  length   Payload length in bytes (1..64).
 * @return     @c SLB9670_OK on success, or an error status code.
 */
static slb9670_status_t SLB9670_SPI_transfer_chunk(const slb9670_spi_ops_t *ops,
                                                   void *user_ctx,
                                                   const uint8_t is_read,
                                                   const uint32_t address,
                                                   const uint8_t *tx_data,
                                                   uint8_t *rx_data,
                                                   const uint32_t length)
{
    uint8_t tx_hdr[SLB9670_SPI_HEADER_SIZE];
    uint8_t rx_hdr[SLB9670_SPI_HEADER_SIZE];
    uint8_t wait_tx = 0x00U;
    uint8_t wait_rx = 0x00U;
    uint32_t wait_count;
    int32_t io_rc;
    slb9670_status_t status = SLB9670_OK;

    tx_hdr[0U] = (uint8_t) (((is_read != 0U) ? SLB9670_SPI_READ_BIT : SLB9670_SPI_WRITE_BIT) |
                            ((length - 1U) & 0x3FU));
    tx_hdr[1U] = (uint8_t) ((address >> 16U) & 0xFFU);
    tx_hdr[2U] = (uint8_t) ((address >> 8U) & 0xFFU);
    tx_hdr[3U] = (uint8_t) (address & 0xFFU);

    ops->cs_assert(user_ctx);

    io_rc = ops->transfer(user_ctx, tx_hdr, rx_hdr, SLB9670_SPI_HEADER_SIZE);
    if (io_rc != 0)
    {
        status = SLB9670_ERR_SPI_IO;
    }

    /**
     * @internal
     * @ref   TCG PC Client PTP v1.05 Section 6.4.6 Figure 19
     * @brief Poll wait-state bytes until MISO bit 0 transitions to 1.
     */
    if ((status == SLB9670_OK) && ((rx_hdr[3U] & SLB9670_SPI_WAIT_READY_BIT) == 0U))
    {
        status = SLB9670_ERR_SPI_WAIT;
        for (wait_count = 0U; wait_count < SLB9670_SPI_MAX_WAIT_STATES_DEF; ++wait_count)
        {
            io_rc = ops->transfer(user_ctx, &wait_tx, &wait_rx, 1U);
            if (io_rc != 0)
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

    if (status == SLB9670_OK)
    {
        if (is_read != 0U)
        {
            io_rc = ops->transfer(user_ctx, NULL, rx_data, length);
        }
        else
        {
            io_rc = ops->transfer(user_ctx, tx_data, NULL, length);
        }

        if (io_rc != 0)
        {
            status = SLB9670_ERR_SPI_IO;
        }
    }

    ops->cs_deassert(user_ctx);

    return status;
}

slb9670_status_t SLB9670_SPI_read_bytes(const slb9670_spi_ops_t *ops,
                                        void *user_ctx,
                                        const uint32_t address,
                                        uint8_t *data,
                                        const uint32_t length)
{
    uint32_t offset = 0U;
    uint32_t chunk;
    slb9670_status_t status;

    if ((ops == NULL) || (data == NULL) ||
        (ops->transfer == NULL) || (ops->cs_assert == NULL) || (ops->cs_deassert == NULL))
    {
        return SLB9670_ERR_NULL_PTR;
    }

    if (length == 0U)
    {
        return SLB9670_ERR_INVALID_ARG;
    }

    while (offset < length)
    {
        chunk = length - offset;
        if (chunk > SLB9670_SPI_MAX_XFER_SIZE)
        {
            chunk = SLB9670_SPI_MAX_XFER_SIZE;
        }

        status = SLB9670_SPI_transfer_chunk(ops, user_ctx, 1U, address, NULL, &data[offset], chunk);
        if (status != SLB9670_OK)
        {
            return status;
        }

        offset += chunk;
    }

    return SLB9670_OK;
}

slb9670_status_t SLB9670_SPI_write_bytes(const slb9670_spi_ops_t *ops,
                                         void *user_ctx,
                                         const uint32_t address,
                                         const uint8_t *data,
                                         const uint32_t length)
{
    uint32_t offset = 0U;
    uint32_t chunk;
    slb9670_status_t status;

    if ((ops == NULL) || (data == NULL) ||
        (ops->transfer == NULL) || (ops->cs_assert == NULL) || (ops->cs_deassert == NULL))
    {
        return SLB9670_ERR_NULL_PTR;
    }

    if (length == 0U)
    {
        return SLB9670_ERR_INVALID_ARG;
    }

    while (offset < length)
    {
        chunk = length - offset;
        if (chunk > SLB9670_SPI_MAX_XFER_SIZE)
        {
            chunk = SLB9670_SPI_MAX_XFER_SIZE;
        }

        status = SLB9670_SPI_transfer_chunk(ops, user_ctx, 0U, address, &data[offset], NULL, chunk);
        if (status != SLB9670_OK)
        {
            return status;
        }

        offset += chunk;
    }

    return SLB9670_OK;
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
