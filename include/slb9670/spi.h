/**
 * @file      spi.h
 * @brief     Bare-metal SPI PTP transport layer for the SLB 9670.
 * @details   Declares the platform hardware-abstraction callback table
 *            (@c slb9670_spi_ops_t) and low-level TCG PC Client PTP SPI
 *            framing functions including 4-byte header encoding, MISO bit-0
 *            wait-state flow control, and 1..64-byte burst register access.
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
#ifndef SLB9670_SPI_H_
#define SLB9670_SPI_H_

#include "define.h"
#include "slb9670/status.h"
#include "standard/types.h"

/**
 * @brief      Platform SPI hardware-abstraction callbacks.
 * @details    Supplied by the host firmware (e.g. celer, nil, radix) to bind
 *             the freestanding SLB9670 driver to any bare-metal SPI controller.
 *             SPI Mode 0 (CPOL=0, CPHA=0, MSB first) is required by SLB 9670.
 */
typedef struct
{
    /**
     * @brief   Full-duplex / half-duplex SPI byte transfer while CS# is held low.
     * @details When @p tx_buf is NULL, the implementation must clock out @c 0x00
     *          bytes. When @p rx_buf is NULL, received MISO bytes are discarded.
     * @return  0 on success, non-zero on bus/hardware error.
     */
    int32_t (*transfer)(void *user_ctx,
                        const uint8_t *tx_buf,
                        uint8_t *rx_buf,
                        uint32_t length);

    /** @brief Assert chip-select (drive CS# low). */
    void (*cs_assert)(void *user_ctx);

    /** @brief Deassert chip-select (drive CS# high). */
    void (*cs_deassert)(void *user_ctx);

    /** @brief Busy-wait or timer delay for at least @p microseconds. */
    void (*delay_us)(void *user_ctx,
                     uint32_t microseconds);

    /**
     * @brief Optional hardware reset pin control (may be NULL).
     * @param active_low_level 0 to assert RST# (hold in reset), 1 to release RST#.
     */
    void (*reset_set)(void *user_ctx,
                      uint8_t active_low_level);
} slb9670_spi_ops_t;

/**
 * @brief      Read @p length bytes from a 24-bit PTP SPI register address.
 * @details    Splits transfers larger than 64 bytes into sequential 64-byte
 *             PTP frames targeting the same @p address (suitable for FIFO reads).
 *
 * @param[in]  ops      Platform SPI callback table (non-NULL).
 * @param[in]  user_ctx Opaque platform context pointer forwarded to callbacks.
 * @param[in]  address  24-bit SPI PTP register address (e.g. @c SLB9670_REG_ADDR(0, offset)).
 * @param[out] data     Destination buffer of at least @p length bytes.
 * @param[in]  length   Number of bytes to read (must be > 0).
 * @return     @c SLB9670_OK on success, or an error status code.
 */
slb9670_status_t SLB9670_SPI_read_bytes(const slb9670_spi_ops_t *ops,
                                        void *user_ctx,
                                        uint32_t address,
                                        uint8_t *data,
                                        uint32_t length);

/**
 * @brief      Write @p length bytes to a 24-bit PTP SPI register address.
 * @details    Splits transfers larger than 64 bytes into sequential 64-byte
 *             PTP frames targeting the same @p address (suitable for FIFO writes).
 *
 * @param[in]  ops      Platform SPI callback table (non-NULL).
 * @param[in]  user_ctx Opaque platform context pointer forwarded to callbacks.
 * @param[in]  address  24-bit SPI PTP register address.
 * @param[in]  data     Source buffer of at least @p length bytes.
 * @param[in]  length   Number of bytes to write (must be > 0).
 * @return     @c SLB9670_OK on success, or an error status code.
 */
slb9670_status_t SLB9670_SPI_write_bytes(const slb9670_spi_ops_t *ops,
                                         void *user_ctx,
                                         uint32_t address,
                                         const uint8_t *data,
                                         uint32_t length);

/**
 * @brief      Read an 8-bit TIS/PTP register.
 */
slb9670_status_t SLB9670_SPI_read_u8(const slb9670_spi_ops_t *ops,
                                     void *user_ctx,
                                     uint32_t address,
                                     uint8_t *value);

/**
 * @brief      Write an 8-bit TIS/PTP register.
 */
slb9670_status_t SLB9670_SPI_write_u8(const slb9670_spi_ops_t *ops,
                                      void *user_ctx,
                                      uint32_t address,
                                      uint8_t value);

/**
 * @brief      Read a 32-bit little-endian TIS/PTP register.
 */
slb9670_status_t SLB9670_SPI_read_u32(const slb9670_spi_ops_t *ops,
                                      void *user_ctx,
                                      uint32_t address,
                                      uint32_t *value);

/**
 * @brief      Write a 32-bit little-endian TIS/PTP register.
 */
slb9670_status_t SLB9670_SPI_write_u32(const slb9670_spi_ops_t *ops,
                                       void *user_ctx,
                                       uint32_t address,
                                       uint32_t value);

#endif /* SLB9670_SPI_H_ */
