/**
 * @file      endian.h
 * @brief     Explicit-endianness byte-order serialization primitives.
 * @details   Provides alignment-safe, architecture-independent big-endian
 *            (TPM 2.0 command/response wire format) and little-endian
 *            (TIS/PTP 32-bit register map) load and store helpers.
 *
 * @see       TCG TPM 2.0 Library Specification Part 1 Section 27
 * @see       TCG PC Client PTP Specification Section 5.5
 *
 * @copyright (C) Core Labs
 *            All rights reserved.
 *
 * @author    Manoel Serafim
 * @email     manoel.serafim@proton.me
 * @github    https://github.com/manoel-serafim
 * SPDX-License-Identifier: GPL-3.0
 */
#ifndef SLB9670_AUX_ENDIAN_H_
#define SLB9670_AUX_ENDIAN_H_

#include "macro.h"
#include "standard/types.h"

/**
 * @brief      Store a 16-bit unsigned integer in big-endian byte order.
 * @param[out] buffer Destination byte array of at least 2 bytes.
 * @param[in]  value  16-bit value to serialize.
 */
static SLB9670_ATTR_INLINE void SLB9670_AUX_ENDIAN_store_be16(uint8_t *buffer,
                                                              uint16_t value)
{
    buffer[0U] = (uint8_t) ((value >> 8U) & 0xFFU);
    buffer[1U] = (uint8_t) (value & 0xFFU);
}

/**
 * @brief      Store a 32-bit unsigned integer in big-endian byte order.
 * @param[out] buffer Destination byte array of at least 4 bytes.
 * @param[in]  value  32-bit value to serialize.
 */
static SLB9670_ATTR_INLINE void SLB9670_AUX_ENDIAN_store_be32(uint8_t *buffer,
                                                              uint32_t value)
{
    buffer[0U] = (uint8_t) ((value >> 24U) & 0xFFU);
    buffer[1U] = (uint8_t) ((value >> 16U) & 0xFFU);
    buffer[2U] = (uint8_t) ((value >> 8U) & 0xFFU);
    buffer[3U] = (uint8_t) (value & 0xFFU);
}

/**
 * @brief      Store a 64-bit unsigned integer in big-endian byte order.
 * @param[out] buffer Destination byte array of at least 8 bytes.
 * @param[in]  value  64-bit value to serialize.
 */
static SLB9670_ATTR_INLINE void SLB9670_AUX_ENDIAN_store_be64(uint8_t *buffer,
                                                              uint64_t value)
{
    buffer[0U] = (uint8_t) ((value >> 56U) & 0xFFU);
    buffer[1U] = (uint8_t) ((value >> 48U) & 0xFFU);
    buffer[2U] = (uint8_t) ((value >> 40U) & 0xFFU);
    buffer[3U] = (uint8_t) ((value >> 32U) & 0xFFU);
    buffer[4U] = (uint8_t) ((value >> 24U) & 0xFFU);
    buffer[5U] = (uint8_t) ((value >> 16U) & 0xFFU);
    buffer[6U] = (uint8_t) ((value >> 8U) & 0xFFU);
    buffer[7U] = (uint8_t) (value & 0xFFU);
}

/**
 * @brief      Load a 16-bit unsigned integer from big-endian byte order.
 * @param[in]  buffer Source byte array of at least 2 bytes.
 * @return     Decoded 16-bit unsigned integer.
 */
static SLB9670_ATTR_INLINE uint16_t SLB9670_AUX_ENDIAN_load_be16(const uint8_t *buffer)
{
    return (uint16_t) (((uint16_t) buffer[0U] << 8U) |
                       ((uint16_t) buffer[1U]));
}

/**
 * @brief      Load a 32-bit unsigned integer from big-endian byte order.
 * @param[in]  buffer Source byte array of at least 4 bytes.
 * @return     Decoded 32-bit unsigned integer.
 */
static SLB9670_ATTR_INLINE uint32_t SLB9670_AUX_ENDIAN_load_be32(const uint8_t *buffer)
{
    return ((uint32_t) buffer[0U] << 24U) |
           ((uint32_t) buffer[1U] << 16U) |
           ((uint32_t) buffer[2U] << 8U)  |
           ((uint32_t) buffer[3U]);
}

/**
 * @brief      Load a 64-bit unsigned integer from big-endian byte order.
 * @param[in]  buffer Source byte array of at least 8 bytes.
 * @return     Decoded 64-bit unsigned integer.
 */
static SLB9670_ATTR_INLINE uint64_t SLB9670_AUX_ENDIAN_load_be64(const uint8_t *buffer)
{
    return ((uint64_t) buffer[0U] << 56U) |
           ((uint64_t) buffer[1U] << 48U) |
           ((uint64_t) buffer[2U] << 40U) |
           ((uint64_t) buffer[3U] << 32U) |
           ((uint64_t) buffer[4U] << 24U) |
           ((uint64_t) buffer[5U] << 16U) |
           ((uint64_t) buffer[6U] << 8U)  |
           ((uint64_t) buffer[7U]);
}

/**
 * @brief      Store a 32-bit unsigned integer in little-endian byte order.
 * @details    Used when writing 32-bit TIS/PTP registers over SPI.
 * @param[out] buffer Destination byte array of at least 4 bytes.
 * @param[in]  value  32-bit register value to serialize.
 */
static SLB9670_ATTR_INLINE void SLB9670_AUX_ENDIAN_store_le32(uint8_t *buffer,
                                                              uint32_t value)
{
    buffer[0U] = (uint8_t) (value & 0xFFU);
    buffer[1U] = (uint8_t) ((value >> 8U) & 0xFFU);
    buffer[2U] = (uint8_t) ((value >> 16U) & 0xFFU);
    buffer[3U] = (uint8_t) ((value >> 24U) & 0xFFU);
}

/**
 * @brief      Load a 32-bit unsigned integer from little-endian byte order.
 * @details    Used when reading 32-bit TIS/PTP registers over SPI.
 * @param[in]  buffer Source byte array of at least 4 bytes.
 * @return     Decoded 32-bit register value.
 */
static SLB9670_ATTR_INLINE uint32_t SLB9670_AUX_ENDIAN_load_le32(const uint8_t *buffer)
{
    return ((uint32_t) buffer[0U])        |
           ((uint32_t) buffer[1U] << 8U)  |
           ((uint32_t) buffer[2U] << 16U) |
           ((uint32_t) buffer[3U] << 24U);
}

#endif /* SLB9670_AUX_ENDIAN_H_ */
