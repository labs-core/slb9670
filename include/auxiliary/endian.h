/**
 * @file      endian.h
 * @brief     Explicit-endianness byte-order serialization primitives.
 * @details   Provides alignment-safe, architecture-independent big-endian
 *            (TPM 2.0 command/response wire format and 24-bit SPI PTP
 *            addresses) and little-endian (TIS/PTP 32-bit register map)
 *            load and store helpers.
 *
 * @see       TCG TPM 2.0 Library Specification Part 1 Section 27
 * @see       TCG PC Client PTP Specification Section 5.5
 *
 * @copyright (C) 2026 Manoel Augusto de Souza Serafim - Core Labs
 *            All rights reserved.
 *
 * @author    Manoel Serafim
 * @email     manoel.serafim@proton.me
 * @github    https://github.com/manoel-serafim
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#ifndef SLB9670_AUX_ENDIAN_H_
#define SLB9670_AUX_ENDIAN_H_

#include "macro.h"
#include "standard/types.h"

/**
 * @brief        Store a 16-bit unsigned integer in big-endian byte order.
 * @optimization [OPT-S_2] Shift-and-mask byte stores compile to single-instruction
 *               byte-swap stores without strict-aliasing or alignment hazards.
 * @param[out]   buffer Destination byte array of at least 2 bytes.
 * @param[in]    value  16-bit value to serialize.
 */
static SLB9670_ATTR_INLINE void SLB9670_AUX_ENDIAN_store_be16(uint8_t * restrict buffer,
                                                              const uint16_t value)
{
    buffer[0U] = (uint8_t) (value >> 8U);
    buffer[1U] = (uint8_t) value;
}

/**
 * @brief        Store a 24-bit unsigned integer in big-endian byte order.
 * @details      Used to serialize 24-bit TCG PTP SPI register addresses into
 *               header bytes [1..3].
 * @param[out]   buffer Destination byte array of at least 3 bytes.
 * @param[in]    value  24-bit address value to serialize.
 */
static SLB9670_ATTR_INLINE void SLB9670_AUX_ENDIAN_store_be24(uint8_t * restrict buffer,
                                                              const uint32_t value)
{
    buffer[0U] = (uint8_t) (value >> 16U);
    buffer[1U] = (uint8_t) (value >> 8U);
    buffer[2U] = (uint8_t) value;
}

/**
 * @brief      Store a 32-bit unsigned integer in big-endian byte order.
 * @param[out] buffer Destination byte array of at least 4 bytes.
 * @param[in]  value  32-bit value to serialize.
 */
static SLB9670_ATTR_INLINE void SLB9670_AUX_ENDIAN_store_be32(uint8_t * restrict buffer,
                                                              const uint32_t value)
{
    buffer[0U] = (uint8_t) (value >> 24U);
    buffer[1U] = (uint8_t) (value >> 16U);
    buffer[2U] = (uint8_t) (value >> 8U);
    buffer[3U] = (uint8_t) value;
}

/**
 * @brief      Store a 64-bit unsigned integer in big-endian byte order.
 * @param[out] buffer Destination byte array of at least 8 bytes.
 * @param[in]  value  64-bit value to serialize.
 */
static SLB9670_ATTR_INLINE void SLB9670_AUX_ENDIAN_store_be64(uint8_t * restrict buffer,
                                                              const uint64_t value)
{
    buffer[0U] = (uint8_t) (value >> 56U);
    buffer[1U] = (uint8_t) (value >> 48U);
    buffer[2U] = (uint8_t) (value >> 40U);
    buffer[3U] = (uint8_t) (value >> 32U);
    buffer[4U] = (uint8_t) (value >> 24U);
    buffer[5U] = (uint8_t) (value >> 16U);
    buffer[6U] = (uint8_t) (value >> 8U);
    buffer[7U] = (uint8_t) value;
}

/**
 * @brief      Load a 16-bit unsigned integer from big-endian byte order.
 * @param[in]  buffer Source byte array of at least 2 bytes.
 * @return     Decoded 16-bit unsigned integer.
 */
static SLB9670_ATTR_INLINE uint16_t SLB9670_AUX_ENDIAN_load_be16(const uint8_t * restrict buffer)
{
    return (uint16_t) (((uint32_t) buffer[0U] << 8U) |
                       ((uint32_t) buffer[1U]));
}

/**
 * @brief      Load a 32-bit unsigned integer from big-endian byte order.
 * @param[in]  buffer Source byte array of at least 4 bytes.
 * @return     Decoded 32-bit unsigned integer.
 */
static SLB9670_ATTR_INLINE uint32_t SLB9670_AUX_ENDIAN_load_be32(const uint8_t * restrict buffer)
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
static SLB9670_ATTR_INLINE uint64_t SLB9670_AUX_ENDIAN_load_be64(const uint8_t * restrict buffer)
{
    return ((uint64_t) SLB9670_AUX_ENDIAN_load_be32(&buffer[0U]) << 32U) |
           ((uint64_t) SLB9670_AUX_ENDIAN_load_be32(&buffer[4U]));
}

/**
 * @brief      Store a 32-bit unsigned integer in little-endian byte order.
 * @details    Used when writing 32-bit TIS/PTP registers over SPI.
 * @param[out] buffer Destination byte array of at least 4 bytes.
 * @param[in]  value  32-bit register value to serialize.
 */
static SLB9670_ATTR_INLINE void SLB9670_AUX_ENDIAN_store_le32(uint8_t * restrict buffer,
                                                              const uint32_t value)
{
    buffer[0U] = (uint8_t) value;
    buffer[1U] = (uint8_t) (value >> 8U);
    buffer[2U] = (uint8_t) (value >> 16U);
    buffer[3U] = (uint8_t) (value >> 24U);
}

/**
 * @brief      Load a 32-bit unsigned integer from little-endian byte order.
 * @details    Used when reading 32-bit TIS/PTP registers over SPI.
 * @param[in]  buffer Source byte array of at least 4 bytes.
 * @return     Decoded 32-bit register value.
 */
static SLB9670_ATTR_INLINE uint32_t SLB9670_AUX_ENDIAN_load_le32(const uint8_t * restrict buffer)
{
    return ((uint32_t) buffer[0U])        |
           ((uint32_t) buffer[1U] << 8U)  |
           ((uint32_t) buffer[2U] << 16U) |
           ((uint32_t) buffer[3U] << 24U);
}

#endif /* SLB9670_AUX_ENDIAN_H_ */
