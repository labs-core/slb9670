/**
 * @file      registers.h
 * @brief     Infineon OPTIGA TPM SLB 9670 PTP/TIS SPI register map.
 * @details   Defines 24-bit SPI PTP base addresses, locality offsets, register
 *            bitfields, and Infineon SLB 9670 identification constants per the
 *            TCG PC Client Platform TPM Profile (PTP) Specification and the
 *            Infineon SLB 9670VQ2.0 datasheet.
 *
 * @see       TCG PC Client PTP Specification v1.05 Section 5.5 & Section 6.4.6
 * @see       Infineon OPTIGA TPM SLB 9670VQ2.0 Datasheet
 *
 * @copyright (C) 2026 Manoel Augusto de Souza Serafim - Core Labs
 *            All rights reserved.
 *
 * @author    Manoel Serafim
 * @email     manoel.serafim@proton.me
 * @github    https://github.com/manoel-serafim
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#ifndef SLB9670_REGISTERS_H_
#define SLB9670_REGISTERS_H_

#include "standard/types.h"

/**
 * @defgroup SLB9670_SPI_FRAME SPI PTP Frame Encoding
 * @{
 */
#define SLB9670_SPI_BASE_ADDR              (0x00D40000UL)
#define SLB9670_SPI_HEADER_SIZE            (4U)
#define SLB9670_SPI_MAX_XFER_SIZE          (64U)
#define SLB9670_SPI_READ_BIT               (0x80U)
#define SLB9670_SPI_WRITE_BIT              (0x00U)
#define SLB9670_SPI_WAIT_READY_BIT         (0x01U)
#define SLB9670_LOCALITY_MAX               (4U)

/**
 * @brief        Precomputed 24-bit SPI PTP base addresses per locality (0..4).
 * @optimization [OPT-S_0] Direct 20-byte @c .rodata table lookup replaces runtime
 *               shift/mask arithmetic on every register address computation.
 */
extern const uint32_t SLB9670_LOCALITY_BASE[SLB9670_LOCALITY_MAX + 1U];

/**
 * @brief Compute 24-bit SPI PTP register address for a given locality and offset.
 */
#define SLB9670_REG_ADDR(locality, offset) \
        ((uint32_t) (SLB9670_LOCALITY_BASE[(uint32_t) (locality)] | ((uint32_t) (offset) & 0x0FFFUL)))
/** @} */

/**
 * @defgroup SLB9670_TIS_REGISTERS TIS/PTP FIFO Register Offsets (per Locality)
 * @{
 */
#define SLB9670_REG_ACCESS                 (0x0000U) /**< 1B: Locality access & arbitration. */
#define SLB9670_REG_INT_ENABLE             (0x0008U) /**< 4B: Interrupt enable configuration. */
#define SLB9670_REG_INT_VECTOR             (0x000CU) /**< 1B: Interrupt vector number. */
#define SLB9670_REG_INT_STATUS             (0x0010U) /**< 4B: Interrupt status flags. */
#define SLB9670_REG_INTF_CAPABILITY        (0x0014U) /**< 4B: Interface capability flags. */
#define SLB9670_REG_STS                    (0x0018U) /**< 4B: TPM status and burstCount. */
#define SLB9670_REG_DATA_FIFO              (0x0024U) /**< 1..64B: Command/response data FIFO. */
#define SLB9670_REG_INTERFACE_ID           (0x0030U) /**< 4B: PTP interface identification. */
#define SLB9670_REG_XDATA_FIFO             (0x0080U) /**< 1..64B: Extended data FIFO. */
#define SLB9670_REG_DID_VID                (0x0F00U) /**< 4B: Device ID [31:16] and Vendor ID [15:0]. */
#define SLB9670_REG_RID                    (0x0F04U) /**< 1B: Revision ID. */
/** @} */

/**
 * @defgroup SLB9670_ACCESS_BITS TPM_ACCESS_x Register Bit Definitions
 * @{
 */
#define SLB9670_ACCESS_VALID               (0x80U) /**< tpmRegValidSts: register bits are valid. */
#define SLB9670_ACCESS_ACTIVE_LOCALITY     (0x20U) /**< activeLocality: this locality owns TPM. */
#define SLB9670_ACCESS_BEEN_SEIZED         (0x10U) /**< beenSeized: higher locality seized TPM. */
#define SLB9670_ACCESS_SEIZE               (0x08U) /**< Seize: write 1 to seize from lower locality. */
#define SLB9670_ACCESS_PENDING_REQUEST     (0x04U) /**< pendingRequest: another locality requests use. */
#define SLB9670_ACCESS_REQUEST_USE         (0x02U) /**< requestUse: write 1 to request locality. */
#define SLB9670_ACCESS_ESTABLISHMENT       (0x01U) /**< tpmEstablishment: dynamic OS establishment. */
/** @} */

/**
 * @defgroup SLB9670_STS_BITS TPM_STS_x Register Bit Definitions
 * @{
 */
#define SLB9670_STS_VALID                  (0x00000080UL) /**< stsValid: Expect and dataAvail are valid. */
#define SLB9670_STS_COMMAND_READY          (0x00000040UL) /**< commandReady: ready to accept / abort command. */
#define SLB9670_STS_TPM_GO                 (0x00000020UL) /**< tpmGo: write 1 to execute loaded command. */
#define SLB9670_STS_DATA_AVAIL             (0x00000010UL) /**< dataAvail: response data available in FIFO. */
#define SLB9670_STS_DATA_EXPECT            (0x00000008UL) /**< Expect: TPM expects more command bytes. */
#define SLB9670_STS_SELF_TEST_DONE         (0x00000004UL) /**< selfTestDone: internal self-test complete. */
#define SLB9670_STS_RESPONSE_RETRY         (0x00000002UL) /**< responseRetry: write 1 to re-read response. */
#define SLB9670_STS_BURST_COUNT_SHIFT      (8U)
#define SLB9670_STS_BURST_COUNT_MASK       (0x00FFFF00UL)
#define SLB9670_STS_FAMILY_SHIFT           (26U)
#define SLB9670_STS_FAMILY_MASK            (0x0C000000UL)
#define SLB9670_STS_FAMILY_TPM2            (0x01UL)
#define SLB9670_STS_RESET_EST_BIT          (0x02000000UL)
/** @} */

/**
 * @defgroup SLB9670_ID_CONSTANTS Infineon OPTIGA TPM SLB 9670 Hardware IDs
 * @{
 */
#define SLB9670_VENDOR_ID_INFINEON         (0x15D1U)
#define SLB9670_DEVICE_ID_SLB9670          (0x001BU)
#define SLB9670_DID_VID_EXPECTED           (0x001B15D1UL)
/** @} */

#endif /* SLB9670_REGISTERS_H_ */
