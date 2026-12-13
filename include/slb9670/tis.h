/**
 * @file      tis.h
 * @brief     TIS/PTP FIFO interface and driver context for the SLB 9670.
 * @details   Defines the caller-owned @c slb9670_context_t structure and the
 *            TIS FIFO state-machine operations: locality arbitration (0..4),
 *            @c TPM_STS polling, burst-count chunked command transmission and
 *            response reception, and device identification probing.
 *
 * @see       TCG PC Client PTP Specification v1.05 Section 5.5
 *
 * @copyright (C) 2026 Manoel Augusto de Souza Serafim - Core Labs
 *            All rights reserved.
 *
 * @author    Manoel Serafim
 * @email     manoel.serafim@proton.me
 * @github    https://github.com/manoel-serafim
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#ifndef SLB9670_TIS_H_
#define SLB9670_TIS_H_

#include "define.h"
#include "slb9670/spi.h"
#include "slb9670/status.h"
#include "standard/types.h"

/**
 * @brief      Caller-owned SLB 9670 driver instance context.
 * @details    Contains all per-device state including the platform SPI HAL,
 *             cached 24-bit active locality base address, probed hardware IDs,
 *             last TPM response code, dirty staging length for bounded
 *             zeroization, and the 4-byte-aligned command/response buffer.
 *             No dynamic memory allocation is performed by the driver.
 *
 * @optimization [OPT-S_1] @c cmd_buf is @c _Alignas(uint32_t) so aligned word
 *               copy and volatile zeroization always take the 32-bit fast path.
 *               [OPT-S_3] @c loc_base caches @c SLB9670_LOCALITY_BASE[locality]
 *               to eliminate repeated base-address lookups on hot poll loops.
 *               [OPT-S_4] @c buf_dirty_len tracks the maximum touched byte
 *               extent of @c cmd_buf so cleanup zeroizes only active bytes.
 */
typedef struct
{
    slb9670_spi_ops_t ops;
    void             *user_ctx;
    uint32_t loc_base;
    uint32_t did_vid;
    uint32_t intf_capability;
    uint32_t interface_id;
    uint32_t last_tpm_rc;
    uint32_t buf_dirty_len;
    uint8_t locality;
    uint8_t revision_id;
    uint8_t initialized;
    uint8_t reserved;
    _Alignas(uint32_t) uint8_t cmd_buf[SLB9670_CMD_BUF_SIZE_DEF];
} slb9670_context_t;

/**
 * @brief      Request and wait for ownership of a TPM locality (0..4).
 */
slb9670_status_t SLB9670_TIS_request_locality(slb9670_context_t *ctx,
                                              uint8_t locality);

/**
 * @brief      Relinquish ownership of a TPM locality (0..4).
 */
slb9670_status_t SLB9670_TIS_relinquish_locality(slb9670_context_t *ctx,
                                                 uint8_t locality);

/**
 * @brief      Forcibly seize ownership of a higher-priority TPM locality (1..4).
 */
slb9670_status_t SLB9670_TIS_seize_locality(slb9670_context_t *ctx,
                                            uint8_t locality);

/**
 * @brief      Read the 32-bit @c TPM_STS register for the active locality.
 */
slb9670_status_t SLB9670_TIS_read_status(const slb9670_context_t *ctx,
                                         uint32_t *sts_out);

/**
 * @brief      Transition the TPM into the @c commandReady state (or abort an in-flight command).
 */
slb9670_status_t SLB9670_TIS_set_command_ready(const slb9670_context_t *ctx);

/**
 * @brief      Probe @c TPM_DID_VID, @c TPM_RID, @c TPM_INTF_CAPABILITY, and @c TPM_INTERFACE_ID.
 */
slb9670_status_t SLB9670_TIS_probe(slb9670_context_t *ctx,
                                   uint32_t *did_vid_out,
                                   uint8_t *rid_out);

/**
 * @brief      Transmit a raw TPM 2.0 command buffer through @c TPM_DATA_FIFO and assert @c tpmGo.
 */
slb9670_status_t SLB9670_TIS_send_command(const slb9670_context_t *ctx,
                                          const uint8_t *cmd,
                                          uint32_t cmd_len);

/**
 * @brief      Receive a raw TPM 2.0 response frame from @c TPM_DATA_FIFO.
 */
slb9670_status_t SLB9670_TIS_recv_response(slb9670_context_t *ctx,
                                           uint8_t *rsp,
                                           uint32_t rsp_cap,
                                           uint32_t *rsp_len_out);

/**
 * @brief      Execute a complete raw TPM 2.0 command/response transaction.
 */
slb9670_status_t SLB9670_TIS_transceive(slb9670_context_t *ctx,
                                        const uint8_t *cmd,
                                        uint32_t cmd_len,
                                        uint8_t *rsp,
                                        uint32_t rsp_cap,
                                        uint32_t *rsp_len_out);

#endif /* SLB9670_TIS_H_ */
