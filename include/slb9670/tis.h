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
 * @copyright (C) Core Labs
 *            All rights reserved.
 *
 * @author    Manoel Serafim
 * @email     manoel.serafim@proton.me
 * @github    https://github.com/manoel-serafim
 * SPDX-License-Identifier: GPL-3.0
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
 *             active locality, probed hardware IDs, last TPM response code,
 *             and the static command/response staging buffer. No dynamic
 *             memory allocation is performed by the driver.
 */
typedef struct
{
    slb9670_spi_ops_t ops;
    void             *user_ctx;
    uint32_t          did_vid;
    uint32_t          intf_capability;
    uint32_t          interface_id;
    uint32_t          last_tpm_rc;
    uint8_t           locality;
    uint8_t           revision_id;
    uint8_t           initialized;
    uint8_t           reserved;
    uint8_t           cmd_buf[SLB9670_CMD_BUF_SIZE_DEF];
} slb9670_context_t;

/**
 * @brief      Request and wait for ownership of a TPM locality (0..4).
 *
 * @param[in,out] ctx      Driver context.
 * @param[in]     locality Target locality index (0..4).
 * @return        @c SLB9670_OK on success, or an error status code.
 */
slb9670_status_t SLB9670_TIS_request_locality(slb9670_context_t *ctx,
                                              uint8_t locality);

/**
 * @brief      Relinquish ownership of a TPM locality (0..4).
 *
 * @param[in,out] ctx      Driver context.
 * @param[in]     locality Target locality index (0..4).
 * @return        @c SLB9670_OK on success, or an error status code.
 */
slb9670_status_t SLB9670_TIS_relinquish_locality(slb9670_context_t *ctx,
                                                 uint8_t locality);

/**
 * @brief      Forcibly seize ownership of a higher-priority TPM locality (1..4).
 *
 * @param[in,out] ctx      Driver context.
 * @param[in]     locality Target locality index (1..4).
 * @return        @c SLB9670_OK on success, or an error status code.
 */
slb9670_status_t SLB9670_TIS_seize_locality(slb9670_context_t *ctx,
                                            uint8_t locality);

/**
 * @brief      Read the 32-bit @c TPM_STS register for the active locality.
 *
 * @param[in]  ctx     Driver context.
 * @param[out] sts_out Decoded 32-bit @c TPM_STS register value.
 * @return     @c SLB9670_OK on success, or an error status code.
 */
slb9670_status_t SLB9670_TIS_read_status(const slb9670_context_t *ctx,
                                         uint32_t *sts_out);

/**
 * @brief      Transition the TPM into the @c commandReady state (or abort an in-flight command).
 *
 * @param[in]  ctx Driver context.
 * @return     @c SLB9670_OK on success, or @c SLB9670_ERR_TIMEOUT.
 */
slb9670_status_t SLB9670_TIS_set_command_ready(const slb9670_context_t *ctx);

/**
 * @brief      Probe @c TPM_DID_VID, @c TPM_RID, @c TPM_INTF_CAPABILITY, and @c TPM_INTERFACE_ID.
 *
 * @param[in,out] ctx         Driver context.
 * @param[out]    did_vid_out Optional output for 32-bit DID/VID (may be NULL).
 * @param[out]    rid_out     Optional output for 8-bit Revision ID (may be NULL).
 * @return        @c SLB9670_OK on success, or an error status code.
 */
slb9670_status_t SLB9670_TIS_probe(slb9670_context_t *ctx,
                                   uint32_t *did_vid_out,
                                   uint8_t *rid_out);

/**
 * @brief      Transmit a raw TPM 2.0 command buffer through @c TPM_DATA_FIFO and assert @c tpmGo.
 *
 * @param[in]  ctx     Driver context.
 * @param[in]  cmd     Big-endian TPM 2.0 command frame (at least 10 bytes).
 * @param[in]  cmd_len Total command length in bytes.
 * @return     @c SLB9670_OK on success, or an error status code.
 */
slb9670_status_t SLB9670_TIS_send_command(const slb9670_context_t *ctx,
                                          const uint8_t *cmd,
                                          uint32_t cmd_len);

/**
 * @brief      Receive a raw TPM 2.0 response frame from @c TPM_DATA_FIFO.
 *
 * @param[in,out] ctx         Driver context (updates @c last_tpm_rc).
 * @param[out]    rsp         Destination buffer for raw response bytes.
 * @param[in]     rsp_cap     Capacity of @p rsp in bytes (must be >= 10).
 * @param[out]    rsp_len_out Actual response length in bytes decoded from header.
 * @return        @c SLB9670_OK on transport success (inspect @c ctx->last_tpm_rc for TPM_RC).
 */
slb9670_status_t SLB9670_TIS_recv_response(slb9670_context_t *ctx,
                                           uint8_t *rsp,
                                           uint32_t rsp_cap,
                                           uint32_t *rsp_len_out);

/**
 * @brief      Execute a complete raw TPM 2.0 command/response transaction.
 *
 * @param[in,out] ctx         Driver context.
 * @param[in]     cmd         Command buffer.
 * @param[in]     cmd_len     Command length in bytes.
 * @param[out]    rsp         Response buffer (may alias @p cmd).
 * @param[in]     rsp_cap     Response buffer capacity in bytes.
 * @param[out]    rsp_len_out Actual response length in bytes.
 * @return        @c SLB9670_OK on success, or an error status code.
 */
slb9670_status_t SLB9670_TIS_transceive(slb9670_context_t *ctx,
                                        const uint8_t *cmd,
                                        uint32_t cmd_len,
                                        uint8_t *rsp,
                                        uint32_t rsp_cap,
                                        uint32_t *rsp_len_out);

#endif /* SLB9670_TIS_H_ */
