/**
 * @file      slb9670.h
 * @brief     Umbrella public API and lifecycle management for Infineon SLB 9670.
 * @details   Single-include entry point for downstream embedded projects.
 *            Declares hardware reset, driver initialization, deinitialization,
 *            and TPM response-code inspection functions.
 *
 * @see       Infineon OPTIGA TPM SLB 9670VQ2.0 Datasheet
 * @see       TCG PC Client PTP Specification v1.05
 *
 * @copyright (C) 2026 Manoel Augusto de Souza Serafim - Core Labs
 *            All rights reserved.
 *
 * @author    Manoel Serafim
 * @email     manoel.serafim@proton.me
 * @github    https://github.com/manoel-serafim
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#ifndef SLB9670_H_
#define SLB9670_H_

#include "define.h"
#include "slb9670/crypto.h"
#include "slb9670/hierarchy.h"
#include "slb9670/nv.h"
#include "slb9670/object.h"
#include "slb9670/pcr.h"
#include "slb9670/registers.h"
#include "slb9670/set.h"
#include "slb9670/spi.h"
#include "slb9670/startup.h"
#include "slb9670/status.h"
#include "slb9670/tis.h"
#include "slb9670/tpm2_types.h"

/**
 * @brief      Pulse the optional hardware RST# pin and wait for SLB 9670 boot settling.
 * @details    Asserts RST# low for @c SLB9670_RESET_PULSE_US_DEF microseconds,
 *             releases RST# high, and waits @c SLB9670_BOOT_DELAY_US_DEF
 *             microseconds per the SLB 9670 datasheet. If @c ops->reset_set
 *             is NULL, returns @c SLB9670_OK without action.
 *
 * @param[in]  ctx Driver context with populated @c ops.
 * @return     @c SLB9670_OK on success, or @c SLB9670_ERR_NULL_PTR.
 */
slb9670_status_t SLB9670_hardware_reset(const slb9670_context_t *ctx);

/**
 * @brief      Initialize the SLB 9670 driver context, acquire locality 0, and probe hardware IDs.
 * @details    Zeroizes @p ctx, binds @p ops and @p user_ctx, performs an
 *             optional hardware reset if @c ops->reset_set is provided,
 *             requests locality 0, and verifies @c TPM_DID_VID and TPM 2.0 family.
 *
 * @param[out] ctx      Caller-owned driver context.
 * @param[in]  ops      Platform SPI HAL callbacks (copied by value).
 * @param[in]  user_ctx Opaque platform context pointer forwarded to callbacks.
 * @return     @c SLB9670_OK on success, or an error status code.
 */
slb9670_status_t SLB9670_init(slb9670_context_t *ctx,
                              const slb9670_spi_ops_t *ops,
                              void *user_ctx);

/**
 * @brief      Relinquish active locality and securely zeroize the driver context.
 *
 * @param[in,out] ctx Driver context to shut down.
 * @return        @c SLB9670_OK on success, or @c SLB9670_ERR_NULL_PTR.
 */
slb9670_status_t SLB9670_deinit(slb9670_context_t *ctx);

/**
 * @brief      Retrieve the most recent TPM 2.0 @c TPM_RC response code.
 *
 * @param[in]  ctx Driver context.
 * @return     Last 32-bit @c TPM_RC code (or @c SLB9670_TPM_RC_FAILURE if @p ctx is NULL).
 */
uint32_t SLB9670_last_tpm_rc(const slb9670_context_t *ctx);

#endif /* SLB9670_H_ */
