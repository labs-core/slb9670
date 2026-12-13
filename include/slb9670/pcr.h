/**
 * @file      pcr.h
 * @brief     TPM 2.0 Platform Configuration Register (PCR) commands.
 * @details   Declares wrappers for @c TPM2_PCR_Extend, @c TPM2_PCR_Read,
 *            @c TPM2_PCR_Reset, @c TPM2_PCR_Event, and @c TPM2_PCR_Allocate.
 *
 * @see       TCG TPM 2.0 Library Specification Part 3 Section 22
 *
 * @copyright (C) 2026 Manoel Augusto de Souza Serafim - Core Labs
 *            All rights reserved.
 *
 * @author    Manoel Serafim
 * @email     manoel.serafim@proton.me
 * @github    https://github.com/manoel-serafim
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#ifndef SLB9670_PCR_H_
#define SLB9670_PCR_H_

#include "slb9670/set.h"
#include "slb9670/status.h"
#include "slb9670/tis.h"
#include "slb9670/tpm2_types.h"
#include "standard/types.h"

#ifdef SLB9670_ENABLE_PCR_DEF

/**
 * @brief      PCR bank selection descriptor (@c TPMS_PCR_SELECTION).
 */
typedef struct
{
    uint16_t hash_alg;
    uint8_t size_of_select;
    uint8_t pcr_select[SLB9670_PCR_SELECT_MAX];
} slb9670_pcr_selection_t;

/**
 * @brief      Extend a single PCR index in a specific hash bank (@c TPM2_PCR_Extend).
 * @param[in,out] ctx        Initialized driver context.
 * @param[in]     pcr_index  PCR index (0..23).
 * @param[in]     hash_alg   Bank algorithm (@c SLB9670_ALG_SHA256, @c SLB9670_ALG_SHA1, etc.).
 * @param[in]     digest     Digest bytes matching @p hash_alg length.
 * @param[in]     digest_len Digest length in bytes.
 * @param[in]     auth       Optional authorization session (NULL for empty password).
 * @return        @c SLB9670_OK on success, or an error status code.
 */
slb9670_status_t SLB9670_pcr_extend(slb9670_context_t *ctx,
                                    uint32_t pcr_index,
                                    uint16_t hash_alg,
                                    const uint8_t *digest,
                                    uint16_t digest_len,
                                    const slb9670_auth_t *auth);

/**
 * @brief      Read a single PCR value from a specified hash bank (@c TPM2_PCR_Read).
 * @param[in,out] ctx            Initialized driver context.
 * @param[in]     pcr_index      PCR index (0..23).
 * @param[in]     hash_alg       Hash bank algorithm ID.
 * @param[out]    digest_out     Output digest container.
 * @param[out]    update_counter Optional PCR update counter output (may be NULL).
 * @return        @c SLB9670_OK on success, or an error status code.
 */
slb9670_status_t SLB9670_pcr_read(slb9670_context_t *ctx,
                                  uint32_t pcr_index,
                                  uint16_t hash_alg,
                                  slb9670_digest_t *digest_out,
                                  uint32_t *update_counter);

/**
 * @brief      Reset a resettable PCR (e.g. PCR 16 or PCR 23) via @c TPM2_PCR_Reset.
 * @param[in,out] ctx       Initialized driver context.
 * @param[in]     pcr_index PCR index (0..23).
 * @param[in]     auth      Optional authorization session (NULL for empty password).
 * @return        @c SLB9670_OK on success, or an error status code.
 */
slb9670_status_t SLB9670_pcr_reset(slb9670_context_t *ctx,
                                   uint32_t pcr_index,
                                   const slb9670_auth_t *auth);

/**
 * @brief      Hash @p event_data and extend all active banks of @p pcr_index (@c TPM2_PCR_Event).
 * @param[in,out] ctx            Initialized driver context.
 * @param[in]     pcr_index      PCR index (0..23).
 * @param[in]     event_data     Event payload bytes (up to 1024 bytes).
 * @param[in]     event_len      Length of @p event_data.
 * @param[in]     auth           Optional authorization session.
 * @param[out]    digests_out    Optional array to receive computed bank digests.
 * @param[in]     digests_cap    Capacity of @p digests_out in entries.
 * @param[out]    digests_count  Optional number of digests returned by the TPM.
 * @return        @c SLB9670_OK on success, or an error status code.
 */
slb9670_status_t SLB9670_pcr_event(slb9670_context_t *ctx,
                                   uint32_t pcr_index,
                                   const uint8_t *event_data,
                                   uint16_t event_len,
                                   const slb9670_auth_t *auth,
                                   slb9670_digest_t *digests_out,
                                   uint32_t digests_cap,
                                   uint32_t *digests_count);

/**
 * @brief      Allocate PCR banks under Platform hierarchy (@c TPM2_PCR_Allocate).
 * @param[in,out] ctx        Initialized driver context.
 * @param[in]     auth       Platform hierarchy authorization (NULL for empty password).
 * @param[in]     selections Array of bank selections.
 * @param[in]     count      Number of entries in @p selections.
 * @param[out]    success    Optional flag set to 1 if allocation succeeded.
 * @return        @c SLB9670_OK on success, or an error status code.
 */
slb9670_status_t SLB9670_pcr_allocate(slb9670_context_t *ctx,
                                      const slb9670_auth_t *auth,
                                      const slb9670_pcr_selection_t *selections,
                                      uint32_t count,
                                      uint8_t *success);

#endif /* SLB9670_ENABLE_PCR_DEF */

#endif /* SLB9670_PCR_H_ */
