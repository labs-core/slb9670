/**
 * @file      nv.h
 * @brief     TPM 2.0 Non-Volatile (NV) storage commands.
 * @details   Declares freestanding wrappers for @c TPM2_NV_DefineSpace,
 *            @c TPM2_NV_UndefineSpace, @c TPM2_NV_Write, @c TPM2_NV_Read,
 *            @c TPM2_NV_ReadPublic, @c TPM2_NV_Increment,
 *            @c TPM2_NV_WriteLock, and @c TPM2_NV_ReadLock.
 *
 * @see       TCG TPM 2.0 Library Specification Part 3 Section 31
 *
 * @copyright (C) 2026 Manoel Augusto de Souza Serafim - Core Labs
 *            All rights reserved.
 *
 * @author    Manoel Serafim
 * @email     manoel.serafim@proton.me
 * @github    https://github.com/manoel-serafim
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#ifndef SLB9670_NV_H_
#define SLB9670_NV_H_

#include "slb9670/set.h"
#include "slb9670/status.h"
#include "slb9670/tis.h"
#include "slb9670/tpm2_types.h"
#include "standard/types.h"

#ifdef SLB9670_ENABLE_NV_DEF

/**
 * @brief      Decoded @c TPMS_NV_PUBLIC metadata returned by @c TPM2_NV_ReadPublic.
 */
typedef struct
{
    uint32_t nv_index;
    uint16_t name_alg;
    uint32_t attributes;
    slb9670_digest_t auth_policy;
    uint16_t data_size;
} slb9670_nv_public_t;

/**
 * @brief      Define a new NV index (@c TPM2_NV_DefineSpace).
 */
slb9670_status_t SLB9670_nv_define_space(slb9670_context_t *ctx,
                                         uint32_t auth_handle,
                                         const slb9670_auth_t *auth,
                                         const uint8_t *nv_auth,
                                         uint16_t nv_auth_len,
                                         const slb9670_nv_public_t *pub_info);

/**
 * @brief      Delete an existing NV index (@c TPM2_NV_UndefineSpace).
 */
slb9670_status_t SLB9670_nv_undefine_space(slb9670_context_t *ctx,
                                           uint32_t auth_handle,
                                           uint32_t nv_index,
                                           const slb9670_auth_t *auth);

/**
 * @brief      Write data to an NV index at @p offset (@c TPM2_NV_Write).
 */
slb9670_status_t SLB9670_nv_write(slb9670_context_t *ctx,
                                  uint32_t auth_handle,
                                  uint32_t nv_index,
                                  const slb9670_auth_t *auth,
                                  const uint8_t *data,
                                  uint16_t data_len,
                                  uint16_t offset);

/**
 * @brief      Read data from an NV index at @p offset (@c TPM2_NV_Read).
 */
slb9670_status_t SLB9670_nv_read(slb9670_context_t *ctx,
                                 uint32_t auth_handle,
                                 uint32_t nv_index,
                                 const slb9670_auth_t *auth,
                                 uint16_t size,
                                 uint16_t offset,
                                 uint8_t *out_data,
                                 uint16_t out_cap,
                                 uint16_t *out_len_out);

/**
 * @brief      Read the public metadata and name of an NV index (@c TPM2_NV_ReadPublic).
 */
slb9670_status_t SLB9670_nv_read_public(slb9670_context_t *ctx,
                                        uint32_t nv_index,
                                        slb9670_nv_public_t *pub_out,
                                        slb9670_digest_t *name_out);

/**
 * @brief      Increment a monotonic NV counter index (@c TPM2_NV_Increment).
 */
slb9670_status_t SLB9670_nv_increment(slb9670_context_t *ctx,
                                      uint32_t auth_handle,
                                      uint32_t nv_index,
                                      const slb9670_auth_t *auth);

/**
 * @brief      Lock an NV index against further writes (@c TPM2_NV_WriteLock).
 */
slb9670_status_t SLB9670_nv_write_lock(slb9670_context_t *ctx,
                                       uint32_t auth_handle,
                                       uint32_t nv_index,
                                       const slb9670_auth_t *auth);

/**
 * @brief      Lock an NV index against further reads (@c TPM2_NV_ReadLock).
 */
slb9670_status_t SLB9670_nv_read_lock(slb9670_context_t *ctx,
                                      uint32_t auth_handle,
                                      uint32_t nv_index,
                                      const slb9670_auth_t *auth);

#endif /* SLB9670_ENABLE_NV_DEF */

#endif /* SLB9670_NV_H_ */
