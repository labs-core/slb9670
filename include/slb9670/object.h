/**
 * @file      object.h
 * @brief     TPM 2.0 object, key management, context, and policy session commands.
 * @details   Declares freestanding wrappers for @c TPM2_CreatePrimary,
 *            @c TPM2_Create, @c TPM2_Load, @c TPM2_LoadExternal,
 *            @c TPM2_ReadPublic, @c TPM2_FlushContext, @c TPM2_EvictControl,
 *            @c TPM2_Unseal, @c TPM2_ContextSave, @c TPM2_ContextLoad,
 *            @c TPM2_StartAuthSession, @c TPM2_PolicyPCR, and
 *            @c TPM2_PolicyGetDigest.
 *
 * @see       TCG TPM 2.0 Library Specification Part 3 Sections 11, 12, 23, 28
 *
 * @copyright (C) 2026 Manoel Augusto de Souza Serafim - Core Labs
 *            All rights reserved.
 *
 * @author    Manoel Serafim
 * @email     manoel.serafim@proton.me
 * @github    https://github.com/manoel-serafim
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#ifndef SLB9670_OBJECT_H_
#define SLB9670_OBJECT_H_

#include "slb9670/pcr.h"
#include "slb9670/set.h"
#include "slb9670/status.h"
#include "slb9670/tis.h"
#include "slb9670/tpm2_types.h"
#include "standard/types.h"

#ifdef SLB9670_ENABLE_OBJECT_DEF

/**
 * @brief      Create a primary object (e.g. SRK, EK, or signing key) under a hierarchy (@c TPM2_CreatePrimary).
 */
slb9670_status_t SLB9670_create_primary(slb9670_context_t *ctx,
                                        uint32_t primary_handle,
                                        const slb9670_auth_t *auth,
                                        const uint8_t *user_auth,
                                        uint16_t user_auth_len,
                                        const uint8_t *in_public,
                                        uint16_t in_public_len,
                                        uint32_t *object_handle_out,
                                        uint8_t *out_public,
                                        uint16_t out_public_cap,
                                        uint16_t *out_public_len);

/**
 * @brief      Create a child key or sealed data object under @p parent_handle (@c TPM2_Create).
 */
slb9670_status_t SLB9670_create(slb9670_context_t *ctx,
                                uint32_t parent_handle,
                                const slb9670_auth_t *auth,
                                const uint8_t *user_auth,
                                uint16_t user_auth_len,
                                const uint8_t *sensitive_data,
                                uint16_t sensitive_data_len,
                                const uint8_t *in_public,
                                uint16_t in_public_len,
                                uint8_t *out_private,
                                uint16_t out_private_cap,
                                uint16_t *out_private_len,
                                uint8_t *out_public,
                                uint16_t out_public_cap,
                                uint16_t *out_public_len);

/**
 * @brief      Load a previously created child object into transient TPM RAM (@c TPM2_Load).
 */
slb9670_status_t SLB9670_load(slb9670_context_t *ctx,
                              uint32_t parent_handle,
                              const slb9670_auth_t *auth,
                              const uint8_t *in_private,
                              uint16_t in_private_len,
                              const uint8_t *in_public,
                              uint16_t in_public_len,
                              uint32_t *object_handle_out,
                              slb9670_digest_t *name_out);

/**
 * @brief      Load an external public or key-pair object (@c TPM2_LoadExternal).
 */
slb9670_status_t SLB9670_load_external(slb9670_context_t *ctx,
                                       const uint8_t *in_private,
                                       uint16_t in_private_len,
                                       const uint8_t *in_public,
                                       uint16_t in_public_len,
                                       uint32_t hierarchy,
                                       uint32_t *object_handle_out,
                                       slb9670_digest_t *name_out);

/**
 * @brief      Read the public area and names of a loaded or persistent object (@c TPM2_ReadPublic).
 */
slb9670_status_t SLB9670_read_public(slb9670_context_t *ctx,
                                     uint32_t object_handle,
                                     uint8_t *out_public,
                                     uint16_t out_public_cap,
                                     uint16_t *out_public_len,
                                     slb9670_digest_t *name_out,
                                     slb9670_digest_t *qualified_name_out);

/**
 * @brief      Evict a transient object or session handle from TPM RAM (@c TPM2_FlushContext).
 */
slb9670_status_t SLB9670_flush_context(slb9670_context_t *ctx,
                                       uint32_t flush_handle);

/**
 * @brief      Make a transient object persistent or remove a persistent object (@c TPM2_EvictControl).
 */
slb9670_status_t SLB9670_evict_control(slb9670_context_t *ctx,
                                       uint32_t auth_handle,
                                       uint32_t object_handle,
                                       const slb9670_auth_t *auth,
                                       uint32_t persistent_handle);

/**
 * @brief      Retrieve sealed data from a loaded keyed-hash object (@c TPM2_Unseal).
 */
slb9670_status_t SLB9670_unseal(slb9670_context_t *ctx,
                                uint32_t item_handle,
                                const slb9670_auth_t *auth,
                                uint8_t *out_data,
                                uint16_t out_cap,
                                uint16_t *out_len_out);

/**
 * @brief      Save a transient object or session context blob off-chip (@c TPM2_ContextSave).
 */
slb9670_status_t SLB9670_context_save(slb9670_context_t *ctx,
                                      uint32_t save_handle,
                                      uint8_t *context_blob,
                                      uint32_t blob_cap,
                                      uint32_t *blob_len_out);

/**
 * @brief      Restore a previously saved context blob into TPM RAM (@c TPM2_ContextLoad).
 */
slb9670_status_t SLB9670_context_load(slb9670_context_t *ctx,
                                      const uint8_t *context_blob,
                                      uint32_t blob_len,
                                      uint32_t *loaded_handle_out);

/**
 * @brief      Start an HMAC, Policy, or Trial authorization session (@c TPM2_StartAuthSession).
 */
slb9670_status_t SLB9670_start_auth_session(slb9670_context_t *ctx,
                                            uint32_t tpm_key,
                                            uint32_t bind,
                                            const uint8_t *nonce_caller,
                                            uint16_t nonce_caller_len,
                                            uint8_t session_type,
                                            uint16_t auth_hash,
                                            uint32_t *session_handle_out,
                                            uint8_t *nonce_tpm_out,
                                            uint16_t nonce_tpm_cap,
                                            uint16_t *nonce_tpm_len);

/**
 * @brief      Bind a policy session to specific PCR values (@c TPM2_PolicyPCR).
 */
slb9670_status_t SLB9670_policy_pcr(slb9670_context_t *ctx,
                                    uint32_t policy_session,
                                    const uint8_t *pcr_digest,
                                    uint16_t pcr_digest_len,
                                    const slb9670_pcr_selection_t *selections,
                                    uint32_t selection_count);

/**
 * @brief      Retrieve the current policy digest of a policy session (@c TPM2_PolicyGetDigest).
 */
slb9670_status_t SLB9670_policy_get_digest(slb9670_context_t *ctx,
                                           uint32_t policy_session,
                                           slb9670_digest_t *digest_out);

#endif /* SLB9670_ENABLE_OBJECT_DEF */

#endif /* SLB9670_OBJECT_H_ */
