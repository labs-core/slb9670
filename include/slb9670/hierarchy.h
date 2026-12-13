/**
 * @file      hierarchy.h
 * @brief     TPM 2.0 hierarchy control, clear, auth, and dictionary-attack commands.
 * @details   Declares freestanding wrappers for @c TPM2_HierarchyControl,
 *            @c TPM2_Clear, @c TPM2_ClearControl, @c TPM2_HierarchyChangeAuth,
 *            @c TPM2_DictionaryAttackLockReset,
 *            @c TPM2_DictionaryAttackParameters, @c TPM2_ChangePPS, and
 *            @c TPM2_ChangeEPS.
 *
 * @see       TCG TPM 2.0 Library Specification Part 3 Sections 24 & 25
 *
 * @copyright (C) 2026 Manoel Augusto de Souza Serafim - Core Labs
 *            All rights reserved.
 *
 * @author    Manoel Serafim
 * @email     manoel.serafim@proton.me
 * @github    https://github.com/manoel-serafim
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#ifndef SLB9670_HIERARCHY_H_
#define SLB9670_HIERARCHY_H_

#include "slb9670/set.h"
#include "slb9670/status.h"
#include "slb9670/tis.h"
#include "slb9670/tpm2_types.h"
#include "standard/types.h"

#ifdef SLB9670_ENABLE_HIERARCHY_DEF

/**
 * @brief      Enable or disable a TPM hierarchy (@c TPM2_HierarchyControl).
 */
slb9670_status_t SLB9670_hierarchy_control(slb9670_context_t *ctx,
                                           uint32_t auth_handle,
                                           const slb9670_auth_t *auth,
                                           uint32_t enable_hierarchy,
                                           uint8_t state);

/**
 * @brief      Erase Owner/Endorsement data and reset storage hierarchy (@c TPM2_Clear).
 */
slb9670_status_t SLB9670_clear(slb9670_context_t *ctx,
                               uint32_t auth_handle,
                               const slb9670_auth_t *auth);

/**
 * @brief      Disable or re-enable execution of @c TPM2_Clear (@c TPM2_ClearControl).
 */
slb9670_status_t SLB9670_clear_control(slb9670_context_t *ctx,
                                       uint32_t auth_handle,
                                       const slb9670_auth_t *auth,
                                       uint8_t disable);

/**
 * @brief      Change authorization secret of a hierarchy (@c TPM2_HierarchyChangeAuth).
 */
slb9670_status_t SLB9670_hierarchy_change_auth(slb9670_context_t *ctx,
                                               uint32_t auth_handle,
                                               const slb9670_auth_t *auth,
                                               const uint8_t *new_auth,
                                               uint16_t new_auth_len);

/**
 * @brief      Cancel dictionary-attack lockout state (@c TPM2_DictionaryAttackLockReset).
 */
slb9670_status_t SLB9670_da_lock_reset(slb9670_context_t *ctx,
                                       const slb9670_auth_t *lockout_auth);

/**
 * @brief      Configure dictionary-attack thresholds (@c TPM2_DictionaryAttackParameters).
 */
slb9670_status_t SLB9670_da_parameters(slb9670_context_t *ctx,
                                       const slb9670_auth_t *lockout_auth,
                                       uint32_t new_max_tries,
                                       uint32_t new_recovery_time,
                                       uint32_t lockout_recovery);

/**
 * @brief      Replace Platform Primary Seed (@c TPM2_ChangePPS).
 */
slb9670_status_t SLB9670_change_pps(slb9670_context_t *ctx,
                                    const slb9670_auth_t *platform_auth);

/**
 * @brief      Replace Endorsement Primary Seed (@c TPM2_ChangeEPS).
 */
slb9670_status_t SLB9670_change_eps(slb9670_context_t *ctx,
                                    const slb9670_auth_t *platform_auth);

#endif /* SLB9670_ENABLE_HIERARCHY_DEF */

#endif /* SLB9670_HIERARCHY_H_ */
