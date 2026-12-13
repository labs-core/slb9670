/**
 * @file      startup.h
 * @brief     TPM 2.0 startup, self-test, capability, clock, and RNG commands.
 * @details   Declares freestanding command wrappers for @c TPM2_Startup,
 *            @c TPM2_Shutdown, @c TPM2_SelfTest, @c TPM2_IncrementalSelfTest,
 *            @c TPM2_GetTestResult, @c TPM2_GetCapability, @c TPM2_ReadClock,
 *            @c TPM2_GetRandom, and @c TPM2_StirRandom.
 *
 * @see       TCG TPM 2.0 Library Specification Part 3 Sections 9, 10, 16, 18, 30
 *
 * @copyright (C) 2026 Manoel Augusto de Souza Serafim - Core Labs
 *            All rights reserved.
 *
 * @author    Manoel Serafim
 * @email     manoel.serafim@proton.me
 * @github    https://github.com/manoel-serafim
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#ifndef SLB9670_STARTUP_H_
#define SLB9670_STARTUP_H_

#include "slb9670/status.h"
#include "slb9670/tis.h"
#include "slb9670/tpm2_types.h"
#include "standard/types.h"

/**
 * @brief      Execute @c TPM2_Startup.
 * @param[in,out] ctx          Initialized driver context.
 * @param[in]     startup_type @c SLB9670_SU_CLEAR or @c SLB9670_SU_STATE.
 * @return        @c SLB9670_OK on success, or an error status code.
 */
slb9670_status_t SLB9670_startup(slb9670_context_t *ctx,
                                 uint16_t startup_type);

/**
 * @brief      Execute @c TPM2_Shutdown prior to power-down or sleep.
 * @param[in,out] ctx           Initialized driver context.
 * @param[in]     shutdown_type @c SLB9670_SU_CLEAR or @c SLB9670_SU_STATE.
 * @return        @c SLB9670_OK on success, or an error status code.
 */
slb9670_status_t SLB9670_shutdown(slb9670_context_t *ctx,
                                  uint16_t shutdown_type);

/**
 * @brief      Execute @c TPM2_SelfTest.
 * @param[in,out] ctx       Initialized driver context.
 * @param[in]     full_test Non-zero to run full self-test, 0 for untested algorithms only.
 * @return        @c SLB9670_OK on success, or an error status code.
 */
slb9670_status_t SLB9670_self_test(slb9670_context_t *ctx,
                                   uint8_t full_test);

/**
 * @brief      Execute @c TPM2_IncrementalSelfTest for specific algorithm IDs.
 * @param[in,out] ctx           Initialized driver context.
 * @param[in]     alg_list      Array of @c TPM_ALG_ID values to test.
 * @param[in]     alg_count     Number of entries in @p alg_list.
 * @param[out]    to_do_list    Optional output array of remaining untested algorithms.
 * @param[in]     to_do_cap     Capacity of @p to_do_list in elements.
 * @param[out]    to_do_count   Optional actual count of remaining untested algorithms.
 * @return        @c SLB9670_OK on success, or an error status code.
 */
slb9670_status_t SLB9670_incremental_self_test(slb9670_context_t *ctx,
                                               const uint16_t *alg_list,
                                               uint32_t alg_count,
                                               uint16_t *to_do_list,
                                               uint32_t to_do_cap,
                                               uint32_t *to_do_count);

/**
 * @brief      Execute @c TPM2_GetTestResult.
 * @param[in,out] ctx            Initialized driver context.
 * @param[out]    out_data       Optional buffer for manufacturer test data.
 * @param[in]     out_data_cap   Capacity of @p out_data in bytes.
 * @param[out]    out_data_len   Optional actual length of @p out_data.
 * @param[out]    test_result    TPM self-test result code (@c SLB9670_TPM_RC_SUCCESS if passed).
 * @return        @c SLB9670_OK on success, or an error status code.
 */
slb9670_status_t SLB9670_get_test_result(slb9670_context_t *ctx,
                                         uint8_t *out_data,
                                         uint16_t out_data_cap,
                                         uint16_t *out_data_len,
                                         uint32_t *test_result);

/**
 * @brief      Execute @c TPM2_GetCapability and return raw capability payload.
 * @param[in,out] ctx          Initialized driver context.
 * @param[in]     capability   Capability selector (@c SLB9670_CAP_*).
 * @param[in]     property     Starting property or handle value.
 * @param[in]     prop_count   Maximum number of properties to request.
 * @param[out]    more_data    Optional flag set to 1 if additional properties exist.
 * @param[out]    cap_data     Output buffer for raw big-endian @c TPMS_CAPABILITY_DATA payload.
 * @param[in]     cap_data_cap Capacity of @p cap_data in bytes.
 * @param[out]    cap_data_len Actual number of bytes written to @p cap_data.
 * @return        @c SLB9670_OK on success, or an error status code.
 */
slb9670_status_t SLB9670_get_capability(slb9670_context_t *ctx,
                                        uint32_t capability,
                                        uint32_t property,
                                        uint32_t prop_count,
                                        uint8_t *more_data,
                                        uint8_t *cap_data,
                                        uint32_t cap_data_cap,
                                        uint32_t *cap_data_len);

/**
 * @brief      Query a single 32-bit fixed/variable TPM property (@c TPM_CAP_TPM_PROPERTIES).
 * @param[in,out] ctx       Initialized driver context.
 * @param[in]     property  Property ID (@c SLB9670_PT_*).
 * @param[out]    value_out Returned 32-bit property value.
 * @return        @c SLB9670_OK on success, or an error status code.
 */
slb9670_status_t SLB9670_get_tpm_property(slb9670_context_t *ctx,
                                          uint32_t property,
                                          uint32_t *value_out);

/**
 * @brief      Execute @c TPM2_ReadClock.
 * @param[in,out] ctx        Initialized driver context.
 * @param[out]    clock_info Decoded @c TPMS_TIME_INFO structure.
 * @return        @c SLB9670_OK on success, or an error status code.
 */
slb9670_status_t SLB9670_read_clock(slb9670_context_t *ctx,
                                    slb9670_clock_info_t *clock_info);

/**
 * @brief      Execute @c TPM2_GetRandom (automatically loops if TPM returns fewer bytes per call).
 * @param[in,out] ctx    Initialized driver context.
 * @param[out]    output Destination buffer for hardware random bytes.
 * @param[in]     length Number of random bytes requested.
 * @return        @c SLB9670_OK on success, or an error status code.
 */
slb9670_status_t SLB9670_get_random(slb9670_context_t *ctx,
                                    uint8_t *output,
                                    uint32_t length);

/**
 * @brief      Execute @c TPM2_StirRandom to mix external entropy into the TPM DRBG.
 * @param[in,out] ctx    Initialized driver context.
 * @param[in]     data   External entropy buffer (1..128 bytes).
 * @param[in]     length Length of @p data in bytes.
 * @return        @c SLB9670_OK on success, or an error status code.
 */
slb9670_status_t SLB9670_stir_random(slb9670_context_t *ctx,
                                     const uint8_t *data,
                                     uint16_t length);

#endif /* SLB9670_STARTUP_H_ */
