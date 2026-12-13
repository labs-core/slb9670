/**
 * @file      set.h
 * @brief     SLB9670 driver feature-selection configuration macros.
 * @details   Compile-time configuration switches controlling optional TPM 2.0
 *            command modules and runtime behavior.
 *
 * @see       TCG PC Client Platform TPM Profile (PTP) Specification
 *
 * @copyright (C) 2026 Manoel Augusto de Souza Serafim - Core Labs
 *            All rights reserved.
 *
 * @author    Manoel Serafim
 * @email     manoel.serafim@proton.me
 * @github    https://github.com/manoel-serafim
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#ifndef SLB9670_SET_H_
#define SLB9670_SET_H_

#include "define.h"

/**
 * @defgroup SLB9670_MODULE_FLAGS Driver Feature Flags
 * @{
 */

#ifdef SLB9670_CUSTOM_CONFIG_DEF
#else /* SLB9670_CUSTOM_CONFIG_DEF */
    #define SLB9670_ENABLE_PCR_DEF
    #define SLB9670_ENABLE_CRYPTO_DEF
    #define SLB9670_ENABLE_NV_DEF
    #define SLB9670_ENABLE_HIERARCHY_DEF
    #define SLB9670_ENABLE_OBJECT_DEF
    #define SLB9670_VERIFY_DID_VID_DEF
#endif /* SLB9670_CUSTOM_CONFIG_DEF */

/** @} */

#endif /* SLB9670_SET_H_ */
