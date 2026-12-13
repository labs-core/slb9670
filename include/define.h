/**
 * @file      define.h
 * @brief     Project-wide feature-selection and configuration definitions.
 * @details   Defines optional feature flags and resource bounds consumed
 *            throughout the SLB9670 driver. This header must be included before
 *            any other SLB9670 header. Define @c SLB9670_CUSTOM_CONFIG_DEF via
 *            compiler flags to override defaults externally.
 *
 * @copyright (C) 2026 Manoel Augusto de Souza Serafim - Core Labs
 *            All rights reserved.
 *
 * @author    Manoel Serafim
 * @email     manoel.serafim@proton.me
 * @github    https://github.com/manoel-serafim
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#ifndef SLB9670_DEFINE_H_
#define SLB9670_DEFINE_H_

#include "macro.h"

/**
 * @defgroup SLB9670_FEATURE_FLAGS Project-wide configuration flags
 * @{
 */

#ifdef SLB9670_CUSTOM_CONFIG_DEF
#else /* SLB9670_CUSTOM_CONFIG_DEF */

/**
 * @def        SLB9670_OPTIMIZATION_MEMORY_DEF
 * @brief      Prioritize small static and stack memory footprint.
 * @details    When defined, reduces internal staging buffer sizes and avoids
 *             aggressive inlining on non-hot paths.
 */
    #undef SLB9670_OPTIMIZATION_MEMORY_DEF

/**
 * @def        SLB9670_ZEROIZE_BUFFERS_DEF
 * @brief      Zeroize command/response staging buffers after every transaction.
 * @details    Overwrites the context command/response buffer through a
 *             @c SLB9670_ATTR_VOLATILE pointer upon transaction completion
 *             (aligned with FIPS 140-3 Section 9.7 SSP zeroization).
 */
    #define SLB9670_ZEROIZE_BUFFERS_DEF

#endif /* SLB9670_CUSTOM_CONFIG_DEF */

/**
 * @def        SLB9670_CMD_BUF_SIZE_DEF
 * @brief      Size in bytes of the caller-owned command/response staging buffer.
 * @details    TPM 2.0 specification recommends 4096 bytes for full RSA-2048
 *             key creation and NV bulk transfers. May be reduced (minimum 512)
 *             when @c SLB9670_OPTIMIZATION_MEMORY_DEF is enabled.
 */
#ifndef SLB9670_CMD_BUF_SIZE_DEF
    #ifdef SLB9670_OPTIMIZATION_MEMORY_DEF
        #define SLB9670_CMD_BUF_SIZE_DEF (1024U)
    #else /* SLB9670_OPTIMIZATION_MEMORY_DEF */
        #define SLB9670_CMD_BUF_SIZE_DEF (4096U)
    #endif /* SLB9670_OPTIMIZATION_MEMORY_DEF */
#endif /* SLB9670_CMD_BUF_SIZE_DEF */

/**
 * @def        SLB9670_SPI_MAX_WAIT_STATES_DEF
 * @brief      Maximum number of SPI wait-state bytes polled before timeout.
 * @details    TCG PC Client PTP Section 6.4.6 specifies wait-state insertion
 *             on MISO bit 0 during the 4th header byte.
 */
#ifndef SLB9670_SPI_MAX_WAIT_STATES_DEF
    #define SLB9670_SPI_MAX_WAIT_STATES_DEF (128U)
#endif /* SLB9670_SPI_MAX_WAIT_STATES_DEF */

/**
 * @def        SLB9670_POLL_INTERVAL_US_DEF
 * @brief      Delay in microseconds between TIS status/locality polling iterations.
 */
#ifndef SLB9670_POLL_INTERVAL_US_DEF
    #define SLB9670_POLL_INTERVAL_US_DEF (500U)
#endif /* SLB9670_POLL_INTERVAL_US_DEF */

/**
 * @def        SLB9670_TIMEOUT_SHORT_MS_DEF
 * @brief      Short TIS timeout in milliseconds (Timeout A / B: locality, commandReady).
 */
#ifndef SLB9670_TIMEOUT_SHORT_MS_DEF
    #define SLB9670_TIMEOUT_SHORT_MS_DEF (2000U)
#endif /* SLB9670_TIMEOUT_SHORT_MS_DEF */

/**
 * @def        SLB9670_TIMEOUT_LONG_MS_DEF
 * @brief      Long command execution timeout in milliseconds (key generation, self-test).
 */
#ifndef SLB9670_TIMEOUT_LONG_MS_DEF
    #define SLB9670_TIMEOUT_LONG_MS_DEF (30000U)
#endif /* SLB9670_TIMEOUT_LONG_MS_DEF */

/**
 * @def        SLB9670_RESET_PULSE_US_DEF
 * @brief      Minimum hardware reset assertion width (t_WRST >= 2 us per SLB9670 datasheet).
 */
#ifndef SLB9670_RESET_PULSE_US_DEF
    #define SLB9670_RESET_PULSE_US_DEF (100U)
#endif /* SLB9670_RESET_PULSE_US_DEF */

/**
 * @def        SLB9670_BOOT_DELAY_US_DEF
 * @brief      Post-reset boot settling delay (t_BOOT >= 60 ms per SLB9670 datasheet).
 */
#ifndef SLB9670_BOOT_DELAY_US_DEF
    #define SLB9670_BOOT_DELAY_US_DEF (65000U)
#endif /* SLB9670_BOOT_DELAY_US_DEF */

/** @} */

#endif /* SLB9670_DEFINE_H_ */
