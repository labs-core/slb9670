/**
 * @file      status.h
 * @brief     SLB9670 driver status codes and TPM 2.0 response codes.
 * @details   Defines driver-level error codes returned by all SLB9670 API
 *            functions alongside standard TPM 2.0 @c TPM_RC response codes
 *            extracted from the 10-byte TPM response header.
 *
 * @see       TCG TPM 2.0 Library Specification Part 2 Section 6.6 (TPM_RC)
 *
 * @copyright (C) 2026 Manoel Augusto de Souza Serafim - Core Labs
 *            All rights reserved.
 *
 * @author    Manoel Serafim
 * @email     manoel.serafim@proton.me
 * @github    https://github.com/manoel-serafim
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#ifndef SLB9670_STATUS_H_
#define SLB9670_STATUS_H_

#include "standard/types.h"

/**
 * @brief      Driver-level status codes returned by all SLB9670 functions.
 */
typedef enum
{
    SLB9670_OK                = 0U,  /**< Operation completed successfully. */
    SLB9670_ERR_NULL_PTR      = 1U,  /**< Required pointer argument was NULL. */
    SLB9670_ERR_INVALID_ARG   = 2U,  /**< Argument out of valid range or invalid combination. */
    SLB9670_ERR_BUFFER_SMALL  = 3U,  /**< Caller or internal staging buffer too small. */
    SLB9670_ERR_SPI_IO        = 4U,  /**< Platform SPI transfer callback returned an error. */
    SLB9670_ERR_SPI_WAIT      = 5U,  /**< SPI wait-state polling exceeded configured limit. */
    SLB9670_ERR_TIMEOUT       = 6U,  /**< TIS locality, status, or command execution timed out. */
    SLB9670_ERR_LOCALITY      = 7U,  /**< Failed to acquire or verify requested TPM locality. */
    SLB9670_ERR_DEVICE_ID     = 8U,  /**< Probed DID/VID does not match Infineon SLB 9670. */
    SLB9670_ERR_TPM_FAMILY    = 9U,  /**< Device does not report TPM 2.0 family in TPM_STS. */
    SLB9670_ERR_PROTOCOL      = 10U, /**< Malformed TPM response header or unexpected size. */
    SLB9670_ERR_TPM_RC        = 11U, /**< TPM returned a non-zero TPM_RC response code. */
    SLB9670_ERR_NOT_INIT      = 12U, /**< Driver context has not been initialized. */
    SLB9670_ERR_BUSY          = 13U  /**< TPM is busy or command could not be aborted. */
} slb9670_status_t;

/**
 * @defgroup SLB9670_TPM_RC Standard TPM 2.0 Response Codes
 * @{
 */
#define SLB9670_TPM_RC_SUCCESS             (0x00000000UL)
#define SLB9670_TPM_RC_BAD_TAG             (0x0000001EUL)
#define SLB9670_TPM_RC_INITIALIZE          (0x00000100UL)
#define SLB9670_TPM_RC_FAILURE             (0x00000101UL)
#define SLB9670_TPM_RC_SEQUENCE            (0x00000103UL)
#define SLB9670_TPM_RC_PRIVATE             (0x0000010BUL)
#define SLB9670_TPM_RC_HMAC                (0x00000119UL)
#define SLB9670_TPM_RC_DISABLED            (0x00000120UL)
#define SLB9670_TPM_RC_EXCLUSIVE           (0x00000121UL)
#define SLB9670_TPM_RC_AUTH_TYPE           (0x00000124UL)
#define SLB9670_TPM_RC_AUTH_MISSING        (0x00000125UL)
#define SLB9670_TPM_RC_POLICY              (0x00000126UL)
#define SLB9670_TPM_RC_PCR                 (0x00000127UL)
#define SLB9670_TPM_RC_PCR_CHANGED         (0x00000128UL)
#define SLB9670_TPM_RC_UPGRADE             (0x0000012DUL)
#define SLB9670_TPM_RC_TOO_MANY_CONTEXTS   (0x0000012EUL)
#define SLB9670_TPM_RC_AUTH_UNAVAILABLE    (0x0000012FUL)
#define SLB9670_TPM_RC_REBOOT              (0x00000130UL)
#define SLB9670_TPM_RC_UNBALANCED          (0x00000131UL)
#define SLB9670_TPM_RC_COMMAND_SIZE        (0x00000142UL)
#define SLB9670_TPM_RC_COMMAND_CODE        (0x00000143UL)
#define SLB9670_TPM_RC_AUTHSIZE            (0x00000144UL)
#define SLB9670_TPM_RC_AUTH_CONTEXT        (0x00000145UL)
#define SLB9670_TPM_RC_NV_RANGE            (0x00000146UL)
#define SLB9670_TPM_RC_NV_SIZE             (0x00000147UL)
#define SLB9670_TPM_RC_NV_LOCKED           (0x00000148UL)
#define SLB9670_TPM_RC_NV_AUTHORIZATION    (0x00000149UL)
#define SLB9670_TPM_RC_NV_UNINITIALIZED    (0x0000014AUL)
#define SLB9670_TPM_RC_NV_SPACE            (0x0000014BUL)
#define SLB9670_TPM_RC_NV_DEFINED          (0x0000014CUL)
#define SLB9670_TPM_RC_BAD_CONTEXT         (0x00000150UL)
#define SLB9670_TPM_RC_CPHASH              (0x00000151UL)
#define SLB9670_TPM_RC_PARENT              (0x00000152UL)
#define SLB9670_TPM_RC_NEEDS_TEST          (0x00000153UL)
#define SLB9670_TPM_RC_NO_RESULT           (0x00000154UL)
#define SLB9670_TPM_RC_SENSITIVE           (0x00000155UL)
#define SLB9670_TPM_RC_RETRY               (0x00000922UL)
#define SLB9670_TPM_RC_TESTING             (0x0000090AUL)
#define SLB9670_TPM_RC_LOCKOUT             (0x00000921UL)
/** @} */

#endif /* SLB9670_STATUS_H_ */
