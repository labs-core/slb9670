/**
 * @file      tpm2_types.h
 * @brief     TPM 2.0 protocol constants, handles, algorithms, and data types.
 * @details   Defines all TPM 2.0 structure tags, command codes, algorithm IDs,
 *            ECC curves, permanent handles, capability selectors, object/NV
 *            attribute bitmasks, and portable driver data structures used
 *            across the SLB 9670 command modules.
 *
 * @see       TCG TPM 2.0 Library Specification Part 2 (Structures)
 *
 * @copyright (C) 2026 Manoel Augusto de Souza Serafim - Core Labs
 *            All rights reserved.
 *
 * @author    Manoel Serafim
 * @email     manoel.serafim@proton.me
 * @github    https://github.com/manoel-serafim
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#ifndef SLB9670_TPM2_TYPES_H_
#define SLB9670_TPM2_TYPES_H_

#include "standard/types.h"

/**
 * @defgroup SLB9670_TPM_ST TPM 2.0 Structure Tags
 * @{
 */
#define SLB9670_ST_NO_SESSIONS             (0x8001U)
#define SLB9670_ST_SESSIONS                (0x8002U)
#define SLB9670_ST_ATTEST_NV               (0x8014U)
#define SLB9670_ST_ATTEST_CERTIFY          (0x8017U)
#define SLB9670_ST_ATTEST_QUOTE            (0x8018U)
#define SLB9670_ST_HASHCHECK               (0x8024U)
/** @} */

/**
 * @defgroup SLB9670_TPM_SU Startup and Shutdown Modes
 * @{
 */
#define SLB9670_SU_CLEAR                   (0x0000U)
#define SLB9670_SU_STATE                   (0x0001U)
/** @} */

/**
 * @defgroup SLB9670_TPM_SE Session Types
 * @{
 */
#define SLB9670_SE_HMAC                    (0x00U)
#define SLB9670_SE_POLICY                  (0x01U)
#define SLB9670_SE_TRIAL                   (0x03U)
/** @} */

/**
 * @defgroup SLB9670_TPMA_SESSION Session Attributes
 * @{
 */
#define SLB9670_SESSION_CONTINUE           (0x01U)
#define SLB9670_SESSION_AUDIT_EXCLUSIVE    (0x02U)
#define SLB9670_SESSION_AUDIT_RESET        (0x04U)
#define SLB9670_SESSION_DECRYPT            (0x20U)
#define SLB9670_SESSION_ENCRYPT            (0x40U)
#define SLB9670_SESSION_AUDIT              (0x80U)
/** @} */

/**
 * @defgroup SLB9670_TPM_CC TPM 2.0 Command Codes
 * @{
 */
#define SLB9670_CC_NV_UNDEFINE_SPACE       (0x00000122UL)
#define SLB9670_CC_CHANGE_EPS              (0x00000124UL)
#define SLB9670_CC_CHANGE_PPS              (0x00000125UL)
#define SLB9670_CC_CLEAR                   (0x00000126UL)
#define SLB9670_CC_CLEAR_CONTROL           (0x00000127UL)
#define SLB9670_CC_HIERARCHY_CHANGE_AUTH   (0x00000129UL)
#define SLB9670_CC_NV_DEFINE_SPACE         (0x0000012AUL)
#define SLB9670_CC_PCR_ALLOCATE            (0x0000012BUL)
#define SLB9670_CC_HIERARCHY_CONTROL       (0x00000121UL)
#define SLB9670_CC_CREATE_PRIMARY          (0x00000131UL)
#define SLB9670_CC_NV_INCREMENT            (0x00000134UL)
#define SLB9670_CC_NV_WRITE                (0x00000137UL)
#define SLB9670_CC_NV_WRITE_LOCK           (0x00000138UL)
#define SLB9670_CC_DA_LOCK_RESET           (0x00000139UL)
#define SLB9670_CC_DA_PARAMETERS           (0x0000013AUL)
#define SLB9670_CC_PCR_EVENT               (0x0000013CUL)
#define SLB9670_CC_PCR_RESET               (0x0000013DUL)
#define SLB9670_CC_SEQUENCE_COMPLETE       (0x0000013EUL)
#define SLB9670_CC_EVICT_CONTROL           (0x00000120UL)
#define SLB9670_CC_SELF_TEST               (0x00000143UL)
#define SLB9670_CC_STARTUP                 (0x00000144UL)
#define SLB9670_CC_SHUTDOWN                (0x00000145UL)
#define SLB9670_CC_STIR_RANDOM             (0x00000146UL)
#define SLB9670_CC_NV_READ                 (0x0000014EUL)
#define SLB9670_CC_NV_READ_LOCK            (0x0000014FUL)
#define SLB9670_CC_CREATE                  (0x00000153UL)
#define SLB9670_CC_LOAD                    (0x00000157UL)
#define SLB9670_CC_SIGN                    (0x0000015DUL)
#define SLB9670_CC_UNSEAL                  (0x0000015EUL)
#define SLB9670_CC_SEQUENCE_UPDATE         (0x0000015CUL)
#define SLB9670_CC_RSA_DECRYPT             (0x00000159UL)
#define SLB9670_CC_CONTEXT_LOAD            (0x00000161UL)
#define SLB9670_CC_CONTEXT_SAVE            (0x00000162UL)
#define SLB9670_CC_FLUSH_CONTEXT           (0x00000165UL)
#define SLB9670_CC_LOAD_EXTERNAL           (0x00000167UL)
#define SLB9670_CC_NV_READ_PUBLIC          (0x00000169UL)
#define SLB9670_CC_READ_PUBLIC             (0x00000173UL)
#define SLB9670_CC_RSA_ENCRYPT             (0x00000174UL)
#define SLB9670_CC_START_AUTH_SESSION      (0x00000176UL)
#define SLB9670_CC_VERIFY_SIGNATURE        (0x00000177UL)
#define SLB9670_CC_GET_CAPABILITY          (0x0000017AUL)
#define SLB9670_CC_GET_RANDOM              (0x0000017BUL)
#define SLB9670_CC_GET_TEST_RESULT         (0x0000017CUL)
#define SLB9670_CC_HASH                    (0x0000017DUL)
#define SLB9670_CC_PCR_READ                (0x0000017EUL)
#define SLB9670_CC_POLICY_PCR              (0x0000017FUL)
#define SLB9670_CC_READ_CLOCK              (0x00000181UL)
#define SLB9670_CC_PCR_EXTEND              (0x00000182UL)
#define SLB9670_CC_HASH_SEQUENCE_START     (0x00000186UL)
#define SLB9670_CC_POLICY_GET_DIGEST       (0x00000189UL)
#define SLB9670_CC_INCREMENTAL_SELF_TEST   (0x00000142UL)
#define SLB9670_CC_HMAC                    (0x00000155UL)
#define SLB9670_CC_ECDH_KEY_GEN            (0x00000163UL)
#define SLB9670_CC_ENCRYPT_DECRYPT_2       (0x00000193UL)
/** @} */

/**
 * @defgroup SLB9670_TPM_ALG Algorithm Identifiers
 * @{
 */
#define SLB9670_ALG_ERROR                  (0x0000U)
#define SLB9670_ALG_RSA                    (0x0001U)
#define SLB9670_ALG_SHA1                   (0x0004U)
#define SLB9670_ALG_HMAC                   (0x0005U)
#define SLB9670_ALG_AES                    (0x0006U)
#define SLB9670_ALG_MGF1                   (0x0007U)
#define SLB9670_ALG_KEYEDHASH              (0x0008U)
#define SLB9670_ALG_XOR                    (0x000AU)
#define SLB9670_ALG_SHA256                 (0x000BU)
#define SLB9670_ALG_SHA384                 (0x000CU)
#define SLB9670_ALG_SHA512                 (0x000DU)
#define SLB9670_ALG_NULL                   (0x0010U)
#define SLB9670_ALG_RSASSA                 (0x0014U)
#define SLB9670_ALG_RSAES                  (0x0015U)
#define SLB9670_ALG_RSAPSS                 (0x0016U)
#define SLB9670_ALG_OAEP                   (0x0017U)
#define SLB9670_ALG_ECDSA                  (0x0018U)
#define SLB9670_ALG_ECDH                   (0x0019U)
#define SLB9670_ALG_ECC                    (0x0023U)
#define SLB9670_ALG_SYMCIPHER              (0x0025U)
#define SLB9670_ALG_CTR                    (0x0040U)
#define SLB9670_ALG_OFB                    (0x0041U)
#define SLB9670_ALG_CBC                    (0x0042U)
#define SLB9670_ALG_CFB                    (0x0043U)
#define SLB9670_ALG_ECB                    (0x0044U)
/** @} */

/**
 * @defgroup SLB9670_ECC_CURVES Supported ECC Curves on SLB 9670
 * @{
 */
#define SLB9670_ECC_NONE                   (0x0000U)
#define SLB9670_ECC_NIST_P256              (0x0003U)
#define SLB9670_ECC_NIST_P384              (0x0004U)
#define SLB9670_ECC_BN_P256                (0x0010U)
/** @} */

/**
 * @defgroup SLB9670_TPM_RH Permanent and Reserved Handles
 * @{
 */
#define SLB9670_RH_OWNER                   (0x40000001UL)
#define SLB9670_RH_NULL                    (0x40000007UL)
#define SLB9670_RS_PW                      (0x40000009UL)
#define SLB9670_RH_LOCKOUT                 (0x4000000AUL)
#define SLB9670_RH_ENDORSEMENT             (0x4000000BUL)
#define SLB9670_RH_PLATFORM                (0x4000000CUL)
#define SLB9670_RH_PLATFORM_NV             (0x4000000DUL)
#define SLB9670_HT_PCR                     (0x00000000UL)
#define SLB9670_HT_NV_INDEX                (0x01000000UL)
#define SLB9670_HT_HMAC_SESSION            (0x02000000UL)
#define SLB9670_HT_POLICY_SESSION          (0x03000000UL)
#define SLB9670_HT_TRANSIENT               (0x80000000UL)
#define SLB9670_HT_PERSISTENT              (0x81000000UL)
/** @} */

/**
 * @defgroup SLB9670_TPM_CAP Capability Selectors and Properties
 * @{
 */
#define SLB9670_CAP_ALGS                   (0x00000000UL)
#define SLB9670_CAP_HANDLES                (0x00000001UL)
#define SLB9670_CAP_COMMANDS               (0x00000002UL)
#define SLB9670_CAP_PCRS                   (0x00000005UL)
#define SLB9670_CAP_TPM_PROPERTIES         (0x00000006UL)
#define SLB9670_CAP_PCR_PROPERTIES         (0x00000007UL)
#define SLB9670_CAP_ECC_CURVES             (0x00000008UL)

#define SLB9670_PT_FAMILY_INDICATOR        (0x00000100UL)
#define SLB9670_PT_LEVEL                   (0x00000101UL)
#define SLB9670_PT_REVISION                (0x00000102UL)
#define SLB9670_PT_MANUFACTURER            (0x00000105UL)
#define SLB9670_PT_VENDOR_STRING_1         (0x00000106UL)
#define SLB9670_PT_FIRMWARE_VERSION_1      (0x0000010BUL)
#define SLB9670_PT_FIRMWARE_VERSION_2      (0x0000010CUL)
#define SLB9670_PT_PCR_COUNT               (0x00000112UL)
#define SLB9670_PT_NV_BUFFER_MAX           (0x00000126UL)
/** @} */

/**
 * @defgroup SLB9670_TPMA_OBJECT Object Attribute Bitmasks
 * @{
 */
#define SLB9670_OBJ_FIXED_TPM              (0x00000002UL)
#define SLB9670_OBJ_ST_CLEAR               (0x00000004UL)
#define SLB9670_OBJ_FIXED_PARENT           (0x00000010UL)
#define SLB9670_OBJ_SENSITIVE_DATA_ORIGIN  (0x00000020UL)
#define SLB9670_OBJ_USER_WITH_AUTH         (0x00000040UL)
#define SLB9670_OBJ_ADMIN_WITH_POLICY      (0x00000080UL)
#define SLB9670_OBJ_NO_DA                  (0x00000400UL)
#define SLB9670_OBJ_RESTRICTED             (0x00010000UL)
#define SLB9670_OBJ_DECRYPT                (0x00020000UL)
#define SLB9670_OBJ_SIGN_ENCRYPT           (0x00040000UL)
/** @} */

/**
 * @defgroup SLB9670_TPMA_NV NV Index Attribute Bitmasks
 * @{
 */
#define SLB9670_NV_PPWRITE                 (0x00000001UL)
#define SLB9670_NV_OWNERWRITE              (0x00000002UL)
#define SLB9670_NV_AUTHWRITE               (0x00000004UL)
#define SLB9670_NV_POLICYWRITE             (0x00000008UL)
#define SLB9670_NV_COUNTER                 (0x00000010UL)
#define SLB9670_NV_BITS                    (0x00000020UL)
#define SLB9670_NV_EXTEND                  (0x00000040UL)
#define SLB9670_NV_WRITELOCKED             (0x00000800UL)
#define SLB9670_NV_WRITEALL                (0x00001000UL)
#define SLB9670_NV_WRITEDEFINE             (0x00002000UL)
#define SLB9670_NV_WRITE_STCLEAR           (0x00004000UL)
#define SLB9670_NV_PPREAD                  (0x00010000UL)
#define SLB9670_NV_OWNERREAD               (0x00020000UL)
#define SLB9670_NV_AUTHREAD                (0x00040000UL)
#define SLB9670_NV_POLICYREAD              (0x00080000UL)
#define SLB9670_NV_NO_DA                   (0x02000000UL)
#define SLB9670_NV_READLOCKED              (0x08000000UL)
#define SLB9670_NV_WRITTEN                 (0x20000000UL)
#define SLB9670_NV_PLATFORMCREATE          (0x40000000UL)
#define SLB9670_NV_READ_STCLEAR            (0x80000000UL)
/** @} */

/**
 * @defgroup SLB9670_SIZES Fixed Buffer and Digest Size Constants
 * @{
 */
#define SLB9670_SHA1_DIGEST_SIZE           (20U)
#define SLB9670_SHA256_DIGEST_SIZE         (32U)
#define SLB9670_SHA384_DIGEST_SIZE         (48U)
#define SLB9670_SHA512_DIGEST_SIZE         (64U)
#define SLB9670_MAX_DIGEST_SIZE            (64U)
#define SLB9670_PCR_SELECT_MAX             (3U)
#define SLB9670_DIGEST_SIZE_TABLE_LEN      (14U)

/**
 * @brief        Direct algorithm-ID to digest-length lookup table (bytes).
 * @details      Indexed directly by @c SLB9670_ALG_* constants (e.g.
 *               @c SLB9670_DIGEST_SIZE[SLB9670_ALG_SHA256] == 32). Unsupported
 *               or non-hash indices map to @c 0U.
 * @optimization [OPT-S_0] Replaces switch-statement helper calls with a single
 *               14-byte @c .rodata indexed byte load (zero call/branch overhead).
 */
extern const uint8_t SLB9670_DIGEST_SIZE[SLB9670_DIGEST_SIZE_TABLE_LEN];

/**
 * @brief        Bounds-safe lookup macro returning digest byte length for @p alg.
 */
#define SLB9670_DIGEST_SIZE_OF(alg) \
        (((uint32_t) (alg) < SLB9670_DIGEST_SIZE_TABLE_LEN) ? (uint16_t) SLB9670_DIGEST_SIZE[(uint32_t) (alg)] : (uint16_t) 0U)

/**
 * @brief        Direct 3-bit index to single-bit byte mask lookup table.
 * @optimization [OPT-S_0] Replaces variable bit shifts in PCR bitmap selection
 *               with an 8-byte @c .rodata lookup.
 */
extern const uint8_t SLB9670_BIT_MASK[8U];
/** @} */

/**
 * @brief      Authorization session descriptor (Password, HMAC, or Policy).
 * @details    Pass @c NULL to command APIs to use an empty-password
 *             @c TPM_RS_PW authorization session by default.
 */
typedef struct
{
    uint32_t session_handle;       /**< @c SLB9670_RS_PW or active session handle. */
    const uint8_t *nonce;          /**< Optional caller nonce (NULL if empty). */
    uint16_t nonce_size;           /**< Length of @p nonce in bytes. */
    uint8_t session_attrs;         /**< @c TPMA_SESSION flags. */
    const uint8_t *hmac;           /**< Password or HMAC value (NULL if empty). */
    uint16_t hmac_size;            /**< Length of @p hmac in bytes. */
} slb9670_auth_t;

/**
 * @brief      Sized cryptographic digest container (up to SHA-512).
 */
typedef struct
{
    uint16_t size;
    uint8_t data[SLB9670_MAX_DIGEST_SIZE];
} slb9670_digest_t;

/**
 * @brief      TPM 2.0 @c TPMT_TK_HASHCHECK / @c TPMT_TK_VERIFIED ticket.
 */
typedef struct
{
    uint16_t tag;
    uint32_t hierarchy;
    slb9670_digest_t digest;
} slb9670_ticket_t;

/**
 * @brief      TPM 2.0 @c TPMS_TIME_INFO returned by @c TPM2_ReadClock.
 */
typedef struct
{
    uint64_t time;
    uint64_t clock;
    uint32_t reset_count;
    uint32_t restart_count;
    uint8_t safe;
} slb9670_clock_info_t;

#endif /* SLB9670_TPM2_TYPES_H_ */
