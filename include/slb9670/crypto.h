/**
 * @file      crypto.h
 * @brief     TPM 2.0 cryptographic primitives (hash, HMAC, sign, verify, cipher, RSA, ECDH).
 * @details   Declares freestanding wrappers for @c TPM2_Hash,
 *            @c TPM2_HashSequenceStart, @c TPM2_SequenceUpdate,
 *            @c TPM2_SequenceComplete, @c TPM2_HMAC, @c TPM2_Sign,
 *            @c TPM2_VerifySignature, @c TPM2_EncryptDecrypt2,
 *            @c TPM2_RSA_Encrypt, @c TPM2_RSA_Decrypt, and @c TPM2_ECDH_KeyGen.
 *
 * @see       TCG TPM 2.0 Library Specification Part 3 Sections 15, 17, 19, 20
 *
 * @copyright (C) 2026 Manoel Augusto de Souza Serafim - Core Labs
 *            All rights reserved.
 *
 * @author    Manoel Serafim
 * @email     manoel.serafim@proton.me
 * @github    https://github.com/manoel-serafim
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#ifndef SLB9670_CRYPTO_H_
#define SLB9670_CRYPTO_H_

#include "slb9670/set.h"
#include "slb9670/status.h"
#include "slb9670/tis.h"
#include "slb9670/tpm2_types.h"
#include "standard/types.h"

#ifdef SLB9670_ENABLE_CRYPTO_DEF

/**
 * @brief      One-shot hardware hash (@c TPM2_Hash, up to 1024 bytes).
 */
slb9670_status_t SLB9670_hash(slb9670_context_t *ctx,
                              uint16_t hash_alg,
                              uint32_t hierarchy,
                              const uint8_t *data,
                              uint16_t data_len,
                              slb9670_digest_t *digest_out,
                              slb9670_ticket_t *validation_out);

/**
 * @brief      Begin a multi-chunk streaming hash sequence (@c TPM2_HashSequenceStart).
 */
slb9670_status_t SLB9670_hash_sequence_start(slb9670_context_t *ctx,
                                             uint16_t hash_alg,
                                             const uint8_t *auth_value,
                                             uint16_t auth_len,
                                             uint32_t *seq_handle_out);

/**
 * @brief      Feed a data chunk into an active hash/HMAC sequence (@c TPM2_SequenceUpdate).
 */
slb9670_status_t SLB9670_sequence_update(slb9670_context_t *ctx,
                                         uint32_t seq_handle,
                                         const slb9670_auth_t *auth,
                                         const uint8_t *data,
                                         uint16_t data_len);

/**
 * @brief      Finalize a streaming hash sequence and retrieve digest/ticket (@c TPM2_SequenceComplete).
 */
slb9670_status_t SLB9670_sequence_complete(slb9670_context_t *ctx,
                                           uint32_t seq_handle,
                                           const slb9670_auth_t *auth,
                                           const uint8_t *data,
                                           uint16_t data_len,
                                           uint32_t hierarchy,
                                           slb9670_digest_t *digest_out,
                                           slb9670_ticket_t *validation_out);

/**
 * @brief      Compute an HMAC over @p data using a loaded keyed-hash handle (@c TPM2_HMAC).
 */
slb9670_status_t SLB9670_hmac(slb9670_context_t *ctx,
                              uint32_t key_handle,
                              const slb9670_auth_t *auth,
                              uint16_t hash_alg,
                              const uint8_t *data,
                              uint16_t data_len,
                              slb9670_digest_t *hmac_out);

/**
 * @brief      Sign a pre-computed digest using a loaded signing key (@c TPM2_Sign).
 * @details    Writes the raw marshaled @c TPMT_SIGNATURE structure into @p sig_out.
 */
slb9670_status_t SLB9670_sign(slb9670_context_t *ctx,
                              uint32_t key_handle,
                              const slb9670_auth_t *auth,
                              const slb9670_digest_t *digest,
                              uint16_t scheme_alg,
                              uint16_t scheme_hash_alg,
                              const slb9670_ticket_t *validation,
                              uint8_t *sig_out,
                              uint32_t sig_cap,
                              uint32_t *sig_len_out);

/**
 * @brief      Verify a marshaled @c TPMT_SIGNATURE against @p digest (@c TPM2_VerifySignature).
 */
slb9670_status_t SLB9670_verify_signature(slb9670_context_t *ctx,
                                          uint32_t key_handle,
                                          const slb9670_digest_t *digest,
                                          const uint8_t *sig_marshaled,
                                          uint32_t sig_len,
                                          slb9670_ticket_t *ticket_out);

/**
 * @brief      Symmetric block cipher encrypt/decrypt (@c TPM2_EncryptDecrypt2).
 */
slb9670_status_t SLB9670_encrypt_decrypt2(slb9670_context_t *ctx,
                                          uint32_t key_handle,
                                          const slb9670_auth_t *auth,
                                          uint8_t decrypt,
                                          uint16_t mode,
                                          const uint8_t *iv_in,
                                          uint16_t iv_len,
                                          const uint8_t *in_data,
                                          uint16_t in_len,
                                          uint8_t *out_data,
                                          uint16_t out_cap,
                                          uint16_t *out_len_out,
                                          uint8_t *iv_out,
                                          uint16_t iv_out_cap,
                                          uint16_t *iv_out_len);

/**
 * @brief      Public-key RSA encryption (@c TPM2_RSA_Encrypt).
 */
slb9670_status_t SLB9670_rsa_encrypt(slb9670_context_t *ctx,
                                     uint32_t key_handle,
                                     const uint8_t *message,
                                     uint16_t message_len,
                                     uint16_t scheme_alg,
                                     uint16_t scheme_hash_alg,
                                     const uint8_t *label,
                                     uint16_t label_len,
                                     uint8_t *out_data,
                                     uint16_t out_cap,
                                     uint16_t *out_len_out);

/**
 * @brief      Private-key RSA decryption (@c TPM2_RSA_Decrypt).
 */
slb9670_status_t SLB9670_rsa_decrypt(slb9670_context_t *ctx,
                                     uint32_t key_handle,
                                     const slb9670_auth_t *auth,
                                     const uint8_t *cipher_text,
                                     uint16_t cipher_len,
                                     uint16_t scheme_alg,
                                     uint16_t scheme_hash_alg,
                                     const uint8_t *label,
                                     uint16_t label_len,
                                     uint8_t *out_data,
                                     uint16_t out_cap,
                                     uint16_t *out_len_out);

/**
 * @brief      Ephemeral ECDH shared-secret and public-point generation (@c TPM2_ECDH_KeyGen).
 */
slb9670_status_t SLB9670_ecdh_keygen(slb9670_context_t *ctx,
                                     uint32_t key_handle,
                                     uint8_t *z_point_out,
                                     uint16_t z_point_cap,
                                     uint16_t *z_point_len,
                                     uint8_t *pub_point_out,
                                     uint16_t pub_point_cap,
                                     uint16_t *pub_point_len);

#endif /* SLB9670_ENABLE_CRYPTO_DEF */

#endif /* SLB9670_CRYPTO_H_ */
