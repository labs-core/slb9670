/**
 * @file      crypto.c
 * @brief     TPM 2.0 cryptographic primitives implementation.
 * @details   Implements @c TPM2_Hash, streaming hash sequences, @c TPM2_HMAC,
 *            @c TPM2_Sign, @c TPM2_VerifySignature, @c TPM2_EncryptDecrypt2,
 *            @c TPM2_RSA_Encrypt, @c TPM2_RSA_Decrypt, and @c TPM2_ECDH_KeyGen.
 *
 * @see       TCG TPM 2.0 Library Specification Part 3
 *
 * @copyright (C) Core Labs
 *            All rights reserved.
 *
 * @author    Manoel Serafim
 * @email     manoel.serafim@proton.me
 * @github    https://github.com/manoel-serafim
 * SPDX-License-Identifier: GPL-3.0
 */

#include "slb9670/crypto.h"
#include "define.h"
#include "marshal.h"

#ifdef SLB9670_ENABLE_CRYPTO_DEF

/**
 * @internal
 * @brief Deserialize a @c TPMT_TK_HASHCHECK / @c TPMT_TK_VERIFIED ticket.
 */
static void SLB9670_CRYPTO_get_ticket(slb9670_cursor_t *rsp,
                                      slb9670_ticket_t *ticket)
{
    uint16_t tag = SLB9670_MARSHAL_get_u16(rsp);
    uint32_t hierarchy = SLB9670_MARSHAL_get_u32(rsp);

    if (ticket != NULL)
    {
        ticket->tag = tag;
        ticket->hierarchy = hierarchy;
        SLB9670_MARSHAL_get_tpm2b(rsp,
                                  ticket->digest.data,
                                  SLB9670_MAX_DIGEST_SIZE,
                                  &ticket->digest.size);
    }
    else
    {
        SLB9670_MARSHAL_get_tpm2b(rsp, NULL, 0U, NULL);
    }
}

slb9670_status_t SLB9670_hash(slb9670_context_t *ctx,
                              const uint16_t hash_alg,
                              const uint32_t hierarchy,
                              const uint8_t *data,
                              const uint16_t data_len,
                              slb9670_digest_t *digest_out,
                              slb9670_ticket_t *validation_out)
{
    slb9670_cursor_t cmd;
    slb9670_cursor_t rsp;
    slb9670_status_t status;

    if ((ctx == NULL) || (digest_out == NULL))
    {
        return SLB9670_ERR_NULL_PTR;
    }

    if ((data_len > 0U) && (data == NULL))
    {
        return SLB9670_ERR_NULL_PTR;
    }

    SLB9670_MARSHAL_init_cmd(&cmd, ctx->cmd_buf, SLB9670_CMD_BUF_SIZE_DEF,
                             SLB9670_ST_NO_SESSIONS, SLB9670_CC_HASH);
    SLB9670_MARSHAL_put_tpm2b(&cmd, data, data_len);
    SLB9670_MARSHAL_put_u16(&cmd, hash_alg);
    SLB9670_MARSHAL_put_u32(&cmd, hierarchy);

    status = SLB9670_MARSHAL_execute(ctx, &cmd, &rsp);
    if (status == SLB9670_OK)
    {
        SLB9670_MARSHAL_get_tpm2b(&rsp,
                                  digest_out->data,
                                  SLB9670_MAX_DIGEST_SIZE,
                                  &digest_out->size);
        SLB9670_CRYPTO_get_ticket(&rsp, validation_out);
        status = rsp.err;
    }

    SLB9670_MARSHAL_cleanup(ctx);
    return status;
}

slb9670_status_t SLB9670_hash_sequence_start(slb9670_context_t *ctx,
                                             const uint16_t hash_alg,
                                             const uint8_t *auth_value,
                                             const uint16_t auth_len,
                                             uint32_t *seq_handle_out)
{
    slb9670_cursor_t cmd;
    slb9670_cursor_t rsp;
    slb9670_status_t status;

    if ((ctx == NULL) || (seq_handle_out == NULL))
    {
        return SLB9670_ERR_NULL_PTR;
    }

    SLB9670_MARSHAL_init_cmd(&cmd, ctx->cmd_buf, SLB9670_CMD_BUF_SIZE_DEF,
                             SLB9670_ST_NO_SESSIONS, SLB9670_CC_HASH_SEQUENCE_START);
    SLB9670_MARSHAL_put_tpm2b(&cmd, auth_value, auth_len);
    SLB9670_MARSHAL_put_u16(&cmd, hash_alg);

    status = SLB9670_MARSHAL_execute(ctx, &cmd, &rsp);
    if (status == SLB9670_OK)
    {
        *seq_handle_out = SLB9670_MARSHAL_get_u32(&rsp);
        status = rsp.err;
    }

    SLB9670_MARSHAL_cleanup(ctx);
    return status;
}

slb9670_status_t SLB9670_sequence_update(slb9670_context_t *ctx,
                                         const uint32_t seq_handle,
                                         const slb9670_auth_t *auth,
                                         const uint8_t *data,
                                         const uint16_t data_len)
{
    slb9670_cursor_t cmd;
    slb9670_status_t status;

    if (ctx == NULL)
    {
        return SLB9670_ERR_NULL_PTR;
    }

    if ((data_len > 0U) && (data == NULL))
    {
        return SLB9670_ERR_NULL_PTR;
    }

    SLB9670_MARSHAL_init_cmd(&cmd, ctx->cmd_buf, SLB9670_CMD_BUF_SIZE_DEF,
                             SLB9670_ST_SESSIONS, SLB9670_CC_SEQUENCE_UPDATE);
    SLB9670_MARSHAL_put_u32(&cmd, seq_handle);
    SLB9670_MARSHAL_put_auth(&cmd, auth);
    SLB9670_MARSHAL_put_tpm2b(&cmd, data, data_len);

    status = SLB9670_MARSHAL_execute(ctx, &cmd, NULL);
    SLB9670_MARSHAL_cleanup(ctx);

    return status;
}

slb9670_status_t SLB9670_sequence_complete(slb9670_context_t *ctx,
                                           const uint32_t seq_handle,
                                           const slb9670_auth_t *auth,
                                           const uint8_t *data,
                                           const uint16_t data_len,
                                           const uint32_t hierarchy,
                                           slb9670_digest_t *digest_out,
                                           slb9670_ticket_t *validation_out)
{
    slb9670_cursor_t cmd;
    slb9670_cursor_t rsp;
    slb9670_status_t status;

    if ((ctx == NULL) || (digest_out == NULL))
    {
        return SLB9670_ERR_NULL_PTR;
    }

    if ((data_len > 0U) && (data == NULL))
    {
        return SLB9670_ERR_NULL_PTR;
    }

    SLB9670_MARSHAL_init_cmd(&cmd, ctx->cmd_buf, SLB9670_CMD_BUF_SIZE_DEF,
                             SLB9670_ST_SESSIONS, SLB9670_CC_SEQUENCE_COMPLETE);
    SLB9670_MARSHAL_put_u32(&cmd, seq_handle);
    SLB9670_MARSHAL_put_auth(&cmd, auth);
    SLB9670_MARSHAL_put_tpm2b(&cmd, data, data_len);
    SLB9670_MARSHAL_put_u32(&cmd, hierarchy);

    status = SLB9670_MARSHAL_execute(ctx, &cmd, &rsp);
    if (status == SLB9670_OK)
    {
        (void) SLB9670_MARSHAL_get_u32(&rsp); /* parameterSize */
        SLB9670_MARSHAL_get_tpm2b(&rsp,
                                  digest_out->data,
                                  SLB9670_MAX_DIGEST_SIZE,
                                  &digest_out->size);
        SLB9670_CRYPTO_get_ticket(&rsp, validation_out);
        status = rsp.err;
    }

    SLB9670_MARSHAL_cleanup(ctx);
    return status;
}

slb9670_status_t SLB9670_hmac(slb9670_context_t *ctx,
                              const uint32_t key_handle,
                              const slb9670_auth_t *auth,
                              const uint16_t hash_alg,
                              const uint8_t *data,
                              const uint16_t data_len,
                              slb9670_digest_t *hmac_out)
{
    slb9670_cursor_t cmd;
    slb9670_cursor_t rsp;
    slb9670_status_t status;

    if ((ctx == NULL) || (hmac_out == NULL))
    {
        return SLB9670_ERR_NULL_PTR;
    }

    SLB9670_MARSHAL_init_cmd(&cmd, ctx->cmd_buf, SLB9670_CMD_BUF_SIZE_DEF,
                             SLB9670_ST_SESSIONS, SLB9670_CC_HMAC);
    SLB9670_MARSHAL_put_u32(&cmd, key_handle);
    SLB9670_MARSHAL_put_auth(&cmd, auth);
    SLB9670_MARSHAL_put_tpm2b(&cmd, data, data_len);
    SLB9670_MARSHAL_put_u16(&cmd, hash_alg);

    status = SLB9670_MARSHAL_execute(ctx, &cmd, &rsp);
    if (status == SLB9670_OK)
    {
        (void) SLB9670_MARSHAL_get_u32(&rsp); /* parameterSize */
        SLB9670_MARSHAL_get_tpm2b(&rsp,
                                  hmac_out->data,
                                  SLB9670_MAX_DIGEST_SIZE,
                                  &hmac_out->size);
        status = rsp.err;
    }

    SLB9670_MARSHAL_cleanup(ctx);
    return status;
}

slb9670_status_t SLB9670_sign(slb9670_context_t *ctx,
                              const uint32_t key_handle,
                              const slb9670_auth_t *auth,
                              const slb9670_digest_t *digest,
                              const uint16_t scheme_alg,
                              const uint16_t scheme_hash_alg,
                              const slb9670_ticket_t *validation,
                              uint8_t *sig_out,
                              const uint32_t sig_cap,
                              uint32_t *sig_len_out)
{
    slb9670_cursor_t cmd;
    slb9670_cursor_t rsp;
    slb9670_status_t status;
    uint32_t param_size;

    if ((ctx == NULL) || (digest == NULL) || (sig_out == NULL) || (sig_len_out == NULL))
    {
        return SLB9670_ERR_NULL_PTR;
    }

    SLB9670_MARSHAL_init_cmd(&cmd, ctx->cmd_buf, SLB9670_CMD_BUF_SIZE_DEF,
                             SLB9670_ST_SESSIONS, SLB9670_CC_SIGN);
    SLB9670_MARSHAL_put_u32(&cmd, key_handle);
    SLB9670_MARSHAL_put_auth(&cmd, auth);
    SLB9670_MARSHAL_put_tpm2b(&cmd, digest->data, digest->size);

    /* TPMT_SIG_SCHEME */
    SLB9670_MARSHAL_put_u16(&cmd, scheme_alg);
    if (scheme_alg != SLB9670_ALG_NULL)
    {
        SLB9670_MARSHAL_put_u16(&cmd, scheme_hash_alg);
    }

    /* TPMT_TK_HASHCHECK */
    if (validation != NULL)
    {
        SLB9670_MARSHAL_put_u16(&cmd, validation->tag);
        SLB9670_MARSHAL_put_u32(&cmd, validation->hierarchy);
        SLB9670_MARSHAL_put_tpm2b(&cmd, validation->digest.data, validation->digest.size);
    }
    else
    {
        SLB9670_MARSHAL_put_u16(&cmd, SLB9670_ST_HASHCHECK);
        SLB9670_MARSHAL_put_u32(&cmd, SLB9670_RH_NULL);
        SLB9670_MARSHAL_put_u16(&cmd, 0U);
    }

    status = SLB9670_MARSHAL_execute(ctx, &cmd, &rsp);
    if (status == SLB9670_OK)
    {
        param_size = SLB9670_MARSHAL_get_u32(&rsp);
        if (param_size > sig_cap)
        {
            status = SLB9670_ERR_BUFFER_SMALL;
        }
        else
        {
            SLB9670_MARSHAL_get_bytes(&rsp, sig_out, param_size);
            *sig_len_out = param_size;
            status = rsp.err;
        }
    }

    SLB9670_MARSHAL_cleanup(ctx);
    return status;
}

slb9670_status_t SLB9670_verify_signature(slb9670_context_t *ctx,
                                          const uint32_t key_handle,
                                          const slb9670_digest_t *digest,
                                          const uint8_t *sig_marshaled,
                                          const uint32_t sig_len,
                                          slb9670_ticket_t *ticket_out)
{
    slb9670_cursor_t cmd;
    slb9670_cursor_t rsp;
    slb9670_status_t status;

    if ((ctx == NULL) || (digest == NULL) || (sig_marshaled == NULL))
    {
        return SLB9670_ERR_NULL_PTR;
    }

    if (sig_len == 0U)
    {
        return SLB9670_ERR_INVALID_ARG;
    }

    SLB9670_MARSHAL_init_cmd(&cmd, ctx->cmd_buf, SLB9670_CMD_BUF_SIZE_DEF,
                             SLB9670_ST_NO_SESSIONS, SLB9670_CC_VERIFY_SIGNATURE);
    SLB9670_MARSHAL_put_u32(&cmd, key_handle);
    SLB9670_MARSHAL_put_tpm2b(&cmd, digest->data, digest->size);
    SLB9670_MARSHAL_put_bytes(&cmd, sig_marshaled, sig_len);

    status = SLB9670_MARSHAL_execute(ctx, &cmd, &rsp);
    if (status == SLB9670_OK)
    {
        SLB9670_CRYPTO_get_ticket(&rsp, ticket_out);
        status = rsp.err;
    }

    SLB9670_MARSHAL_cleanup(ctx);
    return status;
}

slb9670_status_t SLB9670_encrypt_decrypt2(slb9670_context_t *ctx,
                                          const uint32_t key_handle,
                                          const slb9670_auth_t *auth,
                                          const uint8_t decrypt,
                                          const uint16_t mode,
                                          const uint8_t *iv_in,
                                          const uint16_t iv_len,
                                          const uint8_t *in_data,
                                          const uint16_t in_len,
                                          uint8_t *out_data,
                                          const uint16_t out_cap,
                                          uint16_t *out_len_out,
                                          uint8_t *iv_out,
                                          const uint16_t iv_out_cap,
                                          uint16_t *iv_out_len)
{
    slb9670_cursor_t cmd;
    slb9670_cursor_t rsp;
    slb9670_status_t status;

    if ((ctx == NULL) || (out_data == NULL) || (out_len_out == NULL))
    {
        return SLB9670_ERR_NULL_PTR;
    }

    SLB9670_MARSHAL_init_cmd(&cmd, ctx->cmd_buf, SLB9670_CMD_BUF_SIZE_DEF,
                             SLB9670_ST_SESSIONS, SLB9670_CC_ENCRYPT_DECRYPT_2);
    SLB9670_MARSHAL_put_u32(&cmd, key_handle);
    SLB9670_MARSHAL_put_auth(&cmd, auth);
    SLB9670_MARSHAL_put_tpm2b(&cmd, in_data, in_len);
    SLB9670_MARSHAL_put_u8(&cmd, (decrypt != 0U) ? 1U : 0U);
    SLB9670_MARSHAL_put_u16(&cmd, mode);
    SLB9670_MARSHAL_put_tpm2b(&cmd, iv_in, iv_len);

    status = SLB9670_MARSHAL_execute(ctx, &cmd, &rsp);
    if (status == SLB9670_OK)
    {
        (void) SLB9670_MARSHAL_get_u32(&rsp); /* parameterSize */
        SLB9670_MARSHAL_get_tpm2b(&rsp, out_data, out_cap, out_len_out);
        SLB9670_MARSHAL_get_tpm2b(&rsp, iv_out, iv_out_cap, iv_out_len);
        status = rsp.err;
    }

    SLB9670_MARSHAL_cleanup(ctx);
    return status;
}

slb9670_status_t SLB9670_rsa_encrypt(slb9670_context_t *ctx,
                                     const uint32_t key_handle,
                                     const uint8_t *message,
                                     const uint16_t message_len,
                                     const uint16_t scheme_alg,
                                     const uint16_t scheme_hash_alg,
                                     const uint8_t *label,
                                     const uint16_t label_len,
                                     uint8_t *out_data,
                                     const uint16_t out_cap,
                                     uint16_t *out_len_out)
{
    slb9670_cursor_t cmd;
    slb9670_cursor_t rsp;
    slb9670_status_t status;

    if ((ctx == NULL) || (out_data == NULL) || (out_len_out == NULL))
    {
        return SLB9670_ERR_NULL_PTR;
    }

    SLB9670_MARSHAL_init_cmd(&cmd, ctx->cmd_buf, SLB9670_CMD_BUF_SIZE_DEF,
                             SLB9670_ST_NO_SESSIONS, SLB9670_CC_RSA_ENCRYPT);
    SLB9670_MARSHAL_put_u32(&cmd, key_handle);
    SLB9670_MARSHAL_put_tpm2b(&cmd, message, message_len);
    SLB9670_MARSHAL_put_u16(&cmd, scheme_alg);
    if (scheme_alg == SLB9670_ALG_OAEP)
    {
        SLB9670_MARSHAL_put_u16(&cmd, scheme_hash_alg);
    }
    SLB9670_MARSHAL_put_tpm2b(&cmd, label, label_len);

    status = SLB9670_MARSHAL_execute(ctx, &cmd, &rsp);
    if (status == SLB9670_OK)
    {
        SLB9670_MARSHAL_get_tpm2b(&rsp, out_data, out_cap, out_len_out);
        status = rsp.err;
    }

    SLB9670_MARSHAL_cleanup(ctx);
    return status;
}

slb9670_status_t SLB9670_rsa_decrypt(slb9670_context_t *ctx,
                                     const uint32_t key_handle,
                                     const slb9670_auth_t *auth,
                                     const uint8_t *cipher_text,
                                     const uint16_t cipher_len,
                                     const uint16_t scheme_alg,
                                     const uint16_t scheme_hash_alg,
                                     const uint8_t *label,
                                     const uint16_t label_len,
                                     uint8_t *out_data,
                                     const uint16_t out_cap,
                                     uint16_t *out_len_out)
{
    slb9670_cursor_t cmd;
    slb9670_cursor_t rsp;
    slb9670_status_t status;

    if ((ctx == NULL) || (cipher_text == NULL) || (out_data == NULL) || (out_len_out == NULL))
    {
        return SLB9670_ERR_NULL_PTR;
    }

    SLB9670_MARSHAL_init_cmd(&cmd, ctx->cmd_buf, SLB9670_CMD_BUF_SIZE_DEF,
                             SLB9670_ST_SESSIONS, SLB9670_CC_RSA_DECRYPT);
    SLB9670_MARSHAL_put_u32(&cmd, key_handle);
    SLB9670_MARSHAL_put_auth(&cmd, auth);
    SLB9670_MARSHAL_put_tpm2b(&cmd, cipher_text, cipher_len);
    SLB9670_MARSHAL_put_u16(&cmd, scheme_alg);
    if (scheme_alg == SLB9670_ALG_OAEP)
    {
        SLB9670_MARSHAL_put_u16(&cmd, scheme_hash_alg);
    }
    SLB9670_MARSHAL_put_tpm2b(&cmd, label, label_len);

    status = SLB9670_MARSHAL_execute(ctx, &cmd, &rsp);
    if (status == SLB9670_OK)
    {
        (void) SLB9670_MARSHAL_get_u32(&rsp); /* parameterSize */
        SLB9670_MARSHAL_get_tpm2b(&rsp, out_data, out_cap, out_len_out);
        status = rsp.err;
    }

    SLB9670_MARSHAL_cleanup(ctx);
    return status;
}

slb9670_status_t SLB9670_ecdh_keygen(slb9670_context_t *ctx,
                                     const uint32_t key_handle,
                                     uint8_t *z_point_out,
                                     const uint16_t z_point_cap,
                                     uint16_t *z_point_len,
                                     uint8_t *pub_point_out,
                                     const uint16_t pub_point_cap,
                                     uint16_t *pub_point_len)
{
    slb9670_cursor_t cmd;
    slb9670_cursor_t rsp;
    slb9670_status_t status;

    if ((ctx == NULL) || (z_point_out == NULL) || (pub_point_out == NULL))
    {
        return SLB9670_ERR_NULL_PTR;
    }

    SLB9670_MARSHAL_init_cmd(&cmd, ctx->cmd_buf, SLB9670_CMD_BUF_SIZE_DEF,
                             SLB9670_ST_NO_SESSIONS, SLB9670_CC_ECDH_KEY_GEN);
    SLB9670_MARSHAL_put_u32(&cmd, key_handle);

    status = SLB9670_MARSHAL_execute(ctx, &cmd, &rsp);
    if (status == SLB9670_OK)
    {
        SLB9670_MARSHAL_get_tpm2b(&rsp, z_point_out, z_point_cap, z_point_len);
        SLB9670_MARSHAL_get_tpm2b(&rsp, pub_point_out, pub_point_cap, pub_point_len);
        status = rsp.err;
    }

    SLB9670_MARSHAL_cleanup(ctx);
    return status;
}

#endif /* SLB9670_ENABLE_CRYPTO_DEF */
