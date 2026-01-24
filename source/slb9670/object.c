/**
 * @file      object.c
 * @brief     TPM 2.0 object, key management, context, and policy session implementation.
 * @details   Implements @c TPM2_CreatePrimary, @c TPM2_Create, @c TPM2_Load,
 *            @c TPM2_LoadExternal, @c TPM2_ReadPublic, @c TPM2_FlushContext,
 *            @c TPM2_EvictControl, @c TPM2_Unseal, @c TPM2_ContextSave,
 *            @c TPM2_ContextLoad, @c TPM2_StartAuthSession, @c TPM2_PolicyPCR,
 *            and @c TPM2_PolicyGetDigest.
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

#include "slb9670/object.h"
#include "define.h"
#include "marshal.h"

#ifdef SLB9670_ENABLE_OBJECT_DEF

slb9670_status_t SLB9670_create_primary(slb9670_context_t *ctx,
                                        const uint32_t primary_handle,
                                        const slb9670_auth_t *auth,
                                        const uint8_t *user_auth,
                                        const uint16_t user_auth_len,
                                        const uint8_t *in_public,
                                        const uint16_t in_public_len,
                                        uint32_t *object_handle_out,
                                        uint8_t *out_public,
                                        const uint16_t out_public_cap,
                                        uint16_t *out_public_len)
{
    slb9670_cursor_t cmd;
    slb9670_cursor_t rsp;
    slb9670_status_t status;
    uint16_t sens_size;

    if ((ctx == NULL) || (in_public == NULL) || (object_handle_out == NULL))
    {
        return SLB9670_ERR_NULL_PTR;
    }

    sens_size = (uint16_t) (2U + user_auth_len + 2U);

    SLB9670_MARSHAL_init_cmd(&cmd, ctx->cmd_buf, SLB9670_CMD_BUF_SIZE_DEF,
                             SLB9670_ST_SESSIONS, SLB9670_CC_CREATE_PRIMARY);
    SLB9670_MARSHAL_put_u32(&cmd, primary_handle);
    SLB9670_MARSHAL_put_auth(&cmd, auth);

    /* TPM2B_SENSITIVE_CREATE { userAuth, data=empty } */
    SLB9670_MARSHAL_put_u16(&cmd, sens_size);
    SLB9670_MARSHAL_put_tpm2b(&cmd, user_auth, user_auth_len);
    SLB9670_MARSHAL_put_u16(&cmd, 0U);

    /* TPM2B_PUBLIC */
    SLB9670_MARSHAL_put_tpm2b(&cmd, in_public, in_public_len);

    /* outsideInfo (empty TPM2B_DATA) and creationPCR (count=0) */
    SLB9670_MARSHAL_put_u16(&cmd, 0U);
    SLB9670_MARSHAL_put_u32(&cmd, 0U);

    status = SLB9670_MARSHAL_execute(ctx, &cmd, &rsp);
    if (status == SLB9670_OK)
    {
        *object_handle_out = SLB9670_MARSHAL_get_u32(&rsp);
        (void) SLB9670_MARSHAL_get_u32(&rsp); /* parameterSize */
        SLB9670_MARSHAL_get_tpm2b(&rsp, out_public, out_public_cap, out_public_len);
        status = rsp.err;
    }

    SLB9670_MARSHAL_cleanup(ctx);
    return status;
}

slb9670_status_t SLB9670_create(slb9670_context_t *ctx,
                                const uint32_t parent_handle,
                                const slb9670_auth_t *auth,
                                const uint8_t *user_auth,
                                const uint16_t user_auth_len,
                                const uint8_t *sensitive_data,
                                const uint16_t sensitive_data_len,
                                const uint8_t *in_public,
                                const uint16_t in_public_len,
                                uint8_t *out_private,
                                const uint16_t out_private_cap,
                                uint16_t *out_private_len,
                                uint8_t *out_public,
                                const uint16_t out_public_cap,
                                uint16_t *out_public_len)
{
    slb9670_cursor_t cmd;
    slb9670_cursor_t rsp;
    slb9670_status_t status;
    uint16_t sens_size;

    if ((ctx == NULL) || (in_public == NULL) || (out_private == NULL) || (out_public == NULL))
    {
        return SLB9670_ERR_NULL_PTR;
    }

    sens_size = (uint16_t) (2U + user_auth_len + 2U + sensitive_data_len);

    SLB9670_MARSHAL_init_cmd(&cmd, ctx->cmd_buf, SLB9670_CMD_BUF_SIZE_DEF,
                             SLB9670_ST_SESSIONS, SLB9670_CC_CREATE);
    SLB9670_MARSHAL_put_u32(&cmd, parent_handle);
    SLB9670_MARSHAL_put_auth(&cmd, auth);

    /* TPM2B_SENSITIVE_CREATE */
    SLB9670_MARSHAL_put_u16(&cmd, sens_size);
    SLB9670_MARSHAL_put_tpm2b(&cmd, user_auth, user_auth_len);
    SLB9670_MARSHAL_put_tpm2b(&cmd, sensitive_data, sensitive_data_len);

    /* TPM2B_PUBLIC */
    SLB9670_MARSHAL_put_tpm2b(&cmd, in_public, in_public_len);

    /* outsideInfo (empty) and creationPCR (count=0) */
    SLB9670_MARSHAL_put_u16(&cmd, 0U);
    SLB9670_MARSHAL_put_u32(&cmd, 0U);

    status = SLB9670_MARSHAL_execute(ctx, &cmd, &rsp);
    if (status == SLB9670_OK)
    {
        (void) SLB9670_MARSHAL_get_u32(&rsp); /* parameterSize */
        SLB9670_MARSHAL_get_tpm2b(&rsp, out_private, out_private_cap, out_private_len);
        SLB9670_MARSHAL_get_tpm2b(&rsp, out_public, out_public_cap, out_public_len);
        status = rsp.err;
    }

    SLB9670_MARSHAL_cleanup(ctx);
    return status;
}

slb9670_status_t SLB9670_load(slb9670_context_t *ctx,
                              const uint32_t parent_handle,
                              const slb9670_auth_t *auth,
                              const uint8_t *in_private,
                              const uint16_t in_private_len,
                              const uint8_t *in_public,
                              const uint16_t in_public_len,
                              uint32_t *object_handle_out,
                              slb9670_digest_t *name_out)
{
    slb9670_cursor_t cmd;
    slb9670_cursor_t rsp;
    slb9670_status_t status;

    if ((ctx == NULL) || (in_private == NULL) || (in_public == NULL) || (object_handle_out == NULL))
    {
        return SLB9670_ERR_NULL_PTR;
    }

    SLB9670_MARSHAL_init_cmd(&cmd, ctx->cmd_buf, SLB9670_CMD_BUF_SIZE_DEF,
                             SLB9670_ST_SESSIONS, SLB9670_CC_LOAD);
    SLB9670_MARSHAL_put_u32(&cmd, parent_handle);
    SLB9670_MARSHAL_put_auth(&cmd, auth);
    SLB9670_MARSHAL_put_tpm2b(&cmd, in_private, in_private_len);
    SLB9670_MARSHAL_put_tpm2b(&cmd, in_public, in_public_len);

    status = SLB9670_MARSHAL_execute(ctx, &cmd, &rsp);
    if (status == SLB9670_OK)
    {
        *object_handle_out = SLB9670_MARSHAL_get_u32(&rsp);
        (void) SLB9670_MARSHAL_get_u32(&rsp); /* parameterSize */
        if (name_out != NULL)
        {
            SLB9670_MARSHAL_get_tpm2b(&rsp, name_out->data, SLB9670_MAX_DIGEST_SIZE, &name_out->size);
        }
        status = rsp.err;
    }

    SLB9670_MARSHAL_cleanup(ctx);
    return status;
}

slb9670_status_t SLB9670_load_external(slb9670_context_t *ctx,
                                       const uint8_t *in_private,
                                       const uint16_t in_private_len,
                                       const uint8_t *in_public,
                                       const uint16_t in_public_len,
                                       const uint32_t hierarchy,
                                       uint32_t *object_handle_out,
                                       slb9670_digest_t *name_out)
{
    slb9670_cursor_t cmd;
    slb9670_cursor_t rsp;
    slb9670_status_t status;

    if ((ctx == NULL) || (in_public == NULL) || (object_handle_out == NULL))
    {
        return SLB9670_ERR_NULL_PTR;
    }

    SLB9670_MARSHAL_init_cmd(&cmd, ctx->cmd_buf, SLB9670_CMD_BUF_SIZE_DEF,
                             SLB9670_ST_NO_SESSIONS, SLB9670_CC_LOAD_EXTERNAL);
    SLB9670_MARSHAL_put_tpm2b(&cmd, in_private, in_private_len);
    SLB9670_MARSHAL_put_tpm2b(&cmd, in_public, in_public_len);
    SLB9670_MARSHAL_put_u32(&cmd, hierarchy);

    status = SLB9670_MARSHAL_execute(ctx, &cmd, &rsp);
    if (status == SLB9670_OK)
    {
        *object_handle_out = SLB9670_MARSHAL_get_u32(&rsp);
        if (name_out != NULL)
        {
            SLB9670_MARSHAL_get_tpm2b(&rsp, name_out->data, SLB9670_MAX_DIGEST_SIZE, &name_out->size);
        }
        status = rsp.err;
    }

    SLB9670_MARSHAL_cleanup(ctx);
    return status;
}

slb9670_status_t SLB9670_read_public(slb9670_context_t *ctx,
                                     const uint32_t object_handle,
                                     uint8_t *out_public,
                                     const uint16_t out_public_cap,
                                     uint16_t *out_public_len,
                                     slb9670_digest_t *name_out,
                                     slb9670_digest_t *qualified_name_out)
{
    slb9670_cursor_t cmd;
    slb9670_cursor_t rsp;
    slb9670_status_t status;

    if (ctx == NULL)
    {
        return SLB9670_ERR_NULL_PTR;
    }

    SLB9670_MARSHAL_init_cmd(&cmd, ctx->cmd_buf, SLB9670_CMD_BUF_SIZE_DEF,
                             SLB9670_ST_NO_SESSIONS, SLB9670_CC_READ_PUBLIC);
    SLB9670_MARSHAL_put_u32(&cmd, object_handle);

    status = SLB9670_MARSHAL_execute(ctx, &cmd, &rsp);
    if (status == SLB9670_OK)
    {
        SLB9670_MARSHAL_get_tpm2b(&rsp, out_public, out_public_cap, out_public_len);
        if (name_out != NULL)
        {
            SLB9670_MARSHAL_get_tpm2b(&rsp, name_out->data, SLB9670_MAX_DIGEST_SIZE, &name_out->size);
        }
        else
        {
            SLB9670_MARSHAL_get_tpm2b(&rsp, NULL, 0U, NULL);
        }
        if (qualified_name_out != NULL)
        {
            SLB9670_MARSHAL_get_tpm2b(&rsp,
                                      qualified_name_out->data,
                                      SLB9670_MAX_DIGEST_SIZE,
                                      &qualified_name_out->size);
        }
        status = rsp.err;
    }

    SLB9670_MARSHAL_cleanup(ctx);
    return status;
}

slb9670_status_t SLB9670_flush_context(slb9670_context_t *ctx,
                                       const uint32_t flush_handle)
{
    slb9670_cursor_t cmd;
    slb9670_status_t status;

    if (ctx == NULL)
    {
        return SLB9670_ERR_NULL_PTR;
    }

    SLB9670_MARSHAL_init_cmd(&cmd, ctx->cmd_buf, SLB9670_CMD_BUF_SIZE_DEF,
                             SLB9670_ST_NO_SESSIONS, SLB9670_CC_FLUSH_CONTEXT);
    SLB9670_MARSHAL_put_u32(&cmd, flush_handle);

    status = SLB9670_MARSHAL_execute(ctx, &cmd, NULL);
    SLB9670_MARSHAL_cleanup(ctx);

    return status;
}

slb9670_status_t SLB9670_evict_control(slb9670_context_t *ctx,
                                       const uint32_t auth_handle,
                                       const uint32_t object_handle,
                                       const slb9670_auth_t *auth,
                                       const uint32_t persistent_handle)
{
    slb9670_cursor_t cmd;
    slb9670_status_t status;

    if (ctx == NULL)
    {
        return SLB9670_ERR_NULL_PTR;
    }

    SLB9670_MARSHAL_init_cmd(&cmd, ctx->cmd_buf, SLB9670_CMD_BUF_SIZE_DEF,
                             SLB9670_ST_SESSIONS, SLB9670_CC_EVICT_CONTROL);
    SLB9670_MARSHAL_put_u32(&cmd, auth_handle);
    SLB9670_MARSHAL_put_u32(&cmd, object_handle);
    SLB9670_MARSHAL_put_auth(&cmd, auth);
    SLB9670_MARSHAL_put_u32(&cmd, persistent_handle);

    status = SLB9670_MARSHAL_execute(ctx, &cmd, NULL);
    SLB9670_MARSHAL_cleanup(ctx);

    return status;
}

slb9670_status_t SLB9670_unseal(slb9670_context_t *ctx,
                                const uint32_t item_handle,
                                const slb9670_auth_t *auth,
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
                             SLB9670_ST_SESSIONS, SLB9670_CC_UNSEAL);
    SLB9670_MARSHAL_put_u32(&cmd, item_handle);
    SLB9670_MARSHAL_put_auth(&cmd, auth);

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

slb9670_status_t SLB9670_context_save(slb9670_context_t *ctx,
                                      const uint32_t save_handle,
                                      uint8_t *context_blob,
                                      const uint32_t blob_cap,
                                      uint32_t *blob_len_out)
{
    slb9670_cursor_t cmd;
    slb9670_cursor_t rsp;
    slb9670_status_t status;
    uint32_t payload_len;

    if ((ctx == NULL) || (context_blob == NULL) || (blob_len_out == NULL))
    {
        return SLB9670_ERR_NULL_PTR;
    }

    SLB9670_MARSHAL_init_cmd(&cmd, ctx->cmd_buf, SLB9670_CMD_BUF_SIZE_DEF,
                             SLB9670_ST_NO_SESSIONS, SLB9670_CC_CONTEXT_SAVE);
    SLB9670_MARSHAL_put_u32(&cmd, save_handle);

    status = SLB9670_MARSHAL_execute(ctx, &cmd, &rsp);
    if (status == SLB9670_OK)
    {
        payload_len = rsp.capacity - rsp.offset;
        if (payload_len > blob_cap)
        {
            status = SLB9670_ERR_BUFFER_SMALL;
        }
        else
        {
            SLB9670_MARSHAL_get_bytes(&rsp, context_blob, payload_len);
            *blob_len_out = payload_len;
            status = rsp.err;
        }
    }

    SLB9670_MARSHAL_cleanup(ctx);
    return status;
}

slb9670_status_t SLB9670_context_load(slb9670_context_t *ctx,
                                      const uint8_t *context_blob,
                                      const uint32_t blob_len,
                                      uint32_t *loaded_handle_out)
{
    slb9670_cursor_t cmd;
    slb9670_cursor_t rsp;
    slb9670_status_t status;

    if ((ctx == NULL) || (context_blob == NULL) || (loaded_handle_out == NULL))
    {
        return SLB9670_ERR_NULL_PTR;
    }

    if (blob_len == 0U)
    {
        return SLB9670_ERR_INVALID_ARG;
    }

    SLB9670_MARSHAL_init_cmd(&cmd, ctx->cmd_buf, SLB9670_CMD_BUF_SIZE_DEF,
                             SLB9670_ST_NO_SESSIONS, SLB9670_CC_CONTEXT_LOAD);
    SLB9670_MARSHAL_put_bytes(&cmd, context_blob, blob_len);

    status = SLB9670_MARSHAL_execute(ctx, &cmd, &rsp);
    if (status == SLB9670_OK)
    {
        *loaded_handle_out = SLB9670_MARSHAL_get_u32(&rsp);
        status = rsp.err;
    }

    SLB9670_MARSHAL_cleanup(ctx);
    return status;
}

slb9670_status_t SLB9670_start_auth_session(slb9670_context_t *ctx,
                                            const uint32_t tpm_key,
                                            const uint32_t bind,
                                            const uint8_t *nonce_caller,
                                            const uint16_t nonce_caller_len,
                                            const uint8_t session_type,
                                            const uint16_t auth_hash,
                                            uint32_t *session_handle_out,
                                            uint8_t *nonce_tpm_out,
                                            const uint16_t nonce_tpm_cap,
                                            uint16_t *nonce_tpm_len)
{
    slb9670_cursor_t cmd;
    slb9670_cursor_t rsp;
    slb9670_status_t status;

    if ((ctx == NULL) || (nonce_caller == NULL) || (session_handle_out == NULL))
    {
        return SLB9670_ERR_NULL_PTR;
    }

    SLB9670_MARSHAL_init_cmd(&cmd, ctx->cmd_buf, SLB9670_CMD_BUF_SIZE_DEF,
                             SLB9670_ST_NO_SESSIONS, SLB9670_CC_START_AUTH_SESSION);
    SLB9670_MARSHAL_put_u32(&cmd, tpm_key);
    SLB9670_MARSHAL_put_u32(&cmd, bind);
    SLB9670_MARSHAL_put_tpm2b(&cmd, nonce_caller, nonce_caller_len);
    SLB9670_MARSHAL_put_u16(&cmd, 0U); /* encryptedSalt (empty) */
    SLB9670_MARSHAL_put_u8(&cmd, session_type);
    SLB9670_MARSHAL_put_u16(&cmd, SLB9670_ALG_NULL); /* symmetric = TPM_ALG_NULL */
    SLB9670_MARSHAL_put_u16(&cmd, auth_hash);

    status = SLB9670_MARSHAL_execute(ctx, &cmd, &rsp);
    if (status == SLB9670_OK)
    {
        *session_handle_out = SLB9670_MARSHAL_get_u32(&rsp);
        SLB9670_MARSHAL_get_tpm2b(&rsp, nonce_tpm_out, nonce_tpm_cap, nonce_tpm_len);
        status = rsp.err;
    }

    SLB9670_MARSHAL_cleanup(ctx);
    return status;
}

slb9670_status_t SLB9670_policy_pcr(slb9670_context_t *ctx,
                                    const uint32_t policy_session,
                                    const uint8_t *pcr_digest,
                                    const uint16_t pcr_digest_len,
                                    const slb9670_pcr_selection_t *selections,
                                    const uint32_t selection_count)
{
    slb9670_cursor_t cmd;
    slb9670_status_t status;
    uint32_t idx;

    if ((ctx == NULL) || (selections == NULL))
    {
        return SLB9670_ERR_NULL_PTR;
    }

    SLB9670_MARSHAL_init_cmd(&cmd, ctx->cmd_buf, SLB9670_CMD_BUF_SIZE_DEF,
                             SLB9670_ST_NO_SESSIONS, SLB9670_CC_POLICY_PCR);
    SLB9670_MARSHAL_put_u32(&cmd, policy_session);
    SLB9670_MARSHAL_put_tpm2b(&cmd, pcr_digest, pcr_digest_len);
    SLB9670_MARSHAL_put_u32(&cmd, selection_count);

    for (idx = 0U; idx < selection_count; ++idx)
    {
        uint8_t sz = selections[idx].size_of_select;
        if ((sz == 0U) || (sz > SLB9670_PCR_SELECT_MAX))
        {
            return SLB9670_ERR_INVALID_ARG;
        }
        SLB9670_MARSHAL_put_u16(&cmd, selections[idx].hash_alg);
        SLB9670_MARSHAL_put_u8(&cmd, sz);
        SLB9670_MARSHAL_put_bytes(&cmd, selections[idx].pcr_select, (uint32_t) sz);
    }

    status = SLB9670_MARSHAL_execute(ctx, &cmd, NULL);
    SLB9670_MARSHAL_cleanup(ctx);

    return status;
}

slb9670_status_t SLB9670_policy_get_digest(slb9670_context_t *ctx,
                                           const uint32_t policy_session,
                                           slb9670_digest_t *digest_out)
{
    slb9670_cursor_t cmd;
    slb9670_cursor_t rsp;
    slb9670_status_t status;

    if ((ctx == NULL) || (digest_out == NULL))
    {
        return SLB9670_ERR_NULL_PTR;
    }

    SLB9670_MARSHAL_init_cmd(&cmd, ctx->cmd_buf, SLB9670_CMD_BUF_SIZE_DEF,
                             SLB9670_ST_NO_SESSIONS, SLB9670_CC_POLICY_GET_DIGEST);
    SLB9670_MARSHAL_put_u32(&cmd, policy_session);

    status = SLB9670_MARSHAL_execute(ctx, &cmd, &rsp);
    if (status == SLB9670_OK)
    {
        SLB9670_MARSHAL_get_tpm2b(&rsp,
                                  digest_out->data,
                                  SLB9670_MAX_DIGEST_SIZE,
                                  &digest_out->size);
        status = rsp.err;
    }

    SLB9670_MARSHAL_cleanup(ctx);
    return status;
}

#endif /* SLB9670_ENABLE_OBJECT_DEF */
