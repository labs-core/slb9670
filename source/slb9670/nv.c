/**
 * @file      nv.c
 * @brief     TPM 2.0 Non-Volatile (NV) storage commands implementation.
 * @details   Implements @c TPM2_NV_DefineSpace, @c TPM2_NV_UndefineSpace,
 *            @c TPM2_NV_Write, @c TPM2_NV_Read, @c TPM2_NV_ReadPublic,
 *            @c TPM2_NV_Increment, @c TPM2_NV_WriteLock, and
 *            @c TPM2_NV_ReadLock.
 *
 * @see       TCG TPM 2.0 Library Specification Part 3 Section 31
 *
 * @copyright (C) Core Labs
 *            All rights reserved.
 *
 * @author    Manoel Serafim
 * @email     manoel.serafim@proton.me
 * @github    https://github.com/manoel-serafim
 * SPDX-License-Identifier: GPL-3.0
 */

#include "slb9670/nv.h"
#include "define.h"
#include "marshal.h"

#ifdef SLB9670_ENABLE_NV_DEF

slb9670_status_t SLB9670_nv_define_space(slb9670_context_t *ctx,
                                         const uint32_t auth_handle,
                                         const slb9670_auth_t *auth,
                                         const uint8_t *nv_auth,
                                         const uint16_t nv_auth_len,
                                         const slb9670_nv_public_t *pub_info)
{
    slb9670_cursor_t cmd;
    slb9670_status_t status;
    uint16_t pub_size;

    if ((ctx == NULL) || (pub_info == NULL))
    {
        return SLB9670_ERR_NULL_PTR;
    }

    if (pub_info->auth_policy.size > SLB9670_MAX_DIGEST_SIZE)
    {
        return SLB9670_ERR_INVALID_ARG;
    }

    pub_size = (uint16_t) (4U + 2U + 4U + 2U + pub_info->auth_policy.size + 2U);

    SLB9670_MARSHAL_init_cmd(&cmd, ctx->cmd_buf, SLB9670_CMD_BUF_SIZE_DEF,
                             SLB9670_ST_SESSIONS, SLB9670_CC_NV_DEFINE_SPACE);
    SLB9670_MARSHAL_put_u32(&cmd, auth_handle);
    SLB9670_MARSHAL_put_auth(&cmd, auth);
    SLB9670_MARSHAL_put_tpm2b(&cmd, nv_auth, nv_auth_len);

    /* TPM2B_NV_PUBLIC */
    SLB9670_MARSHAL_put_u16(&cmd, pub_size);
    SLB9670_MARSHAL_put_u32(&cmd, pub_info->nv_index);
    SLB9670_MARSHAL_put_u16(&cmd, pub_info->name_alg);
    SLB9670_MARSHAL_put_u32(&cmd, pub_info->attributes);
    SLB9670_MARSHAL_put_tpm2b(&cmd, pub_info->auth_policy.data, pub_info->auth_policy.size);
    SLB9670_MARSHAL_put_u16(&cmd, pub_info->data_size);

    status = SLB9670_MARSHAL_execute(ctx, &cmd, NULL);
    SLB9670_MARSHAL_cleanup(ctx);

    return status;
}

slb9670_status_t SLB9670_nv_undefine_space(slb9670_context_t *ctx,
                                           const uint32_t auth_handle,
                                           const uint32_t nv_index,
                                           const slb9670_auth_t *auth)
{
    slb9670_cursor_t cmd;
    slb9670_status_t status;

    if (ctx == NULL)
    {
        return SLB9670_ERR_NULL_PTR;
    }

    SLB9670_MARSHAL_init_cmd(&cmd, ctx->cmd_buf, SLB9670_CMD_BUF_SIZE_DEF,
                             SLB9670_ST_SESSIONS, SLB9670_CC_NV_UNDEFINE_SPACE);
    SLB9670_MARSHAL_put_u32(&cmd, auth_handle);
    SLB9670_MARSHAL_put_u32(&cmd, nv_index);
    SLB9670_MARSHAL_put_auth(&cmd, auth);

    status = SLB9670_MARSHAL_execute(ctx, &cmd, NULL);
    SLB9670_MARSHAL_cleanup(ctx);

    return status;
}

slb9670_status_t SLB9670_nv_write(slb9670_context_t *ctx,
                                  const uint32_t auth_handle,
                                  const uint32_t nv_index,
                                  const slb9670_auth_t *auth,
                                  const uint8_t *data,
                                  const uint16_t data_len,
                                  const uint16_t offset)
{
    slb9670_cursor_t cmd;
    slb9670_status_t status;

    if ((ctx == NULL) || ((data_len > 0U) && (data == NULL)))
    {
        return SLB9670_ERR_NULL_PTR;
    }

    SLB9670_MARSHAL_init_cmd(&cmd, ctx->cmd_buf, SLB9670_CMD_BUF_SIZE_DEF,
                             SLB9670_ST_SESSIONS, SLB9670_CC_NV_WRITE);
    SLB9670_MARSHAL_put_u32(&cmd, auth_handle);
    SLB9670_MARSHAL_put_u32(&cmd, nv_index);
    SLB9670_MARSHAL_put_auth(&cmd, auth);
    SLB9670_MARSHAL_put_tpm2b(&cmd, data, data_len);
    SLB9670_MARSHAL_put_u16(&cmd, offset);

    status = SLB9670_MARSHAL_execute(ctx, &cmd, NULL);
    SLB9670_MARSHAL_cleanup(ctx);

    return status;
}

slb9670_status_t SLB9670_nv_read(slb9670_context_t *ctx,
                                 const uint32_t auth_handle,
                                 const uint32_t nv_index,
                                 const slb9670_auth_t *auth,
                                 const uint16_t size,
                                 const uint16_t offset,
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
                             SLB9670_ST_SESSIONS, SLB9670_CC_NV_READ);
    SLB9670_MARSHAL_put_u32(&cmd, auth_handle);
    SLB9670_MARSHAL_put_u32(&cmd, nv_index);
    SLB9670_MARSHAL_put_auth(&cmd, auth);
    SLB9670_MARSHAL_put_u16(&cmd, size);
    SLB9670_MARSHAL_put_u16(&cmd, offset);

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

slb9670_status_t SLB9670_nv_read_public(slb9670_context_t *ctx,
                                        const uint32_t nv_index,
                                        slb9670_nv_public_t *pub_out,
                                        slb9670_digest_t *name_out)
{
    slb9670_cursor_t cmd;
    slb9670_cursor_t rsp;
    slb9670_status_t status;

    if ((ctx == NULL) || (pub_out == NULL))
    {
        return SLB9670_ERR_NULL_PTR;
    }

    SLB9670_MARSHAL_init_cmd(&cmd, ctx->cmd_buf, SLB9670_CMD_BUF_SIZE_DEF,
                             SLB9670_ST_NO_SESSIONS, SLB9670_CC_NV_READ_PUBLIC);
    SLB9670_MARSHAL_put_u32(&cmd, nv_index);

    status = SLB9670_MARSHAL_execute(ctx, &cmd, &rsp);
    if (status == SLB9670_OK)
    {
        (void) SLB9670_MARSHAL_get_u16(&rsp); /* TPM2B_NV_PUBLIC.size */
        pub_out->nv_index = SLB9670_MARSHAL_get_u32(&rsp);
        pub_out->name_alg = SLB9670_MARSHAL_get_u16(&rsp);
        pub_out->attributes = SLB9670_MARSHAL_get_u32(&rsp);
        SLB9670_MARSHAL_get_tpm2b(&rsp,
                                  pub_out->auth_policy.data,
                                  SLB9670_MAX_DIGEST_SIZE,
                                  &pub_out->auth_policy.size);
        pub_out->data_size = SLB9670_MARSHAL_get_u16(&rsp);

        if (name_out != NULL)
        {
            SLB9670_MARSHAL_get_tpm2b(&rsp,
                                      name_out->data,
                                      SLB9670_MAX_DIGEST_SIZE,
                                      &name_out->size);
        }
        status = rsp.err;
    }

    SLB9670_MARSHAL_cleanup(ctx);
    return status;
}

slb9670_status_t SLB9670_nv_increment(slb9670_context_t *ctx,
                                      const uint32_t auth_handle,
                                      const uint32_t nv_index,
                                      const slb9670_auth_t *auth)
{
    slb9670_cursor_t cmd;
    slb9670_status_t status;

    if (ctx == NULL)
    {
        return SLB9670_ERR_NULL_PTR;
    }

    SLB9670_MARSHAL_init_cmd(&cmd, ctx->cmd_buf, SLB9670_CMD_BUF_SIZE_DEF,
                             SLB9670_ST_SESSIONS, SLB9670_CC_NV_INCREMENT);
    SLB9670_MARSHAL_put_u32(&cmd, auth_handle);
    SLB9670_MARSHAL_put_u32(&cmd, nv_index);
    SLB9670_MARSHAL_put_auth(&cmd, auth);

    status = SLB9670_MARSHAL_execute(ctx, &cmd, NULL);
    SLB9670_MARSHAL_cleanup(ctx);

    return status;
}

slb9670_status_t SLB9670_nv_write_lock(slb9670_context_t *ctx,
                                       const uint32_t auth_handle,
                                       const uint32_t nv_index,
                                       const slb9670_auth_t *auth)
{
    slb9670_cursor_t cmd;
    slb9670_status_t status;

    if (ctx == NULL)
    {
        return SLB9670_ERR_NULL_PTR;
    }

    SLB9670_MARSHAL_init_cmd(&cmd, ctx->cmd_buf, SLB9670_CMD_BUF_SIZE_DEF,
                             SLB9670_ST_SESSIONS, SLB9670_CC_NV_WRITE_LOCK);
    SLB9670_MARSHAL_put_u32(&cmd, auth_handle);
    SLB9670_MARSHAL_put_u32(&cmd, nv_index);
    SLB9670_MARSHAL_put_auth(&cmd, auth);

    status = SLB9670_MARSHAL_execute(ctx, &cmd, NULL);
    SLB9670_MARSHAL_cleanup(ctx);

    return status;
}

slb9670_status_t SLB9670_nv_read_lock(slb9670_context_t *ctx,
                                      const uint32_t auth_handle,
                                      const uint32_t nv_index,
                                      const slb9670_auth_t *auth)
{
    slb9670_cursor_t cmd;
    slb9670_status_t status;

    if (ctx == NULL)
    {
        return SLB9670_ERR_NULL_PTR;
    }

    SLB9670_MARSHAL_init_cmd(&cmd, ctx->cmd_buf, SLB9670_CMD_BUF_SIZE_DEF,
                             SLB9670_ST_SESSIONS, SLB9670_CC_NV_READ_LOCK);
    SLB9670_MARSHAL_put_u32(&cmd, auth_handle);
    SLB9670_MARSHAL_put_u32(&cmd, nv_index);
    SLB9670_MARSHAL_put_auth(&cmd, auth);

    status = SLB9670_MARSHAL_execute(ctx, &cmd, NULL);
    SLB9670_MARSHAL_cleanup(ctx);

    return status;
}

#endif /* SLB9670_ENABLE_NV_DEF */
