/**
 * @file      marshal.c
 * @brief     Shared out-of-line TPM 2.0 command marshaling and execution engine.
 * @details   Centralizes buffer serialization, authorization-area emission,
 *            TIS command execution, dirty-extent zeroization, and common
 *            command skeletons to minimize flash footprint across all command
 *            modules while preserving single-copy wire formatting.
 *
 * @copyright (C) 2026 Manoel Augusto de Souza Serafim - Core Labs
 *            All rights reserved.
 *
 * @author    Manoel Serafim
 * @email     manoel.serafim@proton.me
 * @github    https://github.com/manoel-serafim
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#include "marshal.h"
#include "auxiliary/memory.h"

/**
 * @internal
 * @brief        Precomputed 13-byte @c TPM_RS_PW empty-password authorization area.
 * @details      Encodes: authSize=9 (4B), sessionHandle=TPM_RS_PW (4B),
 *               nonceCaller=0 (2B), sessionAttributes=0 (1B), hmac=0 (2B).
 * @optimization [OPT-S_6] Replaces 6 serialization calls with a single copy on
 *               the common @c auth == NULL fast path.
 */
static const uint8_t SLB9670_EMPTY_PW_AUTH[13U] = {
    0x00U, 0x00U, 0x00U, 0x09U,
    0x40U, 0x00U, 0x00U, 0x09U,
    0x00U, 0x00U,
    0x00U,
    0x00U, 0x00U
};

void SLB9670_MARSHAL_begin(slb9670_context_t *ctx,
                           slb9670_cursor_t *cur,
                           const uint16_t tag,
                           const uint32_t command_code)
{
    uint8_t *buf = ctx->cmd_buf;

    cur->base = buf;
    cur->ptr = buf + 10U;
    cur->end = buf + SLB9670_CMD_BUF_SIZE_DEF;
    cur->err = SLB9670_OK;

    SLB9670_AUX_ENDIAN_store_be16(&buf[0U], tag);
    SLB9670_AUX_ENDIAN_store_be32(&buf[2U], 10U);
    SLB9670_AUX_ENDIAN_store_be32(&buf[6U], command_code);
}

#ifdef SLB9670_OPTIMIZATION_MEMORY_DEF

void SLB9670_MARSHAL_put_u8(slb9670_cursor_t *cur,
                            const uint8_t val)
{
    if (cur->err != SLB9670_OK)
    {
        return;
    }
    if (SLB9670_MARSHAL_remaining(cur) < 1U)
    {
        cur->err = SLB9670_ERR_BUFFER_SMALL;
        return;
    }
    *cur->ptr++ = val;
}

void SLB9670_MARSHAL_put_u16(slb9670_cursor_t *cur,
                             const uint16_t val)
{
    if (cur->err != SLB9670_OK)
    {
        return;
    }
    if (SLB9670_MARSHAL_remaining(cur) < 2U)
    {
        cur->err = SLB9670_ERR_BUFFER_SMALL;
        return;
    }
    SLB9670_AUX_ENDIAN_store_be16(cur->ptr, val);
    cur->ptr += 2U;
}

void SLB9670_MARSHAL_put_u32(slb9670_cursor_t *cur,
                             const uint32_t val)
{
    if (cur->err != SLB9670_OK)
    {
        return;
    }
    if (SLB9670_MARSHAL_remaining(cur) < 4U)
    {
        cur->err = SLB9670_ERR_BUFFER_SMALL;
        return;
    }
    SLB9670_AUX_ENDIAN_store_be32(cur->ptr, val);
    cur->ptr += 4U;
}

uint8_t SLB9670_MARSHAL_get_u8(slb9670_cursor_t *cur)
{
    if (cur->err != SLB9670_OK)
    {
        return 0U;
    }
    if (SLB9670_MARSHAL_remaining(cur) < 1U)
    {
        cur->err = SLB9670_ERR_PROTOCOL;
        return 0U;
    }
    return *cur->ptr++;
}

uint16_t SLB9670_MARSHAL_get_u16(slb9670_cursor_t *cur)
{
    uint16_t val;

    if (cur->err != SLB9670_OK)
    {
        return 0U;
    }
    if (SLB9670_MARSHAL_remaining(cur) < 2U)
    {
        cur->err = SLB9670_ERR_PROTOCOL;
        return 0U;
    }
    val = SLB9670_AUX_ENDIAN_load_be16(cur->ptr);
    cur->ptr += 2U;
    return val;
}

uint32_t SLB9670_MARSHAL_get_u32(slb9670_cursor_t *cur)
{
    uint32_t val;

    if (cur->err != SLB9670_OK)
    {
        return 0U;
    }
    if (SLB9670_MARSHAL_remaining(cur) < 4U)
    {
        cur->err = SLB9670_ERR_PROTOCOL;
        return 0U;
    }
    val = SLB9670_AUX_ENDIAN_load_be32(cur->ptr);
    cur->ptr += 4U;
    return val;
}

uint64_t SLB9670_MARSHAL_get_u64(slb9670_cursor_t *cur)
{
    uint64_t val;

    if (cur->err != SLB9670_OK)
    {
        return 0U;
    }
    if (SLB9670_MARSHAL_remaining(cur) < 8U)
    {
        cur->err = SLB9670_ERR_PROTOCOL;
        return 0U;
    }
    val = SLB9670_AUX_ENDIAN_load_be64(cur->ptr);
    cur->ptr += 8U;
    return val;
}

#endif /* SLB9670_OPTIMIZATION_MEMORY_DEF */

void SLB9670_MARSHAL_put_bytes(slb9670_cursor_t *cur,
                               const uint8_t *data,
                               const uint32_t length)
{
    if ((cur->err != SLB9670_OK) || (length == 0U))
    {
        return;
    }
    if (data == NULL)
    {
        cur->err = SLB9670_ERR_NULL_PTR;
        return;
    }
    if (SLB9670_MARSHAL_remaining(cur) < length)
    {
        cur->err = SLB9670_ERR_BUFFER_SMALL;
        return;
    }
    SLB9670_AUX_MEMORY_copy(cur->ptr, data, length);
    cur->ptr += length;
}

void SLB9670_MARSHAL_put_tpm2b(slb9670_cursor_t *cur,
                               const uint8_t *data,
                               const uint16_t length)
{
    SLB9670_MARSHAL_put_u16(cur, length);
    SLB9670_MARSHAL_put_bytes(cur, data, (uint32_t) length);
}

void SLB9670_MARSHAL_put_auth(slb9670_cursor_t *cur,
                              const slb9670_auth_t *auth)
{
    uint32_t auth_size;

    if (auth == NULL)
    {
        SLB9670_MARSHAL_put_bytes(cur, SLB9670_EMPTY_PW_AUTH, (uint32_t) sizeof(SLB9670_EMPTY_PW_AUTH));
        return;
    }

    auth_size = 9U + (uint32_t) auth->nonce_size + (uint32_t) auth->hmac_size;
    SLB9670_MARSHAL_put_u32(cur, auth_size);
    SLB9670_MARSHAL_put_u32(cur, auth->session_handle);
    SLB9670_MARSHAL_put_tpm2b(cur, auth->nonce, auth->nonce_size);
    SLB9670_MARSHAL_put_u8(cur, auth->session_attrs);
    SLB9670_MARSHAL_put_tpm2b(cur, auth->hmac, auth->hmac_size);
}

void SLB9670_MARSHAL_get_bytes(slb9670_cursor_t *cur,
                               uint8_t *out,
                               const uint32_t length)
{
    if ((cur->err != SLB9670_OK) || (length == 0U))
    {
        return;
    }
    if (SLB9670_MARSHAL_remaining(cur) < length)
    {
        cur->err = SLB9670_ERR_PROTOCOL;
        return;
    }
    if (out != NULL)
    {
        SLB9670_AUX_MEMORY_copy(out, cur->ptr, length);
    }
    cur->ptr += length;
}

void SLB9670_MARSHAL_get_tpm2b(slb9670_cursor_t *cur,
                               uint8_t *out,
                               const uint16_t max_len,
                               uint16_t *actual_len_out)
{
    uint16_t len = SLB9670_MARSHAL_get_u16(cur);

    if (cur->err != SLB9670_OK)
    {
        return;
    }
    if (SLB9670_MARSHAL_remaining(cur) < (uint32_t) len)
    {
        cur->err = SLB9670_ERR_PROTOCOL;
        return;
    }
    if (actual_len_out != NULL)
    {
        *actual_len_out = len;
    }
    if ((out != NULL) && (len > max_len))
    {
        cur->err = SLB9670_ERR_BUFFER_SMALL;
        return;
    }
    if ((out != NULL) && (len > 0U))
    {
        SLB9670_AUX_MEMORY_copy(out, cur->ptr, (uint32_t) len);
    }
    cur->ptr += (uint32_t) len;
}

void SLB9670_MARSHAL_get_ticket(slb9670_cursor_t *rsp,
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

slb9670_status_t SLB9670_MARSHAL_execute(slb9670_context_t *ctx,
                                         slb9670_cursor_t *cmd_cur,
                                         slb9670_cursor_t *rsp_cur)
{
    uint32_t cmd_len = SLB9670_MARSHAL_written(cmd_cur);
    uint32_t rsp_len = 0U;
    uint32_t dirty;
    slb9670_status_t status;

    ctx->buf_dirty_len = cmd_len;

    if (ctx->initialized == 0U)
    {
        return SLB9670_ERR_NOT_INIT;
    }

    if (cmd_cur->err != SLB9670_OK)
    {
        return cmd_cur->err;
    }

    SLB9670_AUX_ENDIAN_store_be32(&ctx->cmd_buf[2U], cmd_len);

    status = SLB9670_TIS_transceive(ctx,
                                    ctx->cmd_buf,
                                    cmd_len,
                                    ctx->cmd_buf,
                                    SLB9670_CMD_BUF_SIZE_DEF,
                                    &rsp_len);

    /* [OPT-S_4] Record word-rounded high-water dirty extent for bounded zeroize. */
    dirty = (rsp_len > cmd_len) ? rsp_len : cmd_len;
    dirty = (dirty + 3U) & ~3U;
    if (dirty > SLB9670_CMD_BUF_SIZE_DEF)
    {
        dirty = SLB9670_CMD_BUF_SIZE_DEF;
    }
    ctx->buf_dirty_len = dirty;

    if (status != SLB9670_OK)
    {
        return status;
    }

    if (ctx->last_tpm_rc != SLB9670_TPM_RC_SUCCESS)
    {
        return SLB9670_ERR_TPM_RC;
    }

    if (rsp_cur != NULL)
    {
        rsp_cur->base = ctx->cmd_buf;
        rsp_cur->ptr = ctx->cmd_buf + 10U;
        rsp_cur->end = ctx->cmd_buf + rsp_len;
        rsp_cur->err = SLB9670_OK;
    }

    return SLB9670_OK;
}

void SLB9670_MARSHAL_cleanup(slb9670_context_t *ctx)
{
#ifdef SLB9670_ZEROIZE_BUFFERS_DEF
    uint32_t len = ctx->buf_dirty_len;
    if (len > 0U)
    {
        SLB9670_AUX_MEMORY_zeroize(ctx->cmd_buf, len);
        ctx->buf_dirty_len = 0U;
    }
#else /* SLB9670_ZEROIZE_BUFFERS_DEF */
    SLB9670_UNUSED(ctx);
#endif /* SLB9670_ZEROIZE_BUFFERS_DEF */
}

slb9670_status_t SLB9670_MARSHAL_exec_no_sess_u16(slb9670_context_t *ctx,
                                                  const uint32_t command_code,
                                                  const uint16_t param)
{
    slb9670_cursor_t cmd;
    slb9670_status_t status;

    if (ctx == NULL)
    {
        return SLB9670_ERR_NULL_PTR;
    }

    SLB9670_MARSHAL_begin(ctx, &cmd, SLB9670_ST_NO_SESSIONS, command_code);
    SLB9670_MARSHAL_put_u16(&cmd, param);

    status = SLB9670_MARSHAL_execute(ctx, &cmd, NULL);
    SLB9670_MARSHAL_cleanup(ctx);
    return status;
}

slb9670_status_t SLB9670_MARSHAL_exec_h1_auth(slb9670_context_t *ctx,
                                              const uint32_t command_code,
                                              const uint32_t handle,
                                              const slb9670_auth_t *auth)
{
    slb9670_cursor_t cmd;
    slb9670_status_t status;

    if (ctx == NULL)
    {
        return SLB9670_ERR_NULL_PTR;
    }

    SLB9670_MARSHAL_begin(ctx, &cmd, SLB9670_ST_SESSIONS, command_code);
    SLB9670_MARSHAL_put_u32(&cmd, handle);
    SLB9670_MARSHAL_put_auth(&cmd, auth);

    status = SLB9670_MARSHAL_execute(ctx, &cmd, NULL);
    SLB9670_MARSHAL_cleanup(ctx);
    return status;
}

slb9670_status_t SLB9670_MARSHAL_exec_h2_auth(slb9670_context_t *ctx,
                                              const uint32_t command_code,
                                              const uint32_t handle1,
                                              const uint32_t handle2,
                                              const slb9670_auth_t *auth)
{
    slb9670_cursor_t cmd;
    slb9670_status_t status;

    if (ctx == NULL)
    {
        return SLB9670_ERR_NULL_PTR;
    }

    SLB9670_MARSHAL_begin(ctx, &cmd, SLB9670_ST_SESSIONS, command_code);
    SLB9670_MARSHAL_put_u32(&cmd, handle1);
    SLB9670_MARSHAL_put_u32(&cmd, handle2);
    SLB9670_MARSHAL_put_auth(&cmd, auth);

    status = SLB9670_MARSHAL_execute(ctx, &cmd, NULL);
    SLB9670_MARSHAL_cleanup(ctx);
    return status;
}
