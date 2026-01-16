/**
 * @file      marshal.h
 * @brief     Internal TPM 2.0 big-endian command builder and response parser.
 * @details   Provides bounds-checked cursor-based serialization and
 *            deserialization helpers operating directly on @c ctx->cmd_buf
 *            with zero heap allocation and optional post-transaction
 *            volatile zeroization.
 *
 * @see       TCG TPM 2.0 Library Specification Part 1 Section 27
 *
 * @copyright (C) Core Labs
 *            All rights reserved.
 *
 * @author    Manoel Serafim
 * @email     manoel.serafim@proton.me
 * @github    https://github.com/manoel-serafim
 * SPDX-License-Identifier: GPL-3.0
 */
#ifndef SLB9670_INTERNAL_MARSHAL_H_
#define SLB9670_INTERNAL_MARSHAL_H_

#include "auxiliary/endian.h"
#include "auxiliary/memory.h"
#include "define.h"
#include "macro.h"
#include "slb9670/status.h"
#include "slb9670/tis.h"
#include "slb9670/tpm2_types.h"
#include "standard/types.h"

/**
 * @internal
 * @brief Bounds-checked big-endian write/read cursor over a byte buffer.
 */
typedef struct
{
    uint8_t         *buf;
    uint32_t         capacity;
    uint32_t         offset;
    slb9670_status_t err;
} slb9670_cursor_t;

static SLB9670_ATTR_INLINE void SLB9670_MARSHAL_init_cmd(slb9670_cursor_t *cur,
                                                         uint8_t *buf,
                                                         const uint32_t capacity,
                                                         const uint16_t tag,
                                                         const uint32_t command_code)
{
    cur->buf = buf;
    cur->capacity = capacity;
    cur->offset = 0U;
    cur->err = SLB9670_OK;

    if (capacity < 10U)
    {
        cur->err = SLB9670_ERR_BUFFER_SMALL;
        return;
    }

    SLB9670_AUX_ENDIAN_store_be16(&buf[0U], tag);
    SLB9670_AUX_ENDIAN_store_be32(&buf[2U], 10U);
    SLB9670_AUX_ENDIAN_store_be32(&buf[6U], command_code);
    cur->offset = 10U;
}

static SLB9670_ATTR_INLINE void SLB9670_MARSHAL_put_u8(slb9670_cursor_t *cur, const uint8_t val)
{
    if (cur->err != SLB9670_OK)
    {
        return;
    }
    if ((cur->capacity - cur->offset) < 1U)
    {
        cur->err = SLB9670_ERR_BUFFER_SMALL;
        return;
    }
    cur->buf[cur->offset] = val;
    cur->offset += 1U;
}

static SLB9670_ATTR_INLINE void SLB9670_MARSHAL_put_u16(slb9670_cursor_t *cur, const uint16_t val)
{
    if (cur->err != SLB9670_OK)
    {
        return;
    }
    if ((cur->capacity - cur->offset) < 2U)
    {
        cur->err = SLB9670_ERR_BUFFER_SMALL;
        return;
    }
    SLB9670_AUX_ENDIAN_store_be16(&cur->buf[cur->offset], val);
    cur->offset += 2U;
}

static SLB9670_ATTR_INLINE void SLB9670_MARSHAL_put_u32(slb9670_cursor_t *cur, const uint32_t val)
{
    if (cur->err != SLB9670_OK)
    {
        return;
    }
    if ((cur->capacity - cur->offset) < 4U)
    {
        cur->err = SLB9670_ERR_BUFFER_SMALL;
        return;
    }
    SLB9670_AUX_ENDIAN_store_be32(&cur->buf[cur->offset], val);
    cur->offset += 4U;
}

static SLB9670_ATTR_INLINE void SLB9670_MARSHAL_put_bytes(slb9670_cursor_t *cur,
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
    if ((cur->capacity - cur->offset) < length)
    {
        cur->err = SLB9670_ERR_BUFFER_SMALL;
        return;
    }
    SLB9670_AUX_MEMORY_copy(&cur->buf[cur->offset], data, length);
    cur->offset += length;
}

static SLB9670_ATTR_INLINE void SLB9670_MARSHAL_put_tpm2b(slb9670_cursor_t *cur,
                                                          const uint8_t *data,
                                                          const uint16_t length)
{
    SLB9670_MARSHAL_put_u16(cur, length);
    SLB9670_MARSHAL_put_bytes(cur, data, (uint32_t) length);
}

/**
 * @internal
 * @brief Serialize a single @c TPMS_AUTH_COMMAND block preceded by 4-byte authSize.
 */
static SLB9670_ATTR_INLINE void SLB9670_MARSHAL_put_auth(slb9670_cursor_t *cur,
                                                         const slb9670_auth_t *auth)
{
    uint32_t session_handle = SLB9670_RS_PW;
    const uint8_t *nonce = NULL;
    uint16_t nonce_size = 0U;
    uint8_t attrs = 0U;
    const uint8_t *hmac = NULL;
    uint16_t hmac_size = 0U;
    uint32_t auth_size;

    if (auth != NULL)
    {
        session_handle = auth->session_handle;
        nonce = auth->nonce;
        nonce_size = auth->nonce_size;
        attrs = auth->session_attrs;
        hmac = auth->hmac;
        hmac_size = auth->hmac_size;
    }

    auth_size = 4U + 2U + (uint32_t) nonce_size + 1U + 2U + (uint32_t) hmac_size;
    SLB9670_MARSHAL_put_u32(cur, auth_size);
    SLB9670_MARSHAL_put_u32(cur, session_handle);
    SLB9670_MARSHAL_put_tpm2b(cur, nonce, nonce_size);
    SLB9670_MARSHAL_put_u8(cur, attrs);
    SLB9670_MARSHAL_put_tpm2b(cur, hmac, hmac_size);
}

static SLB9670_ATTR_INLINE void SLB9670_MARSHAL_finalize_cmd(slb9670_cursor_t *cur)
{
    if (cur->err == SLB9670_OK)
    {
        SLB9670_AUX_ENDIAN_store_be32(&cur->buf[2U], cur->offset);
    }
}

static SLB9670_ATTR_INLINE uint8_t SLB9670_MARSHAL_get_u8(slb9670_cursor_t *cur)
{
    uint8_t val;

    if (cur->err != SLB9670_OK)
    {
        return 0U;
    }
    if ((cur->capacity - cur->offset) < 1U)
    {
        cur->err = SLB9670_ERR_PROTOCOL;
        return 0U;
    }
    val = cur->buf[cur->offset];
    cur->offset += 1U;
    return val;
}

static SLB9670_ATTR_INLINE uint16_t SLB9670_MARSHAL_get_u16(slb9670_cursor_t *cur)
{
    uint16_t val;

    if (cur->err != SLB9670_OK)
    {
        return 0U;
    }
    if ((cur->capacity - cur->offset) < 2U)
    {
        cur->err = SLB9670_ERR_PROTOCOL;
        return 0U;
    }
    val = SLB9670_AUX_ENDIAN_load_be16(&cur->buf[cur->offset]);
    cur->offset += 2U;
    return val;
}

static SLB9670_ATTR_INLINE uint32_t SLB9670_MARSHAL_get_u32(slb9670_cursor_t *cur)
{
    uint32_t val;

    if (cur->err != SLB9670_OK)
    {
        return 0U;
    }
    if ((cur->capacity - cur->offset) < 4U)
    {
        cur->err = SLB9670_ERR_PROTOCOL;
        return 0U;
    }
    val = SLB9670_AUX_ENDIAN_load_be32(&cur->buf[cur->offset]);
    cur->offset += 4U;
    return val;
}

static SLB9670_ATTR_INLINE uint64_t SLB9670_MARSHAL_get_u64(slb9670_cursor_t *cur)
{
    uint64_t val;

    if (cur->err != SLB9670_OK)
    {
        return 0U;
    }
    if ((cur->capacity - cur->offset) < 8U)
    {
        cur->err = SLB9670_ERR_PROTOCOL;
        return 0U;
    }
    val = SLB9670_AUX_ENDIAN_load_be64(&cur->buf[cur->offset]);
    cur->offset += 8U;
    return val;
}

static SLB9670_ATTR_INLINE void SLB9670_MARSHAL_get_bytes(slb9670_cursor_t *cur,
                                                          uint8_t *out,
                                                          const uint32_t length)
{
    if ((cur->err != SLB9670_OK) || (length == 0U))
    {
        return;
    }
    if ((cur->capacity - cur->offset) < length)
    {
        cur->err = SLB9670_ERR_PROTOCOL;
        return;
    }
    if (out != NULL)
    {
        SLB9670_AUX_MEMORY_copy(out, &cur->buf[cur->offset], length);
    }
    cur->offset += length;
}

static SLB9670_ATTR_INLINE void SLB9670_MARSHAL_get_tpm2b(slb9670_cursor_t *cur,
                                                          uint8_t *out,
                                                          const uint16_t max_len,
                                                          uint16_t *actual_len_out)
{
    uint16_t len = SLB9670_MARSHAL_get_u16(cur);

    if (cur->err != SLB9670_OK)
    {
        return;
    }
    if ((cur->capacity - cur->offset) < (uint32_t) len)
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
        SLB9670_AUX_MEMORY_copy(out, &cur->buf[cur->offset], (uint32_t) len);
    }
    cur->offset += (uint32_t) len;
}

/**
 * @internal
 * @brief Finalize command, execute TIS transceive, verify @c TPM_RC_SUCCESS,
 *        and position @p rsp_cur at offset 10 (start of response payload).
 */
static SLB9670_ATTR_INLINE slb9670_status_t SLB9670_MARSHAL_execute(slb9670_context_t *ctx,
                                                                    slb9670_cursor_t *cmd_cur,
                                                                    slb9670_cursor_t *rsp_cur)
{
    uint32_t rsp_len = 0U;
    slb9670_status_t status;

    if (ctx->initialized == 0U)
    {
        return SLB9670_ERR_NOT_INIT;
    }

    if (cmd_cur->err != SLB9670_OK)
    {
        return cmd_cur->err;
    }

    SLB9670_MARSHAL_finalize_cmd(cmd_cur);

    status = SLB9670_TIS_transceive(ctx,
                                    ctx->cmd_buf,
                                    cmd_cur->offset,
                                    ctx->cmd_buf,
                                    SLB9670_CMD_BUF_SIZE_DEF,
                                    &rsp_len);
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
        rsp_cur->buf = ctx->cmd_buf;
        rsp_cur->capacity = rsp_len;
        rsp_cur->offset = 10U;
        rsp_cur->err = SLB9670_OK;
    }

    return SLB9670_OK;
}

/**
 * @internal
 * @brief Zeroize staging buffer after command completion when configured.
 */
static SLB9670_ATTR_INLINE void SLB9670_MARSHAL_cleanup(slb9670_context_t *ctx)
{
#ifdef SLB9670_ZEROIZE_BUFFERS_DEF
    SLB9670_AUX_MEMORY_zeroize(ctx->cmd_buf, SLB9670_CMD_BUF_SIZE_DEF);
#else /* SLB9670_ZEROIZE_BUFFERS_DEF */
    SLB9670_UNUSED(ctx);
#endif /* SLB9670_ZEROIZE_BUFFERS_DEF */
}

#endif /* SLB9670_INTERNAL_MARSHAL_H_ */
