/**
 * @file      marshal.h
 * @brief     Internal TPM 2.0 big-endian command builder and response parser.
 * @details   Provides pointer-cursor big-endian serialization and
 *            deserialization helpers operating directly on @c ctx->cmd_buf
 *            with zero heap allocation, bounded dirty-range zeroization, and
 *            shared out-of-line command execution primitives.
 *
 * @optimization [OPT-S_4] Tracks @c ctx->buf_dirty_len to zeroize only touched
 *               staging bytes rather than the entire 4096-byte buffer.
 *               [OPT-S_5] Moves shared auth/execute/cleanup and simple-command
 *               skeletons out-of-line into @c marshal.c; scalar cursor helpers
 *               switch between @c always_inline (speed mode) and out-of-line
 *               (when @c SLB9670_OPTIMIZATION_MEMORY_DEF is defined).
 *               [OPT-S_6] Uses direct @c ptr / @c end cursor pointers, a
 *               compact 4-argument @c SLB9670_MARSHAL_begin initializer, and a
 *               precomputed 13-byte @c .rodata empty-password auth block.
 *
 * @see       TCG TPM 2.0 Library Specification Part 1 Section 27
 *
 * @copyright (C) 2026 Manoel Augusto de Souza Serafim - Core Labs
 *            All rights reserved.
 *
 * @author    Manoel Serafim
 * @email     manoel.serafim@proton.me
 * @github    https://github.com/manoel-serafim
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#ifndef SLB9670_INTERNAL_MARSHAL_H_
#define SLB9670_INTERNAL_MARSHAL_H_

#include "auxiliary/endian.h"
#include "define.h"
#include "macro.h"
#include "slb9670/status.h"
#include "slb9670/tis.h"
#include "slb9670/tpm2_types.h"
#include "standard/types.h"

/**
 * @internal
 * @brief Bounds-checked big-endian pointer cursor over a byte buffer.
 */
typedef struct
{
    uint8_t         *base;
    uint8_t         *ptr;
    const uint8_t   *end;
    slb9670_status_t err;
} slb9670_cursor_t;

void SLB9670_MARSHAL_begin(slb9670_context_t *ctx,
                           slb9670_cursor_t *cur,
                           uint16_t tag,
                           uint32_t command_code);

void SLB9670_MARSHAL_put_bytes(slb9670_cursor_t *cur,
                               const uint8_t *data,
                               uint32_t length);

void SLB9670_MARSHAL_put_tpm2b(slb9670_cursor_t *cur,
                               const uint8_t *data,
                               uint16_t length);

void SLB9670_MARSHAL_put_auth(slb9670_cursor_t *cur,
                              const slb9670_auth_t *auth);

void SLB9670_MARSHAL_get_bytes(slb9670_cursor_t *cur,
                               uint8_t *out,
                               uint32_t length);

void SLB9670_MARSHAL_get_tpm2b(slb9670_cursor_t *cur,
                               uint8_t *out,
                               uint16_t max_len,
                               uint16_t *actual_len_out);

void SLB9670_MARSHAL_get_ticket(slb9670_cursor_t *rsp,
                                slb9670_ticket_t *ticket);

slb9670_status_t SLB9670_MARSHAL_execute(slb9670_context_t *ctx,
                                         slb9670_cursor_t *cmd_cur,
                                         slb9670_cursor_t *rsp_cur);

void SLB9670_MARSHAL_cleanup(slb9670_context_t *ctx);

slb9670_status_t SLB9670_MARSHAL_exec_no_sess_u16(slb9670_context_t *ctx,
                                                  uint32_t command_code,
                                                  uint16_t param);

slb9670_status_t SLB9670_MARSHAL_exec_h1_auth(slb9670_context_t *ctx,
                                              uint32_t command_code,
                                              uint32_t handle,
                                              const slb9670_auth_t *auth);

slb9670_status_t SLB9670_MARSHAL_exec_h2_auth(slb9670_context_t *ctx,
                                              uint32_t command_code,
                                              uint32_t handle1,
                                              uint32_t handle2,
                                              const slb9670_auth_t *auth);

static SLB9670_ATTR_INLINE uint32_t SLB9670_MARSHAL_remaining(const slb9670_cursor_t *cur)
{
    return (uint32_t) (cur->end - cur->ptr);
}

static SLB9670_ATTR_INLINE uint32_t SLB9670_MARSHAL_written(const slb9670_cursor_t *cur)
{
    return (uint32_t) (cur->ptr - cur->base);
}

#ifdef SLB9670_OPTIMIZATION_MEMORY_DEF

void SLB9670_MARSHAL_put_u8(slb9670_cursor_t *cur, uint8_t val);
void SLB9670_MARSHAL_put_u16(slb9670_cursor_t *cur, uint16_t val);
void SLB9670_MARSHAL_put_u32(slb9670_cursor_t *cur, uint32_t val);
uint8_t SLB9670_MARSHAL_get_u8(slb9670_cursor_t *cur);
uint16_t SLB9670_MARSHAL_get_u16(slb9670_cursor_t *cur);
uint32_t SLB9670_MARSHAL_get_u32(slb9670_cursor_t *cur);
uint64_t SLB9670_MARSHAL_get_u64(slb9670_cursor_t *cur);

#else /* SLB9670_OPTIMIZATION_MEMORY_DEF */

static SLB9670_ATTR_INLINE void SLB9670_MARSHAL_put_u8(slb9670_cursor_t *cur, const uint8_t val)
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

static SLB9670_ATTR_INLINE void SLB9670_MARSHAL_put_u16(slb9670_cursor_t *cur, const uint16_t val)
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

static SLB9670_ATTR_INLINE void SLB9670_MARSHAL_put_u32(slb9670_cursor_t *cur, const uint32_t val)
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

static SLB9670_ATTR_INLINE uint8_t SLB9670_MARSHAL_get_u8(slb9670_cursor_t *cur)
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

static SLB9670_ATTR_INLINE uint16_t SLB9670_MARSHAL_get_u16(slb9670_cursor_t *cur)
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

static SLB9670_ATTR_INLINE uint32_t SLB9670_MARSHAL_get_u32(slb9670_cursor_t *cur)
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

static SLB9670_ATTR_INLINE uint64_t SLB9670_MARSHAL_get_u64(slb9670_cursor_t *cur)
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

#endif /* SLB9670_INTERNAL_MARSHAL_H_ */
