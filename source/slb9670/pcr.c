/**
 * @file      pcr.c
 * @brief     TPM 2.0 Platform Configuration Register (PCR) implementation.
 * @details   Implements @c TPM2_PCR_Extend, @c TPM2_PCR_Read, @c TPM2_PCR_Reset,
 *            @c TPM2_PCR_Event, and @c TPM2_PCR_Allocate.
 *
 * @optimization [OPT-S_0] Replaces algorithm-size switch helpers and variable
 *               PCR bit shifts with direct @c SLB9670_DIGEST_SIZE[] and
 *               @c SLB9670_BIT_MASK[] @c .rodata array lookups.
 *
 * @see       TCG TPM 2.0 Library Specification Part 3 Section 22
 *
 * @copyright (C) 2026 Manoel Augusto de Souza Serafim - Core Labs
 *            All rights reserved.
 *
 * @author    Manoel Serafim
 * @email     manoel.serafim@proton.me
 * @github    https://github.com/manoel-serafim
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#include "slb9670/pcr.h"
#include "define.h"
#include "marshal.h"

#ifdef SLB9670_ENABLE_PCR_DEF

slb9670_status_t SLB9670_pcr_extend(slb9670_context_t *ctx,
                                    const uint32_t pcr_index,
                                    const uint16_t hash_alg,
                                    const uint8_t *digest,
                                    const uint16_t digest_len,
                                    const slb9670_auth_t *auth)
{
    slb9670_cursor_t cmd;
    slb9670_status_t status;

    if ((ctx == NULL) || (digest == NULL))
    {
        return SLB9670_ERR_NULL_PTR;
    }

    if ((pcr_index >= 24U) || (digest_len == 0U) || (digest_len > SLB9670_MAX_DIGEST_SIZE))
    {
        return SLB9670_ERR_INVALID_ARG;
    }

    SLB9670_MARSHAL_begin(ctx, &cmd,
                          SLB9670_ST_SESSIONS, SLB9670_CC_PCR_EXTEND);
    SLB9670_MARSHAL_put_u32(&cmd, SLB9670_HT_PCR | pcr_index);
    SLB9670_MARSHAL_put_auth(&cmd, auth);

    /* TPML_DIGEST_VALUES: count = 1, TPMT_HA { hashAlg, digest } */
    SLB9670_MARSHAL_put_u32(&cmd, 1U);
    SLB9670_MARSHAL_put_u16(&cmd, hash_alg);
    SLB9670_MARSHAL_put_bytes(&cmd, digest, (uint32_t) digest_len);

    status = SLB9670_MARSHAL_execute(ctx, &cmd, NULL);
    SLB9670_MARSHAL_cleanup(ctx);

    return status;
}

slb9670_status_t SLB9670_pcr_read(slb9670_context_t *ctx,
                                  const uint32_t pcr_index,
                                  const uint16_t hash_alg,
                                  slb9670_digest_t *digest_out,
                                  uint32_t *update_counter)
{
    slb9670_cursor_t cmd;
    slb9670_cursor_t rsp;
    slb9670_status_t status;
    uint8_t pcr_sel[SLB9670_PCR_SELECT_MAX] = { 0U, 0U, 0U };
    uint32_t counter;
    uint32_t sel_count;
    uint32_t idx;

    if ((ctx == NULL) || (digest_out == NULL))
    {
        return SLB9670_ERR_NULL_PTR;
    }

    if (pcr_index >= 24U)
    {
        return SLB9670_ERR_INVALID_ARG;
    }

    pcr_sel[pcr_index >> 3U] = SLB9670_BIT_MASK[pcr_index & 7U];

    SLB9670_MARSHAL_begin(ctx, &cmd,
                          SLB9670_ST_NO_SESSIONS, SLB9670_CC_PCR_READ);
    SLB9670_MARSHAL_put_u32(&cmd, 1U);
    SLB9670_MARSHAL_put_u16(&cmd, hash_alg);
    SLB9670_MARSHAL_put_u8(&cmd, SLB9670_PCR_SELECT_MAX);
    SLB9670_MARSHAL_put_bytes(&cmd, pcr_sel, SLB9670_PCR_SELECT_MAX);

    status = SLB9670_MARSHAL_execute(ctx, &cmd, &rsp);
    if (status == SLB9670_OK)
    {
        counter = SLB9670_MARSHAL_get_u32(&rsp);
        if (update_counter != NULL)
        {
            *update_counter = counter;
        }

        sel_count = SLB9670_MARSHAL_get_u32(&rsp);
        for (idx = 0U; idx < sel_count; ++idx)
        {
            uint8_t sz;
            (void) SLB9670_MARSHAL_get_u16(&rsp);
            sz = SLB9670_MARSHAL_get_u8(&rsp);
            SLB9670_MARSHAL_get_bytes(&rsp, NULL, (uint32_t) sz);
        }

        if (SLB9670_MARSHAL_get_u32(&rsp) < 1U)
        {
            status = SLB9670_ERR_PROTOCOL;
        }
        else
        {
            SLB9670_MARSHAL_get_tpm2b(&rsp,
                                      digest_out->data,
                                      SLB9670_MAX_DIGEST_SIZE,
                                      &digest_out->size);
            status = rsp.err;
        }
    }

    SLB9670_MARSHAL_cleanup(ctx);
    return status;
}

slb9670_status_t SLB9670_pcr_reset(slb9670_context_t *ctx,
                                   const uint32_t pcr_index,
                                   const slb9670_auth_t *auth)
{
    if (pcr_index >= 24U)
    {
        return SLB9670_ERR_INVALID_ARG;
    }

    return SLB9670_MARSHAL_exec_h1_auth(ctx, SLB9670_CC_PCR_RESET, SLB9670_HT_PCR | pcr_index, auth);
}

slb9670_status_t SLB9670_pcr_event(slb9670_context_t *ctx,
                                   const uint32_t pcr_index,
                                   const uint8_t *event_data,
                                   const uint16_t event_len,
                                   const slb9670_auth_t *auth,
                                   slb9670_digest_t *digests_out,
                                   const uint32_t digests_cap,
                                   uint32_t *digests_count)
{
    slb9670_cursor_t cmd;
    slb9670_cursor_t rsp;
    slb9670_status_t status;
    uint32_t count;
    uint32_t idx;

    if (ctx == NULL)
    {
        return SLB9670_ERR_NULL_PTR;
    }

    if ((pcr_index >= 24U) || ((event_len > 0U) && (event_data == NULL)))
    {
        return SLB9670_ERR_INVALID_ARG;
    }

    SLB9670_MARSHAL_begin(ctx, &cmd,
                          SLB9670_ST_SESSIONS, SLB9670_CC_PCR_EVENT);
    SLB9670_MARSHAL_put_u32(&cmd, SLB9670_HT_PCR | pcr_index);
    SLB9670_MARSHAL_put_auth(&cmd, auth);
    SLB9670_MARSHAL_put_tpm2b(&cmd, event_data, event_len);

    status = SLB9670_MARSHAL_execute(ctx, &cmd, &rsp);
    if (status == SLB9670_OK)
    {
        (void) SLB9670_MARSHAL_get_u32(&rsp); /* parameterSize */
        count = SLB9670_MARSHAL_get_u32(&rsp);
        if (digests_count != NULL)
        {
            *digests_count = count;
        }

        for (idx = 0U; idx < count; ++idx)
        {
            uint16_t alg = SLB9670_MARSHAL_get_u16(&rsp);
            uint16_t dsize = SLB9670_DIGEST_SIZE_OF(alg);
            if (dsize == 0U)
            {
                rsp.err = SLB9670_ERR_PROTOCOL;
                break;
            }
            if ((digests_out != NULL) && (idx < digests_cap))
            {
                digests_out[idx].size = dsize;
                SLB9670_MARSHAL_get_bytes(&rsp, digests_out[idx].data, (uint32_t) dsize);
            }
            else
            {
                SLB9670_MARSHAL_get_bytes(&rsp, NULL, (uint32_t) dsize);
            }
        }
        status = rsp.err;
    }

    SLB9670_MARSHAL_cleanup(ctx);
    return status;
}

slb9670_status_t SLB9670_pcr_allocate(slb9670_context_t *ctx,
                                      const slb9670_auth_t *auth,
                                      const slb9670_pcr_selection_t *selections,
                                      const uint32_t count,
                                      uint8_t *success)
{
    slb9670_cursor_t cmd;
    slb9670_cursor_t rsp;
    slb9670_status_t status;
    uint32_t idx;
    uint8_t alloc_ok;

    if ((ctx == NULL) || (selections == NULL))
    {
        return SLB9670_ERR_NULL_PTR;
    }

    if (count == 0U)
    {
        return SLB9670_ERR_INVALID_ARG;
    }

    SLB9670_MARSHAL_begin(ctx, &cmd,
                          SLB9670_ST_SESSIONS, SLB9670_CC_PCR_ALLOCATE);
    SLB9670_MARSHAL_put_u32(&cmd, SLB9670_RH_PLATFORM);
    SLB9670_MARSHAL_put_auth(&cmd, auth);
    SLB9670_MARSHAL_put_u32(&cmd, count);

    for (idx = 0U; idx < count; ++idx)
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

    status = SLB9670_MARSHAL_execute(ctx, &cmd, &rsp);
    if (status == SLB9670_OK)
    {
        (void) SLB9670_MARSHAL_get_u32(&rsp); /* parameterSize */
        alloc_ok = SLB9670_MARSHAL_get_u8(&rsp);
        if (success != NULL)
        {
            *success = alloc_ok;
        }
        status = rsp.err;
    }

    SLB9670_MARSHAL_cleanup(ctx);
    return status;
}

#endif /* SLB9670_ENABLE_PCR_DEF */
