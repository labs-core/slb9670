/**
 * @file      startup.c
 * @brief     TPM 2.0 startup, self-test, capability, clock, and RNG commands.
 * @details   Implements @c TPM2_Startup, @c TPM2_Shutdown, @c TPM2_SelfTest,
 *            @c TPM2_IncrementalSelfTest, @c TPM2_GetTestResult,
 *            @c TPM2_GetCapability, @c TPM2_ReadClock, @c TPM2_GetRandom,
 *            and @c TPM2_StirRandom.
 *
 * @see       TCG TPM 2.0 Library Specification Part 3
 *
 * @copyright (C) 2026 Manoel Augusto de Souza Serafim - Core Labs
 *            All rights reserved.
 *
 * @author    Manoel Serafim
 * @email     manoel.serafim@proton.me
 * @github    https://github.com/manoel-serafim
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#include "slb9670/startup.h"
#include "define.h"
#include "marshal.h"

slb9670_status_t SLB9670_startup(slb9670_context_t *ctx,
                                 const uint16_t startup_type)
{
    return SLB9670_MARSHAL_exec_no_sess_u16(ctx, SLB9670_CC_STARTUP, startup_type);
}

slb9670_status_t SLB9670_shutdown(slb9670_context_t *ctx,
                                  const uint16_t shutdown_type)
{
    return SLB9670_MARSHAL_exec_no_sess_u16(ctx, SLB9670_CC_SHUTDOWN, shutdown_type);
}

slb9670_status_t SLB9670_self_test(slb9670_context_t *ctx,
                                   const uint8_t full_test)
{
    slb9670_cursor_t cmd;
    slb9670_status_t status;

    if (ctx == NULL)
    {
        return SLB9670_ERR_NULL_PTR;
    }

    SLB9670_MARSHAL_begin(ctx, &cmd,
                          SLB9670_ST_NO_SESSIONS, SLB9670_CC_SELF_TEST);
    SLB9670_MARSHAL_put_u8(&cmd, (full_test != 0U) ? 1U : 0U);

    status = SLB9670_MARSHAL_execute(ctx, &cmd, NULL);
    SLB9670_MARSHAL_cleanup(ctx);

    return status;
}

slb9670_status_t SLB9670_incremental_self_test(slb9670_context_t *ctx,
                                               const uint16_t *alg_list,
                                               const uint32_t alg_count,
                                               uint16_t *to_do_list,
                                               const uint32_t to_do_cap,
                                               uint32_t *to_do_count)
{
    slb9670_cursor_t cmd;
    slb9670_cursor_t rsp;
    slb9670_status_t status;
    uint32_t idx;
    uint32_t remaining;

    if (ctx == NULL)
    {
        return SLB9670_ERR_NULL_PTR;
    }

    if ((alg_count > 0U) && (alg_list == NULL))
    {
        return SLB9670_ERR_NULL_PTR;
    }

    SLB9670_MARSHAL_begin(ctx, &cmd,
                          SLB9670_ST_NO_SESSIONS, SLB9670_CC_INCREMENTAL_SELF_TEST);
    SLB9670_MARSHAL_put_u32(&cmd, alg_count);
    for (idx = 0U; idx < alg_count; ++idx)
    {
        SLB9670_MARSHAL_put_u16(&cmd, alg_list[idx]);
    }

    status = SLB9670_MARSHAL_execute(ctx, &cmd, &rsp);
    if (status == SLB9670_OK)
    {
        remaining = SLB9670_MARSHAL_get_u32(&rsp);
        if (to_do_count != NULL)
        {
            *to_do_count = remaining;
        }
        for (idx = 0U; idx < remaining; ++idx)
        {
            uint16_t alg = SLB9670_MARSHAL_get_u16(&rsp);
            if ((to_do_list != NULL) && (idx < to_do_cap))
            {
                to_do_list[idx] = alg;
            }
        }
        status = rsp.err;
    }

    SLB9670_MARSHAL_cleanup(ctx);
    return status;
}

slb9670_status_t SLB9670_get_test_result(slb9670_context_t *ctx,
                                         uint8_t *out_data,
                                         const uint16_t out_data_cap,
                                         uint16_t *out_data_len,
                                         uint32_t *test_result)
{
    slb9670_cursor_t cmd;
    slb9670_cursor_t rsp;
    slb9670_status_t status;

    if ((ctx == NULL) || (test_result == NULL))
    {
        return SLB9670_ERR_NULL_PTR;
    }

    SLB9670_MARSHAL_begin(ctx, &cmd,
                          SLB9670_ST_NO_SESSIONS, SLB9670_CC_GET_TEST_RESULT);

    status = SLB9670_MARSHAL_execute(ctx, &cmd, &rsp);
    if (status == SLB9670_OK)
    {
        SLB9670_MARSHAL_get_tpm2b(&rsp, out_data, out_data_cap, out_data_len);
        *test_result = SLB9670_MARSHAL_get_u32(&rsp);
        status = rsp.err;
    }

    SLB9670_MARSHAL_cleanup(ctx);
    return status;
}

slb9670_status_t SLB9670_get_capability(slb9670_context_t *ctx,
                                        const uint32_t capability,
                                        const uint32_t property,
                                        const uint32_t prop_count,
                                        uint8_t *more_data,
                                        uint8_t *cap_data,
                                        const uint32_t cap_data_cap,
                                        uint32_t *cap_data_len)
{
    slb9670_cursor_t cmd;
    slb9670_cursor_t rsp;
    slb9670_status_t status;
    uint8_t more;
    uint32_t payload_len;

    if ((ctx == NULL) || (cap_data == NULL) || (cap_data_len == NULL))
    {
        return SLB9670_ERR_NULL_PTR;
    }

    SLB9670_MARSHAL_begin(ctx, &cmd,
                          SLB9670_ST_NO_SESSIONS, SLB9670_CC_GET_CAPABILITY);
    SLB9670_MARSHAL_put_u32(&cmd, capability);
    SLB9670_MARSHAL_put_u32(&cmd, property);
    SLB9670_MARSHAL_put_u32(&cmd, prop_count);

    status = SLB9670_MARSHAL_execute(ctx, &cmd, &rsp);
    if (status == SLB9670_OK)
    {
        more = SLB9670_MARSHAL_get_u8(&rsp);
        if (more_data != NULL)
        {
            *more_data = more;
        }
        payload_len = SLB9670_MARSHAL_remaining(&rsp);
        if (payload_len > cap_data_cap)
        {
            status = SLB9670_ERR_BUFFER_SMALL;
        }
        else
        {
            SLB9670_MARSHAL_get_bytes(&rsp, cap_data, payload_len);
            *cap_data_len = payload_len;
            status = rsp.err;
        }
    }

    SLB9670_MARSHAL_cleanup(ctx);
    return status;
}

slb9670_status_t SLB9670_get_tpm_property(slb9670_context_t *ctx,
                                          const uint32_t property,
                                          uint32_t *value_out)
{
    uint8_t raw[16U];
    uint32_t raw_len = 0U;
    slb9670_status_t status;

    if ((ctx == NULL) || (value_out == NULL))
    {
        return SLB9670_ERR_NULL_PTR;
    }

    status = SLB9670_get_capability(ctx,
                                    SLB9670_CAP_TPM_PROPERTIES,
                                    property,
                                    1U,
                                    NULL,
                                    raw,
                                    (uint32_t) sizeof(raw),
                                    &raw_len);
    if (status != SLB9670_OK)
    {
        return status;
    }

    if ((raw_len < 16U) || (SLB9670_AUX_ENDIAN_load_be32(&raw[4U]) < 1U))
    {
        return SLB9670_ERR_PROTOCOL;
    }

    *value_out = SLB9670_AUX_ENDIAN_load_be32(&raw[12U]);
    return SLB9670_OK;
}

slb9670_status_t SLB9670_read_clock(slb9670_context_t *ctx,
                                    slb9670_clock_info_t *clock_info)
{
    slb9670_cursor_t cmd;
    slb9670_cursor_t rsp;
    slb9670_status_t status;

    if ((ctx == NULL) || (clock_info == NULL))
    {
        return SLB9670_ERR_NULL_PTR;
    }

    SLB9670_MARSHAL_begin(ctx, &cmd,
                          SLB9670_ST_NO_SESSIONS, SLB9670_CC_READ_CLOCK);

    status = SLB9670_MARSHAL_execute(ctx, &cmd, &rsp);
    if (status == SLB9670_OK)
    {
        clock_info->time = SLB9670_MARSHAL_get_u64(&rsp);
        clock_info->clock = SLB9670_MARSHAL_get_u64(&rsp);
        clock_info->reset_count = SLB9670_MARSHAL_get_u32(&rsp);
        clock_info->restart_count = SLB9670_MARSHAL_get_u32(&rsp);
        clock_info->safe = SLB9670_MARSHAL_get_u8(&rsp);
        status = rsp.err;
    }

    SLB9670_MARSHAL_cleanup(ctx);
    return status;
}

slb9670_status_t SLB9670_get_random(slb9670_context_t *ctx,
                                    uint8_t *output,
                                    const uint32_t length)
{
    slb9670_cursor_t cmd;
    slb9670_cursor_t rsp;
    slb9670_status_t status = SLB9670_OK;
    register uint32_t offset = 0U;
    uint16_t req;
    uint16_t got = 0U;

    if ((ctx == NULL) || (output == NULL))
    {
        return SLB9670_ERR_NULL_PTR;
    }

    while (offset < length)
    {
        uint32_t rem = length - offset;
        req = (rem > 48U) ? 48U : (uint16_t) rem;

        SLB9670_MARSHAL_begin(ctx, &cmd,
                              SLB9670_ST_NO_SESSIONS, SLB9670_CC_GET_RANDOM);
        SLB9670_MARSHAL_put_u16(&cmd, req);

        status = SLB9670_MARSHAL_execute(ctx, &cmd, &rsp);
        if (status != SLB9670_OK)
        {
            break;
        }

        SLB9670_MARSHAL_get_tpm2b(&rsp, &output[offset], req, &got);
        if (rsp.err != SLB9670_OK)
        {
            status = rsp.err;
            break;
        }
        if (got == 0U)
        {
            status = SLB9670_ERR_PROTOCOL;
            break;
        }

        offset += (uint32_t) got;
    }

    SLB9670_MARSHAL_cleanup(ctx);
    return status;
}

slb9670_status_t SLB9670_stir_random(slb9670_context_t *ctx,
                                     const uint8_t *data,
                                     const uint16_t length)
{
    slb9670_cursor_t cmd;
    slb9670_status_t status;

    if ((ctx == NULL) || (data == NULL))
    {
        return SLB9670_ERR_NULL_PTR;
    }

    if ((length == 0U) || (length > 128U))
    {
        return SLB9670_ERR_INVALID_ARG;
    }

    SLB9670_MARSHAL_begin(ctx, &cmd,
                          SLB9670_ST_NO_SESSIONS, SLB9670_CC_STIR_RANDOM);
    SLB9670_MARSHAL_put_tpm2b(&cmd, data, length);

    status = SLB9670_MARSHAL_execute(ctx, &cmd, NULL);
    SLB9670_MARSHAL_cleanup(ctx);

    return status;
}
