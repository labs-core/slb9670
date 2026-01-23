/**
 * @file      hierarchy.c
 * @brief     TPM 2.0 hierarchy control, clear, auth, and DA lockout implementation.
 * @details   Implements @c TPM2_HierarchyControl, @c TPM2_Clear,
 *            @c TPM2_ClearControl, @c TPM2_HierarchyChangeAuth,
 *            @c TPM2_DictionaryAttackLockReset,
 *            @c TPM2_DictionaryAttackParameters, @c TPM2_ChangePPS, and
 *            @c TPM2_ChangeEPS.
 *
 * @see       TCG TPM 2.0 Library Specification Part 3 Sections 24 & 25
 *
 * @copyright (C) Core Labs
 *            All rights reserved.
 *
 * @author    Manoel Serafim
 * @email     manoel.serafim@proton.me
 * @github    https://github.com/manoel-serafim
 * SPDX-License-Identifier: GPL-3.0
 */

#include "slb9670/hierarchy.h"
#include "define.h"
#include "marshal.h"

#ifdef SLB9670_ENABLE_HIERARCHY_DEF

slb9670_status_t SLB9670_hierarchy_control(slb9670_context_t *ctx,
                                           const uint32_t auth_handle,
                                           const slb9670_auth_t *auth,
                                           const uint32_t enable_hierarchy,
                                           const uint8_t state)
{
    slb9670_cursor_t cmd;
    slb9670_status_t status;

    if (ctx == NULL)
    {
        return SLB9670_ERR_NULL_PTR;
    }

    SLB9670_MARSHAL_init_cmd(&cmd, ctx->cmd_buf, SLB9670_CMD_BUF_SIZE_DEF,
                             SLB9670_ST_SESSIONS, SLB9670_CC_HIERARCHY_CONTROL);
    SLB9670_MARSHAL_put_u32(&cmd, auth_handle);
    SLB9670_MARSHAL_put_auth(&cmd, auth);
    SLB9670_MARSHAL_put_u32(&cmd, enable_hierarchy);
    SLB9670_MARSHAL_put_u8(&cmd, (state != 0U) ? 1U : 0U);

    status = SLB9670_MARSHAL_execute(ctx, &cmd, NULL);
    SLB9670_MARSHAL_cleanup(ctx);

    return status;
}

slb9670_status_t SLB9670_clear(slb9670_context_t *ctx,
                               const uint32_t auth_handle,
                               const slb9670_auth_t *auth)
{
    slb9670_cursor_t cmd;
    slb9670_status_t status;

    if (ctx == NULL)
    {
        return SLB9670_ERR_NULL_PTR;
    }

    SLB9670_MARSHAL_init_cmd(&cmd, ctx->cmd_buf, SLB9670_CMD_BUF_SIZE_DEF,
                             SLB9670_ST_SESSIONS, SLB9670_CC_CLEAR);
    SLB9670_MARSHAL_put_u32(&cmd, auth_handle);
    SLB9670_MARSHAL_put_auth(&cmd, auth);

    status = SLB9670_MARSHAL_execute(ctx, &cmd, NULL);
    SLB9670_MARSHAL_cleanup(ctx);

    return status;
}

slb9670_status_t SLB9670_clear_control(slb9670_context_t *ctx,
                                       const uint32_t auth_handle,
                                       const slb9670_auth_t *auth,
                                       const uint8_t disable)
{
    slb9670_cursor_t cmd;
    slb9670_status_t status;

    if (ctx == NULL)
    {
        return SLB9670_ERR_NULL_PTR;
    }

    SLB9670_MARSHAL_init_cmd(&cmd, ctx->cmd_buf, SLB9670_CMD_BUF_SIZE_DEF,
                             SLB9670_ST_SESSIONS, SLB9670_CC_CLEAR_CONTROL);
    SLB9670_MARSHAL_put_u32(&cmd, auth_handle);
    SLB9670_MARSHAL_put_auth(&cmd, auth);
    SLB9670_MARSHAL_put_u8(&cmd, (disable != 0U) ? 1U : 0U);

    status = SLB9670_MARSHAL_execute(ctx, &cmd, NULL);
    SLB9670_MARSHAL_cleanup(ctx);

    return status;
}

slb9670_status_t SLB9670_hierarchy_change_auth(slb9670_context_t *ctx,
                                               const uint32_t auth_handle,
                                               const slb9670_auth_t *auth,
                                               const uint8_t *new_auth,
                                               const uint16_t new_auth_len)
{
    slb9670_cursor_t cmd;
    slb9670_status_t status;

    if (ctx == NULL)
    {
        return SLB9670_ERR_NULL_PTR;
    }

    if ((new_auth_len > 0U) && (new_auth == NULL))
    {
        return SLB9670_ERR_NULL_PTR;
    }

    SLB9670_MARSHAL_init_cmd(&cmd, ctx->cmd_buf, SLB9670_CMD_BUF_SIZE_DEF,
                             SLB9670_ST_SESSIONS, SLB9670_CC_HIERARCHY_CHANGE_AUTH);
    SLB9670_MARSHAL_put_u32(&cmd, auth_handle);
    SLB9670_MARSHAL_put_auth(&cmd, auth);
    SLB9670_MARSHAL_put_tpm2b(&cmd, new_auth, new_auth_len);

    status = SLB9670_MARSHAL_execute(ctx, &cmd, NULL);
    SLB9670_MARSHAL_cleanup(ctx);

    return status;
}

slb9670_status_t SLB9670_da_lock_reset(slb9670_context_t *ctx,
                                       const slb9670_auth_t *lockout_auth)
{
    slb9670_cursor_t cmd;
    slb9670_status_t status;

    if (ctx == NULL)
    {
        return SLB9670_ERR_NULL_PTR;
    }

    SLB9670_MARSHAL_init_cmd(&cmd, ctx->cmd_buf, SLB9670_CMD_BUF_SIZE_DEF,
                             SLB9670_ST_SESSIONS, SLB9670_CC_DA_LOCK_RESET);
    SLB9670_MARSHAL_put_u32(&cmd, SLB9670_RH_LOCKOUT);
    SLB9670_MARSHAL_put_auth(&cmd, lockout_auth);

    status = SLB9670_MARSHAL_execute(ctx, &cmd, NULL);
    SLB9670_MARSHAL_cleanup(ctx);

    return status;
}

slb9670_status_t SLB9670_da_parameters(slb9670_context_t *ctx,
                                       const slb9670_auth_t *lockout_auth,
                                       const uint32_t new_max_tries,
                                       const uint32_t new_recovery_time,
                                       const uint32_t lockout_recovery)
{
    slb9670_cursor_t cmd;
    slb9670_status_t status;

    if (ctx == NULL)
    {
        return SLB9670_ERR_NULL_PTR;
    }

    SLB9670_MARSHAL_init_cmd(&cmd, ctx->cmd_buf, SLB9670_CMD_BUF_SIZE_DEF,
                             SLB9670_ST_SESSIONS, SLB9670_CC_DA_PARAMETERS);
    SLB9670_MARSHAL_put_u32(&cmd, SLB9670_RH_LOCKOUT);
    SLB9670_MARSHAL_put_auth(&cmd, lockout_auth);
    SLB9670_MARSHAL_put_u32(&cmd, new_max_tries);
    SLB9670_MARSHAL_put_u32(&cmd, new_recovery_time);
    SLB9670_MARSHAL_put_u32(&cmd, lockout_recovery);

    status = SLB9670_MARSHAL_execute(ctx, &cmd, NULL);
    SLB9670_MARSHAL_cleanup(ctx);

    return status;
}

slb9670_status_t SLB9670_change_pps(slb9670_context_t *ctx,
                                    const slb9670_auth_t *platform_auth)
{
    slb9670_cursor_t cmd;
    slb9670_status_t status;

    if (ctx == NULL)
    {
        return SLB9670_ERR_NULL_PTR;
    }

    SLB9670_MARSHAL_init_cmd(&cmd, ctx->cmd_buf, SLB9670_CMD_BUF_SIZE_DEF,
                             SLB9670_ST_SESSIONS, SLB9670_CC_CHANGE_PPS);
    SLB9670_MARSHAL_put_u32(&cmd, SLB9670_RH_PLATFORM);
    SLB9670_MARSHAL_put_auth(&cmd, platform_auth);

    status = SLB9670_MARSHAL_execute(ctx, &cmd, NULL);
    SLB9670_MARSHAL_cleanup(ctx);

    return status;
}

slb9670_status_t SLB9670_change_eps(slb9670_context_t *ctx,
                                    const slb9670_auth_t *platform_auth)
{
    slb9670_cursor_t cmd;
    slb9670_status_t status;

    if (ctx == NULL)
    {
        return SLB9670_ERR_NULL_PTR;
    }

    SLB9670_MARSHAL_init_cmd(&cmd, ctx->cmd_buf, SLB9670_CMD_BUF_SIZE_DEF,
                             SLB9670_ST_SESSIONS, SLB9670_CC_CHANGE_EPS);
    SLB9670_MARSHAL_put_u32(&cmd, SLB9670_RH_PLATFORM);
    SLB9670_MARSHAL_put_auth(&cmd, platform_auth);

    status = SLB9670_MARSHAL_execute(ctx, &cmd, NULL);
    SLB9670_MARSHAL_cleanup(ctx);

    return status;
}

#endif /* SLB9670_ENABLE_HIERARCHY_DEF */
