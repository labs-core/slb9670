/**
 * @file      mock_slb9670.c
 * @brief     Protocol-accurate host-side SPI PTP SLB 9670 emulator implementation.
 *
 * @copyright (C) 2026 Manoel Augusto de Souza Serafim - Core Labs
 *            All rights reserved.
 *
 * @author    Manoel Serafim
 * @email     manoel.serafim@proton.me
 * @github    https://github.com/manoel-serafim
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#include "mock_slb9670.h"
#include "auxiliary/endian.h"
#include "auxiliary/memory.h"

static void mock_begin_rsp(mock_slb9670_t *dev, const uint16_t tag, const uint32_t rc)
{
    SLB9670_AUX_ENDIAN_store_be16(&dev->rsp_fifo[0U], tag);
    SLB9670_AUX_ENDIAN_store_be32(&dev->rsp_fifo[2U], 10U);
    SLB9670_AUX_ENDIAN_store_be32(&dev->rsp_fifo[6U], rc);
    dev->rsp_len = 10U;
    dev->rsp_pos = 0U;
}

static void mock_put_u8(mock_slb9670_t *dev, const uint8_t v)
{
    dev->rsp_fifo[dev->rsp_len++] = v;
}

static void mock_put_u16(mock_slb9670_t *dev, const uint16_t v)
{
    SLB9670_AUX_ENDIAN_store_be16(&dev->rsp_fifo[dev->rsp_len], v);
    dev->rsp_len += 2U;
}

static void mock_put_u32(mock_slb9670_t *dev, const uint32_t v)
{
    SLB9670_AUX_ENDIAN_store_be32(&dev->rsp_fifo[dev->rsp_len], v);
    dev->rsp_len += 4U;
}

static void mock_put_u64(mock_slb9670_t *dev, const uint64_t v)
{
    SLB9670_AUX_ENDIAN_store_be64(&dev->rsp_fifo[dev->rsp_len], v);
    dev->rsp_len += 8U;
}

static void mock_put_bytes(mock_slb9670_t *dev, const uint8_t *buf, const uint32_t len)
{
    SLB9670_AUX_MEMORY_copy(&dev->rsp_fifo[dev->rsp_len], buf, len);
    dev->rsp_len += len;
}

static void mock_put_tpm2b(mock_slb9670_t *dev, const uint8_t *buf, const uint16_t len)
{
    mock_put_u16(dev, len);
    mock_put_bytes(dev, buf, (uint32_t) len);
}

static void mock_finish_rsp(mock_slb9670_t *dev)
{
    SLB9670_AUX_ENDIAN_store_be32(&dev->rsp_fifo[2U], dev->rsp_len);
    dev->sts = (SLB9670_STS_FAMILY_TPM2 << SLB9670_STS_FAMILY_SHIFT) |
               SLB9670_STS_VALID | SLB9670_STS_DATA_AVAIL | SLB9670_STS_SELF_TEST_DONE;
}

static void mock_execute_tpm_command(mock_slb9670_t *dev)
{
    uint16_t tag = SLB9670_AUX_ENDIAN_load_be16(&dev->cmd_fifo[0U]);
    uint32_t cc = SLB9670_AUX_ENDIAN_load_be32(&dev->cmd_fifo[6U]);
    uint32_t idx;
    uint8_t dummy32[32U];

    dev->last_cc = cc;
    for (idx = 0U; idx < 32U; ++idx)
    {
        dummy32[idx] = (uint8_t) (0xA0U + idx);
    }

    if (dev->forced_tpm_rc != SLB9670_TPM_RC_SUCCESS)
    {
        mock_begin_rsp(dev, SLB9670_ST_NO_SESSIONS, dev->forced_tpm_rc);
        mock_finish_rsp(dev);
        return;
    }

    mock_begin_rsp(dev, tag, SLB9670_TPM_RC_SUCCESS);

    switch (cc)
    {
        case SLB9670_CC_STARTUP:
        case SLB9670_CC_SHUTDOWN:
        case SLB9670_CC_SELF_TEST:
        case SLB9670_CC_STIR_RANDOM:
        case SLB9670_CC_PCR_RESET:
        case SLB9670_CC_SEQUENCE_UPDATE:
        case SLB9670_CC_NV_UNDEFINE_SPACE:
        case SLB9670_CC_NV_INCREMENT:
        case SLB9670_CC_NV_WRITE_LOCK:
        case SLB9670_CC_NV_READ_LOCK:
        case SLB9670_CC_HIERARCHY_CONTROL:
        case SLB9670_CC_CLEAR:
        case SLB9670_CC_CLEAR_CONTROL:
        case SLB9670_CC_HIERARCHY_CHANGE_AUTH:
        case SLB9670_CC_DA_LOCK_RESET:
        case SLB9670_CC_DA_PARAMETERS:
        case SLB9670_CC_CHANGE_PPS:
        case SLB9670_CC_CHANGE_EPS:
        case SLB9670_CC_FLUSH_CONTEXT:
        case SLB9670_CC_EVICT_CONTROL:
        case SLB9670_CC_POLICY_PCR:
            break;

        case SLB9670_CC_INCREMENTAL_SELF_TEST:
            mock_put_u32(dev, 0U);
            break;

        case SLB9670_CC_GET_TEST_RESULT:
            mock_put_u16(dev, 0U);
            mock_put_u32(dev, SLB9670_TPM_RC_SUCCESS);
            break;

        case SLB9670_CC_GET_CAPABILITY:
        {
            uint32_t cap = SLB9670_AUX_ENDIAN_load_be32(&dev->cmd_fifo[10U]);
            uint32_t prop = SLB9670_AUX_ENDIAN_load_be32(&dev->cmd_fifo[14U]);
            mock_put_u8(dev, 0U);
            mock_put_u32(dev, cap);
            mock_put_u32(dev, 1U);
            mock_put_u32(dev, prop);
            mock_put_u32(dev, 0x49465800UL); /* "IFX\0" */
            break;
        }

        case SLB9670_CC_READ_CLOCK:
            mock_put_u64(dev, 123456ULL);
            mock_put_u64(dev, 789012ULL);
            mock_put_u32(dev, 3U);
            mock_put_u32(dev, 1U);
            mock_put_u8(dev, 1U);
            break;

        case SLB9670_CC_GET_RANDOM:
        {
            uint16_t req = SLB9670_AUX_ENDIAN_load_be16(&dev->cmd_fifo[10U]);
            uint16_t ret = (req > 32U) ? 32U : req;
            mock_put_u16(dev, ret);
            for (idx = 0U; idx < ret; ++idx)
            {
                mock_put_u8(dev, (uint8_t) (0x5AU ^ idx));
            }
            break;
        }

        case SLB9670_CC_PCR_EXTEND:
        {
            uint32_t pcr_idx = SLB9670_AUX_ENDIAN_load_be32(&dev->cmd_fifo[10U]) & 0xFFU;
            uint32_t auth_sz = SLB9670_AUX_ENDIAN_load_be32(&dev->cmd_fifo[14U]);
            uint32_t off = 18U + auth_sz + 4U + 2U; /* skip count + hashAlg */
            if (pcr_idx < 24U)
            {
                for (idx = 0U; idx < 32U; ++idx)
                {
                    dev->pcr_sha256[pcr_idx][idx] ^= dev->cmd_fifo[off + idx];
                }
                dev->pcr_update_counter += 1U;
            }
            break;
        }

        case SLB9670_CC_PCR_READ:
        {
            uint8_t sel0 = dev->cmd_fifo[17U];
            uint32_t pcr_idx = 0U;
            while ((pcr_idx < 8U) && (((sel0 >> pcr_idx) & 1U) == 0U))
            {
                ++pcr_idx;
            }
            mock_put_u32(dev, dev->pcr_update_counter);
            mock_put_u32(dev, 1U);
            mock_put_u16(dev, SLB9670_ALG_SHA256);
            mock_put_u8(dev, 3U);
            mock_put_u8(dev, sel0);
            mock_put_u8(dev, 0U);
            mock_put_u8(dev, 0U);
            mock_put_u32(dev, 1U);
            mock_put_tpm2b(dev, dev->pcr_sha256[pcr_idx], 32U);
            break;
        }

        case SLB9670_CC_PCR_EVENT:
            mock_put_u32(dev, 4U + 2U + 32U);
            mock_put_u32(dev, 1U);
            mock_put_u16(dev, SLB9670_ALG_SHA256);
            mock_put_bytes(dev, dummy32, 32U);
            break;

        case SLB9670_CC_PCR_ALLOCATE:
            mock_put_u32(dev, 1U);
            mock_put_u8(dev, 1U);
            break;

        case SLB9670_CC_HASH:
            mock_put_tpm2b(dev, dummy32, 32U);
            mock_put_u16(dev, SLB9670_ST_HASHCHECK);
            mock_put_u32(dev, SLB9670_RH_OWNER);
            mock_put_tpm2b(dev, dummy32, 32U);
            break;

        case SLB9670_CC_HASH_SEQUENCE_START:
            mock_put_u32(dev, 0x80000001UL);
            break;

        case SLB9670_CC_SEQUENCE_COMPLETE:
            mock_put_u32(dev, 34U + 2U + 4U + 34U);
            mock_put_tpm2b(dev, dummy32, 32U);
            mock_put_u16(dev, SLB9670_ST_HASHCHECK);
            mock_put_u32(dev, SLB9670_RH_OWNER);
            mock_put_tpm2b(dev, dummy32, 32U);
            break;

        case SLB9670_CC_HMAC:
            mock_put_u32(dev, 34U);
            mock_put_tpm2b(dev, dummy32, 32U);
            break;

        case SLB9670_CC_SIGN:
            mock_put_u32(dev, 32U);
            mock_put_bytes(dev, dummy32, 32U);
            break;

        case SLB9670_CC_VERIFY_SIGNATURE:
            mock_put_u16(dev, SLB9670_ST_HASHCHECK);
            mock_put_u32(dev, SLB9670_RH_OWNER);
            mock_put_tpm2b(dev, dummy32, 32U);
            break;

        case SLB9670_CC_ENCRYPT_DECRYPT_2:
            mock_put_u32(dev, 18U + 18U);
            mock_put_tpm2b(dev, dummy32, 16U);
            mock_put_tpm2b(dev, dummy32, 16U);
            break;

        case SLB9670_CC_RSA_ENCRYPT:
            mock_put_tpm2b(dev, dummy32, 32U);
            break;

        case SLB9670_CC_RSA_DECRYPT:
            mock_put_u32(dev, 18U);
            mock_put_tpm2b(dev, dummy32, 16U);
            break;

        case SLB9670_CC_ECDH_KEY_GEN:
            mock_put_tpm2b(dev, dummy32, 32U);
            mock_put_tpm2b(dev, dummy32, 32U);
            break;

        case SLB9670_CC_NV_DEFINE_SPACE:
        {
            uint32_t auth_sz = SLB9670_AUX_ENDIAN_load_be32(&dev->cmd_fifo[14U]);
            uint32_t off = 18U + auth_sz;
            uint16_t nv_auth_len = SLB9670_AUX_ENDIAN_load_be16(&dev->cmd_fifo[off]);
            off += 2U + (uint32_t) nv_auth_len + 2U; /* skip auth + pub_size */
            dev->nv_index = SLB9670_AUX_ENDIAN_load_be32(&dev->cmd_fifo[off]);
            dev->nv_attrs = SLB9670_AUX_ENDIAN_load_be32(&dev->cmd_fifo[off + 6U]);
            uint16_t pol_len = SLB9670_AUX_ENDIAN_load_be16(&dev->cmd_fifo[off + 10U]);
            dev->nv_size = SLB9670_AUX_ENDIAN_load_be16(&dev->cmd_fifo[off + 12U + pol_len]);
            break;
        }

        case SLB9670_CC_NV_WRITE:
        {
            uint32_t auth_sz = SLB9670_AUX_ENDIAN_load_be32(&dev->cmd_fifo[18U]);
            uint32_t off = 22U + auth_sz;
            uint16_t dlen = SLB9670_AUX_ENDIAN_load_be16(&dev->cmd_fifo[off]);
            uint16_t nv_off = SLB9670_AUX_ENDIAN_load_be16(&dev->cmd_fifo[off + 2U + dlen]);
            if ((uint32_t) (nv_off + dlen) <= (uint32_t) sizeof(dev->nv_data))
            {
                SLB9670_AUX_MEMORY_copy(&dev->nv_data[nv_off], &dev->cmd_fifo[off + 2U], dlen);
            }
            break;
        }

        case SLB9670_CC_NV_READ:
        {
            uint32_t auth_sz = SLB9670_AUX_ENDIAN_load_be32(&dev->cmd_fifo[18U]);
            uint32_t off = 22U + auth_sz;
            uint16_t rsz = SLB9670_AUX_ENDIAN_load_be16(&dev->cmd_fifo[off]);
            uint16_t nv_off = SLB9670_AUX_ENDIAN_load_be16(&dev->cmd_fifo[off + 2U]);
            mock_put_u32(dev, 2U + (uint32_t) rsz);
            mock_put_tpm2b(dev, &dev->nv_data[nv_off], rsz);
            break;
        }

        case SLB9670_CC_NV_READ_PUBLIC:
            mock_put_u16(dev, 14U);
            mock_put_u32(dev, dev->nv_index);
            mock_put_u16(dev, SLB9670_ALG_SHA256);
            mock_put_u32(dev, dev->nv_attrs);
            mock_put_u16(dev, 0U);
            mock_put_u16(dev, dev->nv_size);
            mock_put_tpm2b(dev, dummy32, 32U);
            break;

        case SLB9670_CC_CREATE_PRIMARY:
            mock_put_u32(dev, 0x80000010UL);
            mock_put_u32(dev, 18U);
            mock_put_tpm2b(dev, dummy32, 16U);
            break;

        case SLB9670_CC_CREATE:
            mock_put_u32(dev, 36U);
            mock_put_tpm2b(dev, dummy32, 16U);
            mock_put_tpm2b(dev, dummy32, 16U);
            break;

        case SLB9670_CC_LOAD:
            mock_put_u32(dev, 0x80000011UL);
            mock_put_u32(dev, 34U);
            mock_put_tpm2b(dev, dummy32, 32U);
            break;

        case SLB9670_CC_LOAD_EXTERNAL:
            mock_put_u32(dev, 0x80000012UL);
            mock_put_tpm2b(dev, dummy32, 32U);
            break;

        case SLB9670_CC_READ_PUBLIC:
            mock_put_tpm2b(dev, dummy32, 16U);
            mock_put_tpm2b(dev, dummy32, 32U);
            mock_put_tpm2b(dev, dummy32, 32U);
            break;

        case SLB9670_CC_UNSEAL:
            mock_put_u32(dev, 18U);
            mock_put_tpm2b(dev, dummy32, 16U);
            break;

        case SLB9670_CC_CONTEXT_SAVE:
            mock_put_bytes(dev, dummy32, 24U);
            break;

        case SLB9670_CC_CONTEXT_LOAD:
            mock_put_u32(dev, 0x80000013UL);
            break;

        case SLB9670_CC_START_AUTH_SESSION:
            mock_put_u32(dev, 0x03000001UL);
            mock_put_tpm2b(dev, dummy32, 16U);
            break;

        case SLB9670_CC_POLICY_GET_DIGEST:
            mock_put_tpm2b(dev, dummy32, 32U);
            break;

        default:
            mock_begin_rsp(dev, SLB9670_ST_NO_SESSIONS, SLB9670_TPM_RC_COMMAND_CODE);
            break;
    }

    mock_finish_rsp(dev);
}

static void mock_reg_read(mock_slb9670_t *dev, const uint32_t addr, uint8_t *rx, const uint32_t len)
{
    uint32_t loc = (addr >> 12U) & 0x07U;
    uint32_t reg = addr & 0x0FFFU;
    uint8_t tmp[4U] = {0U, 0U, 0U, 0U};

    switch (reg)
    {
        case SLB9670_REG_ACCESS:
        {
            uint8_t acc = SLB9670_ACCESS_VALID;
            if (dev->active_locality == (int32_t) loc)
            {
                acc |= SLB9670_ACCESS_ACTIVE_LOCALITY;
            }
            rx[0U] = acc;
            break;
        }

        case SLB9670_REG_STS:
        {
            uint32_t burst = dev->burst_limit;
            uint32_t sts_val = (dev->sts & ~SLB9670_STS_BURST_COUNT_MASK) |
                               ((burst << SLB9670_STS_BURST_COUNT_SHIFT) & SLB9670_STS_BURST_COUNT_MASK);
            SLB9670_AUX_ENDIAN_store_le32(tmp, sts_val);
            SLB9670_AUX_MEMORY_copy(rx, tmp, (len <= 4U) ? len : 4U);
            break;
        }

        case SLB9670_REG_DID_VID:
            SLB9670_AUX_ENDIAN_store_le32(tmp, dev->did_vid);
            SLB9670_AUX_MEMORY_copy(rx, tmp, (len <= 4U) ? len : 4U);
            break;

        case SLB9670_REG_RID:
            rx[0U] = dev->rid;
            break;

        case SLB9670_REG_INTF_CAPABILITY:
            SLB9670_AUX_ENDIAN_store_le32(tmp, 0x30000014UL);
            SLB9670_AUX_MEMORY_copy(rx, tmp, (len <= 4U) ? len : 4U);
            break;

        case SLB9670_REG_INTERFACE_ID:
            SLB9670_AUX_ENDIAN_store_le32(tmp, 0x00000000UL);
            SLB9670_AUX_MEMORY_copy(rx, tmp, (len <= 4U) ? len : 4U);
            break;

        case SLB9670_REG_DATA_FIFO:
        {
            uint32_t idx;
            for (idx = 0U; idx < len; ++idx)
            {
                if (dev->rsp_pos < dev->rsp_len)
                {
                    rx[idx] = dev->rsp_fifo[dev->rsp_pos++];
                }
                else
                {
                    rx[idx] = 0xFFU;
                }
            }
            if (dev->rsp_pos >= dev->rsp_len)
            {
                dev->sts &= ~SLB9670_STS_DATA_AVAIL;
            }
            break;
        }

        default:
            SLB9670_AUX_MEMORY_set(rx, 0U, len);
            break;
    }
}

static void mock_reg_write(mock_slb9670_t *dev, const uint32_t addr, const uint8_t *tx, const uint32_t len)
{
    uint32_t loc = (addr >> 12U) & 0x07U;
    uint32_t reg = addr & 0x0FFFU;

    switch (reg)
    {
        case SLB9670_REG_ACCESS:
            if ((tx[0U] & SLB9670_ACCESS_REQUEST_USE) != 0U)
            {
                if (dev->active_locality < 0)
                {
                    dev->active_locality = (int32_t) loc;
                }
            }
            else if ((tx[0U] & SLB9670_ACCESS_SEIZE) != 0U)
            {
                dev->active_locality = (int32_t) loc;
            }
            else if ((tx[0U] & SLB9670_ACCESS_ACTIVE_LOCALITY) != 0U)
            {
                if (dev->active_locality == (int32_t) loc)
                {
                    dev->active_locality = -1;
                }
            }
            break;

        case SLB9670_REG_STS:
            if ((tx[0U] & SLB9670_STS_COMMAND_READY) != 0U)
            {
                dev->cmd_pos = 0U;
                dev->cmd_expected = 0U;
                dev->sts = (SLB9670_STS_FAMILY_TPM2 << SLB9670_STS_FAMILY_SHIFT) |
                           SLB9670_STS_COMMAND_READY | SLB9670_STS_VALID | SLB9670_STS_SELF_TEST_DONE;
            }
            else if ((tx[0U] & SLB9670_STS_TPM_GO) != 0U)
            {
                mock_execute_tpm_command(dev);
            }
            break;

        case SLB9670_REG_DATA_FIFO:
        {
            uint32_t idx;
            for (idx = 0U; idx < len; ++idx)
            {
                if (dev->cmd_pos < (uint32_t) sizeof(dev->cmd_fifo))
                {
                    dev->cmd_fifo[dev->cmd_pos++] = tx[idx];
                }
            }
            if ((dev->cmd_expected == 0U) && (dev->cmd_pos >= 6U))
            {
                dev->cmd_expected = SLB9670_AUX_ENDIAN_load_be32(&dev->cmd_fifo[2U]);
            }
            if ((dev->cmd_expected > 0U) && (dev->cmd_pos < dev->cmd_expected))
            {
                dev->sts |= (SLB9670_STS_VALID | SLB9670_STS_DATA_EXPECT);
            }
            else if ((dev->cmd_expected > 0U) && (dev->cmd_pos >= dev->cmd_expected))
            {
                dev->sts |= SLB9670_STS_VALID;
                dev->sts &= ~SLB9670_STS_DATA_EXPECT;
            }
            break;
        }

        default:
            break;
    }
}

static void mock_cs_assert(void *user_ctx)
{
    mock_slb9670_t *dev = (mock_slb9670_t *) user_ctx;
    dev->cs_active = 1U;
    dev->spi_phase = 0U;
}

static void mock_cs_deassert(void *user_ctx)
{
    mock_slb9670_t *dev = (mock_slb9670_t *) user_ctx;
    dev->cs_active = 0U;
    dev->spi_phase = 0U;
}

static void mock_delay_us(void *user_ctx, uint32_t microseconds)
{
    SLB9670_UNUSED(user_ctx);
    SLB9670_UNUSED(microseconds);
}

static void mock_reset_set(void *user_ctx, uint8_t level)
{
    mock_slb9670_t *dev = (mock_slb9670_t *) user_ctx;
    if (level == 0U)
    {
        dev->reset_count += 1U;
        dev->active_locality = -1;
    }
}

static int32_t mock_spi_transfer(void *user_ctx,
                                 const uint8_t *tx_buf,
                                 uint8_t *rx_buf,
                                 uint32_t length)
{
    mock_slb9670_t *dev = (mock_slb9670_t *) user_ctx;

    if (dev->cs_active == 0U)
    {
        return -1;
    }

    if (dev->spi_phase == 0U)
    {
        /* 4-byte PTP header */
        dev->spi_is_read = ((tx_buf[0U] & SLB9670_SPI_READ_BIT) != 0U) ? 1U : 0U;
        dev->spi_addr = ((uint32_t) tx_buf[1U] << 16U) |
                        ((uint32_t) tx_buf[2U] << 8U) |
                        ((uint32_t) tx_buf[3U]);
        dev->spi_wait_rem = dev->wait_states;

        if (rx_buf != NULL)
        {
            rx_buf[0U] = 0x00U;
            rx_buf[1U] = 0x00U;
            rx_buf[2U] = 0x00U;
            rx_buf[3U] = (dev->spi_wait_rem == 0U) ? SLB9670_SPI_WAIT_READY_BIT : 0x00U;
        }
        dev->spi_phase = (dev->spi_wait_rem == 0U) ? 2U : 1U;
        return 0;
    }

    if (dev->spi_phase == 1U)
    {
        /* Wait-state polling */
        dev->spi_wait_rem -= 1U;
        if (rx_buf != NULL)
        {
            rx_buf[0U] = (dev->spi_wait_rem == 0U) ? SLB9670_SPI_WAIT_READY_BIT : 0x00U;
        }
        if (dev->spi_wait_rem == 0U)
        {
            dev->spi_phase = 2U;
        }
        return 0;
    }

    /* Payload phase */
    if (dev->spi_is_read != 0U)
    {
        mock_reg_read(dev, dev->spi_addr, rx_buf, length);
    }
    else
    {
        mock_reg_write(dev, dev->spi_addr, tx_buf, length);
    }

    return 0;
}

void mock_slb9670_init(mock_slb9670_t *dev)
{
    SLB9670_AUX_MEMORY_zeroize(dev, (uint32_t) sizeof(*dev));
    dev->did_vid = SLB9670_DID_VID_EXPECTED;
    dev->rid = 0x10U;
    dev->burst_limit = 16U; /* Force multi-chunk burst transfers in tests */
    dev->wait_states = 3U;  /* Exercise wait-state polling on every SPI frame */
    dev->active_locality = -1;
    dev->sts = (SLB9670_STS_FAMILY_TPM2 << SLB9670_STS_FAMILY_SHIFT) |
               SLB9670_STS_VALID | SLB9670_STS_SELF_TEST_DONE;
}

void mock_slb9670_get_ops(slb9670_spi_ops_t *ops)
{
    ops->transfer = mock_spi_transfer;
    ops->cs_assert = mock_cs_assert;
    ops->cs_deassert = mock_cs_deassert;
    ops->delay_us = mock_delay_us;
    ops->reset_set = mock_reset_set;
}
