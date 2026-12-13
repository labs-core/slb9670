/**
 * @file      mock_slb9670.h
 * @brief     Protocol-accurate host-side SPI PTP SLB 9670 emulator for unit testing.
 * @details   Emulates SPI Mode 0 PTP framing, MISO bit-0 wait states, TIS/FIFO
 *            registers (ACCESS, STS, DATA_FIFO, DID_VID, RID), burst-count
 *            throttling, and TPM 2.0 command/response dispatch.
 *
 * @copyright (C) 2026 Manoel Augusto de Souza Serafim - Core Labs
 *            All rights reserved.
 *
 * @author    Manoel Serafim
 * @email     manoel.serafim@proton.me
 * @github    https://github.com/manoel-serafim
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#ifndef SLB9670_TEST_MOCK_H_
#define SLB9670_TEST_MOCK_H_

#include "slb9670/slb9670.h"

typedef struct
{
    uint32_t did_vid;
    uint8_t  rid;
    uint32_t burst_limit;
    uint32_t wait_states;
    uint32_t forced_tpm_rc;
    uint32_t reset_count;

    /* SPI transaction state machine */
    uint8_t  cs_active;
    uint8_t  spi_phase;
    uint8_t  spi_is_read;
    uint32_t spi_addr;
    uint32_t spi_wait_rem;

    /* TIS state */
    int32_t  active_locality;
    uint32_t sts;
    uint8_t  cmd_fifo[4096U];
    uint32_t cmd_pos;
    uint32_t cmd_expected;
    uint8_t  rsp_fifo[4096U];
    uint32_t rsp_len;
    uint32_t rsp_pos;

    /* Emulated TPM state */
    uint8_t  pcr_sha256[24U][32U];
    uint32_t pcr_update_counter;
    uint8_t  nv_data[256U];
    uint16_t nv_size;
    uint32_t nv_index;
    uint32_t nv_attrs;
    uint32_t last_cc;
} mock_slb9670_t;

void mock_slb9670_init(mock_slb9670_t *dev);
void mock_slb9670_get_ops(slb9670_spi_ops_t *ops);

#endif /* SLB9670_TEST_MOCK_H_ */
