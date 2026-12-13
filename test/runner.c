/**
 * @file      runner.c
 * @brief     Host-side unit test suite for the bare-metal SLB 9670 SPI driver.
 * @details   Verifies auxiliary primitives, SPI PTP wait-state framing, TIS FIFO
 *            locality and burst-count chunking, device lifecycle, startup/RNG,
 *            PCRs, cryptography, NV storage, hierarchy control, objects, and
 *            error propagation against the mock SLB 9670 emulator.
 *
 * @copyright (C) 2026 Manoel Augusto de Souza Serafim - Core Labs
 *            All rights reserved.
 *
 * @author    Manoel Serafim
 * @email     manoel.serafim@proton.me
 * @github    https://github.com/manoel-serafim
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#include <stdio.h>
#include "auxiliary/endian.h"
#include "auxiliary/memory.h"
#include "mock_slb9670.h"
#include "slb9670/slb9670.h"

static uint32_t g_passed = 0U;
static uint32_t g_failed = 0U;

#define TEST_ASSERT(cond, msg)                                                 \
    do                                                                         \
    {                                                                          \
        if (cond)                                                              \
        {                                                                      \
            g_passed += 1U;                                                    \
        }                                                                      \
        else                                                                   \
        {                                                                      \
            g_failed += 1U;                                                    \
            printf("[FAIL] %s (line %d)\n", (msg), __LINE__);                  \
        }                                                                      \
    } while (0)

static void test_auxiliary(void)
{
    uint8_t buf[8U];
    uint8_t secret[16U];
    uint8_t zero[16U];

    SLB9670_AUX_ENDIAN_store_be16(buf, 0x1234U);
    TEST_ASSERT(SLB9670_AUX_ENDIAN_load_be16(buf) == 0x1234U, "be16 roundtrip");

    SLB9670_AUX_ENDIAN_store_be32(buf, 0xDEADBEEFUL);
    TEST_ASSERT(SLB9670_AUX_ENDIAN_load_be32(buf) == 0xDEADBEEFUL, "be32 roundtrip");

    SLB9670_AUX_ENDIAN_store_be64(buf, 0x0123456789ABCDEFULL);
    TEST_ASSERT(SLB9670_AUX_ENDIAN_load_be64(buf) == 0x0123456789ABCDEFULL, "be64 roundtrip");

    SLB9670_AUX_ENDIAN_store_le32(buf, SLB9670_DID_VID_EXPECTED);
    TEST_ASSERT(SLB9670_AUX_ENDIAN_load_le32(buf) == SLB9670_DID_VID_EXPECTED, "le32 roundtrip");

    SLB9670_AUX_MEMORY_set(secret, 0xA5U, 16U);
    SLB9670_AUX_MEMORY_set(zero, 0x00U, 16U);
    TEST_ASSERT(SLB9670_AUX_MEMORY_compare_ct(secret, zero, 16U) != 0U, "compare_ct mismatch");
    SLB9670_AUX_MEMORY_zeroize(secret, 16U);
    TEST_ASSERT(SLB9670_AUX_MEMORY_compare_ct(secret, zero, 16U) == 0U, "zeroize cleared buffer");

    /* Verify O(1) .rodata LUT arrays */
    TEST_ASSERT(SLB9670_DIGEST_SIZE[SLB9670_ALG_SHA1] == 20U, "LUT SHA1 digest size");
    TEST_ASSERT(SLB9670_DIGEST_SIZE[SLB9670_ALG_SHA256] == 32U, "LUT SHA256 digest size");
    TEST_ASSERT(SLB9670_DIGEST_SIZE[SLB9670_ALG_SHA384] == 48U, "LUT SHA384 digest size");
    TEST_ASSERT(SLB9670_DIGEST_SIZE[SLB9670_ALG_SHA512] == 64U, "LUT SHA512 digest size");
    TEST_ASSERT(SLB9670_DIGEST_SIZE_OF(SLB9670_ALG_NULL) == 0U, "LUT out-of-range returns 0");
    TEST_ASSERT(SLB9670_LOCALITY_BASE[0U] == 0x00D40000UL, "LUT locality 0 base");
    TEST_ASSERT(SLB9670_LOCALITY_BASE[4U] == 0x00D44000UL, "LUT locality 4 base");
    TEST_ASSERT(SLB9670_BIT_MASK[7U] == 0x80U, "LUT bit mask 7");

    /* Unaligned memory copy + volatile zeroize test */
    SLB9670_AUX_MEMORY_set(secret, 0x5AU, 16U);
    SLB9670_AUX_MEMORY_copy(&zero[1U], &secret[1U], 13U);
    TEST_ASSERT(SLB9670_AUX_MEMORY_compare_ct(&zero[1U], &secret[1U], 13U) == 0U, "unaligned copy + compare_ct");
    SLB9670_AUX_MEMORY_zeroize(&zero[1U], 13U);
    TEST_ASSERT((zero[1U] == 0U) && (zero[13U] == 0U), "unaligned zeroize cleared slice");
}

static void test_spi_and_tis(void)
{
    mock_slb9670_t dev;
    slb9670_spi_ops_t ops;
    slb9670_context_t ctx;

    mock_slb9670_init(&dev);
    mock_slb9670_get_ops(&ops);

    /* Wait-state timeout test */
    dev.wait_states = SLB9670_SPI_MAX_WAIT_STATES_DEF + 10U;
    TEST_ASSERT(SLB9670_init(&ctx, &ops, &dev) == SLB9670_ERR_SPI_WAIT, "SPI wait timeout detected");

    /* Bad DID/VID rejection test */
    mock_slb9670_init(&dev);
    dev.did_vid = 0xFFFFFFFFUL;
    TEST_ASSERT(SLB9670_init(&ctx, &ops, &dev) == SLB9670_ERR_DEVICE_ID, "Bad DID/VID rejected");

    /* Normal init + locality seize + relinquish */
    mock_slb9670_init(&dev);
    TEST_ASSERT(SLB9670_init(&ctx, &ops, &dev) == SLB9670_OK, "SLB9670_init succeeded");
    TEST_ASSERT(dev.reset_count == 1U, "Hardware reset pulsed on init");
    TEST_ASSERT(ctx.did_vid == SLB9670_DID_VID_EXPECTED, "DID/VID cached");
    TEST_ASSERT(ctx.revision_id == 0x10U, "RID cached");
    TEST_ASSERT(SLB9670_TIS_seize_locality(&ctx, 2U) == SLB9670_OK, "Seize locality 2");
    TEST_ASSERT(ctx.locality == 2U, "Active locality updated to 2");
    TEST_ASSERT(SLB9670_deinit(&ctx) == SLB9670_OK, "SLB9670_deinit succeeded");
    TEST_ASSERT(ctx.initialized == 0U, "Context zeroized on deinit");
}

static void test_startup_and_rng(slb9670_context_t *ctx)
{
    uint32_t mfg = 0U;
    uint32_t test_rc = 0xFFFFFFFFUL;
    slb9670_clock_info_t clk;
    uint8_t rnd[64U];
    uint8_t entropy[8U] = {1U, 2U, 3U, 4U, 5U, 6U, 7U, 8U};
    uint16_t algs[1U] = {SLB9670_ALG_SHA256};
    uint32_t todo = 99U;

    TEST_ASSERT(SLB9670_startup(ctx, SLB9670_SU_CLEAR) == SLB9670_OK, "TPM2_Startup");
    TEST_ASSERT(SLB9670_self_test(ctx, 1U) == SLB9670_OK, "TPM2_SelfTest");
    TEST_ASSERT(SLB9670_incremental_self_test(ctx, algs, 1U, NULL, 0U, &todo) == SLB9670_OK, "TPM2_IncrementalSelfTest");
    TEST_ASSERT(todo == 0U, "IncrementalSelfTest todo == 0");
    TEST_ASSERT(SLB9670_get_test_result(ctx, NULL, 0U, NULL, &test_rc) == SLB9670_OK, "TPM2_GetTestResult");
    TEST_ASSERT(test_rc == SLB9670_TPM_RC_SUCCESS, "Self-test result SUCCESS");
    TEST_ASSERT(SLB9670_get_tpm_property(ctx, SLB9670_PT_MANUFACTURER, &mfg) == SLB9670_OK, "GetCapability manufacturer");
    TEST_ASSERT(mfg == 0x49465800UL, "Manufacturer == IFX");
    TEST_ASSERT(SLB9670_read_clock(ctx, &clk) == SLB9670_OK, "TPM2_ReadClock");
    TEST_ASSERT((clk.time == 123456ULL) && (clk.safe == 1U), "Clock fields decoded");
    TEST_ASSERT(SLB9670_stir_random(ctx, entropy, 8U) == SLB9670_OK, "TPM2_StirRandom");
    TEST_ASSERT(SLB9670_get_random(ctx, rnd, 64U) == SLB9670_OK, "TPM2_GetRandom 64B looped");
    TEST_ASSERT(rnd[0U] == 0x5AU, "Random byte 0 valid");
}

static void test_pcr_and_crypto(slb9670_context_t *ctx)
{
    uint8_t ext[32U];
    slb9670_digest_t dig;
    slb9670_ticket_t tk;
    slb9670_pcr_selection_t sel;
    uint32_t cnt = 0U;
    uint32_t seq_h = 0U;
    uint8_t alloc_ok = 0U;
    uint8_t msg[17U] = "SLB9670_TEST_MSG";
    uint8_t out[64U];
    uint8_t iv[16U];
    uint16_t out_len = 0U;
    uint16_t iv_len = 0U;
    uint32_t sig_len = 0U;

    SLB9670_AUX_MEMORY_set(ext, 0x33U, 32U);
    SLB9670_AUX_MEMORY_set(iv, 0x11U, 16U);

    TEST_ASSERT(SLB9670_pcr_extend(ctx, 0U, SLB9670_ALG_SHA256, ext, 32U, NULL) == SLB9670_OK, "TPM2_PCR_Extend");
    TEST_ASSERT(SLB9670_pcr_read(ctx, 0U, SLB9670_ALG_SHA256, &dig, &cnt) == SLB9670_OK, "TPM2_PCR_Read");
    TEST_ASSERT((dig.size == 32U) && (dig.data[0U] == 0x33U) && (cnt == 1U), "PCR0 value updated");
    TEST_ASSERT(SLB9670_pcr_event(ctx, 0U, msg, 16U, NULL, &dig, 1U, &cnt) == SLB9670_OK, "TPM2_PCR_Event");
    TEST_ASSERT(SLB9670_pcr_reset(ctx, 16U, NULL) == SLB9670_OK, "TPM2_PCR_Reset");

    sel.hash_alg = SLB9670_ALG_SHA256;
    sel.size_of_select = 3U;
    sel.pcr_select[0U] = 0xFFU;
    sel.pcr_select[1U] = 0xFFU;
    sel.pcr_select[2U] = 0xFFU;
    TEST_ASSERT(SLB9670_pcr_allocate(ctx, NULL, &sel, 1U, &alloc_ok) == SLB9670_OK, "TPM2_PCR_Allocate");
    TEST_ASSERT(alloc_ok == 1U, "PCR allocate success flag");

    TEST_ASSERT(SLB9670_hash(ctx, SLB9670_ALG_SHA256, SLB9670_RH_OWNER, msg, 16U, &dig, &tk) == SLB9670_OK, "TPM2_Hash");
    TEST_ASSERT(SLB9670_hash_sequence_start(ctx, SLB9670_ALG_SHA256, NULL, 0U, &seq_h) == SLB9670_OK, "TPM2_HashSequenceStart");
    TEST_ASSERT(SLB9670_sequence_update(ctx, seq_h, NULL, msg, 16U) == SLB9670_OK, "TPM2_SequenceUpdate");
    TEST_ASSERT(SLB9670_sequence_complete(ctx, seq_h, NULL, NULL, 0U, SLB9670_RH_OWNER, &dig, &tk) == SLB9670_OK, "TPM2_SequenceComplete");
    TEST_ASSERT(SLB9670_hmac(ctx, 0x80000002UL, NULL, SLB9670_ALG_SHA256, msg, 16U, &dig) == SLB9670_OK, "TPM2_HMAC");
    TEST_ASSERT(SLB9670_sign(ctx, 0x80000002UL, NULL, &dig, SLB9670_ALG_ECDSA, SLB9670_ALG_SHA256, &tk, out, 64U, &sig_len) == SLB9670_OK, "TPM2_Sign");
    TEST_ASSERT(SLB9670_verify_signature(ctx, 0x80000002UL, &dig, out, sig_len, &tk) == SLB9670_OK, "TPM2_VerifySignature");
    TEST_ASSERT(SLB9670_encrypt_decrypt2(ctx, 0x80000002UL, NULL, 0U, SLB9670_ALG_CFB, iv, 16U, msg, 16U, out, 64U, &out_len, iv, 16U, &iv_len) == SLB9670_OK, "TPM2_EncryptDecrypt2");
    TEST_ASSERT(SLB9670_rsa_encrypt(ctx, 0x80000002UL, msg, 16U, SLB9670_ALG_OAEP, SLB9670_ALG_SHA256, NULL, 0U, out, 64U, &out_len) == SLB9670_OK, "TPM2_RSA_Encrypt");
    TEST_ASSERT(SLB9670_rsa_decrypt(ctx, 0x80000002UL, NULL, out, out_len, SLB9670_ALG_OAEP, SLB9670_ALG_SHA256, NULL, 0U, out, 64U, &out_len) == SLB9670_OK, "TPM2_RSA_Decrypt");
    TEST_ASSERT(SLB9670_ecdh_keygen(ctx, 0x80000002UL, out, 64U, &out_len, iv, 16U, &iv_len) == SLB9670_ERR_BUFFER_SMALL, "ECDH buffer bounds check");
    TEST_ASSERT(SLB9670_ecdh_keygen(ctx, 0x80000002UL, out, 64U, &out_len, out, 64U, &iv_len) == SLB9670_OK, "TPM2_ECDH_KeyGen");
}

static void test_nv_hierarchy_and_objects(slb9670_context_t *ctx, mock_slb9670_t *dev)
{
    slb9670_nv_public_t nv_pub;
    slb9670_nv_public_t nv_out;
    slb9670_digest_t name;
    slb9670_pcr_selection_t sel;
    uint8_t payload[16U] = {0xDE, 0xAD, 0xBE, 0xEF, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12};
    uint8_t read_back[16U];
    uint8_t blob[64U];
    uint8_t blob2[64U];
    uint16_t rlen = 0U;
    uint16_t len2 = 0U;
    uint32_t blen = 0U;
    uint32_t handle = 0U;
    uint32_t sess = 0U;

    SLB9670_AUX_MEMORY_zeroize(&nv_pub, (uint32_t) sizeof(nv_pub));
    nv_pub.nv_index = 0x01400001UL;
    nv_pub.name_alg = SLB9670_ALG_SHA256;
    nv_pub.attributes = SLB9670_NV_OWNERWRITE | SLB9670_NV_OWNERREAD;
    nv_pub.data_size = 16U;

    TEST_ASSERT(SLB9670_nv_define_space(ctx, SLB9670_RH_OWNER, NULL, NULL, 0U, &nv_pub) == SLB9670_OK, "TPM2_NV_DefineSpace");
    TEST_ASSERT(SLB9670_nv_write(ctx, SLB9670_RH_OWNER, nv_pub.nv_index, NULL, payload, 16U, 0U) == SLB9670_OK, "TPM2_NV_Write");
    TEST_ASSERT(SLB9670_nv_read(ctx, SLB9670_RH_OWNER, nv_pub.nv_index, NULL, 16U, 0U, read_back, 16U, &rlen) == SLB9670_OK, "TPM2_NV_Read");
    TEST_ASSERT((rlen == 16U) && (SLB9670_AUX_MEMORY_compare_ct(payload, read_back, 16U) == 0U), "NV data roundtrip matched");
    TEST_ASSERT(SLB9670_nv_read_public(ctx, nv_pub.nv_index, &nv_out, &name) == SLB9670_OK, "TPM2_NV_ReadPublic");
    TEST_ASSERT((nv_out.nv_index == nv_pub.nv_index) && (nv_out.data_size == 16U), "NV public metadata matched");
    TEST_ASSERT(SLB9670_nv_increment(ctx, SLB9670_RH_OWNER, nv_pub.nv_index, NULL) == SLB9670_OK, "TPM2_NV_Increment");
    TEST_ASSERT(SLB9670_nv_write_lock(ctx, SLB9670_RH_OWNER, nv_pub.nv_index, NULL) == SLB9670_OK, "TPM2_NV_WriteLock");
    TEST_ASSERT(SLB9670_nv_read_lock(ctx, SLB9670_RH_OWNER, nv_pub.nv_index, NULL) == SLB9670_OK, "TPM2_NV_ReadLock");
    TEST_ASSERT(SLB9670_nv_undefine_space(ctx, SLB9670_RH_OWNER, nv_pub.nv_index, NULL) == SLB9670_OK, "TPM2_NV_UndefineSpace");

    TEST_ASSERT(SLB9670_hierarchy_control(ctx, SLB9670_RH_PLATFORM, NULL, SLB9670_RH_OWNER, 1U) == SLB9670_OK, "TPM2_HierarchyControl");
    TEST_ASSERT(SLB9670_clear_control(ctx, SLB9670_RH_PLATFORM, NULL, 0U) == SLB9670_OK, "TPM2_ClearControl");
    TEST_ASSERT(SLB9670_clear(ctx, SLB9670_RH_PLATFORM, NULL) == SLB9670_OK, "TPM2_Clear");
    TEST_ASSERT(SLB9670_hierarchy_change_auth(ctx, SLB9670_RH_OWNER, NULL, payload, 16U) == SLB9670_OK, "TPM2_HierarchyChangeAuth");
    TEST_ASSERT(SLB9670_da_lock_reset(ctx, NULL) == SLB9670_OK, "TPM2_DictionaryAttackLockReset");
    TEST_ASSERT(SLB9670_da_parameters(ctx, NULL, 32U, 1000U, 1000U) == SLB9670_OK, "TPM2_DictionaryAttackParameters");
    TEST_ASSERT(SLB9670_change_pps(ctx, NULL) == SLB9670_OK, "TPM2_ChangePPS");
    TEST_ASSERT(SLB9670_change_eps(ctx, NULL) == SLB9670_OK, "TPM2_ChangeEPS");

    TEST_ASSERT(SLB9670_create_primary(ctx, SLB9670_RH_OWNER, NULL, NULL, 0U, payload, 16U, &handle, blob, 64U, &rlen) == SLB9670_OK, "TPM2_CreatePrimary");
    TEST_ASSERT(SLB9670_create(ctx, handle, NULL, NULL, 0U, payload, 16U, payload, 16U, blob, 64U, &rlen, blob2, 64U, &len2) == SLB9670_OK, "TPM2_Create");
    TEST_ASSERT(SLB9670_load(ctx, handle, NULL, blob, rlen, blob2, len2, &handle, &name) == SLB9670_OK, "TPM2_Load");
    TEST_ASSERT(SLB9670_load_external(ctx, NULL, 0U, blob2, len2, SLB9670_RH_NULL, &handle, &name) == SLB9670_OK, "TPM2_LoadExternal");
    TEST_ASSERT(SLB9670_read_public(ctx, handle, blob, 64U, &rlen, &name, NULL) == SLB9670_OK, "TPM2_ReadPublic");
    TEST_ASSERT(SLB9670_evict_control(ctx, SLB9670_RH_OWNER, handle, NULL, 0x81000001UL) == SLB9670_OK, "TPM2_EvictControl");
    TEST_ASSERT(SLB9670_unseal(ctx, handle, NULL, blob, 64U, &rlen) == SLB9670_OK, "TPM2_Unseal");
    TEST_ASSERT(SLB9670_context_save(ctx, handle, blob, 64U, &blen) == SLB9670_OK, "TPM2_ContextSave");
    TEST_ASSERT(SLB9670_context_load(ctx, blob, blen, &handle) == SLB9670_OK, "TPM2_ContextLoad");
    TEST_ASSERT(SLB9670_start_auth_session(ctx, SLB9670_RH_NULL, SLB9670_RH_NULL, payload, 16U, SLB9670_SE_POLICY, SLB9670_ALG_SHA256, &sess, blob, 64U, &rlen) == SLB9670_OK, "TPM2_StartAuthSession");

    sel.hash_alg = SLB9670_ALG_SHA256;
    sel.size_of_select = 3U;
    sel.pcr_select[0U] = 0x01U;
    sel.pcr_select[1U] = 0x00U;
    sel.pcr_select[2U] = 0x00U;
    TEST_ASSERT(SLB9670_policy_pcr(ctx, sess, NULL, 0U, &sel, 1U) == SLB9670_OK, "TPM2_PolicyPCR");
    TEST_ASSERT(SLB9670_policy_get_digest(ctx, sess, &name) == SLB9670_OK, "TPM2_PolicyGetDigest");
    TEST_ASSERT(SLB9670_flush_context(ctx, sess) == SLB9670_OK, "TPM2_FlushContext");

    /* Verify TPM_RC error propagation */
    dev->forced_tpm_rc = SLB9670_TPM_RC_LOCKOUT;
    TEST_ASSERT(SLB9670_shutdown(ctx, SLB9670_SU_CLEAR) == SLB9670_ERR_TPM_RC, "Non-zero TPM_RC propagated");
    TEST_ASSERT(SLB9670_last_tpm_rc(ctx) == SLB9670_TPM_RC_LOCKOUT, "last_tpm_rc matches TPM_RC_LOCKOUT");
    dev->forced_tpm_rc = SLB9670_TPM_RC_SUCCESS;
    TEST_ASSERT(SLB9670_shutdown(ctx, SLB9670_SU_CLEAR) == SLB9670_OK, "TPM2_Shutdown");
}

int main(void)
{
    mock_slb9670_t dev;
    slb9670_spi_ops_t ops;
    slb9670_context_t ctx;

    test_auxiliary();
    test_spi_and_tis();

    mock_slb9670_init(&dev);
    mock_slb9670_get_ops(&ops);
    TEST_ASSERT(SLB9670_init(&ctx, &ops, &dev) == SLB9670_OK, "Main test SLB9670_init");

    test_startup_and_rng(&ctx);
    test_pcr_and_crypto(&ctx);
    test_nv_hierarchy_and_objects(&ctx, &dev);

    TEST_ASSERT(SLB9670_deinit(&ctx) == SLB9670_OK, "Main test SLB9670_deinit");

    printf("SLB9670 unit tests: %u passed, %u failed\n", g_passed, g_failed);
    return (g_failed == 0U) ? 0 : 1;
}
