# SLB9670

Bare-metal C11 SPI driver for the Infineon OPTIGA TPM SLB 9670 (TPM 2.0 over TCG PC Client PTP SPI).

Designed for mission-critical and safety-critical embedded systems with zero dynamic memory allocation, zero C standard library dependencies, explicit endianness marshaling, and a portable hardware-abstraction callback interface suitable for direct embedding in bare-metal firmware projects such as `celer`, `nil`, and `radix`.

## Architecture

- `include/` — Public headers following the VERUM portability model (`define.h`, `macro.h`, `standard/types.h`, `auxiliary/`, `slb9670/`).
- `source/` — Freestanding C11 implementation (`auxiliary/`, `slb9670/`).
- `test/` — Host-side unit tests backed by a protocol-accurate SPI PTP / TPM 2.0 SLB 9670 emulator.

## Features

- **SPI PTP Transport**: Full 4-byte PTP header framing, MISO bit-0 wait-state flow control, 1..64 byte burst transfers, and register read/write primitives.
- **TIS FIFO Layer**: Locality 0–4 acquisition/relinquish/seize, `TPM_STS` state machine, burst-count chunked FIFO transmit/receive, command cancellation, response retry, and DID/VID/RID probing.
- **TPM 2.0 Command Suite**:
  - Lifecycle & Info: `Startup`, `Shutdown`, `SelfTest`, `IncrementalSelfTest`, `GetTestResult`, `GetCapability`, `ReadClock`, `GetRandom`, `StirRandom`.
  - PCR Operations: `PCR_Extend`, `PCR_Read`, `PCR_Reset`, `PCR_Event`, `PCR_Allocate`.
  - Cryptography: `Hash`, `HashSequenceStart`, `SequenceUpdate`, `SequenceComplete`, `HMAC`, `Sign`, `VerifySignature`, `EncryptDecrypt2`, `RSA_Encrypt`, `RSA_Decrypt`, `ECDH_KeyGen`.
  - NV Storage: `NV_DefineSpace`, `NV_UndefineSpace`, `NV_Write`, `NV_Read`, `NV_ReadPublic`, `NV_Increment`, `NV_WriteLock`, `NV_ReadLock`.
  - Hierarchy & Lockout: `HierarchyControl`, `Clear`, `ClearControl`, `HierarchyChangeAuth`, `DictionaryAttackLockReset`, `DictionaryAttackParameters`, `ChangePPS`, `ChangeEPS`.
  - Objects & Sessions: `CreatePrimary`, `Create`, `Load`, `LoadExternal`, `ReadPublic`, `FlushContext`, `EvictControl`, `Unseal`, `ContextSave`, `ContextLoad`, `StartAuthSession`, `PolicyPCR`, `PolicyGetDigest`.

## Embedding

1. Add `include/` to your project's include search path.
2. Compile all `.c` files under `source/` (no libc required; `-ffreestanding` compatible).
3. Populate `slb9670_spi_ops_t` with your platform's SPI transfer, chip-select, microsecond delay, and optional reset-pin callbacks.
4. Call `SLB9670_init(&ctx, &ops, user_ctx)` followed by `SLB9670_startup(&ctx, SLB9670_SU_CLEAR)`.

## License

GPL-3.0 — see [LICENSE](LICENSE).
