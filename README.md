# SLB9670

[![CI](https://github.com/labs-core/slb9670/actions/workflows/ci.yml/badge.svg)](https://github.com/labs-core/slb9670/actions/workflows/ci.yml)
![Standard](https://img.shields.io/badge/C-C11%20freestanding-blue)
![License](https://img.shields.io/badge/license-AGPL--3.0--or--later-green)

Freestanding C11 SPI driver for the Infineon OPTIGA TPM SLB 9670 (TPM 2.0 over TCG PC Client PTP SPI).

## Purpose

Implements the TCG PC Client PTP SPI transport layer, TIS FIFO state machine (localities 0 to 4), and TPM 2.0 command marshaling for lifecycle, PCR, cryptographic, NV storage, hierarchy, and object operations without dynamic allocation or C standard library dependencies. Platform SPI transfer, chip-select, microsecond delay, and optional reset callbacks are supplied via `slb9670_spi_ops_t` for direct embedding in bare-metal firmware. Hardware verification requires an SPI Mode 0 (CPOL=0, CPHA=0, MSB-first) bus connected to an SLB 9670; host builds execute against the included protocol emulator.

## Installation

Required tools for the host library and test build:

- CMake >= 3.25
- Clang (C11, `-ffreestanding` for `libslb9670`)
- Ninja (or another CMake generator)
- Optional: `cppcheck`, `doxygen`, `uncrustify`

Build the static library and host test binary:

```sh
cmake -B build -G Ninja
cmake --build build
```

To embed directly in bare-metal firmware without CMake, add `include/` to the compiler include path and compile all `.c` files under `source/` with `-std=c11 -ffreestanding`.

## Usage

Primary CMake targets:

- `cmake --build build` — builds `libslb9670` and `test_runner`.
- `ctest --test-dir build --output-on-failure` — runs the mock SLB 9670 unit test suite.
- `cmake --build build --target cppcheck` — runs static analysis on `source/`.
- `cmake --build build --target docs` — generates Doxygen documentation.
- `cmake --build build --target uncrustify` — formats `source/` and `include/`.

Minimal host verification example:

```sh
./build/test_runner
```

Expected output:

```text
SLB9670 unit tests: 94 passed, 0 failed
```

For firmware integration, populate `slb9670_spi_ops_t`, initialize with `SLB9670_init(&ctx, &ops, user_ctx)`, execute `SLB9670_startup(&ctx, SLB9670_SU_CLEAR)`, and release with `SLB9670_deinit(&ctx)`.

## Contributing

Read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request. All contributions require acceptance of the [Core Labs Contributor License Agreement](https://core.onl/cla/).

## License

GNU Affero General Public License v3.0 or later (`AGPL-3.0-or-later`).

Copyright (C) 2026 Manoel Augusto de Souza Serafim - Core Labs.

See [LICENSE](LICENSE) for the full license text.
