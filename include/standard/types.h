/**
 * @file      types.h
 * @brief     Common freestanding type definitions.
 * @details   Defines fundamental fixed-width data types, @c uintptr_t, and
 *            @c NULL to promote consistency and portability across bare-metal
 *            targets without requiring hosted C standard library headers.
 *            Downstream projects (e.g. celer, nil, radix) may define
 *            @c SLB9670_EXTERNAL_TYPES_DEF prior to including this header to
 *            supply their own fixed-width typedefs without symbol redefinition.
 *
 * @copyright (C) 2026 Manoel Augusto de Souza Serafim - Core Labs
 *            All rights reserved.
 *
 * @author    Manoel Serafim
 * @email     manoel.serafim@proton.me
 * @github    https://github.com/manoel-serafim
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#ifndef SLB9670_STD_TYPES_H_
#define SLB9670_STD_TYPES_H_

#ifdef NULL
#else /* NULL */
    #define NULL ((void *) 0)
#endif /* NULL */

#ifdef SLB9670_EXTERNAL_TYPES_DEF
#else /* SLB9670_EXTERNAL_TYPES_DEF */
typedef unsigned char uint8_t;
typedef signed char int8_t;
typedef unsigned short uint16_t;
typedef signed short int16_t;
typedef unsigned int uint32_t;
typedef signed int int32_t;
typedef unsigned long long uint64_t;
typedef signed long long int64_t;
#ifdef __UINTPTR_TYPE__
typedef __UINTPTR_TYPE__ uintptr_t;
#else /* __UINTPTR_TYPE__ */
typedef unsigned long uintptr_t;
#endif /* __UINTPTR_TYPE__ */
#endif /* SLB9670_EXTERNAL_TYPES_DEF */

_Static_assert(sizeof(uint8_t) == 1U, "uint8_t must be 1 byte");
_Static_assert(sizeof(uint16_t) == 2U, "uint16_t must be 2 bytes");
_Static_assert(sizeof(uint32_t) == 4U, "uint32_t must be 4 bytes");
_Static_assert(sizeof(uint64_t) == 8U, "uint64_t must be 8 bytes");
_Static_assert(sizeof(uintptr_t) == sizeof(void *), "uintptr_t must match pointer width");

#endif /* SLB9670_STD_TYPES_H_ */
