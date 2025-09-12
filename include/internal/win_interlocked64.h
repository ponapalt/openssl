/*
 * Copyright 2016-2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#ifndef OSSL_INTERNAL_WIN_INTERLOCKED64_H
#define OSSL_INTERNAL_WIN_INTERLOCKED64_H

/*
 * The Interlocked*64 primitives are unavailable on 32-bit x86 targets old
 * enough not to expose them, so supply them here with a cmpxchg8b loop.
 *
 * crypto/threads_win.c includes this for every MSVC x86 build, after
 * <windows.h>.  internal/threads_common.h includes it for VC6 as well and
 * then defines OSSL_USE_INTERLOCKEDOR64, so that internal/rcu/lock.h and
 * test/threadstest.c take the 64-bit Interlocked path there too.  That
 * inclusion may come before <windows.h>: these functions use nothing but
 * cmpxchg8b and each other, and the x86 part of the Platform SDK that VC6
 * builds with declares no Interlocked*64 functions that could clash with
 * the macros below (nor does a later one with _WIN32_WINNT below 0x0502).
 *
 * The functions are plain static, not inline: they are not to be inlined
 * into their callers with their __asm blocks.
 */

#if defined(_M_IX86) && !defined(__GNUC__)

#include <openssl/e_os2.h> /* int64_t, ossl_unused */

#undef InterlockedExchange64
#define InterlockedExchange64(a, b) crypto_st_InterlockedExchange64(a, b)

static ossl_unused int64_t
crypto_st_InterlockedExchange64(volatile int64_t *target, int64_t value)
{
    int64_t old_value;
    __asm {
        mov esi, target           ; Load the address of target into ESI
        mov ebx, dword ptr [value]; Load the lower 32 bits of value into EBX
        mov ecx, dword ptr [value + 4]; Load the upper 32 bits of value into ECX
    retry:
        ; Load the value of target into EDX:EAX (atomically)
        mov eax, dword ptr [esi]
        mov edx, dword ptr [esi + 4]

        ; Compare the value of EDX:EAX with target and exchange it with the new value
        lock cmpxchg8b qword ptr [esi]

        ; Check if the exchange was successful
        ; As a result of cmpxchg8b, EAX:EDX will be set to the current value of target
        ; If they do not match, retry
        jne retry

        ; Store the value before the exchange into old_value
        mov dword ptr [old_value], eax
        mov dword ptr [old_value + 4], edx
    }
    return old_value;
}

#undef InterlockedCompareExchange64
#define InterlockedCompareExchange64(a, b, c) crypto_st_InterlockedCompareExchange64(a, b, c)

static ossl_unused int64_t
crypto_st_InterlockedCompareExchange64(volatile int64_t *destination,
                                       int64_t exchange, int64_t comperand)
{
    int64_t old_value;
    __asm {
        mov esi, destination            ; Load the address of destination into ESI
        mov eax, dword ptr [comperand]  ; Load the lower 32 bits of comperand into EAX
        mov edx, dword ptr [comperand + 4]; Load the upper 32 bits of comperand into EDX
        mov ebx, dword ptr [exchange]   ; Load the lower 32 bits of exchange into EBX
        mov ecx, dword ptr [exchange + 4]; Load the upper 32 bits of exchange into ECX

        ; Compare the value of destination with EAX:EDX and exchange it with the value of exchange
        lock cmpxchg8b qword ptr [esi]

        ; Store the value before the exchange into old_value
        mov dword ptr [old_value], eax
        mov dword ptr [old_value + 4], edx
    }
    return old_value;
}

#undef InterlockedAdd64
#define InterlockedAdd64(a, b) crypto_st_InterlockedAdd64(a, b)

static ossl_unused int64_t
crypto_st_InterlockedAdd64(int64_t volatile *Addend, int64_t Value)
{
    int64_t Old, New, Current;

    do {
        Old = *Addend;
        New = Old + Value;
        Current = InterlockedCompareExchange64(Addend, New, Old);
    } while (Current != Old);

    return New;
}

#undef InterlockedAnd64
#define InterlockedAnd64(a, b) crypto_st_InterlockedAnd64(a, b)

static ossl_unused int64_t
crypto_st_InterlockedAnd64(int64_t volatile *Destination, int64_t Value)
{
    int64_t Old, New, Current;

    do {
        Old = *Destination;
        New = Old & Value;
        Current = InterlockedCompareExchange64(Destination, New, Old);
    } while (Current != Old);

    return New;
}

#undef InterlockedOr64
#define InterlockedOr64(a, b) crypto_st_InterlockedOr64(a, b)

static ossl_unused int64_t
crypto_st_InterlockedOr64(int64_t volatile *Destination, int64_t Value)
{
    int64_t Old, New, Current;

    do {
        Old = *Destination;
        New = Old | Value;
        Current = InterlockedCompareExchange64(Destination, New, Old);
    } while (Current != Old);

    return New;
}

#endif /* defined(_M_IX86) && !defined(__GNUC__) */

#endif /* OSSL_INTERNAL_WIN_INTERLOCKED64_H */
