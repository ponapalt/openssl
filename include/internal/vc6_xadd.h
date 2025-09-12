/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#ifndef OSSL_INTERNAL_VC6_XADD_H
#define OSSL_INTERNAL_VC6_XADD_H

/*
 * An atomic fetch-and-add for VC++ 6.0 on x86, in place of the
 * _InterlockedExchangeAdd() intrinsic.
 *
 * VC6's optimizer does not know that the intrinsic ("lock xadd") overwrites
 * the register holding the addend.  Code that reuses the constant afterwards
 * gets the old value instead: tls_setup_handshake() returned 0 rather than 1
 * (internal/tsan_assist.h), and in internal/refcount.h CRYPTO_UP_REF() made
 * functions such as ossl_mac_key_up_ref() return the old reference count
 * rather than 1, and DSO_up_ref() compare against the old count rather than 1.
 *
 * This is a plain static function, not inline: /O2 implies /Ob1, so it is
 * never inlined, and the compiler treats it as an ordinary call that keeps
 * nothing in the registers its __asm block uses.  It returns the value that
 * |*target| had before the add, as the intrinsic does.
 */

#if defined(_MSC_VER) && _MSC_VER < 1300 && defined(_M_IX86)

#include <openssl/e_os2.h> /* ossl_unused */

/* Not "ptr": inline assembly takes that for the PTR operator */
static ossl_unused long ossl_vc6_xadd(volatile long *target, long n)
{
    long old;

    __asm {
        mov ecx, target
        mov eax, n
        lock xadd dword ptr [ecx], eax
        mov old, eax
    }
    return old;
}

#endif /* defined(_MSC_VER) && _MSC_VER < 1300 && defined(_M_IX86) */

#endif /* OSSL_INTERNAL_VC6_XADD_H */
