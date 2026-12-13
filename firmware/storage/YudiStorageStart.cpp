// SPDX-License-Identifier: BSD-2-Clause-Patent
//
// Xiaomi Pad 6 Max 14 (yudi / SM8475) minimal source-storage starter for
// macOS 27.3 (26C5035r) under owner-signed-root-policies (VROOTB01).
//
// Responsibilities:
// 1. Refuse to compile unless real-device F1-F9 runtime evidence is verified
//    (YudiRuntimeEvidence.h).
// 2. Gate IOBlockStorageDevice binary ABI at runtime by comparing the compiled
//    sizeof(IOBlockStorageDevice) against the prelinked IOStorageFamily class
//    instance size before registering late-initialized metaclasses.
// 3. Authenticate the VROOTB01 owner-signed root-policies sidecar before
//    exposing read-only verified storage blocks (never relaxes CS/AMFI).

#include "../entry-handoff/YudiRuntimeEvidence.h"

#include <stddef.h>
#include <stdint.h>

#if defined(YUDI_ALLOW_UNVERIFIED_HOST_SYNTAX_CHECK)
/* Minimal host syntax-check stubs (not used in XNU kernel builds). */
typedef struct OSMetaClass OSMetaClass;
struct IOBlockStorageDeviceStub { uint8_t opaque[256]; };
static inline size_t yudi_compiled_block_storage_size(void) {
    return sizeof(struct IOBlockStorageDeviceStub);
}
#else
#include <IOKit/IOLib.h>
#include <IOKit/IOService.h>
#include <IOKit/storage/IOBlockStorageDevice.h>
static inline size_t yudi_compiled_block_storage_size(void) {
    return sizeof(IOBlockStorageDevice);
}
#endif

#ifdef __cplusplus
extern "C" {
#endif

extern const void *native_source_storage_parent(void);
extern size_t native_prelinked_block_storage_class_size(void);
extern int native_source_root_policies_load(void);
extern void __GLOBAL__sub_I_IOBlockStorageDevice_cpp(void);
extern void __GLOBAL__sub_I_NativeRamBlock_cpp(void);

static int g_yudi_storage_started = 0;

/* Returns 0 on success, negative error code on ABI mismatch or VROOTB01 failure. */
int yudi_source_storage_start(void) {
    if (g_yudi_storage_started) {
        return 0;
    }

    /* Gate 1: Verify compiled IOBlockStorageDevice instance size matches prelinked ABI. */
    const size_t compiled_sz = yudi_compiled_block_storage_size();
    const size_t prelinked_sz = native_prelinked_block_storage_class_size();
    if (prelinked_sz == 0 || compiled_sz != prelinked_sz) {
        return -1; /* ABI mismatch: refuse late metaclass registration */
    }

    /* Gate 2: Require owner-signed VROOTB01 root-policies authentication before publishing storage. */
    if (!native_source_root_policies_load()) {
        return -2; /* VROOTB01 authentication failed */
    }

    /* Gate 3: Late-register renamed IOBlockStorageDevice and NativeRamBlock metaclasses. */
    __GLOBAL__sub_I_IOBlockStorageDevice_cpp();
    __GLOBAL__sub_I_NativeRamBlock_cpp();

    g_yudi_storage_started = 1;
    return 0;
}

#ifdef __cplusplus
}
#endif
