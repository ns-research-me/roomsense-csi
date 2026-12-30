#pragma once
/* Minimal host-test stub exposing the mbedtls HMAC-SHA256 API subset used by
 * firmware/frame_json.h.  Implemented in fw_host_harness.cpp with a small
 * self-contained SHA-256 so signed frames can be verified by Python. */
#include <stddef.h>
typedef struct { int id; } mbedtls_md_info_t;
#ifdef __cplusplus
extern "C" {
#endif
const mbedtls_md_info_t* mbedtls_md_info_from_type(int type);
int mbedtls_md_hmac(const mbedtls_md_info_t* md_info, const unsigned char* key,
                    size_t keylen, const unsigned char* input, size_t ilen,
                    unsigned char* output);
#ifdef __cplusplus
}
#endif
#define MBEDTLS_MD_SHA256 1
