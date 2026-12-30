#pragma once

#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#if defined(__has_include)
#if __has_include(<mbedtls/md.h>)
#include <mbedtls/md.h>
#define ROOMSENSE_FRAME_AUTH 1
#endif
#endif

// The original ESP32 reports 64 [imaginary, real] pairs for a 20 MHz LLTF.
constexpr size_t LLTF_BYTES = 128;
constexpr size_t SKIP_BYTES = 4;
constexpr size_t UDP_PAYLOAD_LIMIT = 1460;  // Arduino-ESP32 2.0.17 WiFiUDP
constexpr size_t AUTH_KEY_MIN_BYTES = 16;
constexpr size_t AUTH_KEY_MAX_BYTES = 256;
constexpr size_t AUTH_HEX_BYTES = 64;

struct Capture {
  int64_t timeUs;
  int rssi;
  int8_t iq[LLTF_BYTES - SKIP_BYTES];
};

// Encode one frame as a single JSON datagram.
//
// deviceId is restricted to 1..32 ASCII letters/digits/_/- before it is
// formatted, and only bounded %.3f/%.4f numbers are emitted, so no device
// string can inject JSON syntax.  Every snprintf result is checked against
// the remaining capacity and the 1460-byte WiFiUDP payload limit; failures
// return 0 instead of emitting partial JSON.
//
// When authKey is non-empty (16..256 printable/UTF-8 bytes matching the
// receiver's per-device key), the trailing `"auth":"<64 hex>"` member is an
// HMAC-SHA256 over the exact unsigned JSON bytes (the same bytes with the
// trailing auth member removed and its closing '}' restored).  If the
// platform has no mbedtls, signed encoding fails closed (returns 0).
// Without an authKey the original unsigned wire format is unchanged.
inline size_t encodeFrame(const Capture& frame, char* out, size_t capacity,
                          const char* deviceId, const char* authKey = nullptr) {
  const char* allowed = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-";
  if (!out || capacity < 2 || !deviceId || !*deviceId || strlen(deviceId) > 32 ||
      strspn(deviceId, allowed) != strlen(deviceId)) return 0;
  const bool useAuth = authKey != nullptr && authKey[0] != '\0';
  if (useAuth) {
    const size_t keyLength = strlen(authKey);
    if (keyLength < AUTH_KEY_MIN_BYTES || keyLength > AUTH_KEY_MAX_BYTES) return 0;
  }
  const int prefix = snprintf(out, capacity, "{\"device_id\":\"%s\",", deviceId);
  if (prefix < 0 || static_cast<size_t>(prefix) >= capacity ||
      static_cast<size_t>(prefix) > UDP_PAYLOAD_LIMIT) return 0;
  size_t used = static_cast<size_t>(prefix);
  auto append = [&](const char* format, double value) {
    const int n = snprintf(out + used, capacity - used, format, value);
    if (n < 0 || static_cast<size_t>(n) >= capacity - used) return false;
    used += static_cast<size_t>(n);
    return used <= UDP_PAYLOAD_LIMIT;
  };
  if (!append("\"timestamp\":%.6f,\"amplitudes\":[", frame.timeUs / 1e6)) return 0;
  for (size_t i = 0; i < sizeof(frame.iq); i += 2) {
    if (!append(i ? ",%.3f" : "%.3f", hypotf(frame.iq[i], frame.iq[i + 1]))) return 0;
  }
  for (size_t i = 0; i < sizeof(frame.iq); i += 2) {
    if (!append(i ? ",%.4f" : "],\"phases\":[%.4f",
                atan2f(frame.iq[i], frame.iq[i + 1]))) return 0;
  }
  const char* tail = useAuth
      ? "],\"rssi\":%.0f,\"source\":\"esp32\""
      : "],\"rssi\":%.0f,\"source\":\"esp32\"}";
  if (!append(tail, static_cast<double>(frame.rssi))) return 0;
  if (!useAuth) return used;

#if defined(ROOMSENSE_FRAME_AUTH)
  // Complete the unsigned JSON, authenticate those exact bytes, then replace
  // the closing '}' with ,"auth":"<hex>"} so the receiver can verify without
  // re-serialising floats.
  if (used + 1 >= capacity || used + 1 > UDP_PAYLOAD_LIMIT) return 0;
  out[used++] = '}';
  const mbedtls_md_info_t* mdInfo = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
  if (!mdInfo) return 0;
  unsigned char digest[32];
  if (mbedtls_md_hmac(mdInfo,
                      reinterpret_cast<const unsigned char*>(authKey),
                      strlen(authKey),
                      reinterpret_cast<const unsigned char*>(out),
                      used, digest) != 0) return 0;
  const char suffix[] = ",\"auth\":\"";
  const size_t suffixLength = sizeof(suffix) - 1;
  const size_t extra = suffixLength + AUTH_HEX_BYTES + 2;  // + closing "}
  --used;  // overwrite the unsigned frame's closing '}' with the suffix
  if (used + extra + 1 > capacity || used + extra > UDP_PAYLOAD_LIMIT) return 0;
  memcpy(out + used, suffix, suffixLength);
  used += suffixLength;
  const char hex[] = "0123456789abcdef";
  for (size_t i = 0; i < sizeof(digest); ++i) {
    out[used++] = hex[digest[i] >> 4];
    out[used++] = hex[digest[i] & 0x0f];
  }
  out[used++] = '"';
  out[used++] = '}';
  out[used] = '\0';
  return used;
#else
  (void)useAuth;
  return 0;  // fail closed when auth was requested but mbedtls is absent
#endif
}
