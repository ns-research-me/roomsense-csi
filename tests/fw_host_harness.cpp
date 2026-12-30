// Host-side firmware encoder attack harness (FW-01..FW-17) using a
// self-contained SHA-256/HMAC for the mbedtls API stub.
#include "frame_json.h"
#include "mbedtls/md.h"
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <string>
#include <vector>

namespace {
const uint32_t K[64] = {
  0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
  0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
  0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
  0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
  0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
  0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
  0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
  0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};
inline uint32_t rotr(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }
void sha256(const unsigned char* data, size_t len, unsigned char out[32]) {
  uint32_t h[8] = {0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
  std::vector<unsigned char> msg(data, data + len);
  msg.push_back(0x80);
  while ((msg.size() % 64) != 56) msg.push_back(0);
  uint64_t bits = (uint64_t)len * 8;
  for (int i = 7; i >= 0; --i) msg.push_back((unsigned char)(bits >> (i * 8)));
  for (size_t off = 0; off < msg.size(); off += 64) {
    uint32_t w[64];
    for (int i = 0; i < 16; ++i) w[i] = (uint32_t(msg[off+i*4])<<24)|(uint32_t(msg[off+i*4+1])<<16)|(uint32_t(msg[off+i*4+2])<<8)|msg[off+i*4+3];
    for (int i = 16; i < 64; ++i) {
      uint32_t s0 = rotr(w[i-15],7)^rotr(w[i-15],18)^(w[i-15]>>3);
      uint32_t s1 = rotr(w[i-2],17)^rotr(w[i-2],19)^(w[i-2]>>10);
      w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    uint32_t a=h[0],b=h[1],c=h[2],d=h[3],e=h[4],f=h[5],g=h[6],hh=h[7];
    for (int i = 0; i < 64; ++i) {
      uint32_t S1=rotr(e,6)^rotr(e,11)^rotr(e,25), ch=(e&f)^(~e&g);
      uint32_t t1=hh+S1+ch+K[i]+w[i];
      uint32_t S0=rotr(a,2)^rotr(a,13)^rotr(a,22), maj=(a&b)^(a&c)^(b&c);
      uint32_t t2=S0+maj; hh=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2;
    }
    h[0]+=a; h[1]+=b; h[2]+=c; h[3]+=d; h[4]+=e; h[5]+=f; h[6]+=g; h[7]+=hh;
  }
  for (int i = 0; i < 8; ++i) { out[i*4]=h[i]>>24; out[i*4+1]=h[i]>>16; out[i*4+2]=h[i]>>8; out[i*4+3]=h[i]; }
}
}  // namespace

extern "C" const mbedtls_md_info_t* mbedtls_md_info_from_type(int type) {
  static mbedtls_md_info_t info = {1};
  return type == MBEDTLS_MD_SHA256 ? &info : nullptr;
}
extern "C" int mbedtls_md_hmac(const mbedtls_md_info_t* md_info, const unsigned char* key,
                                size_t keylen, const unsigned char* input, size_t ilen,
                                unsigned char* output) {
  if (!md_info || !output) return -1;
  unsigned char k[64]; memset(k, 0, sizeof k);
  if (keylen > 64) sha256(key, keylen, k); else memcpy(k, key, keylen);
  std::vector<unsigned char> inner(64 + ilen), outer(64 + 32);
  for (int i = 0; i < 64; ++i) { inner[i] = k[i] ^ 0x36; outer[i] = k[i] ^ 0x5c; }
  memcpy(inner.data()+64, input, ilen);
  unsigned char ih[32]; sha256(inner.data(), inner.size(), ih);
  memcpy(outer.data()+64, ih, 32);
  sha256(outer.data(), outer.size(), output);
  return 0;
}

static Capture makeCapture() {
  Capture c; c.timeUs = 12345678; c.rssi = -47;
  for (size_t i = 0; i < sizeof(c.iq); ++i) c.iq[i] = (int8_t)((i * 37) % 255 - 127);
  return c;
}

int main(int argc, char** argv) {
  if (argc < 2) return 2;
  std::string mode = argv[1];
  Capture c = makeCapture();
  char out[UDP_PAYLOAD_LIMIT + 1];
  const char* key = "k7Qm2Zx9Lp4Rt8Vw3Ny6Bc1Df5Gh0Jk2";  // gitleaks:allow - synthetic test-only key
  if (mode == "null_out") return encodeFrame(c, nullptr, sizeof out, "CSI-01") == 0 ? 0 : 1;
  if (mode == "small_cap") { char b[1]; return encodeFrame(c, b, 0, "CSI-01") == 0 && encodeFrame(c, b, 1, "CSI-01") == 0 ? 0 : 1; }
  if (mode == "null_id") return encodeFrame(c, out, sizeof out, nullptr) == 0 ? 0 : 1;
  if (mode == "empty_id") return encodeFrame(c, out, sizeof out, "") == 0 ? 0 : 1;
  std::string id33(33, 'A');
  if (mode == "long_id") return encodeFrame(c, out, sizeof out, id33.c_str()) == 0 ? 0 : 1;
  if (mode == "quote_id") return encodeFrame(c, out, sizeof out, "CSI\"01") == 0 ? 0 : 1;
  if (mode == "newline_id") return encodeFrame(c, out, sizeof out, "CSI\n01") == 0 ? 0 : 1;
  if (mode == "backslash_id") return encodeFrame(c, out, sizeof out, "CSI\\01") == 0 ? 0 : 1;
  if (mode == "unicode_id") return encodeFrame(c, out, sizeof out, "CSI-01\xc3\xa9") == 0 ? 0 : 1;
  std::string id32(32, 'A');
  if (mode == "max_id_ok") { size_t n = encodeFrame(c, out, sizeof out, id32.c_str()); return n > 0 && n <= UDP_PAYLOAD_LIMIT ? 0 : 1; }
  if (mode == "short_auth") return encodeFrame(c, out, sizeof out, "CSI-01", "0123456789abcde") == 0 ? 0 : 1;
  std::string key257(257, 'k');
  if (mode == "long_auth") return encodeFrame(c, out, sizeof out, "CSI-01", key257.c_str()) == 0 ? 0 : 1;
  if (mode == "trunc_cap") return encodeFrame(c, out, 30, "CSI-03") == 0 ? 0 : 1;
  if (mode == "unsigned_ok") {
    size_t n = encodeFrame(c, out, sizeof out, "CSI-01");
    if (!(n > 0 && n <= UDP_PAYLOAD_LIMIT)) return 1;
    puts(out); return 0;
  }
  if (mode == "signed_ok" || mode == "emit_signed" || mode == "signed_max_id") {
    const char* id = mode == "signed_max_id" ? id32.c_str() : "CSI-01";
    size_t n = encodeFrame(c, out, sizeof out, id, key);
    if (!(n > 0 && n <= UDP_PAYLOAD_LIMIT)) return 1;
    std::string s(out, n);
    if (s.find(",\"auth\":\"") == std::string::npos || s.back() != '}') return 1;
    if (mode == "emit_signed") { puts(out); }
    return 0;
  }
  if (mode == "signed_verify") {
    // Emit signed frame for Python-independent HMAC verification.
    size_t n = encodeFrame(c, out, sizeof out, "CSI-01", key);
    if (!(n > 0 && n <= UDP_PAYLOAD_LIMIT)) return 1;
    puts(out); return 0;
  }
  return 3;
}
