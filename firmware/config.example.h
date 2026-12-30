#pragma once
static const char* DEVICE_ID = "CSI-01";  // Unique for each board, as in rooms.json.
static const char* WIFI_SSID = "YOUR_WIFI_SSID";
static const char* WIFI_PASSWORD = "YOUR_WIFI_PASSWORD";
static const char* RECEIVER_IP = "192.168.1.100";
static const uint16_t RECEIVER_PORT = 5500;
// Shared secret for this DEVICE_ID (16..256 printable characters).  Copy the
// same value into the receiver's gitignored auth-keys.json, e.g.
//   {"CSI-01": "REPLACE_WITH_A_RANDOM_KEY_AT_LEAST_32_CHARS"}
// Empty string sends unsigned frames (receiver refuses them unless started
// with --allow-unauthenticated-udp for a trusted lab LAN).
static const char* FRAME_AUTH_KEY = "";
