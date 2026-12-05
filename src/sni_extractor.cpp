#include "sni_extractor.h"

static uint16_t u16(const uint8_t* p) {
    return (p[0] << 8) | p[1];
}

std::optional<std::string> SNIExtractor::extract(const uint8_t* d, size_t len) {
    if (len < 44) return std::nullopt;
    if (d[0] != 0x16) return std::nullopt;   // TLS handshake?
    if (d[5] != 0x01) return std::nullopt;   // Client Hello?

    size_t off = 43;                         // session ID length yahan hai

    size_t sidLen = d[off];
    off += 1 + sidLen;
    if (off + 2 > len) return std::nullopt;

    size_t cipherLen = u16(d + off);
    off += 2 + cipherLen;
    if (off + 1 > len) return std::nullopt;

    size_t compLen = d[off];
    off += 1 + compLen;
    if (off + 2 > len) return std::nullopt;

    size_t extLen = u16(d + off);
    off += 2;
    size_t extEnd = off + extLen;
    if (extEnd > len) extEnd = len;

    while (off + 4 <= extEnd) {
        uint16_t type = u16(d + off);
        uint16_t elen = u16(d + off + 2);
        off += 4;
        if (off + elen > extEnd) break;

        if (type == 0x0000) {                // SNI extension
            if (elen < 5) return std::nullopt;
            size_t nameLen = u16(d + off + 3);
            if (5 + nameLen > elen) return std::nullopt;
            return std::string(reinterpret_cast<const char*>(d + off + 5), nameLen);
        }
        off += elen;
    }
    return std::nullopt;
}
