#include "packet_parser.h"

static uint16_t readU16(const uint8_t* p) {
    return (p[0] << 8) | p[1];
}

static std::string ipToString(const uint8_t* p) {
    return std::to_string(p[0]) + "." + std::to_string(p[1]) + "." +
           std::to_string(p[2]) + "." + std::to_string(p[3]);
}

bool PacketParser::parse(const RawPacket& raw, ParsedPacket& out) {
    const uint8_t* d = raw.data.data();
    size_t len = raw.data.size();

    if (len < 14) return false;
    if (readU16(d + 12) != 0x0800) return false;

    size_t ip = 14;
    if (len < ip + 20) return false;
    size_t ihl = (d[ip] & 0x0F) * 4;
    if (ihl < 20 || len < ip + ihl) return false;

    out.protocol = d[ip + 9];
    out.src_ip = ipToString(d + ip + 12);
    out.dst_ip = ipToString(d + ip + 16);

    size_t t = ip + ihl;
    if (out.protocol == 6) {
        if (len < t + 20) return false;
        out.src_port = readU16(d + t);
        out.dst_port = readU16(d + t + 2);
        size_t tcpLen = (d[t + 12] >> 4) * 4;
        out.tcp_flags = d[t + 13];
        if (tcpLen < 20 || len < t + tcpLen) return false;
        out.payload_offset = t + tcpLen;
    } else if (out.protocol == 17) {
        if (len < t + 8) return false;
        out.src_port = readU16(d + t);
        out.dst_port = readU16(d + t + 2);
        out.payload_offset = t + 8;
    } else {
        return false;
    }

    out.payload_length = len - out.payload_offset;
    return true;
}
