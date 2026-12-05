#pragma once
#include <cstdint>
#include <string>
#include "pcap_reader.h"

struct ParsedPacket {
    std::string src_ip, dst_ip;
    uint16_t src_port = 0, dst_port = 0;
    uint8_t protocol = 0;
    uint8_t tcp_flags = 0;
    size_t payload_offset = 0;
    size_t payload_length = 0;
};

class PacketParser {
public:
    static bool parse(const RawPacket& raw, ParsedPacket& out);
};
