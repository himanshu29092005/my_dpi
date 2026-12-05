#pragma once
#include <string>
#include <vector>
#include <fstream>
#include <cstdint>

struct PcapGlobalHeader {
    uint32_t magic_number;
    uint16_t version_major;
    uint16_t version_minor;
    int32_t  thiszone;
    uint32_t sigfigs;
    uint32_t snaplen;
    uint32_t network;
};

struct PcapPacketHeader {
    uint32_t ts_sec;
    uint32_t ts_usec;
    uint32_t incl_len;
    uint32_t orig_len;
};

struct RawPacket {
    PcapPacketHeader header;
    std::vector<uint8_t> data;
};

class PcapReader {
public:
    bool open(const std::string& filename);
    bool readNextPacket(RawPacket& packet);
    void close();

private:
    std::ifstream file_;
};
