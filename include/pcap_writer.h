#pragma once
#include <string>
#include <fstream>
#include "pcap_reader.h"

class PcapWriter {
public:
    bool open(const std::string& filename);
    void writePacket(const RawPacket& pkt);
    void close();

private:
    std::ofstream file_;
};
