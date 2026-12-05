#include "pcap_writer.h"
#include <iostream>

bool PcapWriter::open(const std::string& filename) {
    file_.open(filename, std::ios::binary);
    if (!file_) {
        std::cerr << "Output file nahi bani: " << filename << "\n";
        return false;
    }
    PcapGlobalHeader gh;
    gh.magic_number = 0xa1b2c3d4;
    gh.version_major = 2;
    gh.version_minor = 4;
    gh.thiszone = 0;
    gh.sigfigs = 0;
    gh.snaplen = 65535;
    gh.network = 1;
    file_.write(reinterpret_cast<const char*>(&gh), sizeof(gh));
    return true;
}

void PcapWriter::writePacket(const RawPacket& pkt) {
    file_.write(reinterpret_cast<const char*>(&pkt.header), sizeof(pkt.header));
    file_.write(reinterpret_cast<const char*>(pkt.data.data()), pkt.data.size());
}

void PcapWriter::close() {
    file_.close();
}
