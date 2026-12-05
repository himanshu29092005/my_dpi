#include "pcap_reader.h"
#include <iostream>

bool PcapReader::open(const std::string& filename) {
    file_.open(filename, std::ios::binary);
    if (!file_) {
        std::cerr << "File open nahi hui: " << filename << "\n";
        return false;
    }

    PcapGlobalHeader gh;
    file_.read(reinterpret_cast<char*>(&gh), sizeof(gh));
    if (!file_) {
        std::cerr << "Global header nahi padh paaya\n";
        return false;
    }

    if (gh.magic_number != 0xa1b2c3d4) {
        std::cerr << "Valid pcap nahi hai (pcapng ho sakta hai)\n";
        return false;
    }
    return true;
}

bool PcapReader::readNextPacket(RawPacket& packet) {
    file_.read(reinterpret_cast<char*>(&packet.header), sizeof(packet.header));
    if (!file_) return false;

    packet.data.resize(packet.header.incl_len);
    file_.read(reinterpret_cast<char*>(packet.data.data()), packet.header.incl_len);
    return static_cast<bool>(file_);
}

void PcapReader::close() {
    file_.close();
}
