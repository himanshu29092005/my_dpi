#include <iostream>
#include "pcap_reader.h"
#include "packet_parser.h"

int main(int argc, char* argv[]) {
    if (argc < 2) {
        std::cout << "Usage: ./dpi input.pcap\n";
        return 1;
    }

    PcapReader reader;
    if (!reader.open(argv[1])) return 1;

    RawPacket pkt;
    int total = 0, tcp = 0, udp = 0, skipped = 0;

    while (reader.readNextPacket(pkt)) {
        total++;
        ParsedPacket p;
        if (!PacketParser::parse(pkt, p)) {
            skipped++;
            continue;
        }
        if (p.protocol == 6) tcp++; else udp++;

        std::cout << (p.protocol == 6 ? "TCP " : "UDP ")
                  << p.src_ip << ":" << p.src_port << " -> "
                  << p.dst_ip << ":" << p.dst_port
                  << "  payload=" << p.payload_length << "\n";
    }

    std::cout << "\nTotal: " << total << " | TCP: " << tcp
              << " | UDP: " << udp << " | Skipped: " << skipped << "\n";
    return 0;
}
