#include <iostream>
#include <unordered_map>
#include "pcap_reader.h"
#include "packet_parser.h"
#include "types.h"

int main(int argc, char* argv[]) {
    if (argc < 2) {
        std::cout << "Usage: ./dpi input.pcap\n";
        return 1;
    }

    PcapReader reader;
    if (!reader.open(argv[1])) return 1;

    std::unordered_map<FiveTuple, Flow, FiveTupleHash> flows;
    RawPacket pkt;
    int total = 0;

    while (reader.readNextPacket(pkt)) {
        total++;
        ParsedPacket p;
        if (!PacketParser::parse(pkt, p)) continue;

        FiveTuple t;
        t.src_ip = p.src_ip;
        t.dst_ip = p.dst_ip;
        t.src_port = p.src_port;
        t.dst_port = p.dst_port;
        t.protocol = p.protocol;

        Flow& f = flows[t];      // nahi hai toh naya ban jaata hai
        f.packets++;
        f.bytes += pkt.data.size();
    }

    for (const auto& [t, f] : flows) {
        std::cout << (t.protocol == 6 ? "TCP " : "UDP ")
                  << t.src_ip << ":" << t.src_port << " -> "
                  << t.dst_ip << ":" << t.dst_port
                  << "  packets=" << f.packets
                  << " bytes=" << f.bytes << "\n";
    }

    std::cout << "\nTotal packets: " << total
              << " | Unique flows: " << flows.size() << "\n";
    return 0;
}
