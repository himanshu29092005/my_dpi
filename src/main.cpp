#include <iostream>
#include <unordered_map>
#include "pcap_reader.h"
#include "packet_parser.h"
#include "sni_extractor.h"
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

        Flow& f = flows[t];
        f.packets++;
        f.bytes += pkt.data.size();

        // HTTPS ka pehla data packet: domain nikalo
        if (f.sni.empty() && p.protocol == 6 && p.dst_port == 443 &&
            p.payload_length > 5) {
            const uint8_t* payload = pkt.data.data() + p.payload_offset;
            auto sni = SNIExtractor::extract(payload, p.payload_length);
            if (sni) f.sni = *sni;
        }
    }

    std::cout << "[Detected domains]\n";
    for (const auto& [t, f] : flows) {
        if (!f.sni.empty())
            std::cout << "  " << t.src_ip << ":" << t.src_port
                      << " -> " << f.sni << "\n";
    }

    std::cout << "\nTotal packets: " << total
              << " | Unique flows: " << flows.size() << "\n";
    return 0;
}
