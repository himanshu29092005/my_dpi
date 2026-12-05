#include <iostream>
#include <unordered_map>
#include <unordered_set>
#include <vector>
#include <map>
#include <tuple>
#include <string>
#include "pcap_reader.h"
#include "pcap_writer.h"
#include "packet_parser.h"
#include "sni_extractor.h"
#include "types.h"

// Dono directions ki ek hi key: chhota (ip,port) hamesha pehle
static FiveTuple makeKey(const ParsedPacket& p) {
    FiveTuple t;
    t.src_ip = p.src_ip;   t.dst_ip = p.dst_ip;
    t.src_port = p.src_port; t.dst_port = p.dst_port;
    t.protocol = p.protocol;
    if (std::tie(t.src_ip, t.src_port) > std::tie(t.dst_ip, t.dst_port)) {
        std::swap(t.src_ip, t.dst_ip);
        std::swap(t.src_port, t.dst_port);
    }
    return t;
}

int main(int argc, char* argv[]) {
    if (argc < 3) {
        std::cout << "Usage: ./dpi in.pcap out.pcap "
                     "[--block-app NAME] [--block-domain TEXT] [--block-ip IP]\n";
        return 1;
    }

    std::unordered_set<std::string> blockedApps, blockedIps;
    std::vector<std::string> blockedDomains;
    for (int i = 3; i + 1 < argc; i += 2) {
        std::string opt = argv[i], val = argv[i + 1];
        if (opt == "--block-app") blockedApps.insert(toLower(val));
        else if (opt == "--block-ip") blockedIps.insert(val);
        else if (opt == "--block-domain") blockedDomains.push_back(toLower(val));
    }

    PcapReader reader;
    if (!reader.open(argv[1])) return 1;
    PcapWriter writer;
    if (!writer.open(argv[2])) return 1;

    std::unordered_map<FiveTuple, Flow, FiveTupleHash> flows;
    RawPacket pkt;
    int total = 0, forwarded = 0, dropped = 0;

    while (reader.readNextPacket(pkt)) {
        total++;
        ParsedPacket p;
        if (!PacketParser::parse(pkt, p)) {      // samajh nahi aaya toh forward
            writer.writePacket(pkt);
            forwarded++;
            continue;
        }

        Flow& f = flows[makeKey(p)];
        f.packets++;
        f.bytes += pkt.data.size();

        // 1) Client Hello se domain aur app
        if (f.sni.empty() && p.protocol == 6 && p.dst_port == 443 &&
            p.payload_length > 5) {
            auto sni = SNIExtractor::extract(pkt.data.data() + p.payload_offset,
                                             p.payload_length);
            if (sni) {
                f.sni = *sni;
                f.app = sniToApp(*sni);
            }
        }

        // 2) Port se basic guess
        if (f.app == AppType::UNKNOWN) {
            if (p.protocol == 17 && (p.dst_port == 53 || p.src_port == 53))
                f.app = AppType::DNS;
            else if (p.protocol == 6 && (p.dst_port == 80 || p.src_port == 80))
                f.app = AppType::HTTP;
        }

        // 3) Rules check
        if (!f.blocked) {
            if (blockedIps.count(p.src_ip)) {
                f.blocked = true;
            } else if (f.app != AppType::UNKNOWN &&
                       blockedApps.count(toLower(appName(f.app)))) {
                f.blocked = true;
            } else if (!f.sni.empty()) {
                std::string low = toLower(f.sni);
                for (const auto& d : blockedDomains)
                    if (low.find(d) != std::string::npos) f.blocked = true;
            }
        }

        // 4) Forward ya drop
        if (f.blocked) {
            dropped++;
        } else {
            writer.writePacket(pkt);
            forwarded++;
        }
    }
    writer.close();

    // Report
    std::map<std::string, int> appPackets;
    std::map<std::string, bool> appBlocked;
    for (const auto& kv : flows) {
        const Flow& f = kv.second;
        std::string n = appName(f.app);
        appPackets[n] += f.packets;
        if (f.blocked) appBlocked[n] = true;
    }

    std::cout << "=== REPORT ===\n";
    std::cout << "Total: " << total << " | Forwarded: " << forwarded
              << " | Dropped: " << dropped << "\n\n";
    std::cout << "App breakdown (packets):\n";
    for (const auto& kv : appPackets) {
        std::cout << "  " << kv.first << ": " << kv.second;
        if (appBlocked[kv.first]) std::cout << "  (BLOCKED)";
        std::cout << "\n";
    }
    std::cout << "\nUnique flows: " << flows.size() << "\n";
    return 0;
}
