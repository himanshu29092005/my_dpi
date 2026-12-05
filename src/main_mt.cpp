#include <iostream>
#include <unordered_map>
#include <unordered_set>
#include <vector>
#include <map>
#include <string>
#include <thread>
#include <atomic>
#include <functional>
#include <algorithm>
#include "pcap_reader.h"
#include "pcap_writer.h"
#include "packet_parser.h"
#include "sni_extractor.h"
#include "types.h"
#include "flow_key.h"
#include "thread_safe_queue.h"

struct Job {
    RawPacket pkt;
    ParsedPacket p;
};

struct Rules {
    std::unordered_set<std::string> apps, ips;
    std::vector<std::string> domains;
};

using FlowMap = std::unordered_map<FiveTuple, Flow, FiveTupleHash>;

static void classify(const Job& job, Flow& f) {
    const ParsedPacket& p = job.p;
    if (f.sni.empty() && p.protocol == 6 && p.dst_port == 443 &&
        p.payload_length > 5) {
        auto sni = SNIExtractor::extract(job.pkt.data.data() + p.payload_offset,
                                         p.payload_length);
        if (sni) {
            f.sni = *sni;
            f.app = sniToApp(*sni);
        }
    }
    if (f.app == AppType::UNKNOWN) {
        if (p.protocol == 17 && (p.dst_port == 53 || p.src_port == 53))
            f.app = AppType::DNS;
        else if (p.protocol == 6 && (p.dst_port == 80 || p.src_port == 80))
            f.app = AppType::HTTP;
    }
}

static void applyRules(const ParsedPacket& p, Flow& f, const Rules& r) {
    if (f.blocked) return;
    if (r.ips.count(p.src_ip)) { f.blocked = true; return; }
    if (f.app != AppType::UNKNOWN && r.apps.count(toLower(appName(f.app)))) {
        f.blocked = true;
        return;
    }
    if (!f.sni.empty()) {
        std::string low = toLower(f.sni);
        for (const auto& d : r.domains)
            if (low.find(d) != std::string::npos) { f.blocked = true; return; }
    }
}

static void worker(TSQueue<Job>& in, TSQueue<RawPacket>& out, const Rules& rules,
                   FlowMap& flows, long& processed,
                   std::atomic<long>& forwarded, std::atomic<long>& dropped) {
    while (auto job = in.pop()) {
        processed++;
        Flow& f = flows[makeKey(job->p)];
        f.packets++;
        f.bytes += job->pkt.data.size();
        classify(*job, f);
        applyRules(job->p, f, rules);
        if (f.blocked) {
            dropped++;
        } else {
            forwarded++;
            out.push(std::move(job->pkt));
        }
    }
}

int main(int argc, char* argv[]) {
    if (argc < 3) {
        std::cout << "Usage: ./dpi_mt in.pcap out.pcap [--threads N] "
                     "[--block-app NAME] [--block-domain TEXT] [--block-ip IP]\n";
        return 1;
    }

    Rules rules;
    int nThreads = 4;
    for (int i = 3; i + 1 < argc; i += 2) {
        std::string opt = argv[i], val = argv[i + 1];
        if (opt == "--block-app") rules.apps.insert(toLower(val));
        else if (opt == "--block-ip") rules.ips.insert(val);
        else if (opt == "--block-domain") rules.domains.push_back(toLower(val));
        else if (opt == "--threads") nThreads = std::max(1, std::stoi(val));
    }

    PcapReader reader;
    if (!reader.open(argv[1])) return 1;
    PcapWriter writer;
    if (!writer.open(argv[2])) return 1;

    std::vector<TSQueue<Job>> queues(nThreads);
    TSQueue<RawPacket> outQ;
    std::vector<FlowMap> flows(nThreads);
    std::vector<long> processed(nThreads, 0);
    std::atomic<long> forwarded{0}, dropped{0};
    long total = 0;

    // Writer thread
    std::thread writerThread([&] {
        while (auto pkt = outQ.pop()) writer.writePacket(*pkt);
    });

    // Worker threads
    std::vector<std::thread> workers;
    for (int i = 0; i < nThreads; i++) {
        workers.emplace_back(worker, std::ref(queues[i]), std::ref(outQ),
                             std::cref(rules), std::ref(flows[i]),
                             std::ref(processed[i]),
                             std::ref(forwarded), std::ref(dropped));
    }

    // Reader (main thread): packet padho, flow hash se worker chuno
    RawPacket pkt;
    FiveTupleHash hasher;
    while (reader.readNextPacket(pkt)) {
        total++;
        ParsedPacket p;
        if (!PacketParser::parse(pkt, p)) {
            forwarded++;
            outQ.push(pkt);
            continue;
        }
        size_t idx = hasher(makeKey(p)) % static_cast<size_t>(nThreads);
        queues[idx].push(Job{std::move(pkt), p});
    }

    // Shutdown: pehle input queues band, workers khatam, phir writer
    for (auto& q : queues) q.close();
    for (auto& t : workers) t.join();
    outQ.close();
    writerThread.join();
    writer.close();
    reader.close();

    // Report
    std::map<std::string, int> appPackets;
    std::map<std::string, bool> appBlocked;
    size_t flowCount = 0;
    for (const auto& fm : flows) {
        flowCount += fm.size();
        for (const auto& kv : fm) {
            std::string n = appName(kv.second.app);
            appPackets[n] += kv.second.packets;
            if (kv.second.blocked) appBlocked[n] = true;
        }
    }

    std::cout << "=== REPORT (" << nThreads << " threads) ===\n";
    std::cout << "Total: " << total << " | Forwarded: " << forwarded
              << " | Dropped: " << dropped << "\n\n";
    std::cout << "App breakdown (packets):\n";
    for (const auto& kv : appPackets) {
        std::cout << "  " << kv.first << ": " << kv.second;
        if (appBlocked[kv.first]) std::cout << "  (BLOCKED)";
        std::cout << "\n";
    }
    std::cout << "\nPackets per worker:\n";
    for (int i = 0; i < nThreads; i++)
        std::cout << "  Worker " << i << ": " << processed[i] << "\n";
    std::cout << "\nUnique flows: " << flowCount << "\n";
    return 0;
}
