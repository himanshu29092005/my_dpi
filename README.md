# DPI Engine: Deep Packet Inspection in C++17

A network traffic analyzer that reads `.pcap` captures, identifies which application each connection belongs to (YouTube, Facebook, GitHub, ...) **even for encrypted HTTPS traffic**, applies blocking rules, and writes a filtered capture plus a report.

**Live demo:** https://APNA-LINK.onrender.com
(Upload a classic `.pcap` file, pick what to block, download the filtered result. The free-tier host may take up to a minute to wake up on the first visit.)

> Architecture inspired by [perryvegehan/Packet_analyzer](https://github.com/perryvegehan/Packet_analyzer). This is my own implementation, not a fork.

## What it does

- Parses PCAP files and decodes **Ethernet -> IPv4 -> TCP/UDP** headers byte by byte (no libpcap, no external libraries)
- Extracts the domain name from the **TLS Client Hello (SNI)**, which is sent in plaintext before encryption starts
- Classifies traffic into apps: 16 services by domain (Google, YouTube, Facebook, Instagram, Twitter, Netflix, TikTok, Spotify, Discord, GitHub, Zoom, Telegram, Microsoft, Apple, Amazon, Cloudflare), plus DNS and HTTP by port
- Tracks **bidirectional flows** using a normalized 5-tuple key
- Blocks by **app**, **domain substring** or **source IP**, at flow level
- Multi-threaded pipeline with flow-hash dispatch and thread-safe queues
- Web UI (Flask) and Docker image for deployment

## Architecture

```
                    +-------------------+
   input.pcap  -->  |  Reader (main)    |
                    |  parse + hash(flow)|
                    +---------+---------+
                              |  hash(5-tuple) % N
          +-------------------+-------------------+
          v                   v                   v
    +-----------+       +-----------+       +-----------+
    | Worker 0  |       | Worker 1  |  ...  | Worker N-1|
    | own flow  |       | own flow  |       | own flow  |
    | table     |       | table     |       | table     |
    | SNI+rules |       | SNI+rules |       | SNI+rules |
    +-----+-----+       +-----+-----+       +-----+-----+
          |                   |                   |
          +-------------------+-------------------+
                              v
                    +-------------------+
                    |  Output queue     |
                    +---------+---------+
                              v
                    +-------------------+
                    |  Writer thread    |  -->  output.pcap
                    +-------------------+
```

**Key design decisions**

1. **Same flow, same worker.** The dispatcher hashes the flow key, so every packet of a connection reaches the same worker. The Client Hello and the later data packets therefore share one flow state (SNI, app, blocked flag).
2. **No locks on flow tables.** Each worker owns its flow table exclusively. Threads communicate only through thread-safe queues (mutex + condition variable).
3. **Direction-independent flow key.** The smaller `(ip, port)` pair is always stored first, so `A->B` and `B->A` map to the same flow. This is what lets a block decision cover server replies too.
4. **Flow-level blocking.** The app is unknown until the Client Hello arrives. At that point the flow is marked blocked, and that packet and all later packets of the flow are dropped.

## Project structure

```
include/   pcap_reader.h  pcap_writer.h  packet_parser.h  sni_extractor.h
           types.h  flow_key.h  thread_safe_queue.h
src/       pcap_reader.cpp  pcap_writer.cpp  packet_parser.cpp  sni_extractor.cpp
           main.cpp      (single-threaded version)
           main_mt.cpp   (multi-threaded version)
web/       app.py        (Flask upload UI)
Dockerfile
```

## Build and run

Requires a C++17 compiler (g++). No other dependencies.

```bash
# Single-threaded
g++ -std=c++17 -O2 -I include src/main.cpp src/pcap_reader.cpp src/pcap_writer.cpp \
    src/packet_parser.cpp src/sni_extractor.cpp -o dpi

# Multi-threaded
g++ -std=c++17 -O2 -pthread -I include src/main_mt.cpp src/pcap_reader.cpp \
    src/pcap_writer.cpp src/packet_parser.cpp src/sni_extractor.cpp -o dpi_mt
```

```bash
./dpi_mt input.pcap output.pcap --threads 4 \
    --block-app YouTube --block-domain tiktok --block-ip 192.168.1.50
```

| Option | Meaning |
|---|---|
| `--threads N` | Number of worker threads (multi-threaded build only) |
| `--block-app NAME` | Block an app, e.g. `YouTube` |
| `--block-domain TEXT` | Block any SNI containing this text |
| `--block-ip IP` | Block traffic from this source IP |

**Web UI / Docker**

```bash
docker build -t dpi-web .
docker run --rm -p 8000:8000 dpi-web
```
Then open `http://localhost:8000`.

## Sample output

Run on a 77-packet test capture with YouTube, TikTok and one source IP blocked:

```
=== REPORT (4 threads) ===
Total: 77 | Forwarded: 70 | Dropped: 7

App breakdown (packets):
  Amazon: 4
  DNS: 4
  Facebook: 4
  GitHub: 4
  TikTok: 4  (BLOCKED)
  Unknown: 5  (BLOCKED)
  YouTube: 4  (BLOCKED)
  ...

Packets per worker:
  Worker 0: 23
  Worker 1: 18
  Worker 2: 20
  Worker 3: 16

Unique flows: 27
```

Multi-threaded and single-threaded builds produce identical forwarded/dropped counts and flow totals on this capture.

## How SNI extraction works

HTTPS is encrypted, but the first message of the handshake (Client Hello) is not, because the key exchange has not happened yet. It contains the requested hostname:

```
TLS record (0x16) -> Handshake type 0x01 (Client Hello)
  -> skip version, random, session ID, cipher suites, compression
  -> walk the extensions list
  -> extension type 0x0000 (SNI) -> hostname
```
Every length field is bounds-checked, so malformed packets are ignored instead of crashing the parser.

## Limitations

- IPv4 only; no IPv6
- Classic little-endian PCAP only (not pcapng). In Wireshark use *Save As -> pcap*
- No TCP reassembly: the SNI is read only if the Client Hello fits in one packet
- QUIC / HTTP3 (UDP 443) is not inspected
- TLS Encrypted Client Hello hides the SNI, so such flows stay unclassified
- The first packets of a connection (handshake) are forwarded before the app is known
- Output packet order across different flows may differ from the input
- Domain matching is by substring, so it can over-match (e.g. a domain that merely contains "apple")

## Possible next steps

- TCP stream reassembly for fragmented Client Hellos
- QUIC Initial packet parsing
- Throughput benchmarks on large captures
- JSON report output

## Author

Himanshu, [GitHub](https://github.com/himanshu29092005)
