#pragma once
#include <tuple>
#include <utility>
#include "types.h"
#include "packet_parser.h"

inline FiveTuple makeKey(const ParsedPacket& p) {
    FiveTuple t;
    t.src_ip = p.src_ip;     t.dst_ip = p.dst_ip;
    t.src_port = p.src_port; t.dst_port = p.dst_port;
    t.protocol = p.protocol;
    if (std::tie(t.src_ip, t.src_port) > std::tie(t.dst_ip, t.dst_port)) {
        std::swap(t.src_ip, t.dst_ip);
        std::swap(t.src_port, t.dst_port);
    }
    return t;
}
