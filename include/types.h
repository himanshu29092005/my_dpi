#pragma once
#include <string>
#include <cstdint>
#include <functional>

struct FiveTuple {
    std::string src_ip, dst_ip;
    uint16_t src_port = 0, dst_port = 0;
    uint8_t protocol = 0;

    bool operator==(const FiveTuple& o) const {
        return src_ip == o.src_ip && dst_ip == o.dst_ip &&
               src_port == o.src_port && dst_port == o.dst_port &&
               protocol == o.protocol;
    }
};

struct FiveTupleHash {
    size_t operator()(const FiveTuple& t) const {
        size_t h = std::hash<std::string>()(t.src_ip);
        h = h * 31 + std::hash<std::string>()(t.dst_ip);
        h = h * 31 + t.src_port;
        h = h * 31 + t.dst_port;
        h = h * 31 + t.protocol;
        return h;
    }
};

struct Flow {
    int packets = 0;
    size_t bytes = 0;
    std::string sni;
};
