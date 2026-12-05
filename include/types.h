#pragma once
#include <string>
#include <cstdint>
#include <functional>
#include <algorithm>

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

enum class AppType {
    UNKNOWN, HTTP, HTTPS, DNS, GOOGLE, YOUTUBE, FACEBOOK, INSTAGRAM,
    TWITTER, NETFLIX, TIKTOK, SPOTIFY, DISCORD, GITHUB, ZOOM,
    TELEGRAM, MICROSOFT, APPLE, AMAZON, CLOUDFLARE
};

inline std::string appName(AppType a) {
    switch (a) {
        case AppType::HTTP: return "HTTP";
        case AppType::HTTPS: return "HTTPS";
        case AppType::DNS: return "DNS";
        case AppType::GOOGLE: return "Google";
        case AppType::YOUTUBE: return "YouTube";
        case AppType::FACEBOOK: return "Facebook";
        case AppType::INSTAGRAM: return "Instagram";
        case AppType::TWITTER: return "Twitter";
        case AppType::NETFLIX: return "Netflix";
        case AppType::TIKTOK: return "TikTok";
        case AppType::SPOTIFY: return "Spotify";
        case AppType::DISCORD: return "Discord";
        case AppType::GITHUB: return "GitHub";
        case AppType::ZOOM: return "Zoom";
        case AppType::TELEGRAM: return "Telegram";
        case AppType::MICROSOFT: return "Microsoft";
        case AppType::APPLE: return "Apple";
        case AppType::AMAZON: return "Amazon";
        case AppType::CLOUDFLARE: return "Cloudflare";
        default: return "Unknown";
    }
}

inline std::string toLower(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(),
                   [](unsigned char c) { return std::tolower(c); });
    return s;
}

inline AppType sniToApp(const std::string& raw) {
    std::string s = toLower(raw);
    auto has = [&](const char* k) { return s.find(k) != std::string::npos; };
    if (has("youtube")) return AppType::YOUTUBE;
    if (has("google")) return AppType::GOOGLE;
    if (has("instagram")) return AppType::INSTAGRAM;
    if (has("facebook")) return AppType::FACEBOOK;
    if (has("twitter")) return AppType::TWITTER;
    if (has("netflix")) return AppType::NETFLIX;
    if (has("tiktok")) return AppType::TIKTOK;
    if (has("spotify")) return AppType::SPOTIFY;
    if (has("discord")) return AppType::DISCORD;
    if (has("github")) return AppType::GITHUB;
    if (has("zoom")) return AppType::ZOOM;
    if (has("telegram")) return AppType::TELEGRAM;
    if (has("microsoft")) return AppType::MICROSOFT;
    if (has("apple")) return AppType::APPLE;
    if (has("amazon")) return AppType::AMAZON;
    if (has("cloudflare")) return AppType::CLOUDFLARE;
    return AppType::HTTPS;
}

struct Flow {
    int packets = 0;
    size_t bytes = 0;
    std::string sni;
    AppType app = AppType::UNKNOWN;
    bool blocked = false;
};
