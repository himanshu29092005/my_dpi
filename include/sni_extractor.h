#pragma once
#include <cstdint>
#include <cstddef>
#include <optional>
#include <string>

class SNIExtractor {
public:
    static std::optional<std::string> extract(const uint8_t* payload, size_t length);
};
