#pragma once
#include <cstdint>
#include <string>
#include <vector>

struct PeInfo {
    bool valid = false;
    bool is64 = false;
    std::vector<std::string> imports;
    std::vector<std::string> sections;
    std::string entrySection;
    bool requireAdmin = false;
};

PeInfo ParsePe(const std::vector<uint8_t>& buf);
