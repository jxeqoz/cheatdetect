#pragma once
#include <cstdint>
#include <string>
#include <vector>

struct MemFinding {
    uint32_t pid = 0;
    std::wstring image;
    int score = 0;
    std::vector<std::string> reasons;
};

MemFinding DeepInspect(uint32_t pid);
