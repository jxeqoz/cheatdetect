#pragma once
#include <cstdint>
#include <string>
#include <vector>

struct HandleHit {
    uint32_t pid = 0;
    std::wstring image;
    uint32_t access = 0;
    bool read = false;
    bool write = false;
};

std::vector<HandleHit> ScanMemoryHandles(uint32_t targetPid);
uint32_t FindPidByName(const std::wstring& exeName);
