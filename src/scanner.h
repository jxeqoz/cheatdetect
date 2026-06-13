#pragma once
#include <cstdint>
#include <string>
#include <vector>

struct Verdict {
    int score = 0;
    std::string level;
    std::vector<std::string> reasons;
};

struct ProcHit {
    uint32_t pid = 0;
    std::wstring path;
    Verdict verdict;
};

Verdict ScoreFile(const std::wstring& path);
Verdict ScoreBuffer(const std::vector<uint8_t>& buf);
std::vector<ProcHit> ScanProcesses(int minScore, int* scanned = nullptr);
