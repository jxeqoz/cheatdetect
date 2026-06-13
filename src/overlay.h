#pragma once
#include <cstdint>
#include <string>
#include <vector>

struct OverlayHit {
    uint32_t pid = 0;
    std::wstring image;
    std::wstring title;
    long width = 0;
    long height = 0;
};

std::vector<OverlayHit> ScanOverlays();
