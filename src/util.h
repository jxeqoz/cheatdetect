#pragma once
#include <cstdint>
#include <string>
#include <vector>

namespace util {

std::string ToLower(std::string s);
std::wstring ToLowerW(std::wstring s);
std::string Narrow(const std::wstring& w);
std::wstring Widen(const std::string& s);

bool ReadFileBytes(const std::wstring& path, std::vector<uint8_t>& out);
std::string Sha256Hex(const uint8_t* data, size_t len);

bool BufferContains(const std::vector<uint8_t>& buf, const char* needle);

}
