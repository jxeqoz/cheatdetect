#include "util.h"
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <bcrypt.h>
#include <algorithm>
#include <cctype>
#include <cstdio>
#include <fstream>

#pragma comment(lib, "bcrypt.lib")

namespace util {

std::string ToLower(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}

std::wstring ToLowerW(std::wstring s) {
    std::transform(s.begin(), s.end(), s.begin(),
                   [](wchar_t c) { return static_cast<wchar_t>(::towlower(c)); });
    return s;
}

std::string Narrow(const std::wstring& w) {
    if (w.empty()) return {};
    int n = ::WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), nullptr, 0, nullptr, nullptr);
    std::string out(n, '\0');
    ::WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), out.data(), n, nullptr, nullptr);
    return out;
}

std::wstring Widen(const std::string& s) {
    if (s.empty()) return {};
    int n = ::MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), nullptr, 0);
    std::wstring out(n, L'\0');
    ::MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), out.data(), n);
    return out;
}

bool ReadFileBytes(const std::wstring& path, std::vector<uint8_t>& out) {
    std::ifstream f(path, std::ios::binary | std::ios::ate);
    if (!f) return false;
    std::streamoff sz = f.tellg();
    if (sz <= 0) return false;
    out.resize(static_cast<size_t>(sz));
    f.seekg(0);
    f.read(reinterpret_cast<char*>(out.data()), sz);
    return static_cast<bool>(f);
}

std::string Sha256Hex(const uint8_t* data, size_t len) {
    BCRYPT_ALG_HANDLE alg = nullptr;
    if (::BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) != 0)
        return {};
    DWORD objLen = 0, cb = 0, hashLen = 0;
    ::BCryptGetProperty(alg, BCRYPT_OBJECT_LENGTH, (PUCHAR)&objLen, sizeof(objLen), &cb, 0);
    ::BCryptGetProperty(alg, BCRYPT_HASH_LENGTH, (PUCHAR)&hashLen, sizeof(hashLen), &cb, 0);
    std::vector<uint8_t> obj(objLen), digest(hashLen);
    BCRYPT_HASH_HANDLE h = nullptr;
    std::string hex;
    if (::BCryptCreateHash(alg, &h, obj.data(), objLen, nullptr, 0, 0) == 0) {
        ::BCryptHashData(h, (PUCHAR)data, (ULONG)len, 0);
        if (::BCryptFinishHash(h, digest.data(), hashLen, 0) == 0) {
            static const char* k = "0123456789abcdef";
            hex.reserve(hashLen * 2);
            for (uint8_t b : digest) {
                hex.push_back(k[b >> 4]);
                hex.push_back(k[b & 0xf]);
            }
        }
        ::BCryptDestroyHash(h);
    }
    ::BCryptCloseAlgorithmProvider(alg, 0);
    return hex;
}

bool BufferContains(const std::vector<uint8_t>& buf, const char* needle) {
    size_t nl = std::char_traits<char>::length(needle);
    if (nl == 0 || buf.size() < nl) return false;
    auto it = std::search(buf.begin(), buf.end(), needle, needle + nl);
    return it != buf.end();
}

}
