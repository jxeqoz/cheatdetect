#include "scanner.h"
#include "pe.h"
#include "util.h"
#include "../include/signature.h"
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <tlhelp32.h>
#include <algorithm>
#include <unordered_set>

namespace {

bool Has(const std::unordered_set<std::string>& s, std::string_view v) {
    return s.find(std::string(v)) != s.end();
}

void Level(Verdict& v) {
    if (v.score >= 90) v.level = "CRITICAL";
    else if (v.score >= 60) v.level = "HIGH";
    else if (v.score >= 35) v.level = "SUSPECT";
    else v.level = "CLEAN";
}

}

Verdict ScoreBuffer(const std::vector<uint8_t>& buf) {
    Verdict v;

    if (buf.size() == sig::kSampleSize) {
        std::string h = util::Sha256Hex(buf.data(), buf.size());
        if (h == sig::kSampleSha256) {
            v.score = 100;
            v.reasons.emplace_back("exact SHA256 match");
            Level(v);
            return v;
        }
    }

    PeInfo pe = ParsePe(buf);
    if (!pe.valid) return v;

    std::unordered_set<std::string> imp(pe.imports.begin(), pe.imports.end());
    std::unordered_set<std::string> secs(pe.sections.begin(), pe.sections.end());

    size_t known = 0;
    for (auto s : sig::kImports)
        if (Has(imp, s)) ++known;
    if (known == sig::kImports.size() && imp.size() <= sig::kImports.size() + 4) {
        v.score += 70;
        v.reasons.emplace_back("import set matches sample fingerprint");
    } else if (known >= sig::kImports.size() - 3) {
        v.score += 45;
        v.reasons.emplace_back("import set near-match (" + std::to_string(known) + "/" +
                               std::to_string(sig::kImports.size()) + ")");
    }

    bool overlay = true;
    for (auto a : sig::kOverlayApis) overlay = overlay && Has(imp, a);
    if (overlay) {
        v.score += 35;
        v.reasons.emplace_back("DirectX/DWM overlay capability");
    }

    bool packet = Has(imp, sig::kPacketApi);
    bool wfp = Has(imp, sig::kWfpApi);
    if (packet) {
        v.score += 12;
        v.reasons.emplace_back("raw socket capture (WSARecv)");
    }
    if (wfp) {
        v.score += 12;
        v.reasons.emplace_back("WFP network filter (FwpmEngineOpen0)");
    }
    if (overlay && packet && wfp) {
        v.score += 20;
        v.reasons.emplace_back("overlay+packet+WFP combination");
    }

    int sp = 0;
    for (auto a : sig::kSelfProtectApis)
        if (Has(imp, a)) ++sp;
    if (sp >= 3) {
        v.score += 12;
        v.reasons.emplace_back("self-protection/anti-dump APIs");
    }

    bool shader = false;
    for (auto a : sig::kShaderApis)
        if (Has(imp, a)) shader = true;
    if (shader && overlay) {
        v.score += 8;
        v.reasons.emplace_back("runtime shader compilation");
    }

    if (Has(imp, sig::kDeviceApi)) {
        v.score += 6;
        v.reasons.emplace_back("device enumeration (HID/HWID)");
    }

    int relocs = 0;
    for (auto& s : pe.sections)
        if (s.rfind(".reloc", 0) == 0 && s != ".reloc") ++relocs;
    if (relocs >= 2) {
        v.score += 15;
        v.reasons.emplace_back("packer structure: " + std::to_string(relocs) + " extra .reloc sections");
    }
    if (Has(secs, ".arch")) {
        v.score += 8;
        v.reasons.emplace_back("packer marker section .arch");
    }
    if (!pe.entrySection.empty() && pe.entrySection != ".text") {
        v.score += 15;
        v.reasons.emplace_back("entry point outside .text (" + pe.entrySection + ")");
    }

    if (pe.requireAdmin) {
        v.score += 6;
        v.reasons.emplace_back("manifest requireAdministrator");
    }

    if (v.score > 100) v.score = 100;
    Level(v);
    return v;
}

Verdict ScoreFile(const std::wstring& path) {
    std::vector<uint8_t> buf;
    if (!util::ReadFileBytes(path, buf)) {
        Verdict v;
        v.reasons.emplace_back("unreadable");
        return v;
    }
    return ScoreBuffer(buf);
}

std::vector<ProcHit> ScanProcesses(int minScore, int* scanned) {
    std::vector<ProcHit> hits;
    if (scanned) *scanned = 0;
    HANDLE snap = ::CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return hits;

    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    DWORD self = ::GetCurrentProcessId();

    if (::Process32FirstW(snap, &pe)) {
        do {
            if (pe.th32ProcessID == self || pe.th32ProcessID <= 4) continue;
            HANDLE h = ::OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pe.th32ProcessID);
            if (!h) continue;
            wchar_t path[MAX_PATH];
            DWORD n = MAX_PATH;
            std::wstring full;
            if (::QueryFullProcessImageNameW(h, 0, path, &n)) full.assign(path, n);
            ::CloseHandle(h);
            if (full.empty()) continue;

            if (scanned) ++*scanned;
            Verdict v = ScoreFile(full);
            if (v.score >= minScore) {
                ProcHit hit;
                hit.pid = pe.th32ProcessID;
                hit.path = std::move(full);
                hit.verdict = std::move(v);
                hits.push_back(std::move(hit));
            }
        } while (::Process32NextW(snap, &pe));
    }
    ::CloseHandle(snap);
    std::sort(hits.begin(), hits.end(),
              [](const ProcHit& a, const ProcHit& b) { return a.verdict.score > b.verdict.score; });
    return hits;
}
