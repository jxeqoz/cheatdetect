#include "scanner.h"
#include "overlay.h"
#include "handles.h"
#include "memscan.h"
#include "util.h"
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <unordered_set>
#include <vector>

namespace {

bool g_verbose = false;

void Color(int c) { ::SetConsoleTextAttribute(::GetStdHandle(STD_OUTPUT_HANDLE), (WORD)c); }

bool ArgVal(int argc, wchar_t** argv, const wchar_t* key, std::wstring& out) {
    for (int i = 1; i < argc - 1; ++i)
        if (::lstrcmpiW(argv[i], key) == 0) {
            out = argv[i + 1];
            return true;
        }
    return false;
}

bool HasFlag(int argc, wchar_t** argv, const wchar_t* key) {
    for (int i = 1; i < argc; ++i)
        if (::lstrcmpiW(argv[i], key) == 0) return true;
    return false;
}

std::string Base(const std::wstring& p) {
    size_t s = p.find_last_of(L"\\/");
    return util::Narrow(s == std::wstring::npos ? p : p.substr(s + 1));
}

std::string Stamp() {
    SYSTEMTIME st;
    ::GetLocalTime(&st);
    char b[16];
    std::snprintf(b, sizeof(b), "%02d:%02d:%02d", st.wHour, st.wMinute, st.wSecond);
    return b;
}

struct Ev {
    std::string key;
    int color;
    std::string line;
};

std::vector<Ev> Gather(const std::wstring& game, bool runtime, int threshold, int* scanned) {
    std::vector<Ev> out;
    for (auto& h : ScanProcesses(threshold, scanned)) {
        std::string line = h.verdict.level + "  pid=" + std::to_string(h.pid) +
                           "  score=" + std::to_string(h.verdict.score) + "  " + Base(h.path);
        MemFinding mf = DeepInspect(h.pid);
        if (mf.score > 0) line += "  [mem " + std::to_string(mf.score) + "]";
        int c = h.verdict.score >= 90 ? 12 : (h.verdict.score >= 60 ? 14 : 13);
        out.push_back({"P" + std::to_string(h.pid), c, std::move(line)});
    }
    if (runtime) {
        for (auto& o : ScanOverlays()) {
            std::string line = "OVERLAY   pid=" + std::to_string(o.pid) + "  " +
                               std::to_string(o.width) + "x" + std::to_string(o.height) + "  " +
                               Base(o.image);
            out.push_back({"O" + std::to_string(o.pid), 14, std::move(line)});
        }
        if (!game.empty()) {
            uint32_t g = FindPidByName(game);
            if (g) {
                MemFinding mf = DeepInspect(g);
                if (mf.score >= 30)
                    out.push_back({"I" + std::to_string(g), 12,
                                   "INJECTED  in " + Base(game) + " pid=" + std::to_string(g) +
                                       "  score=" + std::to_string(mf.score)});
                for (auto& hh : ScanMemoryHandles(g))
                    out.push_back({"H" + std::to_string(hh.pid), 12,
                                   "MEM-READ  game by pid=" + std::to_string(hh.pid) + "  " +
                                       Base(hh.image)});
            }
        }
    }
    return out;
}

void PrintEv(const Ev& e) {
    Color(8);
    std::printf("[%s] ", Stamp().c_str());
    Color(e.color);
    std::printf("%s\n", e.line.c_str());
    Color(7);
}

void Summary(int scanned, int threats) {
    Color(threats ? 12 : 10);
    if (threats)
        std::printf("[%s] scanned %d procs - %d THREAT\n", Stamp().c_str(), scanned, threats);
    else
        std::printf("[%s] scanned %d procs - clean\n", Stamp().c_str(), scanned);
    Color(7);
}

void OnceClean(const std::wstring& game, bool runtime, int threshold) {
    int scanned = 0;
    auto evs = Gather(game, runtime, threshold, &scanned);
    for (auto& e : evs) PrintEv(e);
    Summary(scanned, (int)evs.size());
}

void WatchClean(const std::wstring& game, int sec, bool runtime, int threshold) {
    Color(8);
    std::printf("monitoring every %ds - detect-only. Ctrl+C to stop.\n", sec);
    Color(7);
    std::unordered_set<std::string> seen;
    for (;;) {
        int scanned = 0;
        auto evs = Gather(game, runtime, threshold, &scanned);
        std::unordered_set<std::string> now;
        for (auto& e : evs) {
            now.insert(e.key);
            if (!seen.count(e.key)) PrintEv(e);
        }
        for (auto& k : seen)
            if (!now.count(k)) {
                Color(8);
                std::printf("[%s] cleared   %s\n", Stamp().c_str(), k.c_str());
                Color(7);
            }
        seen = std::move(now);
        Summary(scanned, (int)evs.size());
        ::Sleep(sec * 1000);
    }
}

void VerdictVerbose(const Verdict& v) {
    int c = v.level == "CRITICAL" ? 12 : (v.level == "HIGH" ? 14 : (v.level == "SUSPECT" ? 13 : 8));
    Color(c);
    std::printf("  [%s] score=%d\n", v.level.c_str(), v.score);
    Color(7);
    for (auto& r : v.reasons) std::printf("     - %s\n", r.c_str());
}

void ScanVerbose(const std::wstring& game, bool runtime) {
    std::printf("[*] static scan...\n");
    auto hits = ScanProcesses(35);
    if (hits.empty()) {
        Color(10);
        std::printf("    no suspicious images.\n");
        Color(7);
    }
    for (auto& h : hits) {
        std::printf("\n  PID %u  %s\n", h.pid, util::Narrow(h.path).c_str());
        VerdictVerbose(h.verdict);
        MemFinding m = DeepInspect(h.pid);
        if (!m.reasons.empty()) {
            std::printf("     mem-score=%d\n", m.score);
            for (auto& r : m.reasons) std::printf("       ~ %s\n", r.c_str());
        }
    }
    if (!runtime) return;
    std::printf("\n[*] overlay scan...\n");
    auto ov = ScanOverlays();
    if (ov.empty()) std::printf("    none.\n");
    for (auto& o : ov)
        std::printf("  OVERLAY PID %u %ldx%ld %s\n", o.pid, o.width, o.height,
                    util::Narrow(o.image).c_str());
    if (!game.empty()) {
        uint32_t pid = FindPidByName(game);
        std::printf("\n[*] in-game injection + handle scan (%s)...\n", util::Narrow(game).c_str());
        if (!pid) {
            std::printf("    target not running.\n");
        } else {
            MemFinding mf = DeepInspect(pid);
            if (mf.score >= 30)
                for (auto& r : mf.reasons) std::printf("  INJECTED ~ %s\n", r.c_str());
            else
                std::printf("    no injection markers.\n");
            auto hh = ScanMemoryHandles(pid);
            for (auto& h : hh)
                std::printf("  MEM-ACCESS pid %u access=0x%08x %s\n", h.pid, h.access,
                            util::Narrow(h.image).c_str());
        }
    }
}

void WatchVerbose(const std::wstring& game, int sec, bool runtime) {
    unsigned cycle = 0;
    for (;;) {
        Color(11);
        std::printf("\n===== scan #%u  %s =====\n", ++cycle, Stamp().c_str());
        Color(7);
        ScanVerbose(game, runtime);
        ::Sleep(sec * 1000);
    }
}

}

int wmain(int argc, wchar_t** argv) {
    ::setvbuf(stdout, nullptr, _IONBF, 0);
    g_verbose = HasFlag(argc, argv, L"--verbose");

    std::wstring file, game, ival;
    if (ArgVal(argc, argv, L"--scan-file", file)) {
        Verdict v = ScoreFile(file);
        if (g_verbose) {
            std::printf("[file] %s\n", util::Narrow(file).c_str());
            VerdictVerbose(v);
        } else {
            int c = v.level == "CRITICAL" ? 12 : (v.level == "HIGH" ? 14 : (v.level == "SUSPECT" ? 13 : 10));
            Color(c);
            std::printf("%s  score=%d  %s\n", v.level.c_str(), v.score, Base(file).c_str());
            Color(7);
        }
        return 0;
    }

    ArgVal(argc, argv, L"--game", game);
    bool runtime = !HasFlag(argc, argv, L"--no-runtime");

    int sec = 5;
    if (ArgVal(argc, argv, L"--watch", ival)) {
        int v = ::_wtoi(ival.c_str());
        if (v >= 1 && v <= 3600) sec = v;
    }

    if (HasFlag(argc, argv, L"--once")) {
        if (g_verbose) ScanVerbose(game, runtime);
        else OnceClean(game, runtime, 35);
        return 0;
    }

    if (g_verbose) WatchVerbose(game, sec, runtime);
    else WatchClean(game, sec, runtime, 35);
    return 0;
}
