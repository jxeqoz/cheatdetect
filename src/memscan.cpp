#include "memscan.h"
#include "util.h"
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <tlhelp32.h>
#include <algorithm>
#include <vector>

using NTSTATUS = LONG;

namespace {

constexpr ULONG ThreadQuerySetWin32StartAddress = 9;
using NtQIT_t = NTSTATUS(NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);

struct ModRange {
    uintptr_t base;
    uintptr_t end;
};

std::vector<ModRange> ModuleRanges(DWORD pid, std::wstring& mainImage) {
    std::vector<ModRange> ranges;
    HANDLE snap = ::CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (snap == INVALID_HANDLE_VALUE) return ranges;
    MODULEENTRY32W me{};
    me.dwSize = sizeof(me);
    bool first = true;
    if (::Module32FirstW(snap, &me)) {
        do {
            uintptr_t b = reinterpret_cast<uintptr_t>(me.modBaseAddr);
            ranges.push_back({b, b + me.modBaseSize});
            if (first) {
                mainImage = me.szExePath;
                first = false;
            }
        } while (::Module32NextW(snap, &me));
    }
    ::CloseHandle(snap);
    return ranges;
}

bool Backed(const std::vector<ModRange>& mods, uintptr_t addr) {
    for (auto& m : mods)
        if (addr >= m.base && addr < m.end) return true;
    return false;
}

bool ExecProt(DWORD p) {
    return p & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY);
}

bool MemFind(const std::vector<uint8_t>& buf, size_t used, const char* needle) {
    size_t nl = std::char_traits<char>::length(needle);
    if (used < nl) return false;
    auto end = buf.begin() + used;
    return std::search(buf.begin(), end, needle, needle + nl) != end;
}

}

MemFinding DeepInspect(uint32_t pid) {
    MemFinding f;
    f.pid = pid;

    HANDLE proc = ::OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
    if (!proc) {
        proc = ::OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
        if (proc) {
            wchar_t path[MAX_PATH];
            DWORD n = MAX_PATH;
            if (::QueryFullProcessImageNameW(proc, 0, path, &n)) f.image.assign(path, n);
            ::CloseHandle(proc);
        }
        f.reasons.emplace_back("inaccessible (run elevated)");
        return f;
    }

    std::vector<ModRange> mods = ModuleRanges(pid, f.image);

    int rwx = 0, execPriv = 0;
    uintptr_t addr = 0;
    MEMORY_BASIC_INFORMATION mbi{};
    std::vector<uint8_t> rbuf;
    bool apiHit = false, fwpHit = false, overlayHit = false;
    size_t scanned = 0;
    const size_t kCap = 192ull * 1024 * 1024;

    while (::VirtualQueryEx(proc, reinterpret_cast<LPCVOID>(addr), &mbi, sizeof(mbi)) == sizeof(mbi)) {
        uintptr_t region = reinterpret_cast<uintptr_t>(mbi.BaseAddress);
        size_t rsz = mbi.RegionSize;

        if (mbi.State == MEM_COMMIT && mbi.Type == MEM_PRIVATE) {
            if (mbi.Protect == PAGE_EXECUTE_READWRITE) ++rwx;
            if (ExecProt(mbi.Protect)) ++execPriv;

            if (!(mbi.Protect & PAGE_GUARD) && (mbi.Protect & (PAGE_READWRITE | PAGE_READONLY |
                 PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY | PAGE_WRITECOPY))) {
                size_t want = rsz > (16ull << 20) ? (16ull << 20) : rsz;
                if (scanned < kCap) {
                    if (rbuf.size() < want) rbuf.resize(want);
                    SIZE_T got = 0;
                    if (::ReadProcessMemory(proc, mbi.BaseAddress, rbuf.data(), want, &got) && got) {
                        scanned += got;
                        if (!fwpHit && MemFind(rbuf, got, "FwpmEngineOpen0")) fwpHit = true;
                        if (!overlayHit && (MemFind(rbuf, got, "D3D11CreateDeviceAndSwapChain") ||
                                            MemFind(rbuf, got, "DwmExtendFrameIntoClientArea")))
                            overlayHit = true;
                        if (!apiHit && MemFind(rbuf, got, "CreateDXGIFactory") &&
                            MemFind(rbuf, got, "WSARecv"))
                            apiHit = true;
                    }
                }
            }
        }
        uintptr_t next = region + rsz;
        if (next <= addr) break;
        addr = next;
    }

    int unbacked = 0;
    auto ntqit = reinterpret_cast<NtQIT_t>(
        ::GetProcAddress(::GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationThread"));
    HANDLE tsnap = ::CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (tsnap != INVALID_HANDLE_VALUE && ntqit) {
        THREADENTRY32 te{};
        te.dwSize = sizeof(te);
        if (::Thread32First(tsnap, &te)) {
            do {
                if (te.th32OwnerProcessID != pid) continue;
                HANDLE th = ::OpenThread(THREAD_QUERY_INFORMATION, FALSE, te.th32ThreadID);
                if (!th) continue;
                PVOID start = nullptr;
                if (ntqit(th, ThreadQuerySetWin32StartAddress, &start, sizeof(start), nullptr) >= 0 &&
                    start) {
                    uintptr_t s = reinterpret_cast<uintptr_t>(start);
                    if (!mods.empty() && !Backed(mods, s)) ++unbacked;
                }
                ::CloseHandle(th);
            } while (::Thread32Next(tsnap, &te));
        }
    }
    if (tsnap != INVALID_HANDLE_VALUE) ::CloseHandle(tsnap);
    ::CloseHandle(proc);

    if (rwx > 0) {
        f.score += 35;
        f.reasons.emplace_back("RWX private memory regions: " + std::to_string(rwx));
    }
    if (execPriv > 0) {
        f.score += 20;
        f.reasons.emplace_back("executable non-image (manual-mapped) regions: " + std::to_string(execPriv));
    }
    if (unbacked > 0) {
        f.score += 30;
        f.reasons.emplace_back("threads with unbacked start address (injected): " + std::to_string(unbacked));
    }
    if (overlayHit) {
        f.score += 20;
        f.reasons.emplace_back("in-memory overlay API (D3D11/DWM)");
    }
    if (fwpHit) {
        f.score += 15;
        f.reasons.emplace_back("in-memory WFP API (FwpmEngineOpen0)");
    }
    if (apiHit) {
        f.score += 15;
        f.reasons.emplace_back("in-memory DXGI+WSARecv pair");
    }
    if (f.score > 100) f.score = 100;
    return f;
}
