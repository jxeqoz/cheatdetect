#include "handles.h"
#include "util.h"
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <tlhelp32.h>
#include <unordered_map>

using NTSTATUS = LONG;

namespace {

constexpr ULONG SystemExtendedHandleInformation = 64;
constexpr NTSTATUS StatusInfoLengthMismatch = static_cast<NTSTATUS>(0xC0000004);

struct SYSTEM_HANDLE_ENTRY_EX {
    PVOID Object;
    ULONG_PTR UniqueProcessId;
    ULONG_PTR HandleValue;
    ULONG GrantedAccess;
    USHORT CreatorBackTraceIndex;
    USHORT ObjectTypeIndex;
    ULONG HandleAttributes;
    ULONG Reserved;
};

struct SYSTEM_HANDLE_INFORMATION_EX {
    ULONG_PTR NumberOfHandles;
    ULONG_PTR Reserved;
    SYSTEM_HANDLE_ENTRY_EX Handles[1];
};

using NtQSI_t = NTSTATUS(NTAPI*)(ULONG, PVOID, ULONG, PULONG);

std::wstring ImageOf(DWORD pid) {
    HANDLE h = ::OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h) return {};
    wchar_t path[MAX_PATH];
    DWORD n = MAX_PATH;
    std::wstring out;
    if (::QueryFullProcessImageNameW(h, 0, path, &n)) out.assign(path, n);
    ::CloseHandle(h);
    return out;
}

std::wstring BaseLower(const std::wstring& p) {
    size_t s = p.find_last_of(L"\\/");
    return util::ToLowerW(s == std::wstring::npos ? p : p.substr(s + 1));
}

}

uint32_t FindPidByName(const std::wstring& exeName) {
    std::wstring want = util::ToLowerW(exeName);
    HANDLE snap = ::CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    uint32_t pid = 0;
    if (::Process32FirstW(snap, &pe)) {
        do {
            if (util::ToLowerW(pe.szExeFile) == want) {
                pid = pe.th32ProcessID;
                break;
            }
        } while (::Process32NextW(snap, &pe));
    }
    ::CloseHandle(snap);
    return pid;
}

std::vector<HandleHit> ScanMemoryHandles(uint32_t targetPid) {
    std::vector<HandleHit> hits;
    if (!targetPid) return hits;

    auto ntqsi = reinterpret_cast<NtQSI_t>(
        ::GetProcAddress(::GetModuleHandleW(L"ntdll.dll"), "NtQuerySystemInformation"));
    if (!ntqsi) return hits;

    ULONG size = 1 << 20;
    std::vector<uint8_t> buf;
    NTSTATUS st;
    for (;;) {
        buf.resize(size);
        ULONG ret = 0;
        st = ntqsi(SystemExtendedHandleInformation, buf.data(), size, &ret);
        if (st == StatusInfoLengthMismatch) {
            size = ret ? ret + (1 << 16) : size * 2;
            continue;
        }
        break;
    }
    if (st < 0) return hits;

    auto* info = reinterpret_cast<SYSTEM_HANDLE_INFORMATION_EX*>(buf.data());
    DWORD self = ::GetCurrentProcessId();
    HANDLE me = ::GetCurrentProcess();

    std::unordered_map<DWORD, HANDLE> owners;
    std::unordered_map<DWORD, bool> reported;

    for (ULONG_PTR i = 0; i < info->NumberOfHandles; ++i) {
        const auto& e = info->Handles[i];
        DWORD owner = static_cast<DWORD>(e.UniqueProcessId);
        if (owner == self || owner == targetPid || owner <= 4) continue;
        if (reported.count(owner)) continue;
        if (!(e.GrantedAccess & (PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION)))
            continue;

        auto it = owners.find(owner);
        HANDLE oh;
        if (it == owners.end()) {
            oh = ::OpenProcess(PROCESS_DUP_HANDLE, FALSE, owner);
            owners[owner] = oh;
        } else {
            oh = it->second;
        }
        if (!oh) continue;

        HANDLE dup = nullptr;
        if (!::DuplicateHandle(oh, reinterpret_cast<HANDLE>(e.HandleValue), me, &dup, 0, FALSE,
                               DUPLICATE_SAME_ACCESS))
            continue;
        DWORD refPid = ::GetProcessId(dup);
        ::CloseHandle(dup);
        if (refPid != targetPid) continue;

        HandleHit hit;
        hit.pid = owner;
        hit.image = ImageOf(owner);
        hit.access = e.GrantedAccess;
        hit.read = e.GrantedAccess & PROCESS_VM_READ;
        hit.write = e.GrantedAccess & (PROCESS_VM_WRITE | PROCESS_VM_OPERATION);
        hits.push_back(std::move(hit));
        reported[owner] = true;
    }

    for (auto& kv : owners)
        if (kv.second) ::CloseHandle(kv.second);
    return hits;
}
