#include "overlay.h"
#include "util.h"
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <algorithm>
#include <unordered_set>

namespace {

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

std::wstring BaseName(const std::wstring& p) {
    size_t s = p.find_last_of(L"\\/");
    return s == std::wstring::npos ? p : p.substr(s + 1);
}

const std::unordered_set<std::wstring> kTrusted = {
    L"dwm.exe", L"explorer.exe", L"applicationframehost.exe",
    L"textinputhost.exe", L"searchhost.exe", L"shellexperiencehost.exe",
    L"startmenuexperiencehost.exe", L"nvidia overlay.exe", L"nvcontainer.exe",
    L"discord.exe", L"gameoverlayui.exe", L"steamwebhelper.exe",
};

struct Ctx {
    std::vector<OverlayHit>* out;
    DWORD self;
    int vw;
    int vh;
};

BOOL CALLBACK EnumProc(HWND hwnd, LPARAM lp) {
    auto* c = reinterpret_cast<Ctx*>(lp);
    if (!::IsWindowVisible(hwnd)) return TRUE;

    LONG_PTR ex = ::GetWindowLongPtrW(hwnd, GWL_EXSTYLE);
    bool layered = ex & WS_EX_LAYERED;
    bool through = ex & WS_EX_TRANSPARENT;
    bool top = ex & WS_EX_TOPMOST;
    if (!(layered && through)) return TRUE;

    RECT r;
    if (!::GetWindowRect(hwnd, &r)) return TRUE;
    long w = r.right - r.left, hgt = r.bottom - r.top;
    if (w < c->vw / 2 || hgt < c->vh / 2) return TRUE;

    DWORD pid = 0;
    ::GetWindowThreadProcessId(hwnd, &pid);
    if (pid == c->self || pid <= 4) return TRUE;

    std::wstring img = ImageOf(pid);
    std::wstring base = util::ToLowerW(BaseName(img));
    if (kTrusted.count(base)) return TRUE;

    wchar_t title[256] = {0};
    ::GetWindowTextW(hwnd, title, 255);

    OverlayHit hit;
    hit.pid = pid;
    hit.image = img;
    hit.title = title;
    hit.width = w;
    hit.height = hgt;
    if (top) hit.title += L" [topmost]";
    c->out->push_back(std::move(hit));
    return TRUE;
}

}

std::vector<OverlayHit> ScanOverlays() {
    std::vector<OverlayHit> out;
    Ctx c{&out, ::GetCurrentProcessId(),
          ::GetSystemMetrics(SM_CXVIRTUALSCREEN), ::GetSystemMetrics(SM_CYVIRTUALSCREEN)};
    if (c.vw <= 0) c.vw = ::GetSystemMetrics(SM_CXSCREEN);
    if (c.vh <= 0) c.vh = ::GetSystemMetrics(SM_CYSCREEN);
    ::EnumWindows(EnumProc, reinterpret_cast<LPARAM>(&c));
    return out;
}
