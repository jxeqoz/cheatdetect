#pragma once
#include <array>
#include <string_view>

namespace sig {

inline constexpr std::string_view kSampleSha256 =
    "5ad19606295e7920b4cda06ffc363f65b2ab70df5436f97bfa4066961b882931";

inline constexpr unsigned long long kSampleSize = 24223232ULL;

inline constexpr std::array<std::string_view, 22> kImports = {
    "getmodulehandlea",
    "getsystemmetrics",
    "shellexecutew",
    "minidumpwritedump",
    "cryptprotectdata",
    "d3dx11createshaderresourceviewfrommemory",
    "d3dcompile",
    "cryptcatadminenumcatalogfromhash",
    "getopenfilenamew",
    "closeservicehandle",
    "wsarecv",
    "createdxgifactory",
    "rtlunwind",
    "d3d11createdeviceandswapchain",
    "bcryptclosealgorithmprovider",
    "immsetcompositionwindow",
    "dwmextendframeintoclientarea",
    "fwpmengineopen0",
    "setupdigetdevicepropertyw",
    "shdeletevaluea",
    "unloaduserprofile",
    "getdevicecaps",
};

inline constexpr std::array<std::string_view, 18> kSections = {
    ".text", ".rdata", ".data", ".pdata", ".rsrc", ".reloc", ".reloc2",
    ".reloc3", ".reloc4", ".reloc5", ".reloc6", ".idata", ".tls", ".edata",
    ".xdata", ".sdata", ".srdata", ".arch",
};

inline constexpr std::array<std::string_view, 3> kOverlayApis = {
    "d3d11createdeviceandswapchain",
    "createdxgifactory",
    "dwmextendframeintoclientarea",
};

inline constexpr std::string_view kPacketApi = "wsarecv";
inline constexpr std::string_view kWfpApi = "fwpmengineopen0";
inline constexpr std::string_view kDeviceApi = "setupdigetdevicepropertyw";

inline constexpr std::array<std::string_view, 4> kSelfProtectApis = {
    "minidumpwritedump",
    "cryptprotectdata",
    "bcryptclosealgorithmprovider",
    "cryptcatadminenumcatalogfromhash",
};

inline constexpr std::array<std::string_view, 2> kShaderApis = {
    "d3dcompile",
    "d3dx11createshaderresourceviewfrommemory",
};

}
