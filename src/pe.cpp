#include "pe.h"
#include "util.h"
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

namespace {

template <typename T>
const T* At(const std::vector<uint8_t>& b, size_t off) {
    if (off + sizeof(T) > b.size()) return nullptr;
    return reinterpret_cast<const T*>(b.data() + off);
}

uint32_t RvaToOff(const IMAGE_SECTION_HEADER* sec, unsigned n, uint32_t rva, size_t fileSize) {
    for (unsigned i = 0; i < n; ++i) {
        uint32_t va = sec[i].VirtualAddress;
        uint32_t vs = sec[i].Misc.VirtualSize ? sec[i].Misc.VirtualSize : sec[i].SizeOfRawData;
        if (rva >= va && rva < va + vs) {
            uint32_t off = sec[i].PointerToRawData + (rva - va);
            if (off < fileSize) return off;
            return 0;
        }
    }
    return 0;
}

std::string ReadCStr(const std::vector<uint8_t>& b, uint32_t off) {
    std::string s;
    while (off < b.size() && b[off]) {
        s.push_back(static_cast<char>(b[off]));
        ++off;
    }
    return s;
}

}

PeInfo ParsePe(const std::vector<uint8_t>& buf) {
    PeInfo info;
    auto dos = At<IMAGE_DOS_HEADER>(buf, 0);
    if (!dos || dos->e_magic != IMAGE_DOS_SIGNATURE) return info;

    size_t ntOff = static_cast<size_t>(dos->e_lfanew);
    auto sigp = At<DWORD>(buf, ntOff);
    if (!sigp || *sigp != IMAGE_NT_SIGNATURE) return info;

    auto fh = At<IMAGE_FILE_HEADER>(buf, ntOff + 4);
    if (!fh) return info;

    auto optMagic = At<WORD>(buf, ntOff + 4 + sizeof(IMAGE_FILE_HEADER));
    if (!optMagic) return info;
    info.is64 = (*optMagic == IMAGE_NT_OPTIONAL_HDR64_MAGIC);

    uint32_t entryRva = 0;
    IMAGE_DATA_DIRECTORY importDir{};
    size_t optOff = ntOff + 4 + sizeof(IMAGE_FILE_HEADER);

    if (info.is64) {
        auto opt = At<IMAGE_OPTIONAL_HEADER64>(buf, optOff);
        if (!opt) return info;
        entryRva = opt->AddressOfEntryPoint;
        if (IMAGE_DIRECTORY_ENTRY_IMPORT < opt->NumberOfRvaAndSizes)
            importDir = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    } else {
        auto opt = At<IMAGE_OPTIONAL_HEADER32>(buf, optOff);
        if (!opt) return info;
        entryRva = opt->AddressOfEntryPoint;
        if (IMAGE_DIRECTORY_ENTRY_IMPORT < opt->NumberOfRvaAndSizes)
            importDir = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    }

    unsigned nsec = fh->NumberOfSections;
    size_t secOff = optOff + fh->SizeOfOptionalHeader;
    auto sec = At<IMAGE_SECTION_HEADER>(buf, secOff);
    if (!sec) return info;
    if (secOff + sizeof(IMAGE_SECTION_HEADER) * nsec > buf.size()) return info;

    info.sections.reserve(nsec);
    for (unsigned i = 0; i < nsec; ++i) {
        char name[9] = {0};
        memcpy(name, sec[i].Name, 8);
        info.sections.emplace_back(name);
        uint32_t va = sec[i].VirtualAddress;
        uint32_t vs = sec[i].Misc.VirtualSize ? sec[i].Misc.VirtualSize : sec[i].SizeOfRawData;
        if (entryRva >= va && entryRva < va + vs) info.entrySection = name;
    }

    if (importDir.VirtualAddress && importDir.Size) {
        uint32_t descOff = RvaToOff(sec, nsec, importDir.VirtualAddress, buf.size());
        const uint64_t ordFlag = info.is64 ? 0x8000000000000000ULL : 0x80000000ULL;
        for (uint32_t i = 0; descOff; ++i) {
            auto desc = At<IMAGE_IMPORT_DESCRIPTOR>(buf, descOff + i * sizeof(IMAGE_IMPORT_DESCRIPTOR));
            if (!desc || desc->Name == 0) break;
            uint32_t thunkRva = desc->OriginalFirstThunk ? desc->OriginalFirstThunk : desc->FirstThunk;
            uint32_t thunkOff = RvaToOff(sec, nsec, thunkRva, buf.size());
            if (!thunkOff) continue;
            for (uint32_t k = 0;; ++k) {
                uint64_t val = 0;
                if (info.is64) {
                    auto t = At<uint64_t>(buf, thunkOff + k * 8);
                    if (!t) break;
                    val = *t;
                } else {
                    auto t = At<uint32_t>(buf, thunkOff + k * 4);
                    if (!t) break;
                    val = *t;
                }
                if (val == 0) break;
                if (val & ordFlag) continue;
                uint32_t ibnOff = RvaToOff(sec, nsec, static_cast<uint32_t>(val), buf.size());
                if (!ibnOff) continue;
                std::string fn = ReadCStr(buf, ibnOff + 2);
                if (!fn.empty()) info.imports.push_back(util::ToLower(std::move(fn)));
            }
        }
    }

    info.requireAdmin = util::BufferContains(buf, "requireAdministrator");
    info.valid = true;
    return info;
}
