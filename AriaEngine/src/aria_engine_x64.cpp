// Aria Engine - Early-Attach Memory & Page Decryption Helper (Visual Studio x64)
// Compiled by build_vs_x64.bat with aria_engine.rc (custom Aria icon embedded)

#define NOMINMAX
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <algorithm>
#include <cmath>
#include <cstdint>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <map>
#include <sstream>
#include <string>
#include <vector>

struct DecryptedPageSnapshot {
    uint64_t baseAddress = 0;
    SIZE_T regionSize = 0;
    DWORD currentProtect = 0;
    bool isLockedNow = false;
    double entropyBefore = 0.0;
    double entropyAfter = 0.0;
    double detectionPct = 0.0;
    std::vector<uint8_t> decryptedBytes;
};

static double ComputeEntropy(const uint8_t* data, size_t len) {
    if (!data || len == 0) return 0.0;
    size_t counts[256] = {0};
    for (size_t i = 0; i < len; ++i) counts[data[i]]++;
    double ent = 0.0;
    for (size_t i = 0; i < 256; ++i) {
        if (!counts[i]) continue;
        double p = static_cast<double>(counts[i]) / static_cast<double>(len);
        ent -= p * std::log2(p);
    }
    return ent;
}

static bool IsLockedProtection(DWORD prot) {
    return (prot & PAGE_NOACCESS) != 0 || (prot & PAGE_GUARD) != 0 || prot == PAGE_READONLY;
}

static double ScoreX64(const std::vector<uint8_t>& buf) {
    if (buf.size() < 12) return 0.0;
    double score = 0.0;
    int hits = 0;
    for (size_t i = 0; i + 4 < buf.size(); ++i) {
        if ((buf[i] == 0x48 && buf[i + 1] == 0x89 && buf[i + 2] == 0x5C && buf[i + 3] == 0x24) ||
            (buf[i] == 0x48 && buf[i + 1] == 0x83 && buf[i + 2] == 0xEC) ||
            (buf[i] == 0x55 && buf[i + 1] == 0x48 && buf[i + 2] == 0x8B && buf[i + 3] == 0xEC)) {
            hits++;
        }
    }
    if (buf.size() >= 2 && buf[0] == 0x4D && buf[1] == 0x5A) score += 35.0;
    score += std::min(42.0, hits * 13.0);
    double ent = ComputeEntropy(buf.data(), buf.size());
    if (ent >= 3.2 && ent <= 6.45) score += 18.0;
    return std::min(99.5, score);
}

int wmain(int argc, wchar_t* argv[]) {
    if (argc < 3 || std::wstring(argv[1]) != L"--launch") {
        std::wcout << L"Usage: AriaEngine_x64.exe --launch <sample.exe> [monitor_ms]\n";
        return 1;
    }
    DWORD monitorMs = (argc >= 4) ? static_cast<DWORD>(_wtoi(argv[3])) : 10000;
    STARTUPINFOW si{};
    PROCESS_INFORMATION pi{};
    si.cb = sizeof(si);
    std::wstring cmd = argv[2];
    if (!CreateProcessW(nullptr, cmd.data(), nullptr, nullptr, FALSE, CREATE_SUSPENDED, nullptr, nullptr, &si, &pi)) {
        std::wcerr << L"[!] CreateProcessW failed: " << GetLastError() << L"\n";
        return 1;
    }

    std::map<uint64_t, DecryptedPageSnapshot> retained;
    auto scan = [&]() {
        MEMORY_BASIC_INFORMATION mbi{};
        uint64_t addr = 0;
        while (VirtualQueryEx(pi.hProcess, reinterpret_cast<LPCVOID>(addr), &mbi, sizeof(mbi)) == sizeof(mbi)) {
            uint64_t base = reinterpret_cast<uint64_t>(mbi.BaseAddress);
            if (mbi.State == MEM_COMMIT && mbi.Type == MEM_PRIVATE && mbi.RegionSize <= 4 * 1024 * 1024) {
                auto it = retained.find(base);
                if (it != retained.end() && IsLockedProtection(mbi.Protect) && !it->second.isLockedNow) {
                    it->second.isLockedNow = true;
                    it->second.currentProtect = mbi.Protect;
                    std::cout << "[RE-LOCKED] Page 0x" << std::hex << base << " locked again -> keeping decrypted snapshot ("
                              << std::dec << it->second.detectionPct << "%)\n";
                } else if (!IsLockedProtection(mbi.Protect)) {
                    SIZE_T toRead = std::min<SIZE_T>(mbi.RegionSize, 65536);
                    std::vector<uint8_t> buf(toRead);
                    SIZE_T got = 0;
                    if (ReadProcessMemory(pi.hProcess, mbi.BaseAddress, buf.data(), toRead, &got) && got >= 64) {
                        buf.resize(got);
                        double pct = ScoreX64(buf);
                        if (pct >= 68.0 && it == retained.end()) {
                            DecryptedPageSnapshot snap;
                            snap.baseAddress = base;
                            snap.regionSize = mbi.RegionSize;
                            snap.currentProtect = mbi.Protect;
                            snap.detectionPct = pct;
                            snap.entropyAfter = ComputeEntropy(buf.data(), buf.size());
                            snap.decryptedBytes = std::move(buf);
                            retained[base] = snap;

                            std::ostringstream fn;
                            fn << "aria_retained_0x" << std::hex << base << ".bin";
                            std::ofstream out(fn.str(), std::ios::binary);
                            out.write(reinterpret_cast<const char*>(retained[base].decryptedBytes.data()),
                                      static_cast<std::streamsize>(retained[base].decryptedBytes.size()));
                        }
                    }
                }
            }
            uint64_t next = base + mbi.RegionSize;
            if (next <= addr) break;
            addr = next;
        }
    };

    scan();
    ResumeThread(pi.hThread);
    ULONGLONG t0 = GetTickCount64();
    while (GetTickCount64() - t0 < monitorMs) {
        DWORD code = 0;
        if (GetExitCodeProcess(pi.hProcess, &code) && code != STILL_ACTIVE) break;
        scan();
        Sleep(15);
    }

    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return 0;
}
