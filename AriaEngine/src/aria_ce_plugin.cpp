// Aria Engine Native Plugin DLL for Cheat Engine / Aria Engine (Visual Studio x64)
// Compiles in x64 Native Tools Command Prompt for VS 2022:
//   cl /O2 /std:c++20 /LD /EHsc src\aria_ce_plugin.cpp /Fe:build\AriaDecryptionPlugin_x64.dll user32.lib

#define NOMINMAX
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <map>
#include <sstream>
#include <string>
#include <vector>

// Matches Cheat Engine Plugin SDK v6 (Cheat Engine\plugin\cepluginsdk.h)
extern "C" {

typedef enum {
    ptAddressList = 0,
    ptMemoryView = 1,
    ptOnDebugEvent = 2,
    ptProcesswatcherEvent = 3,
    ptFunctionPointerchange = 4,
    ptMainMenu = 5,
    ptDisassemblerContext = 6,
    ptDisassemblerRenderLine = 7,
    ptAutoAssembler = 8
} PluginType;

struct PluginVersion {
    unsigned int version;
    const char* pluginname;
};

typedef void(__stdcall* CEP_SHOWMESSAGE)(const char* message);
typedef int(__stdcall* CEP_REGISTERFUNCTION)(int pluginid, PluginType cpt, PVOID init);
typedef BOOL(__stdcall* CEP_UNREGISTERFUNCTION)(int pluginid, int functionid);

struct PLUGINTYPE0_INIT {
    const char* name;
    BOOL(__stdcall* callbackroutine)(UINT_PTR* disassembleraddress, UINT_PTR* selected_disassembler_address, UINT_PTR* hexviewaddress);
};

struct PLUGINTYPE5_INIT {
    const char* name;
    void(__stdcall* callbackroutine)(void);
    const char* shortcut;
};

struct PLUGINTYPE6_INIT {
    const char* name;
    BOOL(__stdcall* callbackroutine)(UINT_PTR* selectedAddress);
    BOOL(__stdcall* callbackroutineOnPopup)(UINT_PTR selectedAddress, char** addressofstring);
    const char* shortcut;
};

struct ExportedFunctions {
    int sizeofExportedFunctions;
    CEP_SHOWMESSAGE ShowMessage;
    CEP_REGISTERFUNCTION RegisterFunction;
    CEP_UNREGISTERFUNCTION UnregisterFunction;
    HANDLE* OpenedProcessHandle;
    DWORD* OpenedProcessID;
    // Remaining fields in cepluginsdk.h follow sequentially
};

} // extern "C"

struct RetainedPage {
    uint64_t base = 0;
    SIZE_T size = 0;
    DWORD currentProtect = 0;
    bool lockedNow = false;
    double confidencePct = 0.0;
    std::string scheme;
    std::vector<uint8_t> decryptedBytes;
};

static ExportedFunctions g_ce{};
static int g_pluginId = -1;
static std::map<uint64_t, RetainedPage> g_retainedPages;

static double CalcEntropy(const uint8_t* data, size_t n) {
    if (!data || n == 0) return 0.0;
    size_t counts[256] = {0};
    for (size_t i = 0; i < n; ++i) counts[data[i]]++;
    double e = 0.0;
    for (size_t i = 0; i < 256; ++i) {
        if (!counts[i]) continue;
        double p = static_cast<double>(counts[i]) / static_cast<double>(n);
        e -= p * std::log2(p);
    }
    return e;
}

static double ScoreX64Bytes(const std::vector<uint8_t>& buf) {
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
    double ent = CalcEntropy(buf.data(), buf.size());
    if (ent >= 3.2 && ent <= 6.45) score += 18.0;
    return std::min(99.5, score);
}

static void ScanAndRetainPages(HANDLE hProc) {
    if (!hProc) return;
    MEMORY_BASIC_INFORMATION mbi{};
    uint64_t addr = 0;
    while (VirtualQueryEx(hProc, reinterpret_cast<LPCVOID>(addr), &mbi, sizeof(mbi)) == sizeof(mbi)) {
        uint64_t base = reinterpret_cast<uint64_t>(mbi.BaseAddress);
        if (mbi.State == MEM_COMMIT && mbi.Type == MEM_PRIVATE && mbi.RegionSize <= 2 * 1024 * 1024) {
            bool locked = (mbi.Protect & PAGE_NOACCESS) || (mbi.Protect & PAGE_GUARD) || mbi.Protect == PAGE_READONLY;
            auto it = g_retainedPages.find(base);
            if (it != g_retainedPages.end() && locked) {
                it->second.lockedNow = true;
                it->second.currentProtect = mbi.Protect;
            } else if (!locked) {
                SIZE_T toRead = std::min<SIZE_T>(mbi.RegionSize, 8192);
                std::vector<uint8_t> buf(toRead);
                SIZE_T got = 0;
                if (ReadProcessMemory(hProc, mbi.BaseAddress, buf.data(), toRead, &got) && got >= 64) {
                    buf.resize(got);
                    double pct = ScoreX64Bytes(buf);
                    if (pct >= 68.0) {
                        RetainedPage rp;
                        rp.base = base;
                        rp.size = mbi.RegionSize;
                        rp.currentProtect = mbi.Protect;
                        rp.lockedNow = false;
                        rp.confidencePct = pct;
                        rp.scheme = "Native Page Snapshot";
                        rp.decryptedBytes = std::move(buf);
                        g_retainedPages[base] = std::move(rp);
                    }
                }
            }
        }
        uint64_t next = base + mbi.RegionSize;
        if (next <= addr) break;
        addr = next;
    }
}

static void __stdcall OnAriaMenuScan(void) {
    if (!g_ce.OpenedProcessHandle || !(*g_ce.OpenedProcessHandle)) {
        if (g_ce.ShowMessage) g_ce.ShowMessage("Aria Engine: Attach or launch a target process first.");
        return;
    }
    ScanAndRetainPages(*g_ce.OpenedProcessHandle);
    std::ostringstream oss;
    oss << "Aria Engine Native Page Retention Summary\n"
        << "Retained Decrypted Pages: " << g_retainedPages.size() << "\n";
    for (const auto& [base, rp] : g_retainedPages) {
        oss << "  0x" << std::hex << std::uppercase << base
            << " | " << (rp.lockedNow ? "LOCKED NOW (RETAINED)" : "ACTIVE")
            << " | Detect: " << std::dec << rp.confidencePct << "%\n";
    }
    if (g_ce.ShowMessage) g_ce.ShowMessage(oss.str().c_str());
}

static BOOL __stdcall OnDisasmInspect(UINT_PTR* selectedAddress) {
    if (!selectedAddress || !g_ce.OpenedProcessHandle || !(*g_ce.OpenedProcessHandle)) return FALSE;
    std::vector<uint8_t> raw(128);
    SIZE_T got = 0;
    if (!ReadProcessMemory(*g_ce.OpenedProcessHandle, reinterpret_cast<LPCVOID>(*selectedAddress), raw.data(), raw.size(), &got) || got < 16) {
        return FALSE;
    }
    raw.resize(got);

    double bestPct = ScoreX64Bytes(raw);
    std::string bestScheme = "Direct Plaintext";
    std::vector<uint8_t> bestBuf = raw;

    for (int key = 1; key <= 255; ++key) {
        std::vector<uint8_t> cand(got);
        for (size_t i = 0; i < got; ++i) cand[i] = raw[i] ^ static_cast<uint8_t>(key);
        double pct = ScoreX64Bytes(cand);
        if (pct > bestPct + 6.0) {
            bestPct = pct;
            bestBuf = std::move(cand);
            char sbuf[32];
            snprintf(sbuf, sizeof(sbuf), "XOR 0x%02X", key);
            bestScheme = sbuf;
        }
    }

    std::ostringstream oss;
    oss << "Aria Function Decryption Detector\n"
        << "Address: 0x" << std::hex << std::uppercase << *selectedAddress << "\n"
        << "Confidence: " << std::dec << bestPct << "% (" << bestScheme << ")\n"
        << "Decrypted Bytes: ";
    for (size_t i = 0; i < std::min<size_t>(24, bestBuf.size()); ++i) {
        char hx[4];
        snprintf(hx, sizeof(hx), "%02X ", bestBuf[i]);
        oss << hx;
    }
    if (g_ce.ShowMessage) g_ce.ShowMessage(oss.str().c_str());
    return TRUE;
}

extern "C" {

__declspec(dllexport) BOOL __stdcall CEPlugin_GetVersion(PluginVersion* pv, int sizeofpluginversion) {
    if (!pv || sizeofpluginversion < static_cast<int>(sizeof(PluginVersion))) return FALSE;
    pv->version = 6;
    pv->pluginname = "Aria Engine — Decryption & Locked-Page Retention (x64)";
    return TRUE;
}

__declspec(dllexport) BOOL __stdcall CEPlugin_InitializePlugin(ExportedFunctions* ef, int pluginid) {
    if (!ef) return FALSE;
    g_ce = *ef;
    g_pluginId = pluginid;

    static PLUGINTYPE5_INIT menuInit{ "Aria: Scan & Retain Decrypted Pages", OnAriaMenuScan, "Ctrl+Alt+A" };
    static PLUGINTYPE6_INIT disasmInit{ "Aria: Show Decrypted Form Near Function", OnDisasmInspect, nullptr, "Ctrl+Alt+D" };

    if (g_ce.RegisterFunction) {
        g_ce.RegisterFunction(pluginid, ptMainMenu, &menuInit);
        g_ce.RegisterFunction(pluginid, ptDisassemblerContext, &disasmInit);
    }
    return TRUE;
}

__declspec(dllexport) BOOL __stdcall CEPlugin_DisablePlugin(void) {
    return TRUE;
}

} // extern "C"
