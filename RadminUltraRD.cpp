// ============================================================================
// RadminUltraRD.cpp — Ultra-Low Latency Remote Desktop (Host + Client + Files)
// Компиляция (x64 Native Tools Command Prompt for VS 2022+):
// cl.exe /O2 /Oi /EHsc /std:c++20 /utf-8 /DUNICODE /D_UNICODE C:\Users\listf\Desktop\RadminUltraRD.cpp /link /SUBSYSTEM:WINDOWS /OUT:C:\Users\listf\Desktop\RadminUltraRD.exe
// ============================================================================

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#define _WINSOCK_DEPRECATED_NO_WARNINGS

#include <winsock2.h>
#include <ws2tcpip.h>
#include <mswsock.h>
#include <iphlpapi.h>
#include <windows.h>
#include <windowsx.h>
#include <wincrypt.h>
#include <aclapi.h>
#include <sddl.h>
#include <winsvc.h>
#include <commdlg.h>
#include <shlobj.h>
#include <shellapi.h>
#include <mmsystem.h>
#include <commctrl.h>
#include <bcrypt.h>
#include <dwmapi.h>
#include <avrt.h>
#include <taskschd.h>

#if __has_include(<SDL3/SDL.h>) && defined(RADMIN_ULTRA_USE_SDL3)
#include <SDL3/SDL.h>
#endif

#include <d3d11.h>
#include <d3d11_1.h>
#include <dxgi1_2.h>
#include <d3dcompiler.h>
#include <d2d1.h>
#include <dwrite.h>
#include <wrl/client.h>

#include <initguid.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mftransform.h>
#include <mferror.h>
#include <codecapi.h>
#include <wmcodecdsp.h>

#include <iostream>
#include <vector>
#include <array>
#include <deque>
#include <string>
#include <thread>
#include <mutex>
#include <condition_variable>
#include <atomic>
#include <chrono>
#include <sstream>
#include <iomanip>
#include <algorithm>
#include <cstring>
#include <cmath>

#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "mswsock.lib")
#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "taskschd.lib")
#pragma comment(lib, "avrt.lib")
#pragma comment(lib, "d3d11.lib")
#pragma comment(lib, "dxgi.lib")
#pragma comment(lib, "d3dcompiler.lib")
#pragma comment(lib, "d2d1.lib")
#pragma comment(lib, "dwrite.lib")
#pragma comment(lib, "dwmapi.lib")
#pragma comment(lib, "mfplat.lib")
#pragma comment(lib, "mfuuid.lib")
#pragma comment(lib, "mf.lib")
#pragma comment(lib, "wmcodecdspuuid.lib")
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "comctl32.lib")
#pragma comment(lib, "comdlg32.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "winmm.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")

#ifndef DWMWA_USE_IMMERSIVE_DARK_MODE
#define DWMWA_USE_IMMERSIVE_DARK_MODE 20
#endif
#ifndef DWMWA_WINDOW_CORNER_PREFERENCE
#define DWMWA_WINDOW_CORNER_PREFERENCE 33
#endif
#ifndef DWMWA_BORDER_COLOR
#define DWMWA_BORDER_COLOR 34
#endif

using Microsoft::WRL::ComPtr;

static constexpr uint16_t  DISCOVERY_UDP_PORT  = 26999;
static constexpr uint16_t  DEFAULT_STREAM_PORT = 27000;
static constexpr int       SOCKET_BUFFER_4MB   = 4 * 1024 * 1024;
static constexpr uint32_t  MAGIC_DISCOVERY     = 0x52444D4E; // 'RDMN'
static constexpr uint32_t  MAGIC_VIDEO         = 0x56494430; // 'VID0'
static constexpr uint32_t  MAGIC_VIDEO_PLI     = 0x56504C49; // 'VPLI'
static constexpr uint32_t  MAGIC_CONTROL       = 0x4354524C; // 'CTRL'
static constexpr uint32_t  MAGIC_IPC           = 0x52495043; // 'RIPC'
static constexpr uint32_t  MAGIC_CONFIG_FILE   = 0x52444346; // 'RDCF'
static constexpr ULONG_PTR INJECTED_SIGNATURE  = 0x52444D4E;
static constexpr size_t    MAX_UDP_PAYLOAD     = 1340;
static constexpr size_t    MAX_CLIPBOARD_BYTES = 16 * 1024 * 1024;
static constexpr size_t    FILE_CHUNK_SIZE     = 64 * 1024;  // 64 КБ чанки

static constexpr const wchar_t* IPC_PIPE_NAME      = L"\\\\.\\pipe\\RadminUltraRD_IPC";
static constexpr const wchar_t* SERVICE_INTERNAL_W = L"RadminUltraRDService";
static constexpr const wchar_t* SERVICE_DISPLAY_W  = L"Radmin Ultra RD Low-Latency Host";

enum VideoFrameFlags : uint8_t {
    VID_FLAG_KEYFRAME = 0x01,
    VID_FLAG_HEVC     = 0x02
};

enum IpcCommandType : uint8_t {
    IPC_CMD_QUERY_STATUS  = 1,
    IPC_CMD_START_HOST    = 2,
    IPC_CMD_STOP_HOST     = 3,
    IPC_CMD_RELOAD_CONFIG = 4
};

enum ControlMsgType : uint8_t {
    CTRL_AUTH_CHALLENGE   = 1,
    CTRL_AUTH_RESPONSE    = 2,
    CTRL_AUTH_RESULT      = 3,
    CTRL_MOUSE_EVENT      = 4,
    CTRL_KEY_EVENT        = 5,
    CTRL_CLIPBOARD_DATA   = 6,
    CTRL_REQ_IDR          = 7,
    CTRL_PING             = 8,
    CTRL_PONG             = 9,
    CTRL_RELEASE_ALL_KEYS = 10,
    CTRL_FILE_START       = 11,
    CTRL_FILE_CHUNK       = 12,
    CTRL_FILE_END         = 13
};

enum ClipboardDataType : uint8_t {
    CLIP_FORMAT_TEXT_UTF16 = 1,
    CLIP_FORMAT_IMAGE_DIB  = 2
};

enum MouseButtonFlags : uint32_t {
    MBTN_MOVE       = 0x0001,
    MBTN_LEFT_DOWN  = 0x0002,
    MBTN_LEFT_UP    = 0x0004,
    MBTN_RIGHT_DOWN = 0x0008,
    MBTN_RIGHT_UP   = 0x0010,
    MBTN_MID_DOWN   = 0x0020,
    MBTN_MID_UP     = 0x0040,
    MBTN_WHEEL_V    = 0x0080,
    MBTN_WHEEL_H    = 0x0100,
    MBTN_RELATIVE   = 0x0200
};

#pragma pack(push, 1)
struct DiscoveryPacket {
    uint32_t magic;
    uint8_t  isResponse;
    char     serverName[64];
    char     serverIp[32];
    uint16_t port;
    uint32_t width;
    uint32_t height;
};

struct UdpVideoHeader {
    uint32_t magic;
    uint64_t sessionToken;
    uint32_t frameId;
    uint16_t chunkIdx;
    uint16_t totalChunks;
    uint8_t  flags;
    uint16_t width;
    uint16_t height;
    uint32_t encodeUs;
    uint64_t captureQpcUs;
    uint16_t payloadSize;
};

struct ControlHeader {
    uint32_t magic;
    uint8_t  type;
    uint32_t payloadSize;
};

struct AuthChallengePayload {
    uint8_t  salt[32];
    uint8_t  challenge[32];
    uint32_t screenWidth;
    uint32_t screenHeight;
};

struct AuthResponsePayload {
    uint8_t  hmac[32];
    uint16_t clientUdpPort;
};

struct AuthResultPayload {
    uint8_t  authenticated;
    uint64_t udpSessionToken;
};

struct MouseEventPayload {
    float    normX;
    float    normY;
    int32_t  deltaX;
    int32_t  deltaY;
    int32_t  wheelDelta;
    uint32_t flags;
};

struct KeyEventPayload {
    uint16_t scanCode;
    uint16_t vKey;
    uint8_t  isDown;
    uint8_t  isExtended;
};

struct ClipboardHeaderPayload {
    uint8_t  dataType;
    uint8_t  sha256[32];
    uint32_t dataSize;
};

struct PingPongPayload {
    uint64_t timestampUs;
    uint32_t lastDecodeUs;
};

struct FileStartPayload {
    uint32_t transferId;
    uint64_t totalSize;
    wchar_t  fileName[260];
};

struct FileChunkHeaderPayload {
    uint32_t transferId;
    uint64_t offset;
    uint32_t chunkSize;
};

struct FileEndPayload {
    uint32_t transferId;
    uint8_t  status;
};

struct UdpPliPacket {
    uint32_t magic;
    uint64_t sessionToken;
    uint32_t lastFrameId;
};

struct IpcRequestPacket {
    uint32_t magic;
    uint8_t  command;
    wchar_t  sessionPassword[128];
};

struct IpcResponsePacket {
    uint32_t magic;
    uint8_t  ok;
    uint8_t  hostRunning;
    uint8_t  clientAuthorized;
    uint16_t serverPort;
    uint32_t srvFps;
    uint32_t srvEncodeUs;
    uint32_t srvClientDecodeUs;
    uint32_t srvRttUs;
    char     radminIp[32];
    char     connectedClientIp[32];
    wchar_t  message[128];
};

struct PersistentAppConfig {
    uint32_t magic = MAGIC_CONFIG_FILE;
    uint32_t version = 2;
    wchar_t  serverName[64] = L"Radmin-PC";
    uint16_t serverPort = DEFAULT_STREAM_PORT;
    uint8_t  autoMinimize = 0;
    uint8_t  autoStartWithWindows = 0;
    uint8_t  preferHevc = 0;
    char     viewerPassword[128] = {};
    uint8_t  controlSalt[32] = {};
    uint8_t  controlHash[32] = {};
};
#pragma pack(pop)

// ============================================================================
// УТИЛИТЫ ВРЕМЕНИ, КОДИРОВОК, КРИПТОГРАФИИ, СТИЛИЗАЦИИ И СЕТИ
// ============================================================================
static inline uint64_t NowMicros() {
    static LARGE_INTEGER freq = {};
    static LARGE_INTEGER start = {};
    if (freq.QuadPart == 0) {
        QueryPerformanceFrequency(&freq);
        QueryPerformanceCounter(&start);
    }
    LARGE_INTEGER counter;
    QueryPerformanceCounter(&counter);
    LONGLONG delta = counter.QuadPart - start.QuadPart;
    return static_cast<uint64_t>(
        (delta / freq.QuadPart) * 1000000ULL +
        ((delta % freq.QuadPart) * 1000000ULL) / freq.QuadPart
    );
}

static inline void MicroSpinWait(uint64_t delayUs) {
    uint64_t start = NowMicros();
    while (NowMicros() - start < delayUs) YieldProcessor();
}

static std::string WideToUtf8(const std::wstring& w) {
    if (w.empty()) return {};
    int len = WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), nullptr, 0, nullptr, nullptr);
    if (len <= 0) return {};
    std::string out((size_t)len, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), out.data(), len, nullptr, nullptr);
    return out;
}

static std::wstring Utf8ToWide(const std::string& s) {
    if (s.empty()) return {};
    int len = MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), nullptr, 0);
    if (len <= 0) return std::wstring(s.begin(), s.end());
    std::wstring out((size_t)len, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), out.data(), len);
    return out;
}

static void DisableBackgroundPowerThrottling() {
    PROCESS_POWER_THROTTLING_STATE state = {};
    state.Version = PROCESS_POWER_THROTTLING_CURRENT_VERSION;
    state.ControlMask = PROCESS_POWER_THROTTLING_EXECUTION_SPEED |
                        PROCESS_POWER_THROTTLING_IGNORE_TIMER_RESOLUTION;
    state.StateMask = 0;
    SetProcessInformation(GetCurrentProcess(), ProcessPowerThrottling, &state, sizeof(state));
    SetPriorityClass(GetCurrentProcess(), HIGH_PRIORITY_CLASS);
    timeBeginPeriod(1);
}

static void ApplyWindowDarkChrome(HWND hwnd, bool roundedCorners = false) {
    if (!hwnd) return;
    BOOL dark = TRUE;
    if (FAILED(DwmSetWindowAttribute(hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE, &dark, sizeof(dark)))) {
        DwmSetWindowAttribute(hwnd, 19, &dark, sizeof(dark));
    }
    if (roundedCorners) {
        DWORD pref = 2; // DWMWCP_ROUND
        DwmSetWindowAttribute(hwnd, DWMWA_WINDOW_CORNER_PREFERENCE, &pref, sizeof(pref));
        COLORREF borderCol = RGB(36, 48, 71);
        DwmSetWindowAttribute(hwnd, DWMWA_BORDER_COLOR, &borderCol, sizeof(borderCol));
    }
}

static void ApplyDarkScrollbarTheme(HWND hwnd) {
    if (!hwnd) return;
    static HMODULE hUxTheme = LoadLibraryExW(L"uxtheme.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (hUxTheme) {
        using FnSetWindowTheme = HRESULT(WINAPI*)(HWND, LPCWSTR, LPCWSTR);
        static auto pSetWindowTheme = reinterpret_cast<FnSetWindowTheme>(
            GetProcAddress(hUxTheme, "SetWindowTheme"));
        if (pSetWindowTheme) {
            pSetWindowTheme(hwnd, L"DarkMode_Explorer", nullptr);
        }
    }
}

class CryptoEngine {
public:
    static bool RandomBytes(uint8_t* out, size_t len) {
        return BCryptGenRandom(nullptr, out, (ULONG)len, BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0;
    }

    static bool ComputeSHA256(const void* data, size_t len, uint8_t outHash[32]) {
        BCRYPT_ALG_HANDLE hAlg = nullptr;
        BCRYPT_HASH_HANDLE hHash = nullptr;
        bool ok = false;
        if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) == 0) {
            if (BCryptCreateHash(hAlg, &hHash, nullptr, 0, nullptr, 0, 0) == 0) {
                if (BCryptHashData(hHash, (PUCHAR)data, (ULONG)len, 0) == 0 &&
                    BCryptFinishHash(hHash, outHash, 32, 0) == 0) ok = true;
                BCryptDestroyHash(hHash);
            }
            BCryptCloseAlgorithmProvider(hAlg, 0);
        }
        return ok;
    }

    static bool ComputeHMACSHA256(const uint8_t* key, size_t keyLen,
                                  const void* data, size_t dataLen, uint8_t outMac[32]) {
        BCRYPT_ALG_HANDLE hAlg = nullptr;
        BCRYPT_HASH_HANDLE hHash = nullptr;
        bool ok = false;
        if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, nullptr, BCRYPT_ALG_HANDLE_HMAC_FLAG) == 0) {
            if (BCryptCreateHash(hAlg, &hHash, nullptr, 0, (PUCHAR)key, (ULONG)keyLen, 0) == 0) {
                if (BCryptHashData(hHash, (PUCHAR)data, (ULONG)dataLen, 0) == 0 &&
                    BCryptFinishHash(hHash, outMac, 32, 0) == 0) ok = true;
                BCryptDestroyHash(hHash);
            }
            BCryptCloseAlgorithmProvider(hAlg, 0);
        }
        return ok;
    }

    static bool ConstantTimeEqual32(const uint8_t a[32], const uint8_t b[32]) {
        uint8_t diff = 0;
        for (int i = 0; i < 32; ++i) diff |= (a[i] ^ b[i]);
        return diff == 0;
    }

    static void StreamCrypt(uint8_t* data, size_t len, const uint8_t sessionKey[32], uint64_t counterNonce) {
        uint8_t blockInput[40];
        memcpy(blockInput, sessionKey, 32);
        uint8_t keystream[32];
        size_t offset = 0;
        uint64_t blockIdx = 0;
        while (offset < len) {
            uint64_t ctr = counterNonce ^ blockIdx++;
            memcpy(blockInput + 32, &ctr, 8);
            ComputeSHA256(blockInput, sizeof(blockInput), keystream);
            size_t chunk = std::min<size_t>(32, len - offset);
            for (size_t i = 0; i < chunk; ++i) data[offset + i] ^= keystream[i];
            offset += chunk;
        }
    }

    static bool ComputeSaltedPasswordHash(const wchar_t* pwd, size_t charCount,
                                          const uint8_t salt[32], uint8_t outHash[32]) {
        if (!pwd || charCount == 0) return false;
        std::vector<uint8_t> material(charCount * sizeof(wchar_t) + 32);
        memcpy(material.data(), pwd, charCount * sizeof(wchar_t));
        memcpy(material.data() + charCount * sizeof(wchar_t), salt, 32);
        bool ok = ComputeSHA256(material.data(), material.size(), outHash);
        SecureZeroMemory(material.data(), material.size());
        return ok;
    }
};

// ============================================================================
// ХРАНИЛИЩЕ КОНФИГУРАЦИИ CONFIG.DAT (WINDOWS DPAPI CRYPTPROTECTDATA)
// ============================================================================
class DpapiConfigStore {
public:
    static std::wstring GetExecutablePath() {
        wchar_t buf[MAX_PATH] = {};
        GetModuleFileNameW(nullptr, buf, MAX_PATH);
        return buf;
    }

    static std::wstring GetPrimaryConfigPath() {
        std::wstring exe = GetExecutablePath();
        size_t pos = exe.find_last_of(L"\\/");
        std::wstring dir = (pos != std::wstring::npos) ? exe.substr(0, pos) : L".";
        return dir + L"\\config.dat";
    }

    static std::wstring GetSharedConfigPath() {
        wchar_t commonAppData[MAX_PATH] = {};
        if (SUCCEEDED(SHGetFolderPathW(nullptr, CSIDL_COMMON_APPDATA, nullptr, 0, commonAppData))) {
            std::wstring dir = std::wstring(commonAppData) + L"\\RadminUltraRD";
            CreateDirectoryW(dir.c_str(), nullptr);
            return dir + L"\\config.dat";
        }
        return GetPrimaryConfigPath();
    }

    static bool ConfigExists() {
        DWORD attr1 = GetFileAttributesW(GetPrimaryConfigPath().c_str());
        if (attr1 != INVALID_FILE_ATTRIBUTES && !(attr1 & FILE_ATTRIBUTE_DIRECTORY)) return true;
        DWORD attr2 = GetFileAttributesW(GetSharedConfigPath().c_str());
        return (attr2 != INVALID_FILE_ATTRIBUTES && !(attr2 & FILE_ATTRIBUTE_DIRECTORY));
    }

    static bool Save(const PersistentAppConfig& cfg) {
        static const uint8_t kAppEntropy[16] = {
            0x52, 0x41, 0x44, 0x4D, 0x49, 0x4E, 0x5F, 0x55,
            0x4C, 0x54, 0x52, 0x41, 0x5F, 0x43, 0x46, 0x47
        };
        DATA_BLOB inBlob = { (DWORD)sizeof(PersistentAppConfig), (BYTE*)const_cast<PersistentAppConfig*>(&cfg) };
        DATA_BLOB entBlob = { (DWORD)sizeof(kAppEntropy), (BYTE*)const_cast<uint8_t*>(kAppEntropy) };
        DATA_BLOB outBlob = {};

        if (!CryptProtectData(&inBlob, L"RadminUltraRD_Config", &entBlob, nullptr, nullptr,
                              CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN, &outBlob)) {
            if (!CryptProtectData(&inBlob, L"RadminUltraRD_Config", &entBlob, nullptr, nullptr,
                                  CRYPTPROTECT_UI_FORBIDDEN, &outBlob)) {
                return false;
            }
        }

        auto WriteBlobToFile = [&](const std::wstring& path) -> bool {
            HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
            if (h == INVALID_HANDLE_VALUE) return false;
            DWORD written = 0;
            bool ok = WriteFile(h, outBlob.pbData, outBlob.cbData, &written, nullptr) && written == outBlob.cbData;
            CloseHandle(h);
            return ok;
        };

        bool okPrimary = WriteBlobToFile(GetPrimaryConfigPath());
        bool okShared  = WriteBlobToFile(GetSharedConfigPath());
        LocalFree(outBlob.pbData);
        return okPrimary || okShared;
    }

    static bool Load(PersistentAppConfig& outCfg) {
        auto TryLoadFromPath = [&](const std::wstring& path) -> bool {
            HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
            if (h == INVALID_HANDLE_VALUE) return false;
            DWORD sz = GetFileSize(h, nullptr);
            if (sz == 0 || sz > 65536) { CloseHandle(h); return false; }
            std::vector<uint8_t> enc(sz);
            DWORD rd = 0;
            bool readOk = ReadFile(h, enc.data(), sz, &rd, nullptr) && rd == sz;
            CloseHandle(h);
            if (!readOk) return false;

            static const uint8_t kAppEntropy[16] = {
                0x52, 0x41, 0x44, 0x4D, 0x49, 0x4E, 0x5F, 0x55,
                0x4C, 0x54, 0x52, 0x41, 0x5F, 0x43, 0x46, 0x47
            };
            DATA_BLOB inBlob = { (DWORD)enc.size(), enc.data() };
            DATA_BLOB entBlob = { (DWORD)sizeof(kAppEntropy), (BYTE*)const_cast<uint8_t*>(kAppEntropy) };
            DATA_BLOB decBlob = {};

            if (!CryptUnprotectData(&inBlob, nullptr, &entBlob, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &decBlob)) {
                return false;
            }
            bool valid = false;
            if (decBlob.cbData == sizeof(PersistentAppConfig)) {
                const auto* parsed = reinterpret_cast<const PersistentAppConfig*>(decBlob.pbData);
                if (parsed->magic == MAGIC_CONFIG_FILE && parsed->version == 2) {
                    outCfg = *parsed;
                    valid = true;
                }
            }
            SecureZeroMemory(decBlob.pbData, decBlob.cbData);
            LocalFree(decBlob.pbData);
            return valid;
        };

        if (TryLoadFromPath(GetPrimaryConfigPath())) return true;
        return TryLoadFromPath(GetSharedConfigPath());
    }
};

static std::string DetectRadminVpnIP(std::vector<std::string>* outBroadcastAddrs = nullptr) {
    std::string radminIp, fallbackLanIp = "127.0.0.1";
    if (outBroadcastAddrs) {
        outBroadcastAddrs->clear();
        outBroadcastAddrs->push_back("26.255.255.255");
        outBroadcastAddrs->push_back("255.255.255.255");
        outBroadcastAddrs->push_back("127.0.0.1");
    }

    ULONG bufLen = 16384;
    std::vector<uint8_t> buffer(bufLen);
    auto addresses = reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buffer.data());
    DWORD res = GetAdaptersAddresses(AF_INET, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER,
                                     nullptr, addresses, &bufLen);
    if (res == ERROR_BUFFER_OVERFLOW) {
        buffer.resize(bufLen);
        addresses = reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buffer.data());
        res = GetAdaptersAddresses(AF_INET, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER,
                                   nullptr, addresses, &bufLen);
    }

    if (res == NO_ERROR) {
        for (auto curr = addresses; curr != nullptr; curr = curr->Next) {
            if (curr->OperStatus != IfOperStatusUp || curr->IfType == IF_TYPE_SOFTWARE_LOOPBACK) continue;
            for (auto ua = curr->FirstUnicastAddress; ua != nullptr; ua = ua->Next) {
                sockaddr_in* sin = reinterpret_cast<sockaddr_in*>(ua->Address.lpSockaddr);
                if (!sin || sin->sin_family != AF_INET) continue;
                char ipStr[INET_ADDRSTRLEN] = {};
                inet_ntop(AF_INET, &sin->sin_addr, ipStr, sizeof(ipStr));
                uint32_t hostIp = ntohl(sin->sin_addr.s_addr);
                if ((hostIp >> 24) == 26) radminIp = ipStr;
                else if (fallbackLanIp == "127.0.0.1") fallbackLanIp = ipStr;

                if (outBroadcastAddrs && ua->OnLinkPrefixLength > 0 && ua->OnLinkPrefixLength < 32) {
                    uint32_t mask = (0xFFFFFFFFu << (32 - ua->OnLinkPrefixLength));
                    in_addr bcastAddr;
                    bcastAddr.s_addr = htonl((hostIp & mask) | (~mask));
                    char bcastStr[INET_ADDRSTRLEN] = {};
                    inet_ntop(AF_INET, &bcastAddr, bcastStr, sizeof(bcastStr));
                    outBroadcastAddrs->push_back(bcastStr);
                }
            }
        }
    }
    return radminIp.empty() ? fallbackLanIp : radminIp;
}

static void DisableUdpConnReset(SOCKET udpSock) {
    if (udpSock == INVALID_SOCKET) return;
    BOOL bNewBehavior = FALSE;
    DWORD dwBytesReturned = 0;
    WSAIoctl(udpSock, SIO_UDP_CONNRESET, &bNewBehavior, sizeof(bNewBehavior),
             nullptr, 0, &dwBytesReturned, nullptr, nullptr);
}

static void ConfigureLowLatencySocket(SOCKET s, bool isTcp, bool nonBlocking = true) {
    if (s == INVALID_SOCKET) return;
    int bufSize = SOCKET_BUFFER_4MB;
    setsockopt(s, SOL_SOCKET, SO_SNDBUF, reinterpret_cast<const char*>(&bufSize), sizeof(bufSize));
    setsockopt(s, SOL_SOCKET, SO_RCVBUF, reinterpret_cast<const char*>(&bufSize), sizeof(bufSize));
    if (isTcp) {
        BOOL noDelay = TRUE;
        setsockopt(s, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&noDelay), sizeof(noDelay));
    } else {
        DisableUdpConnReset(s);
    }
    if (nonBlocking) {
        u_long nb = 1;
        ioctlsocket(s, FIONBIO, &nb);
    }
}

static bool WaitSocketReady(SOCKET s, bool forWrite, int timeoutMs = 15000) {
    fd_set set;
    FD_ZERO(&set);
    FD_SET(s, &set);
    timeval tv = { timeoutMs / 1000, (timeoutMs % 1000) * 1000 };
    int res = forWrite ? select(0, nullptr, &set, nullptr, &tv)
                       : select(0, &set, nullptr, nullptr, &tv);
    return res > 0;
}

static bool SendAllTcp(SOCKET s, const void* data, size_t len) {
    if (s == INVALID_SOCKET) return false;
    const char* ptr = static_cast<const char*>(data);
    size_t total = 0;
    while (total < len) {
        int sent = send(s, ptr + total, (int)(len - total), 0);
        if (sent > 0) {
            total += (size_t)sent;
        } else if (sent == SOCKET_ERROR && WSAGetLastError() == WSAEWOULDBLOCK) {
            if (!WaitSocketReady(s, true, 10000)) return false;
        } else {
            return false;
        }
    }
    return true;
}

static bool RecvAllTcp(SOCKET s, void* data, size_t len) {
    if (s == INVALID_SOCKET) return false;
    char* ptr = static_cast<char*>(data);
    size_t total = 0;
    while (total < len) {
        int rcvd = recv(s, ptr + total, (int)(len - total), 0);
        if (rcvd > 0) {
            total += (size_t)rcvd;
        } else if (rcvd == SOCKET_ERROR && WSAGetLastError() == WSAEWOULDBLOCK) {
            if (!WaitSocketReady(s, false, 60000)) return false;
        } else {
            return false;
        }
    }
    return true;
}

// ============================================================================
// УПРАВЛЕНИЕ СЛУЖБОЙ WINDOWS (SCM AUTO-START + FAILURE RECOVERY)
// ============================================================================
class ServiceManagerHelper {
public:
    static bool IsProcessElevated() {
        BOOL isAdmin = FALSE;
        PSID adminGroup = nullptr;
        SID_IDENTIFIER_AUTHORITY ntAuthority = SECURITY_NT_AUTHORITY;
        if (AllocateAndInitializeSid(&ntAuthority, 2, SECURITY_BUILTIN_DOMAIN_RID,
                                     DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0, &adminGroup)) {
            CheckTokenMembership(nullptr, adminGroup, &isAdmin);
            FreeSid(adminGroup);
        }
        return isAdmin != FALSE;
    }

    static bool ConfigureServiceInScm(bool autoStart) {
        SC_HANDLE hScm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE);
        if (!hScm) return false;

        std::wstring exePath = DpapiConfigStore::GetExecutablePath();
        std::wstring binCmd = L"\"" + exePath + L"\" --service";
        DWORD startType = autoStart ? SERVICE_AUTO_START : SERVICE_DEMAND_START;

        SC_HANDLE hSvc = OpenServiceW(hScm, SERVICE_INTERNAL_W,
                                      SERVICE_CHANGE_CONFIG | SERVICE_START | SERVICE_QUERY_STATUS);
        if (!hSvc) {
            hSvc = CreateServiceW(
                hScm,
                SERVICE_INTERNAL_W,
                SERVICE_DISPLAY_W,
                SERVICE_ALL_ACCESS,
                SERVICE_WIN32_OWN_PROCESS,
                startType,
                SERVICE_ERROR_NORMAL,
                binCmd.c_str(),
                nullptr, nullptr, nullptr, nullptr, nullptr);
        } else {
            ChangeServiceConfigW(
                hSvc,
                SERVICE_WIN32_OWN_PROCESS,
                startType,
                SERVICE_ERROR_NORMAL,
                binCmd.c_str(),
                nullptr, nullptr, nullptr, nullptr, nullptr,
                SERVICE_DISPLAY_W);
        }

        if (!hSvc) {
            CloseServiceHandle(hScm);
            return false;
        }

        // Настройка автоматического перезапуска службы при непредвиденном сбое (SERVICE_CONFIG_FAILURE_ACTIONS)
        SC_ACTION recoveryActions[3] = {
            { SC_ACTION_RESTART, 1000 },
            { SC_ACTION_RESTART, 1000 },
            { SC_ACTION_RESTART, 2000 }
        };
        SERVICE_FAILURE_ACTIONSW sfa = {};
        sfa.dwResetPeriod = 86400;
        sfa.cActions = 3;
        sfa.lpsaActions = recoveryActions;
        ChangeServiceConfig2W(hSvc, SERVICE_CONFIG_FAILURE_ACTIONS, &sfa);

        SERVICE_FAILURE_ACTIONS_FLAG sfaFlag = {};
        sfaFlag.fFailureActionsOnNonCrashFailures = TRUE;
        ChangeServiceConfig2W(hSvc, SERVICE_CONFIG_FAILURE_ACTIONS_FLAG, &sfaFlag);

        CloseServiceHandle(hSvc);
        CloseServiceHandle(hScm);
        return true;
    }

    static bool ApplyServiceStartupMode(bool autoStart, HWND ownerHwnd) {
        if (IsProcessElevated()) {
            return ConfigureServiceInScm(autoStart);
        }
        std::wstring exePath = DpapiConfigStore::GetExecutablePath();
        std::wstring params = autoStart ? L"--configure-service auto" : L"--configure-service demand";
        SHELLEXECUTEINFOW sei = { sizeof(sei) };
        sei.fMask = SEE_MASK_NOCLOSEPROCESS;
        sei.hwnd = ownerHwnd;
        sei.lpVerb = L"runas";
        sei.lpFile = exePath.c_str();
        sei.lpParameters = params.c_str();
        sei.nShow = SW_HIDE;
        if (!ShellExecuteExW(&sei)) return false;
        DWORD exitCode = 1;
        if (sei.hProcess) {
            WaitForSingleObject(sei.hProcess, 10000);
            GetExitCodeProcess(sei.hProcess, &exitCode);
            CloseHandle(sei.hProcess);
        }
        return exitCode == 0;
    }
};

// ============================================================================
// ПРИЁМНИК ФАЙЛОВ (СОХРАНЕНИЕ НА РАБОЧИЙ СТОЛ С ПРОГРЕССОМ)
// ============================================================================
class FileTransferReceiver {
public:
    ~FileTransferReceiver() { CloseActiveFile(); }

    void CloseActiveFile() {
        if (m_hFile != INVALID_HANDLE_VALUE) {
            CloseHandle(m_hFile);
            m_hFile = INVALID_HANDLE_VALUE;
        }
        m_activeTransferId = 0;
    }

    bool OnFileStart(const FileStartPayload& start, std::wstring& outStatus, float& outPct) {
        CloseActiveFile();
        outPct = 0.0f;
        std::wstring rawName(start.fileName, wcsnlen(start.fileName, 259));
        size_t slashPos = rawName.find_last_of(L"\\/");
        if (slashPos != std::wstring::npos) rawName = rawName.substr(slashPos + 1);
        if (rawName.empty()) rawName = L"Received_File.bin";

        wchar_t desktopDir[MAX_PATH] = {};
        if (FAILED(SHGetFolderPathW(nullptr, CSIDL_DESKTOPDIRECTORY, nullptr, 0, desktopDir))) {
            GetCurrentDirectoryW(MAX_PATH, desktopDir);
        }

        std::wstring finalPath = BuildUniqueFilePath(desktopDir, rawName);
        m_hFile = CreateFileW(finalPath.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr,
                              CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (m_hFile == INVALID_HANDLE_VALUE) {
            outStatus = L"Ошибка создания файла: " + rawName;
            return false;
        }

        m_activeTransferId = start.transferId;
        m_totalBytes = start.totalSize;
        m_receivedBytes = 0;
        m_fileName = rawName;
        outStatus = L"Приём файла: " + m_fileName + L" (0%)";
        return true;
    }

    bool OnFileChunk(const FileChunkHeaderPayload& hdr, const uint8_t* data, std::wstring& outStatus, float& outPct, bool& notifyUi) {
        notifyUi = false;
        if (m_hFile == INVALID_HANDLE_VALUE || hdr.transferId != m_activeTransferId) return false;

        DWORD written = 0;
        if (!WriteFile(m_hFile, data, hdr.chunkSize, &written, nullptr) || written != hdr.chunkSize) {
            CloseActiveFile();
            outStatus = L"Ошибка записи файла: " + m_fileName;
            outPct = 0.0f;
            notifyUi = true;
            return false;
        }

        m_receivedBytes += written;
        uint64_t now = NowMicros();
        if (now - m_lastUiUs > 100000ULL || m_receivedBytes == m_totalBytes) {
            m_lastUiUs = now;
            outPct = (m_totalBytes > 0) ? std::clamp((float)m_receivedBytes / (float)m_totalBytes, 0.0f, 1.0f) : 1.0f;
            int pct = (int)(outPct * 100.0f);
            std::wstringstream ss;
            ss << L"Приём: " << m_fileName << L" [" << pct << L"%, "
               << std::fixed << std::setprecision(1) << (m_receivedBytes / 1048576.0)
               << L" / " << (m_totalBytes / 1048576.0) << L" МБ]";
            outStatus = ss.str();
            notifyUi = true;
        }
        return true;
    }

    void OnFileEnd(const FileEndPayload& end, std::wstring& outStatus, float& outPct) {
        if (end.transferId == m_activeTransferId && m_hFile != INVALID_HANDLE_VALUE) {
            FlushFileBuffers(m_hFile);
            CloseActiveFile();
            outPct = (end.status == 1) ? 1.0f : 0.0f;
            outStatus = (end.status == 1)
                ? (L"Файл сохранён на Рабочий стол: " + m_fileName)
                : (L"Передача файла прервана: " + m_fileName);
        }
    }

private:
    static std::wstring BuildUniqueFilePath(const std::wstring& dir, const std::wstring& fileName) {
        std::wstring base = dir + L"\\" + fileName;
        if (GetFileAttributesW(base.c_str()) == INVALID_FILE_ATTRIBUTES) return base;
        size_t dotPos = fileName.find_last_of(L'.');
        std::wstring stem = (dotPos != std::wstring::npos) ? fileName.substr(0, dotPos) : fileName;
        std::wstring ext  = (dotPos != std::wstring::npos) ? fileName.substr(dotPos) : L"";
        for (int i = 1; i < 1000; ++i) {
            std::wstring candidate = dir + L"\\" + stem + L" (" + std::to_wstring(i) + L")" + ext;
            if (GetFileAttributesW(candidate.c_str()) == INVALID_FILE_ATTRIBUTES) return candidate;
        }
        return base;
    }

    HANDLE       m_hFile = INVALID_HANDLE_VALUE;
    uint32_t     m_activeTransferId = 0;
    uint64_t     m_totalBytes = 0;
    uint64_t     m_receivedBytes = 0;
    uint64_t     m_lastUiUs = 0;
    std::wstring m_fileName;
};

// ============================================================================
// ЗАХВАТ ЭКРАНА DXGI DESKTOP DUPLICATION (ZERO-COPY GPU VRAM -> NV12)
// ============================================================================
class DxgiScreenCapturer {
public:
    static constexpr size_t SURFACE_RING_COUNT = 3;

    bool Initialize(uint32_t maxEncodeWidth = 1920, uint32_t maxEncodeHeight = 1080) {
        Shutdown();
        m_maxEncodeW = maxEncodeWidth;
        m_maxEncodeH = maxEncodeHeight;

        ComPtr<IDXGIFactory1> factory;
        if (FAILED(CreateDXGIFactory1(IID_PPV_ARGS(&factory)))) return false;

        ComPtr<IDXGIAdapter1> targetAdapter;
        ComPtr<IDXGIOutput> targetOutput;
        for (UINT a = 0; factory->EnumAdapters1(a, &targetAdapter) != DXGI_ERROR_NOT_FOUND; ++a) {
            if (SUCCEEDED(targetAdapter->EnumOutputs(0, &targetOutput))) break;
            targetAdapter.Reset();
        }
        if (!targetAdapter || !targetOutput) return false;

        D3D_FEATURE_LEVEL levels[] = { D3D_FEATURE_LEVEL_11_1, D3D_FEATURE_LEVEL_11_0 };
        D3D_FEATURE_LEVEL achieved;
        UINT flags = D3D11_CREATE_DEVICE_BGRA_SUPPORT | D3D11_CREATE_DEVICE_VIDEO_SUPPORT;
        HRESULT hr = D3D11CreateDevice(targetAdapter.Get(), D3D_DRIVER_TYPE_UNKNOWN, nullptr, flags,
                                       levels, _countof(levels), D3D11_SDK_VERSION, &m_device, &achieved, &m_context);
        if (FAILED(hr)) {
            hr = D3D11CreateDevice(targetAdapter.Get(), D3D_DRIVER_TYPE_UNKNOWN, nullptr, D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                                   levels, _countof(levels), D3D11_SDK_VERSION, &m_device, &achieved, &m_context);
            if (FAILED(hr)) return false;
        }

        ComPtr<ID3D10Multithread> mt;
        if (SUCCEEDED(m_device.As(&mt))) mt->SetMultithreadProtected(TRUE);

        ComPtr<IDXGIDevice1> dxgiDev1;
        if (SUCCEEDED(m_device.As(&dxgiDev1))) {
            dxgiDev1->SetMaximumFrameLatency(1);
            dxgiDev1->SetGPUThreadPriority(7);
        }

        if (SUCCEEDED(MFCreateDXGIDeviceManager(&m_dxgiResetToken, &m_dxgiManager))) {
            m_dxgiManager->ResetDevice(m_device.Get(), m_dxgiResetToken);
        }

        if (!InitDuplication()) return false;
        m_vpReady = InitVideoProcessor();
        return m_vpReady;
    }

    void Shutdown() {
        m_dupl.Reset();
        for (auto& v : m_nv12OutViews) v.Reset();
        for (auto& t : m_nv12GpuRing) t.Reset();
        m_cachedInView.Reset();
        m_videoProc.Reset();
        m_videoEnum.Reset();
        m_videoContext.Reset();
        m_videoDevice.Reset();
        m_cachedDesktopTex.Reset();
        m_dxgiManager.Reset();
        m_context.Reset();
        m_device.Reset();
        m_dxgiResetToken = 0;
        m_hasCachedFrame = false;
        m_vpReady = false;
    }

    bool CaptureGpuNv12(ComPtr<ID3D11Texture2D>& outNv12GpuTex, uint32_t& outWidth, uint32_t& outHeight, bool forceEvenOnTimeout) {
        outNv12GpuTex.Reset();
        if (!m_device && !Initialize(m_maxEncodeW, m_maxEncodeH)) return false;
        if (!m_dupl) {
            if (!InitDuplication()) return false;
            m_vpReady = InitVideoProcessor();
        }
        if (!m_vpReady) return false;

        DXGI_OUTDUPL_FRAME_INFO frameInfo = {};
        ComPtr<IDXGIResource> desktopRes;
        UINT timeoutMs = (!m_hasCachedFrame) ? 50 : 4;
        HRESULT hr = m_dupl->AcquireNextFrame(timeoutMs, &frameInfo, &desktopRes);

        if (hr == DXGI_ERROR_WAIT_TIMEOUT) {
            if (!m_hasCachedFrame) SeedInitialDesktopTexture();
            else if (!forceEvenOnTimeout) return false;
        } else if (hr == DXGI_ERROR_ACCESS_LOST || hr == DXGI_ERROR_INVALID_CALL) {
            m_dupl.Reset();
            return false;
        } else if (FAILED(hr)) {
            return false;
        } else {
            // Пропуск дублирующихся кадров при DXGI AccumulatedFrames == 0 (адаптивный frame pacing)
            if (frameInfo.AccumulatedFrames == 0) {
                m_dupl->ReleaseFrame();
                if (m_hasCachedFrame && !forceEvenOnTimeout) {
                    return false;
                }
            } else {
                ComPtr<ID3D11Texture2D> frameTex;
                if (SUCCEEDED(desktopRes.As(&frameTex))) {
                    m_context->CopyResource(m_cachedDesktopTex.Get(), frameTex.Get());
                    m_hasCachedFrame = true;
                }
                m_dupl->ReleaseFrame();
            }
        }

        if (!m_hasCachedFrame) return false;
        outWidth = m_encodeWidth;
        outHeight = m_encodeHeight;

        size_t slot = m_ringIndex;
        m_ringIndex = (m_ringIndex + 1) % SURFACE_RING_COUNT;
        if (!ConvertOnGpuToSlot(slot)) return false;

        outNv12GpuTex = m_nv12GpuRing[slot];
        return outNv12GpuTex != nullptr;
    }

    IMFDXGIDeviceManager* GetDxgiDeviceManager() const { return m_dxgiManager.Get(); }
    ID3D11Device*         GetDevice()            const { return m_device.Get(); }
    ID3D11DeviceContext*  GetContext()           const { return m_context.Get(); }

private:
    void SeedInitialDesktopTexture() {
        if (!m_cachedDesktopTex) return;
        HDC hScreen = GetDC(nullptr);
        HDC hMem = CreateCompatibleDC(hScreen);
        BITMAPINFO bmi = {};
        bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        bmi.bmiHeader.biWidth = (LONG)m_desktopWidth;
        bmi.bmiHeader.biHeight = -(LONG)m_desktopHeight;
        bmi.bmiHeader.biPlanes = 1;
        bmi.bmiHeader.biBitCount = 32;
        bmi.bmiHeader.biCompression = BI_RGB;

        void* bits = nullptr;
        HBITMAP hBmp = CreateDIBSection(hScreen, &bmi, DIB_RGB_COLORS, &bits, nullptr, 0);
        if (hBmp && bits) {
            HGDIOBJ oldObj = SelectObject(hMem, hBmp);
            BitBlt(hMem, 0, 0, m_desktopWidth, m_desktopHeight, hScreen, m_desktopRect.left, m_desktopRect.top, SRCCOPY);
            m_context->UpdateSubresource(m_cachedDesktopTex.Get(), 0, nullptr, bits, m_desktopWidth * 4, 0);
            m_hasCachedFrame = true;
            SelectObject(hMem, oldObj);
        }
        if (hBmp) DeleteObject(hBmp);
        if (hMem) DeleteDC(hMem);
        if (hScreen) ReleaseDC(nullptr, hScreen);
    }

    bool ConvertOnGpuToSlot(size_t slot) {
        if (!m_cachedInView || !m_nv12OutViews[slot]) return false;

        RECT srcRect = { 0, 0, (LONG)m_desktopWidth, (LONG)m_desktopHeight };
        RECT dstRect = { 0, 0, (LONG)m_encodeWidth, (LONG)m_encodeHeight };
        m_videoContext->VideoProcessorSetStreamSourceRect(m_videoProc.Get(), 0, TRUE, &srcRect);
        m_videoContext->VideoProcessorSetStreamDestRect(m_videoProc.Get(), 0, TRUE, &dstRect);
        m_videoContext->VideoProcessorSetOutputTargetRect(m_videoProc.Get(), TRUE, &dstRect);

        D3D11_VIDEO_PROCESSOR_STREAM stream = {};
        stream.Enable = TRUE;
        stream.pInputSurface = m_cachedInView.Get();
        if (FAILED(m_videoContext->VideoProcessorBlt(m_videoProc.Get(), m_nv12OutViews[slot].Get(), 0, 1, &stream)))
            return false;

        m_context->Flush();
        return true;
    }

    bool InitDuplication() {
        m_dupl.Reset();
        ComPtr<IDXGIDevice> dxgiDevice;
        if (FAILED(m_device.As(&dxgiDevice))) return false;
        ComPtr<IDXGIAdapter> adapter;
        if (FAILED(dxgiDevice->GetAdapter(&adapter))) return false;
        ComPtr<IDXGIOutput> output;
        if (FAILED(adapter->EnumOutputs(0, &output))) return false;

        DXGI_OUTPUT_DESC outDesc = {};
        output->GetDesc(&outDesc);
        m_desktopRect = outDesc.DesktopCoordinates;
        m_desktopWidth = std::max<uint32_t>(64, outDesc.DesktopCoordinates.right - outDesc.DesktopCoordinates.left);
        m_desktopHeight = std::max<uint32_t>(64, outDesc.DesktopCoordinates.bottom - outDesc.DesktopCoordinates.top);

        uint32_t targetW = m_desktopWidth, targetH = m_desktopHeight;
        if (targetW > m_maxEncodeW || targetH > m_maxEncodeH) {
            double scale = std::min((double)m_maxEncodeW / targetW, (double)m_maxEncodeH / targetH);
            targetW = (uint32_t)std::round(targetW * scale);
            targetH = (uint32_t)std::round(targetH * scale);
        }
        m_encodeWidth = std::min<uint32_t>(m_maxEncodeW & ~15u, std::max<uint32_t>(64, (targetW + 7) & ~15u));
        m_encodeHeight = std::min<uint32_t>(m_maxEncodeH & ~15u, std::max<uint32_t>(64, (targetH + 7) & ~15u));

        ComPtr<IDXGIOutput1> output1;
        if (FAILED(output.As(&output1))) return false;
        if (FAILED(output1->DuplicateOutput(m_device.Get(), &m_dupl))) return false;

        D3D11_TEXTURE2D_DESC desc = {};
        desc.Width = m_desktopWidth;
        desc.Height = m_desktopHeight;
        desc.MipLevels = 1;
        desc.ArraySize = 1;
        desc.Format = DXGI_FORMAT_B8G8R8A8_UNORM;
        desc.SampleDesc.Count = 1;
        desc.Usage = D3D11_USAGE_DEFAULT;
        desc.CPUAccessFlags = 0; // Строго в GPU VRAM, без CPU staging
        desc.BindFlags = D3D11_BIND_RENDER_TARGET | D3D11_BIND_SHADER_RESOURCE;
        if (FAILED(m_device->CreateTexture2D(&desc, nullptr, &m_cachedDesktopTex))) {
            desc.BindFlags = D3D11_BIND_RENDER_TARGET;
            if (FAILED(m_device->CreateTexture2D(&desc, nullptr, &m_cachedDesktopTex))) return false;
        }
        return true;
    }

    bool InitVideoProcessor() {
        for (auto& v : m_nv12OutViews) v.Reset();
        for (auto& t : m_nv12GpuRing) t.Reset();
        m_cachedInView.Reset();
        m_videoProc.Reset();
        m_videoEnum.Reset();
        m_videoContext.Reset();
        m_videoDevice.Reset();
        if (FAILED(m_device.As(&m_videoDevice)) || FAILED(m_context.As(&m_videoContext))) return false;

        D3D11_VIDEO_PROCESSOR_CONTENT_DESC contentDesc = {};
        contentDesc.InputFrameFormat = D3D11_VIDEO_FRAME_FORMAT_PROGRESSIVE;
        contentDesc.InputWidth = m_desktopWidth;
        contentDesc.InputHeight = m_desktopHeight;
        contentDesc.OutputWidth = m_encodeWidth;
        contentDesc.OutputHeight = m_encodeHeight;
        contentDesc.Usage = D3D11_VIDEO_USAGE_OPTIMAL_SPEED;

        if (FAILED(m_videoDevice->CreateVideoProcessorEnumerator(&contentDesc, &m_videoEnum))) return false;
        if (FAILED(m_videoDevice->CreateVideoProcessor(m_videoEnum.Get(), 0, &m_videoProc))) return false;
        m_videoContext->VideoProcessorSetStreamAutoProcessingMode(m_videoProc.Get(), 0, FALSE);

        D3D11_VIDEO_PROCESSOR_INPUT_VIEW_DESC inViewDesc = {};
        inViewDesc.ViewDimension = D3D11_VPIV_DIMENSION_TEXTURE2D;
        if (FAILED(m_videoDevice->CreateVideoProcessorInputView(m_cachedDesktopTex.Get(), m_videoEnum.Get(), &inViewDesc, &m_cachedInView)))
            return false;

        D3D11_TEXTURE2D_DESC nv12Desc = {};
        nv12Desc.Width = m_encodeWidth;
        nv12Desc.Height = m_encodeHeight;
        nv12Desc.MipLevels = 1;
        nv12Desc.ArraySize = 1;
        nv12Desc.Format = DXGI_FORMAT_NV12;
        nv12Desc.SampleDesc.Count = 1;
        nv12Desc.Usage = D3D11_USAGE_DEFAULT;
        nv12Desc.CPUAccessFlags = 0; // Zero-Copy VRAM texture для MFCreateDXGISurfaceBuffer

        for (size_t i = 0; i < SURFACE_RING_COUNT; ++i) {
            nv12Desc.BindFlags = D3D11_BIND_RENDER_TARGET | D3D11_BIND_VIDEO_ENCODER;
            if (FAILED(m_device->CreateTexture2D(&nv12Desc, nullptr, &m_nv12GpuRing[i]))) {
                nv12Desc.BindFlags = D3D11_BIND_RENDER_TARGET | D3D11_BIND_SHADER_RESOURCE;
                if (FAILED(m_device->CreateTexture2D(&nv12Desc, nullptr, &m_nv12GpuRing[i]))) {
                    nv12Desc.BindFlags = D3D11_BIND_RENDER_TARGET;
                    if (FAILED(m_device->CreateTexture2D(&nv12Desc, nullptr, &m_nv12GpuRing[i])))
                        return false;
                }
            }

            D3D11_VIDEO_PROCESSOR_OUTPUT_VIEW_DESC outViewDesc = {};
            outViewDesc.ViewDimension = D3D11_VPOV_DIMENSION_TEXTURE2D;
            if (FAILED(m_videoDevice->CreateVideoProcessorOutputView(m_nv12GpuRing[i].Get(), m_videoEnum.Get(), &outViewDesc, &m_nv12OutViews[i])))
                return false;
        }
        return true;
    }

    ComPtr<ID3D11Device>                    m_device;
    ComPtr<ID3D11DeviceContext>             m_context;
    ComPtr<IMFDXGIDeviceManager>            m_dxgiManager;
    UINT                                    m_dxgiResetToken = 0;
    ComPtr<IDXGIOutputDuplication>          m_dupl;
    ComPtr<ID3D11VideoDevice>               m_videoDevice;
    ComPtr<ID3D11VideoContext>              m_videoContext;
    ComPtr<ID3D11VideoProcessorEnumerator>  m_videoEnum;
    ComPtr<ID3D11VideoProcessor>            m_videoProc;
    ComPtr<ID3D11Texture2D>                 m_cachedDesktopTex;
    ComPtr<ID3D11VideoProcessorInputView>   m_cachedInView;
    std::array<ComPtr<ID3D11Texture2D>, SURFACE_RING_COUNT>                m_nv12GpuRing;
    std::array<ComPtr<ID3D11VideoProcessorOutputView>, SURFACE_RING_COUNT> m_nv12OutViews;
    size_t   m_ringIndex = 0;

    RECT     m_desktopRect = {};
    uint32_t m_desktopWidth = 1920, m_desktopHeight = 1080;
    uint32_t m_encodeWidth = 1920,  m_encodeHeight = 1080;
    uint32_t m_maxEncodeW = 1920,   m_maxEncodeH = 1080;
    bool     m_hasCachedFrame = false;
    bool     m_vpReady = false;
};

// ============================================================================
// АППАРАТНЫЙ ZERO-COPY КОДИРОВЩИК И ДЕКОДЕР H.264 / HEVC MEDIA FOUNDATION
// ============================================================================
class LowLatencyH264Encoder {
public:
    ~LowLatencyH264Encoder() { Shutdown(); }

    void Shutdown() {
        if (m_encoder) {
            m_encoder->ProcessMessage(MFT_MESSAGE_NOTIFY_END_OF_STREAM, 0);
            m_encoder->ProcessMessage(MFT_MESSAGE_COMMAND_DRAIN, 0);
        }
        m_eventGen.Reset();
        m_codecApi.Reset();
        m_encoder.Reset();
        m_fallbackStagingTex.Reset();
        m_spsPpsHeader.clear();
        m_isAsyncMft = false;
        m_isHardwareMft = false;
        m_useHevc = false;
        m_needInputCount = 0;
    }

    bool Initialize(uint32_t width, uint32_t height, uint32_t fps, IMFDXGIDeviceManager* dxgiManager, bool preferHevc = false) {
        Shutdown();
        m_width = width;
        m_height = height;
        m_fps = fps;
        m_pts = 0;

        // 1. Попытка инициализации аппаратного MFT (H.264 или HEVC) с Zero-Copy D3D11
        if (preferHevc && TryInitTransform(width, height, fps, dxgiManager, true, true)) {
            return true;
        }
        if (TryInitTransform(width, height, fps, dxgiManager, false, true)) {
            return true;
        }
        // 2. Программный fallback (на случай виртуального адаптера без аппаратного MFT)
        return TryInitTransform(width, height, fps, nullptr, false, false);
    }

    void ForceKeyFrame() {
        if (m_codecApi) {
            VARIANT var = {};
            var.vt = VT_UI4;
            var.ulVal = 1;
            m_codecApi->SetValue(&CODECAPI_AVEncVideoForceKeyFrame, &var);
        }
    }

    bool EncodeGpuFrame(ID3D11Texture2D* nv12GpuTex, ID3D11Device* dev, ID3D11DeviceContext* ctx,
                        std::vector<uint8_t>& outBitStream, bool& outIsKeyFrame) {
        outBitStream.clear();
        outIsKeyFrame = false;
        if (!m_encoder || !nv12GpuTex) return false;

        ComPtr<IMFMediaBuffer> inBuf;
        if (m_isHardwareMft) {
            // Zero-Copy: передаём ID3D11Texture2D напрямую в IMFSample через MFCreateDXGISurfaceBuffer
            if (FAILED(MFCreateDXGISurfaceBuffer(__uuidof(ID3D11Texture2D), nv12GpuTex, 0, FALSE, &inBuf))) {
                return false;
            }
            ComPtr<IMF2DBuffer> buf2D;
            DWORD cbLen = 0;
            if (SUCCEEDED(inBuf.As(&buf2D)) && SUCCEEDED(buf2D->GetContiguousLength(&cbLen)) && cbLen > 0) {
                inBuf->SetCurrentLength(cbLen);
            } else {
                inBuf->SetCurrentLength((m_width * m_height * 3) / 2);
            }
        } else {
            // Fallback только при отсутствии аппаратного MFT
            if (!BuildSoftwareFallbackBuffer(nv12GpuTex, dev, ctx, inBuf)) return false;
        }

        ComPtr<IMFSample> inSample;
        if (FAILED(MFCreateSample(&inSample))) return false;
        inSample->AddBuffer(inBuf.Get());
        int64_t duration = 10000000LL / std::max<uint32_t>(1, m_fps);
        inSample->SetSampleTime(m_pts);
        inSample->SetSampleDuration(duration);
        m_pts += duration;

        if (m_isAsyncMft && m_eventGen) {
            uint64_t waitStart = NowMicros();
            while (m_needInputCount == 0 && (NowMicros() - waitStart) < 50000ULL) {
                if (!PumpAsyncEvents(outBitStream, outIsKeyFrame)) MicroSpinWait(60);
            }
            if (m_needInputCount == 0) return false;

            m_needInputCount--;
            if (FAILED(m_encoder->ProcessInput(0, inSample.Get(), 0))) return false;

            uint64_t outWaitStart = NowMicros();
            while (outBitStream.empty() && (NowMicros() - outWaitStart) < 55000ULL) {
                if (!PumpAsyncEvents(outBitStream, outIsKeyFrame)) MicroSpinWait(50);
            }
            return !outBitStream.empty();
        }

        if (FAILED(m_encoder->ProcessInput(0, inSample.Get(), 0))) return false;
        while (DrainSingleOutput(outBitStream, outIsKeyFrame)) {}
        return !outBitStream.empty();
    }

    uint32_t GetWidth()      const { return m_width; }
    uint32_t GetHeight()     const { return m_height; }
    bool     IsHevc()        const { return m_useHevc; }
    bool     IsHardwareGpu() const { return m_isHardwareMft; }

private:
    void ApplyLowLatencyCodecProperties() {
        ComPtr<IMFAttributes> attr;
        if (SUCCEEDED(m_encoder->GetAttributes(&attr))) {
            attr->SetUINT32(MF_LOW_LATENCY, TRUE);
            attr->SetUINT32(CODECAPI_AVLowLatencyMode, TRUE);
        }
        if (!m_codecApi) m_encoder.As(&m_codecApi);
        if (!m_codecApi) return;

        VARIANT var = {};
        var.vt = VT_BOOL;
        var.boolVal = VARIANT_TRUE;
        if (FAILED(m_codecApi->SetValue(&CODECAPI_AVLowLatencyMode, &var))) {
            VariantInit(&var);
            var.vt = VT_UI4;
            var.ulVal = 1;
            m_codecApi->SetValue(&CODECAPI_AVLowLatencyMode, &var);
        }

        VariantInit(&var);
        var.vt = VT_UI4;
        var.ulVal = 0; // Zero B-frames
        m_codecApi->SetValue(&CODECAPI_AVEncMPVDefaultBPictureCount, &var);

        var.ulVal = eAVEncCommonRateControlMode_LowDelayVBR;
        if (FAILED(m_codecApi->SetValue(&CODECAPI_AVEncCommonRateControlMode, &var))) {
            var.ulVal = eAVEncCommonRateControlMode_CBR;
            m_codecApi->SetValue(&CODECAPI_AVEncCommonRateControlMode, &var);
        }

        var.ulVal = 12000000;
        m_codecApi->SetValue(&CODECAPI_AVEncCommonMeanBitRate, &var);
        var.ulVal = 24000000;
        m_codecApi->SetValue(&CODECAPI_AVEncCommonMaxBitRate, &var);
        var.ulVal = 0;
        m_codecApi->SetValue(&CODECAPI_AVEncCommonQualityVsSpeed, &var);
        var.ulVal = m_fps * 4;
        m_codecApi->SetValue(&CODECAPI_AVEncMPVGOPSize, &var);
    }

    bool TryInitTransform(uint32_t width, uint32_t height, uint32_t fps,
                          IMFDXGIDeviceManager* dxgiManager, bool useHevc, bool hardware) {
        Shutdown();
        m_width = width;
        m_height = height;
        m_fps = fps;
        m_useHevc = useHevc;

        GUID outSubtype = useHevc ? MFVideoFormat_HEVC : MFVideoFormat_H264;
        if (hardware && dxgiManager) {
            MFT_REGISTER_TYPE_INFO inFilter = { MFMediaType_Video, MFVideoFormat_NV12 };
            MFT_REGISTER_TYPE_INFO outFilter = { MFMediaType_Video, outSubtype };
            IMFActivate** ppActivate = nullptr;
            UINT32 count = 0;
            HRESULT hr = MFTEnumEx(MFT_CATEGORY_VIDEO_ENCODER,
                                   MFT_ENUM_FLAG_HARDWARE | MFT_ENUM_FLAG_SORTANDFILTER,
                                   &inFilter, &outFilter, &ppActivate, &count);
            if (SUCCEEDED(hr) && count > 0) {
                for (UINT32 i = 0; i < count && !m_encoder; ++i) {
                    ppActivate[i]->ActivateObject(IID_PPV_ARGS(&m_encoder));
                }
            }
            if (ppActivate) {
                for (UINT32 i = 0; i < count; ++i) ppActivate[i]->Release();
                CoTaskMemFree(ppActivate);
            }
            if (!m_encoder) return false;

            ComPtr<IMFAttributes> mftAttr;
            if (SUCCEEDED(m_encoder->GetAttributes(&mftAttr))) {
                UINT32 isAsync = 0;
                if (SUCCEEDED(mftAttr->GetUINT32(MF_TRANSFORM_ASYNC, &isAsync)) && isAsync) {
                    mftAttr->SetUINT32(MF_TRANSFORM_ASYNC_UNLOCK, TRUE);
                    m_isAsyncMft = true;
                    m_encoder.As(&m_eventGen);
                }
                UINT32 d3dAware = 0;
                mftAttr->GetUINT32(MF_SA_D3D11_AWARE, &d3dAware);
            }
            if (FAILED(m_encoder->ProcessMessage(MFT_MESSAGE_SET_D3D_MANAGER, reinterpret_cast<ULONG_PTR>(dxgiManager)))) {
                Shutdown();
                return false;
            }
            m_isHardwareMft = true;
        } else {
            if (useHevc) return false;
            if (FAILED(CoCreateInstance(CLSID_CMSH264EncoderMFT, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&m_encoder))))
                return false;
            m_isHardwareMft = false;
            m_isAsyncMft = false;
        }

        ApplyLowLatencyCodecProperties();

        ComPtr<IMFMediaType> outType;
        MFCreateMediaType(&outType);
        outType->SetGUID(MF_MT_MAJOR_TYPE, MFMediaType_Video);
        outType->SetGUID(MF_MT_SUBTYPE, outSubtype);
        outType->SetUINT32(MF_MT_AVG_BITRATE, 12000000);
        outType->SetUINT32(MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive);
        if (!useHevc) {
            outType->SetUINT32(MF_MT_MPEG2_PROFILE, eAVEncH264VProfile_Main);
        } else {
            outType->SetUINT32(MF_MT_MPEG2_PROFILE, eAVEncH265VProfile_Main_420_8);
        }
        MFSetAttributeSize(outType.Get(), MF_MT_FRAME_SIZE, width, height);
        MFSetAttributeRatio(outType.Get(), MF_MT_FRAME_RATE, fps, 1);
        MFSetAttributeRatio(outType.Get(), MF_MT_PIXEL_ASPECT_RATIO, 1, 1);

        if (FAILED(m_encoder->SetOutputType(0, outType.Get(), 0))) {
            if (!useHevc) {
                outType->SetUINT32(MF_MT_MPEG2_PROFILE, eAVEncH264VProfile_Base);
                if (FAILED(m_encoder->SetOutputType(0, outType.Get(), 0))) {
                    Shutdown();
                    return false;
                }
            } else {
                Shutdown();
                return false;
            }
        }

        // Подбор совместимого NV12 Input MediaType (особенно важно для аппаратных MFT NVENC/AMF/QSV)
        bool inputSet = false;
        for (DWORD idx = 0; idx < 16; ++idx) {
            ComPtr<IMFMediaType> availIn;
            if (FAILED(m_encoder->GetInputAvailableType(0, idx, &availIn))) break;
            GUID sub = {};
            availIn->GetGUID(MF_MT_SUBTYPE, &sub);
            if (sub == MFVideoFormat_NV12) {
                MFSetAttributeSize(availIn.Get(), MF_MT_FRAME_SIZE, width, height);
                MFSetAttributeRatio(availIn.Get(), MF_MT_FRAME_RATE, fps, 1);
                availIn->SetUINT32(MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive);
                if (SUCCEEDED(m_encoder->SetInputType(0, availIn.Get(), 0))) {
                    inputSet = true;
                    break;
                }
            }
        }
        if (!inputSet) {
            ComPtr<IMFMediaType> inType;
            MFCreateMediaType(&inType);
            inType->SetGUID(MF_MT_MAJOR_TYPE, MFMediaType_Video);
            inType->SetGUID(MF_MT_SUBTYPE, MFVideoFormat_NV12);
            inType->SetUINT32(MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive);
            MFSetAttributeSize(inType.Get(), MF_MT_FRAME_SIZE, width, height);
            MFSetAttributeRatio(inType.Get(), MF_MT_FRAME_RATE, fps, 1);
            MFSetAttributeRatio(inType.Get(), MF_MT_PIXEL_ASPECT_RATIO, 1, 1);
            if (FAILED(m_encoder->SetInputType(0, inType.Get(), 0))) {
                Shutdown();
                return false;
            }
        }

        ApplyLowLatencyCodecProperties();
        UpdateSequenceHeaderCache();

        m_encoder->ProcessMessage(MFT_MESSAGE_NOTIFY_BEGIN_STREAMING, 0);
        m_encoder->ProcessMessage(MFT_MESSAGE_NOTIFY_START_OF_STREAM, 0);
        return true;
    }

    bool PumpAsyncEvents(std::vector<uint8_t>& outBitStream, bool& outIsKeyFrame) {
        if (!m_eventGen) return false;
        bool handledAny = false;
        while (true) {
            ComPtr<IMFMediaEvent> ev;
            HRESULT hr = m_eventGen->GetEvent(MF_EVENT_FLAG_NO_WAIT, &ev);
            if (FAILED(hr) || !ev) break;
            handledAny = true;

            MediaEventType met = MEUnknown;
            ev->GetType(&met);
            if (met == METransformNeedInput) {
                m_needInputCount++;
            } else if (met == METransformHaveOutput) {
                DrainSingleOutput(outBitStream, outIsKeyFrame);
            }
        }
        return handledAny;
    }

    bool DrainSingleOutput(std::vector<uint8_t>& outBitStream, bool& outIsKeyFrame) {
        MFT_OUTPUT_STREAM_INFO streamInfo = {};
        m_encoder->GetOutputStreamInfo(0, &streamInfo);
        bool providesSamples = (streamInfo.dwFlags & MFT_OUTPUT_STREAM_PROVIDES_SAMPLES) != 0;

        ComPtr<IMFSample> allocSample;
        ComPtr<IMFMediaBuffer> allocBuf;
        if (!providesSamples) {
            MFCreateMemoryBuffer(streamInfo.cbSize ? streamInfo.cbSize : (m_width * m_height), &allocBuf);
            MFCreateSample(&allocSample);
            allocSample->AddBuffer(allocBuf.Get());
        }

        MFT_OUTPUT_DATA_BUFFER outData = {};
        outData.pSample = allocSample.Get();
        DWORD status = 0;
        HRESULT hr = m_encoder->ProcessOutput(0, 1, &outData, &status);
        if (outData.pEvents) outData.pEvents->Release();

        if (hr == MF_E_TRANSFORM_STREAM_CHANGE) {
            ComPtr<IMFMediaType> newOutType;
            if (SUCCEEDED(m_encoder->GetOutputAvailableType(0, 0, &newOutType))) {
                m_encoder->SetOutputType(0, newOutType.Get(), 0);
                UpdateSequenceHeaderCache();
            }
            return true;
        }
        if (hr == MF_E_TRANSFORM_NEED_MORE_INPUT || FAILED(hr)) {
            if (providesSamples && outData.pSample) outData.pSample->Release();
            return false;
        }

        ComPtr<IMFSample> resultSample;
        if (providesSamples) resultSample.Attach(outData.pSample);
        else                 resultSample = allocSample;

        if (resultSample) {
            UINT32 cleanPoint = 0;
            if (SUCCEEDED(resultSample->GetUINT32(MFSampleExtension_CleanPoint, &cleanPoint)) && cleanPoint)
                outIsKeyFrame = true;

            ComPtr<IMFMediaBuffer> contiguousBuf;
            if (SUCCEEDED(resultSample->ConvertToContiguousBuffer(&contiguousBuf))) {
                BYTE* pData = nullptr;
                DWORD cbLen = 0;
                if (SUCCEEDED(contiguousBuf->Lock(&pData, nullptr, &cbLen)) && cbLen > 0) {
                    if (ContainsKeyFrameNal(pData, cbLen, m_useHevc)) outIsKeyFrame = true;
                    if (outIsKeyFrame && !m_spsPpsHeader.empty() && outBitStream.empty())
                        outBitStream.insert(outBitStream.end(), m_spsPpsHeader.begin(), m_spsPpsHeader.end());
                    size_t cur = outBitStream.size();
                    outBitStream.resize(cur + cbLen);
                    memcpy(outBitStream.data() + cur, pData, cbLen);
                    contiguousBuf->Unlock();
                }
            }
        }
        return true;
    }

    bool BuildSoftwareFallbackBuffer(ID3D11Texture2D* nv12GpuTex, ID3D11Device* dev, ID3D11DeviceContext* ctx,
                                     ComPtr<IMFMediaBuffer>& outBuf) {
        if (!dev || !ctx) return false;
        if (!m_fallbackStagingTex) {
            D3D11_TEXTURE2D_DESC desc = {};
            nv12GpuTex->GetDesc(&desc);
            desc.Usage = D3D11_USAGE_STAGING;
            desc.BindFlags = 0;
            desc.CPUAccessFlags = D3D11_CPU_ACCESS_READ;
            if (FAILED(dev->CreateTexture2D(&desc, nullptr, &m_fallbackStagingTex))) return false;
        }
        ctx->CopyResource(m_fallbackStagingTex.Get(), nv12GpuTex);
        D3D11_MAPPED_SUBRESOURCE mapped = {};
        if (FAILED(ctx->Map(m_fallbackStagingTex.Get(), 0, D3D11_MAP_READ, 0, &mapped))) return false;

        size_t ySize = (size_t)m_width * m_height;
        size_t totalBytes = ySize + ySize / 2;
        if (FAILED(MFCreateMemoryBuffer((DWORD)totalBytes, &outBuf))) {
            ctx->Unmap(m_fallbackStagingTex.Get(), 0);
            return false;
        }
        BYTE* dst = nullptr;
        if (FAILED(outBuf->Lock(&dst, nullptr, nullptr))) {
            ctx->Unmap(m_fallbackStagingTex.Get(), 0);
            return false;
        }
        const uint8_t* srcY = static_cast<const uint8_t*>(mapped.pData);
        const uint8_t* srcUV = srcY + (size_t)mapped.RowPitch * m_height;
        for (uint32_t y = 0; y < m_height; ++y)
            memcpy(dst + (size_t)y * m_width, srcY + (size_t)y * mapped.RowPitch, m_width);
        for (uint32_t y = 0; y < m_height / 2; ++y)
            memcpy(dst + ySize + (size_t)y * m_width, srcUV + (size_t)y * mapped.RowPitch, m_width);
        outBuf->Unlock();
        outBuf->SetCurrentLength((DWORD)totalBytes);
        ctx->Unmap(m_fallbackStagingTex.Get(), 0);
        return true;
    }

    static bool ContainsKeyFrameNal(const uint8_t* data, size_t len, bool isHevc) {
        for (size_t i = 0; i + 4 < len; ++i) {
            if (data[i] == 0 && data[i + 1] == 0 && data[i + 2] == 1) {
                if (!isHevc) {
                    uint8_t nalType = data[i + 3] & 0x1F;
                    if (nalType == 5 || nalType == 7) return true;
                } else {
                    uint8_t nalType = (data[i + 3] >> 1) & 0x3F;
                    if ((nalType >= 19 && nalType <= 21) || nalType == 32 || nalType == 33) return true;
                }
            }
        }
        return false;
    }

    void UpdateSequenceHeaderCache() {
        ComPtr<IMFMediaType> curOut;
        if (SUCCEEDED(m_encoder->GetOutputCurrentType(0, &curOut))) {
            UINT32 blobSize = 0;
            if (SUCCEEDED(curOut->GetBlobSize(MF_MT_MPEG_SEQUENCE_HEADER, &blobSize)) && blobSize > 0) {
                m_spsPpsHeader.resize(blobSize);
                curOut->GetBlob(MF_MT_MPEG_SEQUENCE_HEADER, m_spsPpsHeader.data(), blobSize, &blobSize);
            }
        }
    }

    ComPtr<IMFTransform>           m_encoder;
    ComPtr<ICodecAPI>              m_codecApi;
    ComPtr<IMFMediaEventGenerator> m_eventGen;
    ComPtr<ID3D11Texture2D>        m_fallbackStagingTex;
    std::vector<uint8_t>           m_spsPpsHeader;
    uint32_t                       m_width = 0, m_height = 0, m_fps = 60;
    uint32_t                       m_needInputCount = 0;
    int64_t                        m_pts = 0;
    bool                           m_isAsyncMft = false;
    bool                           m_isHardwareMft = false;
    bool                           m_useHevc = false;
};

struct DecodedNv12Frame {
    std::vector<uint8_t> data;
    uint32_t displayWidth = 0;
    uint32_t displayHeight = 0;
    uint32_t surfaceHeight = 0;
    uint32_t stride = 0;
};

class LowLatencyH264Decoder {
public:
    bool Initialize(uint32_t width, uint32_t height, bool isHevc = false) {
        m_decoder.Reset();
        m_displayWidth = width;
        m_displayHeight = height;
        m_isHevc = isHevc;
        m_alignedWidth = (width + 15) & ~15u;
        m_alignedHeight = (height + 15) & ~15u;
        m_stride = m_alignedWidth;

        GUID inSubtype = isHevc ? MFVideoFormat_HEVC : MFVideoFormat_H264;
        if (isHevc) {
            MFT_REGISTER_TYPE_INFO inFilter = { MFMediaType_Video, MFVideoFormat_HEVC };
            MFT_REGISTER_TYPE_INFO outFilter = { MFMediaType_Video, MFVideoFormat_NV12 };
            IMFActivate** ppAct = nullptr;
            UINT32 count = 0;
            if (SUCCEEDED(MFTEnumEx(MFT_CATEGORY_VIDEO_DECODER,
                                    MFT_ENUM_FLAG_SYNCMFT | MFT_ENUM_FLAG_HARDWARE | MFT_ENUM_FLAG_SORTANDFILTER,
                                    &inFilter, &outFilter, &ppAct, &count)) && count > 0) {
                ppAct[0]->ActivateObject(IID_PPV_ARGS(&m_decoder));
            }
            if (ppAct) {
                for (UINT32 i = 0; i < count; ++i) ppAct[i]->Release();
                CoTaskMemFree(ppAct);
            }
            if (!m_decoder) return false;
        } else {
            if (FAILED(CoCreateInstance(CLSID_CMSH264DecoderMFT, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&m_decoder))))
                return false;
        }

        ComPtr<IMFAttributes> attr;
        if (SUCCEEDED(m_decoder->GetAttributes(&attr))) {
            attr->SetUINT32(MF_LOW_LATENCY, TRUE);
            attr->SetUINT32(CODECAPI_AVLowLatencyMode, TRUE);
        }
        ComPtr<ICodecAPI> codecApi;
        if (SUCCEEDED(m_decoder.As(&codecApi))) {
            VARIANT var = {};
            var.vt = VT_BOOL;
            var.boolVal = VARIANT_TRUE;
            codecApi->SetValue(&CODECAPI_AVLowLatencyMode, &var);
        }

        ComPtr<IMFMediaType> inType;
        MFCreateMediaType(&inType);
        inType->SetGUID(MF_MT_MAJOR_TYPE, MFMediaType_Video);
        inType->SetGUID(MF_MT_SUBTYPE, inSubtype);
        MFSetAttributeSize(inType.Get(), MF_MT_FRAME_SIZE, width, height);
        inType->SetUINT32(MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive);

        if (FAILED(m_decoder->SetInputType(0, inType.Get(), 0))) return false;
        if (!NegotiateOutputType()) return false;

        m_decoder->ProcessMessage(MFT_MESSAGE_NOTIFY_BEGIN_STREAMING, 0);
        m_decoder->ProcessMessage(MFT_MESSAGE_NOTIFY_START_OF_STREAM, 0);
        return true;
    }

    bool DecodeAccessUnit(const uint8_t* bitData, size_t len, uint32_t dispW, uint32_t dispH, bool isHevc, DecodedNv12Frame& outFrame) {
        if (!m_decoder || dispW != m_displayWidth || dispH != m_displayHeight || isHevc != m_isHevc) {
            if (!Initialize(dispW, dispH, isHevc)) return false;
        }

        ComPtr<IMFMediaBuffer> inBuf;
        if (FAILED(MFCreateMemoryBuffer((DWORD)len, &inBuf))) return false;
        BYTE* dst = nullptr;
        if (FAILED(inBuf->Lock(&dst, nullptr, nullptr))) return false;
        memcpy(dst, bitData, len);
        inBuf->Unlock();
        inBuf->SetCurrentLength((DWORD)len);

        ComPtr<IMFSample> inSample;
        MFCreateSample(&inSample);
        inSample->AddBuffer(inBuf.Get());
        inSample->SetSampleTime(m_pts);
        inSample->SetSampleDuration(166666);
        m_pts += 166666;

        if (FAILED(m_decoder->ProcessInput(0, inSample.Get(), 0))) return false;

        bool gotFrame = false;
        while (true) {
            MFT_OUTPUT_STREAM_INFO streamInfo = {};
            m_decoder->GetOutputStreamInfo(0, &streamInfo);
            bool providesSamples = (streamInfo.dwFlags & MFT_OUTPUT_STREAM_PROVIDES_SAMPLES) != 0;
            ComPtr<IMFSample> outSample;
            ComPtr<IMFMediaBuffer> outBuf;
            if (!providesSamples) {
                MFCreateMemoryBuffer(streamInfo.cbSize ? streamInfo.cbSize : (m_alignedWidth * m_alignedHeight * 2), &outBuf);
                MFCreateSample(&outSample);
                outSample->AddBuffer(outBuf.Get());
            }

            MFT_OUTPUT_DATA_BUFFER outData = {};
            outData.pSample = outSample.Get();
            DWORD status = 0;
            HRESULT hr = m_decoder->ProcessOutput(0, 1, &outData, &status);
            if (outData.pEvents) outData.pEvents->Release();

            if (hr == MF_E_TRANSFORM_STREAM_CHANGE) {
                NegotiateOutputType();
                continue;
            }
            if (hr == MF_E_TRANSFORM_NEED_MORE_INPUT || FAILED(hr)) {
                if (providesSamples && outData.pSample) outData.pSample->Release();
                break;
            }

            ComPtr<IMFSample> resultSample;
            if (providesSamples) resultSample.Attach(outData.pSample);
            else                 resultSample = outSample;

            if (resultSample) {
                ComPtr<IMFMediaBuffer> mediaBuf;
                if (SUCCEEDED(resultSample->GetBufferByIndex(0, &mediaBuf))) {
                    ComPtr<IMF2DBuffer> buf2D;
                    DWORD contigLen = 0;
                    if (SUCCEEDED(mediaBuf.As(&buf2D)) && SUCCEEDED(buf2D->GetContiguousLength(&contigLen)) && contigLen > 0) {
                        outFrame.data.resize(contigLen);
                        if (SUCCEEDED(buf2D->ContiguousCopyTo(outFrame.data.data(), contigLen))) {
                            outFrame.displayWidth = m_displayWidth;
                            outFrame.displayHeight = m_displayHeight;
                            outFrame.stride = m_alignedWidth;
                            outFrame.surfaceHeight = (contigLen * 2) / (m_alignedWidth * 3);
                            gotFrame = true;
                        }
                    } else {
                        BYTE* pRaw = nullptr;
                        DWORD cbMax = 0, cbCur = 0;
                        if (SUCCEEDED(mediaBuf->Lock(&pRaw, &cbMax, &cbCur)) && cbCur > 0) {
                            outFrame.data.assign(pRaw, pRaw + cbCur);
                            outFrame.displayWidth = m_displayWidth;
                            outFrame.displayHeight = m_displayHeight;
                            outFrame.stride = m_stride;
                            outFrame.surfaceHeight = (cbCur * 2) / (m_stride * 3);
                            mediaBuf->Unlock();
                            gotFrame = true;
                        }
                    }
                }
            }
        }
        return gotFrame;
    }

private:
    bool NegotiateOutputType() {
        for (DWORD i = 0; ; ++i) {
            ComPtr<IMFMediaType> availType;
            if (FAILED(m_decoder->GetOutputAvailableType(0, i, &availType))) break;
            GUID subtype = {};
            availType->GetGUID(MF_MT_SUBTYPE, &subtype);
            if (subtype == MFVideoFormat_NV12) {
                if (SUCCEEDED(m_decoder->SetOutputType(0, availType.Get(), 0))) {
                    UINT32 w = 0, h = 0;
                    if (SUCCEEDED(MFGetAttributeSize(availType.Get(), MF_MT_FRAME_SIZE, &w, &h))) {
                        m_alignedWidth = w;
                        m_alignedHeight = h;
                    }
                    UINT32 stride = 0;
                    if (SUCCEEDED(availType->GetUINT32(MF_MT_DEFAULT_STRIDE, &stride)) && stride > 0)
                        m_stride = (uint32_t)std::abs((int32_t)stride);
                    else
                        m_stride = m_alignedWidth;
                    return true;
                }
            }
        }
        return false;
    }

    ComPtr<IMFTransform> m_decoder;
    uint32_t m_displayWidth = 1920, m_displayHeight = 1080;
    uint32_t m_alignedWidth = 1920, m_alignedHeight = 1088, m_stride = 1920;
    int64_t  m_pts = 0;
    bool     m_isHevc = false;
};

// ============================================================================
// КЛИЕНТСКИЙ DIRECT3D 11 РЕНДЕРЕР
// ============================================================================
static const char* g_hlslShaderSource = R"(
Texture2D<float>  texY  : register(t0);
Texture2D<float2> texUV : register(t1);
SamplerState      samp  : register(s0);

struct VSOut {
    float4 pos : SV_POSITION;
    float2 uv  : TEXCOORD0;
};

VSOut VSMain(uint id : SV_VertexID) {
    VSOut o;
    o.uv = float2((id << 1) & 2, id & 2);
    o.pos = float4(o.uv * float2(2.0f, -2.0f) + float2(-1.0f, 1.0f), 0.0f, 1.0f);
    return o;
}

float3 YuvToRgb(float yVal, float2 uvVal) {
    float y = max(0.0f, (yVal - 0.062745f) * 1.164383f);
    float u = uvVal.x - 0.5f;
    float v = uvVal.y - 0.5f;
    return saturate(float3(y + 1.792741f * v, y - 0.213248f * u - 0.532909f * v, y + 2.112401f * u));
}

float4 PSMain(VSOut i) : SV_TARGET {
    float2 dx = ddx(i.uv) * 0.25f;
    float2 dy = ddy(i.uv) * 0.25f;
    float y0 = texY.Sample(samp, i.uv).r;
    float y1 = texY.Sample(samp, i.uv - dx - dy).r;
    float y2 = texY.Sample(samp, i.uv + dx - dy).r;
    float y3 = texY.Sample(samp, i.uv - dx + dy).r;
    float y4 = texY.Sample(samp, i.uv + dx + dy).r;
    float yAvg = y0 * 0.4f + (y1 + y2 + y3 + y4) * 0.15f;
    float2 uv = texUV.Sample(samp, i.uv).rg;
    return float4(YuvToRgb(yAvg, uv), 1.0f);
}
)";

class D3D11ClientRenderer {
public:
    bool Initialize(HWND hwnd) {
        std::lock_guard<std::mutex> lock(m_renderMutex);
        ShutdownInternal();
        m_hwnd = hwnd;

        RECT rc = {};
        GetClientRect(hwnd, &rc);
        m_winWidth = std::max<uint32_t>(1, rc.right - rc.left);
        m_winHeight = std::max<uint32_t>(1, rc.bottom - rc.top);

        D3D_FEATURE_LEVEL levels[] = { D3D_FEATURE_LEVEL_11_1, D3D_FEATURE_LEVEL_11_0 };
        D3D_FEATURE_LEVEL achieved;
        if (FAILED(D3D11CreateDevice(nullptr, D3D_DRIVER_TYPE_HARDWARE, nullptr, 0,
                                     levels, _countof(levels), D3D11_SDK_VERSION,
                                     &m_device, &achieved, &m_context))) return false;

        ComPtr<ID3D10Multithread> mt;
        if (SUCCEEDED(m_device.As(&mt))) mt->SetMultithreadProtected(TRUE);

        ComPtr<IDXGIDevice> dxgiDev;
        m_device.As(&dxgiDev);
        ComPtr<IDXGIAdapter> adapter;
        dxgiDev->GetAdapter(&adapter);
        ComPtr<IDXGIFactory2> factory;
        adapter->GetParent(IID_PPV_ARGS(&factory));

        DXGI_SWAP_CHAIN_DESC1 scDesc = {};
        scDesc.Width = m_winWidth;
        scDesc.Height = m_winHeight;
        scDesc.Format = DXGI_FORMAT_B8G8R8A8_UNORM;
        scDesc.SampleDesc.Count = 1;
        scDesc.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT;
        scDesc.BufferCount = 2;
        scDesc.SwapEffect = DXGI_SWAP_EFFECT_FLIP_DISCARD;
        scDesc.Scaling = DXGI_SCALING_NONE;

        if (FAILED(factory->CreateSwapChainForHwnd(m_device.Get(), hwnd, &scDesc, nullptr, nullptr, &m_swapChain))) {
            scDesc.SwapEffect = DXGI_SWAP_EFFECT_DISCARD;
            scDesc.Scaling = DXGI_SCALING_STRETCH;
            if (FAILED(factory->CreateSwapChainForHwnd(m_device.Get(), hwnd, &scDesc, nullptr, nullptr, &m_swapChain)))
                return false;
        }
        factory->MakeWindowAssociation(hwnd, DXGI_MWA_NO_ALT_ENTER);
        return CreateBackBufferRTV() && CompileShaders();
    }

    void Shutdown() {
        std::lock_guard<std::mutex> lock(m_renderMutex);
        ShutdownInternal();
    }

    void OnResize(uint32_t newWidth, uint32_t newHeight) {
        std::lock_guard<std::mutex> lock(m_renderMutex);
        if (!m_swapChain || newWidth == 0 || newHeight == 0) return;
        m_winWidth = newWidth;
        m_winHeight = newHeight;
        m_context->OMSetRenderTargets(0, nullptr, nullptr);
        m_rtv.Reset();
        m_swapChain->ResizeBuffers(0, newWidth, newHeight, DXGI_FORMAT_UNKNOWN, 0);
        CreateBackBufferRTV();
    }

    void RenderFrame(const DecodedNv12Frame& frame) {
        std::lock_guard<std::mutex> lock(m_renderMutex);
        if (!m_device || !m_swapChain || frame.data.empty() || frame.surfaceHeight == 0) return;

        if (frame.displayWidth != m_streamWidth || frame.displayHeight != m_streamHeight) {
            if (!CreateStreamTextures(frame.displayWidth, frame.displayHeight)) return;
        }

        size_t uvOffset = (size_t)frame.stride * frame.surfaceHeight;
        if (frame.data.size() < uvOffset + (size_t)frame.stride * (frame.displayHeight / 2)) return;

        const uint8_t* yPlane = frame.data.data();
        const uint8_t* uvPlane = yPlane + uvOffset;

        D3D11_BOX yBox = { 0, 0, 0, frame.displayWidth, frame.displayHeight, 1 };
        m_context->UpdateSubresource(m_texY.Get(), 0, &yBox, yPlane, frame.stride, 0);

        D3D11_BOX uvBox = { 0, 0, 0, frame.displayWidth / 2, frame.displayHeight / 2, 1 };
        m_context->UpdateSubresource(m_texUV.Get(), 0, &uvBox, uvPlane, frame.stride, 0);

        float clearColor[4] = { 0.04f, 0.04f, 0.06f, 1.0f };
        m_context->ClearRenderTargetView(m_rtv.Get(), clearColor);

        D3D11_VIEWPORT vp = CalculateLetterboxViewport();
        m_context->RSSetViewports(1, &vp);

        ID3D11RenderTargetView* rtvs[] = { m_rtv.Get() };
        m_context->OMSetRenderTargets(1, rtvs, nullptr);
        m_context->IASetPrimitiveTopology(D3D11_PRIMITIVE_TOPOLOGY_TRIANGLESTRIP);
        m_context->VSSetShader(m_vs.Get(), nullptr, 0);
        m_context->PSSetShader(m_ps.Get(), nullptr, 0);

        ID3D11ShaderResourceView* srvs[] = { m_srvY.Get(), m_srvUV.Get() };
        m_context->PSSetShaderResources(0, 2, srvs);
        ID3D11SamplerState* samplers[] = { m_sampler.Get() };
        m_context->PSSetSamplers(0, 1, samplers);

        m_context->Draw(4, 0);

        ID3D11ShaderResourceView* nullSrvs[] = { nullptr, nullptr };
        m_context->PSSetShaderResources(0, 2, nullSrvs);
        m_swapChain->Present(0, 0);
    }

    bool MapWindowPointToNormalized(int clientX, int clientY, float& outNormX, float& outNormY) {
        std::lock_guard<std::mutex> lock(m_renderMutex);
        if (m_streamWidth == 0 || m_streamHeight == 0) return false;
        D3D11_VIEWPORT vp = CalculateLetterboxViewport();
        if (vp.Width <= 1.0f || vp.Height <= 1.0f) return false;
        outNormX = std::clamp(((float)clientX - vp.TopLeftX) / vp.Width, 0.0f, 1.0f);
        outNormY = std::clamp(((float)clientY - vp.TopLeftY) / vp.Height, 0.0f, 1.0f);
        return true;
    }

private:
    void ShutdownInternal() {
        m_srvY.Reset(); m_srvUV.Reset(); m_texY.Reset(); m_texUV.Reset();
        m_sampler.Reset(); m_vs.Reset(); m_ps.Reset(); m_rtv.Reset();
        m_swapChain.Reset(); m_context.Reset(); m_device.Reset();
        m_streamWidth = 0; m_streamHeight = 0;
    }

    D3D11_VIEWPORT CalculateLetterboxViewport() const {
        D3D11_VIEWPORT vp = { 0, 0, 0, 0, 0.0f, 1.0f };
        uint32_t sw = m_streamWidth ? m_streamWidth : 1920;
        uint32_t sh = m_streamHeight ? m_streamHeight : 1080;
        float winAspect = (float)m_winWidth / (float)std::max<uint32_t>(1, m_winHeight);
        float streamAspect = (float)sw / (float)std::max<uint32_t>(1, sh);

        if (winAspect > streamAspect) {
            vp.Height = (float)m_winHeight;
            vp.Width = vp.Height * streamAspect;
            vp.TopLeftX = ((float)m_winWidth - vp.Width) * 0.5f;
        } else {
            vp.Width = (float)m_winWidth;
            vp.Height = vp.Width / streamAspect;
            vp.TopLeftY = ((float)m_winHeight - vp.Height) * 0.5f;
        }
        return vp;
    }

    bool CreateBackBufferRTV() {
        ComPtr<ID3D11Texture2D> backBuffer;
        if (FAILED(m_swapChain->GetBuffer(0, IID_PPV_ARGS(&backBuffer)))) return false;
        return SUCCEEDED(m_device->CreateRenderTargetView(backBuffer.Get(), nullptr, &m_rtv));
    }

    bool CompileShaders() {
        ComPtr<ID3DBlob> vsBlob, psBlob, errBlob;
        if (FAILED(D3DCompile(g_hlslShaderSource, strlen(g_hlslShaderSource), nullptr, nullptr, nullptr,
                              "VSMain", "vs_5_0", D3DCOMPILE_OPTIMIZATION_LEVEL3, 0, &vsBlob, &errBlob))) return false;
        if (FAILED(D3DCompile(g_hlslShaderSource, strlen(g_hlslShaderSource), nullptr, nullptr, nullptr,
                              "PSMain", "ps_5_0", D3DCOMPILE_OPTIMIZATION_LEVEL3, 0, &psBlob, &errBlob))) return false;
        if (FAILED(m_device->CreateVertexShader(vsBlob->GetBufferPointer(), vsBlob->GetBufferSize(), nullptr, &m_vs))) return false;
        if (FAILED(m_device->CreatePixelShader(psBlob->GetBufferPointer(), psBlob->GetBufferSize(), nullptr, &m_ps))) return false;

        D3D11_SAMPLER_DESC sampDesc = {};
        sampDesc.Filter = D3D11_FILTER_MIN_MAG_MIP_LINEAR;
        sampDesc.AddressU = D3D11_TEXTURE_ADDRESS_CLAMP;
        sampDesc.AddressV = D3D11_TEXTURE_ADDRESS_CLAMP;
        sampDesc.AddressW = D3D11_TEXTURE_ADDRESS_CLAMP;
        sampDesc.MaxLOD = D3D11_FLOAT32_MAX;
        return SUCCEEDED(m_device->CreateSamplerState(&sampDesc, &m_sampler));
    }

    bool CreateStreamTextures(uint32_t width, uint32_t height) {
        m_srvY.Reset(); m_srvUV.Reset(); m_texY.Reset(); m_texUV.Reset();
        D3D11_TEXTURE2D_DESC descY = {};
        descY.Width = width; descY.Height = height; descY.MipLevels = 1; descY.ArraySize = 1;
        descY.Format = DXGI_FORMAT_R8_UNORM; descY.SampleDesc.Count = 1;
        descY.Usage = D3D11_USAGE_DEFAULT; descY.BindFlags = D3D11_BIND_SHADER_RESOURCE;
        if (FAILED(m_device->CreateTexture2D(&descY, nullptr, &m_texY)) ||
            FAILED(m_device->CreateShaderResourceView(m_texY.Get(), nullptr, &m_srvY))) return false;

        D3D11_TEXTURE2D_DESC descUV = descY;
        descUV.Width = width / 2; descUV.Height = height / 2; descUV.Format = DXGI_FORMAT_R8G8_UNORM;
        if (FAILED(m_device->CreateTexture2D(&descUV, nullptr, &m_texUV)) ||
            FAILED(m_device->CreateShaderResourceView(m_texUV.Get(), nullptr, &m_srvUV))) return false;

        m_streamWidth = width; m_streamHeight = height;
        return true;
    }

    std::mutex                          m_renderMutex;
    HWND                                m_hwnd = nullptr;
    ComPtr<ID3D11Device>                m_device;
    ComPtr<ID3D11DeviceContext>         m_context;
    ComPtr<IDXGISwapChain1>             m_swapChain;
    ComPtr<ID3D11RenderTargetView>      m_rtv;
    ComPtr<ID3D11VertexShader>          m_vs;
    ComPtr<ID3D11PixelShader>           m_ps;
    ComPtr<ID3D11SamplerState>          m_sampler;
    ComPtr<ID3D11Texture2D>             m_texY, m_texUV;
    ComPtr<ID3D11ShaderResourceView>    m_srvY, m_srvUV;
    uint32_t m_winWidth = 1280, m_winHeight = 720, m_streamWidth = 0, m_streamHeight = 0;
};

// ============================================================================
// ИНЪЕКЦИЯ ВВОДА И БУФЕР ОБМЕНА
// ============================================================================
class InputAndClipboardManager {
public:
    void InjectMouseEvent(const MouseEventPayload& ev, const RECT& desktopRect, bool isLocalLoopback) {
        if (isLocalLoopback) return;
        INPUT inp = {};
        inp.type = INPUT_MOUSE;
        inp.mi.dwExtraInfo = INJECTED_SIGNATURE;

        if (ev.flags & MBTN_MOVE) {
            if (ev.flags & MBTN_RELATIVE) {
                inp.mi.dx = ev.deltaX;
                inp.mi.dy = ev.deltaY;
                inp.mi.dwFlags |= MOUSEEVENTF_MOVE;
            } else {
                int deskW = std::max<int>(1, desktopRect.right - desktopRect.left);
                int deskH = std::max<int>(1, desktopRect.bottom - desktopRect.top);
                int targetX = desktopRect.left + (int)(ev.normX * (deskW - 1));
                int targetY = desktopRect.top  + (int)(ev.normY * (deskH - 1));
                int virtW = std::max<int>(1, GetSystemMetrics(SM_CXVIRTUALSCREEN));
                int virtH = std::max<int>(1, GetSystemMetrics(SM_CYVIRTUALSCREEN));
                int virtX = GetSystemMetrics(SM_XVIRTUALSCREEN);
                int virtY = GetSystemMetrics(SM_YVIRTUALSCREEN);

                inp.mi.dx = MulDiv(targetX - virtX, 65535, virtW - 1);
                inp.mi.dy = MulDiv(targetY - virtY, 65535, virtH - 1);
                inp.mi.dwFlags |= MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK;
            }
        }

        if (ev.flags & MBTN_LEFT_DOWN)  inp.mi.dwFlags |= MOUSEEVENTF_LEFTDOWN;
        if (ev.flags & MBTN_LEFT_UP)    inp.mi.dwFlags |= MOUSEEVENTF_LEFTUP;
        if (ev.flags & MBTN_RIGHT_DOWN) inp.mi.dwFlags |= MOUSEEVENTF_RIGHTDOWN;
        if (ev.flags & MBTN_RIGHT_UP)   inp.mi.dwFlags |= MOUSEEVENTF_RIGHTUP;
        if (ev.flags & MBTN_MID_DOWN)   inp.mi.dwFlags |= MOUSEEVENTF_MIDDLEDOWN;
        if (ev.flags & MBTN_MID_UP)     inp.mi.dwFlags |= MOUSEEVENTF_MIDDLEUP;
        if (ev.flags & MBTN_WHEEL_V)    { inp.mi.dwFlags |= MOUSEEVENTF_WHEEL;  inp.mi.mouseData = (DWORD)ev.wheelDelta; }
        if (ev.flags & MBTN_WHEEL_H)    { inp.mi.dwFlags |= MOUSEEVENTF_HWHEEL; inp.mi.mouseData = (DWORD)ev.wheelDelta; }

        SendInput(1, &inp, sizeof(INPUT));
    }

    void InjectKeyEvent(const KeyEventPayload& ev, bool isLocalLoopback) {
        if (isLocalLoopback) return;
        {
            std::lock_guard<std::mutex> lock(m_keyStateMutex);
            if (ev.vKey < 256) {
                m_heldVKeys[ev.vKey] = (ev.isDown != 0);
                m_heldScans[ev.vKey] = ev.scanCode;
                m_heldExt[ev.vKey]   = (ev.isExtended != 0);
            }
        }

        INPUT inp = {};
        inp.type = INPUT_KEYBOARD;
        inp.ki.wVk = ev.vKey;
        inp.ki.wScan = ev.scanCode;
        inp.ki.dwExtraInfo = INJECTED_SIGNATURE;

        if (ev.vKey == VK_LWIN || ev.vKey == VK_RWIN) {
            inp.ki.dwFlags = KEYEVENTF_EXTENDEDKEY | (ev.isDown ? 0 : KEYEVENTF_KEYUP);
        } else {
            if (ev.scanCode != 0) inp.ki.dwFlags = KEYEVENTF_SCANCODE;
            if (ev.isExtended)    inp.ki.dwFlags |= KEYEVENTF_EXTENDEDKEY;
            if (!ev.isDown)       inp.ki.dwFlags |= KEYEVENTF_KEYUP;
        }
        SendInput(1, &inp, sizeof(INPUT));
    }

    void ReleaseAllHeldKeys() {
        std::lock_guard<std::mutex> lock(m_keyStateMutex);
        std::vector<INPUT> inputs;
        auto AddVkRelease = [&](WORD vk, WORD scan, bool ext) {
            INPUT inp = {};
            inp.type = INPUT_KEYBOARD;
            inp.ki.wVk = vk;
            inp.ki.wScan = scan;
            inp.ki.dwExtraInfo = INJECTED_SIGNATURE;
            if (vk == VK_LWIN || vk == VK_RWIN || scan == 0)
                inp.ki.dwFlags = KEYEVENTF_KEYUP | (ext ? KEYEVENTF_EXTENDEDKEY : 0);
            else
                inp.ki.dwFlags = KEYEVENTF_SCANCODE | KEYEVENTF_KEYUP | (ext ? KEYEVENTF_EXTENDEDKEY : 0);
            inputs.push_back(inp);
        };

        for (int vk = 1; vk < 256; ++vk) {
            if (m_heldVKeys[vk]) {
                AddVkRelease((WORD)vk, m_heldScans[vk], m_heldExt[vk]);
                m_heldVKeys[vk] = false;
            }
        }
        AddVkRelease(VK_LWIN, 0x5B, true);
        AddVkRelease(VK_RWIN, 0x5C, true);
        AddVkRelease(VK_LSHIFT, (WORD)MapVirtualKeyW(VK_LSHIFT, MAPVK_VK_TO_VSC), false);
        AddVkRelease(VK_RSHIFT, (WORD)MapVirtualKeyW(VK_RSHIFT, MAPVK_VK_TO_VSC), false);
        AddVkRelease(VK_LCONTROL, (WORD)MapVirtualKeyW(VK_LCONTROL, MAPVK_VK_TO_VSC), false);
        AddVkRelease(VK_RCONTROL, (WORD)MapVirtualKeyW(VK_RCONTROL, MAPVK_VK_TO_VSC), true);
        AddVkRelease(VK_LMENU, (WORD)MapVirtualKeyW(VK_LMENU, MAPVK_VK_TO_VSC), false);
        AddVkRelease(VK_RMENU, (WORD)MapVirtualKeyW(VK_RMENU, MAPVK_VK_TO_VSC), true);

        if (!inputs.empty()) SendInput((UINT)inputs.size(), inputs.data(), sizeof(INPUT));
    }

    bool CaptureClipboardIfChanged(HWND hwndOwner, uint8_t& outFormat, std::vector<uint8_t>& outData, uint8_t outHash[32]) {
        if (m_ignoreNextEvent.exchange(false)) return false;
        bool opened = false;
        for (int i = 0; i < 5; ++i) { if (OpenClipboard(hwndOwner)) { opened = true; break; } Sleep(5); }
        if (!opened) return false;

        bool captured = false;
        if (IsClipboardFormatAvailable(CF_UNICODETEXT)) {
            HANDLE hData = GetClipboardData(CF_UNICODETEXT);
            if (hData) {
                SIZE_T bytes = GlobalSize(hData);
                const void* ptr = GlobalLock(hData);
                if (ptr && bytes > 0 && bytes <= MAX_CLIPBOARD_BYTES) {
                    outFormat = CLIP_FORMAT_TEXT_UTF16;
                    outData.assign(static_cast<const uint8_t*>(ptr), static_cast<const uint8_t*>(ptr) + bytes);
                    captured = true;
                }
                if (ptr) GlobalUnlock(hData);
            }
        } else if (IsClipboardFormatAvailable(CF_DIB)) {
            HANDLE hData = GetClipboardData(CF_DIB);
            if (hData) {
                SIZE_T bytes = GlobalSize(hData);
                const void* ptr = GlobalLock(hData);
                if (ptr && bytes > 0 && bytes <= MAX_CLIPBOARD_BYTES) {
                    outFormat = CLIP_FORMAT_IMAGE_DIB;
                    outData.assign(static_cast<const uint8_t*>(ptr), static_cast<const uint8_t*>(ptr) + bytes);
                    captured = true;
                }
                if (ptr) GlobalUnlock(hData);
            }
        }
        CloseClipboard();
        if (!captured) return false;

        CryptoEngine::ComputeSHA256(outData.data(), outData.size(), outHash);
        std::lock_guard<std::mutex> lock(m_hashMutex);
        if (memcmp(outHash, m_lastSyncedHash, 32) == 0) return false;
        memcpy(m_lastSyncedHash, outHash, 32);
        return true;
    }

    void ApplyRemoteClipboard(HWND hwndOwner, uint8_t format, const std::vector<uint8_t>& data, const uint8_t hash[32]) {
        if (data.empty() || data.size() > MAX_CLIPBOARD_BYTES) return;
        {
            std::lock_guard<std::mutex> lock(m_hashMutex);
            if (memcmp(hash, m_lastSyncedHash, 32) == 0) return;
            memcpy(m_lastSyncedHash, hash, 32);
        }
        m_ignoreNextEvent = true;
        bool opened = false;
        for (int i = 0; i < 5; ++i) { if (OpenClipboard(hwndOwner)) { opened = true; break; } Sleep(5); }
        if (!opened) return;

        EmptyClipboard();
        HGLOBAL hMem = GlobalAlloc(GMEM_MOVEABLE, data.size());
        if (hMem) {
            void* dst = GlobalLock(hMem);
            if (dst) {
                memcpy(dst, data.data(), data.size());
                GlobalUnlock(hMem);
                if (!SetClipboardData((format == CLIP_FORMAT_IMAGE_DIB) ? CF_DIB : CF_UNICODETEXT, hMem))
                    GlobalFree(hMem);
            } else GlobalFree(hMem);
        }
        CloseClipboard();
    }

private:
    std::mutex        m_keyStateMutex;
    bool              m_heldVKeys[256] = {};
    uint16_t          m_heldScans[256] = {};
    bool              m_heldExt[256]   = {};
    std::atomic<bool> m_ignoreNextEvent{ false };
    std::mutex        m_hashMutex;
    uint8_t           m_lastSyncedHash[32] = {};
};

// ============================================================================
// ВЫСОКОТОЧНЫЙ QPC-ТАЙМЕР КАДРОВ (FRAME PACER) И DIRECT2D ДВОЙНОЙ БУФЕР
// ============================================================================
class UiFramePacer {
public:
    static constexpr size_t HISTORY_SIZE = 24;

    void Initialize() {
        RefreshTargetHz();
        ResetTiming();
    }

    void RefreshTargetHz() {
        DEVMODEW dm = {};
        dm.dmSize = sizeof(dm);
        uint32_t hz = 60;
        if (EnumDisplaySettingsW(nullptr, ENUM_CURRENT_SETTINGS, &dm) &&
            dm.dmDisplayFrequency >= 30 && dm.dmDisplayFrequency <= 360) {
            hz = dm.dmDisplayFrequency;
        }
        m_targetHz = hz;
        m_targetFrameUs = 1000000ULL / hz;
    }

    void ResetTiming() {
        uint64_t now = NowMicros();
        m_lastFrameUs = now;
        m_nextTargetUs = now;
        m_statsWindowStartUs = now;
        m_framesInWindow = 0;
    }

    bool WaitOrCheckFrameReady(bool animateActive, float& outDtSec) {
        outDtSec = 0.0f;
        if (!animateActive) {
            MsgWaitForMultipleObjectsEx(0, nullptr, 100, QS_ALLINPUT, MWMO_INPUTAVAILABLE);
            ResetTiming();
            return false;
        }

        uint64_t now = NowMicros();
        if (m_nextTargetUs == 0) {
            m_nextTargetUs = now;
            m_lastFrameUs = now;
            m_statsWindowStartUs = now;
        }

        if (now < m_nextTargetUs) {
            uint64_t remUs = m_nextTargetUs - now;
            if (remUs > 2200ULL) {
                DWORD waitMs = (DWORD)((remUs - 1200ULL) / 1000ULL);
                MsgWaitForMultipleObjectsEx(0, nullptr, waitMs, QS_ALLINPUT, MWMO_INPUTAVAILABLE);
                return false;
            }
            while (NowMicros() < m_nextTargetUs) {
                MSG peek = {};
                if (PeekMessageW(&peek, nullptr, 0, 0, PM_NOREMOVE)) return false;
                YieldProcessor();
            }
            now = NowMicros();
        }

        uint64_t dtUs = (m_lastFrameUs > 0 && now > m_lastFrameUs) ? (now - m_lastFrameUs) : m_targetFrameUs;
        outDtSec = std::clamp((float)dtUs / 1000000.0f, 0.0005f, 0.08f);
        m_lastFrameUs = now;

        m_nextTargetUs += m_targetFrameUs;
        if (now > m_nextTargetUs + m_targetFrameUs * 2) {
            m_nextTargetUs = now + m_targetFrameUs;
        }

        m_frameHistoryMs[m_historyCursor] = (float)dtUs / 1000.0f;
        m_historyCursor = (m_historyCursor + 1) % HISTORY_SIZE;

        m_framesInWindow++;
        uint64_t windowElapsedUs = now - m_statsWindowStartUs;
        if (windowElapsedUs >= 220000ULL && m_framesInWindow > 0) {
            m_displayFps = (float)((double)m_framesInWindow * 1000000.0 / (double)windowElapsedUs);
            m_displayFrameMs = (float)(((double)windowElapsedUs / 1000.0) / (double)m_framesInWindow);
            m_framesInWindow = 0;
            m_statsWindowStartUs = now;
        }
        return true;
    }

    float    GetDisplayFps() const { return m_displayFps; }
    float    GetDisplayFrameMs() const { return m_displayFrameMs; }
    uint32_t GetTargetHz() const { return m_targetHz; }
    const std::array<float, HISTORY_SIZE>& GetHistoryMs() const { return m_frameHistoryMs; }
    size_t   GetHistoryCursor() const { return m_historyCursor; }

private:
    uint32_t m_targetHz = 60;
    uint64_t m_targetFrameUs = 16666;
    uint64_t m_lastFrameUs = 0;
    uint64_t m_nextTargetUs = 0;
    uint64_t m_statsWindowStartUs = 0;
    uint32_t m_framesInWindow = 0;
    float    m_displayFps = 60.0f;
    float    m_displayFrameMs = 16.67f;
    std::array<float, HISTORY_SIZE> m_frameHistoryMs = {};
    size_t   m_historyCursor = 0;
};

static inline D2D1_COLOR_F HexColor(uint32_t rgb, float alpha = 1.0f) {
    return D2D1::ColorF(
        ((rgb >> 16) & 0xFF) / 255.0f,
        ((rgb >> 8)  & 0xFF) / 255.0f,
        (rgb & 0xFF)         / 255.0f,
        alpha
    );
}

static inline D2D1_COLOR_F LerpColor(const D2D1_COLOR_F& a, const D2D1_COLOR_F& b, float t) {
    t = std::clamp(t, 0.0f, 1.0f);
    return D2D1::ColorF(
        a.r + (b.r - a.r) * t,
        a.g + (b.g - a.g) * t,
        a.b + (b.b - a.b) * t,
        a.a + (b.a - a.a) * t
    );
}

static inline float SmoothApproach(float current, float target, float speed, float dt) {
    float alpha = 1.0f - std::exp(-speed * dt);
    float next = current + (target - current) * alpha;
    if (std::fabs(next - target) < 0.001f) return target;
    return next;
}

class D2DOffscreenTarget {
public:
    ~D2DOffscreenTarget() { Destroy(); }

    bool BeginFrame(HWND hwnd, uint32_t width, uint32_t height, ID2D1DCRenderTarget** outRt) {
        if (width == 0 || height == 0) return false;
        if (!EnsureResources(hwnd, width, height)) return false;

        RECT rc = { 0, 0, (LONG)width, (LONG)height };
        if (FAILED(m_dcTarget->BindDC(m_memDC, &rc))) {
            ResetTarget();
            return false;
        }
        m_dcTarget->BeginDraw();
        *outRt = m_dcTarget.Get();
        return true;
    }

    void EndFrameAndBlit(HDC targetDC, uint32_t width, uint32_t height) {
        if (!m_dcTarget) return;
        HRESULT hr = m_dcTarget->EndDraw();
        if (hr == D2DERR_RECREATE_TARGET) {
            ResetTarget();
            return;
        }
        BitBlt(targetDC, 0, 0, (int)width, (int)height, m_memDC, 0, 0, SRCCOPY);
    }

    ID2D1SolidColorBrush* Brush(const D2D1_COLOR_F& col) {
        if (!m_brush && m_dcTarget) {
            m_dcTarget->CreateSolidColorBrush(col, &m_brush);
        } else if (m_brush) {
            m_brush->SetColor(col);
        }
        return m_brush.Get();
    }

    void DrawTextBox(const std::wstring& text, IDWriteTextFormat* fmt, const D2D1_RECT_F& rect, const D2D1_COLOR_F& col) {
        if (!m_dcTarget || !m_dwriteFactory || !fmt || text.empty()) return;
        float w = std::max(1.0f, rect.right - rect.left);
        float h = std::max(1.0f, rect.bottom - rect.top);
        ComPtr<IDWriteTextLayout> layout;
        if (SUCCEEDED(m_dwriteFactory->CreateTextLayout(text.c_str(), (UINT32)text.size(), fmt, w, h, &layout))) {
            m_dcTarget->DrawTextLayout(D2D1::Point2F(rect.left, rect.top), layout.Get(), Brush(col), D2D1_DRAW_TEXT_OPTIONS_CLIP);
        }
    }

    void UpdateFontsForDpi(UINT dpi) {
        if (!m_dwriteFactory) {
            DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED, __uuidof(IDWriteFactory),
                                reinterpret_cast<IUnknown**>(m_dwriteFactory.GetAddressOf()));
        }
        if (!m_dwriteFactory || (m_fontDpi == dpi && m_fmtTitle)) return;
        m_fontDpi = dpi;

        auto MakeFmt = [&](const wchar_t* family, float pt96, DWRITE_FONT_WEIGHT weight,
                           DWRITE_TEXT_ALIGNMENT hAlign, DWRITE_PARAGRAPH_ALIGNMENT vAlign,
                           bool ellipsis, ComPtr<IDWriteTextFormat>& outFmt) {
            outFmt.Reset();
            float px = pt96 * ((float)dpi / 96.0f);
            if (SUCCEEDED(m_dwriteFactory->CreateTextFormat(
                    family, nullptr, weight, DWRITE_FONT_STYLE_NORMAL, DWRITE_FONT_STRETCH_NORMAL,
                    px, L"ru-RU", &outFmt))) {
                outFmt->SetTextAlignment(hAlign);
                outFmt->SetParagraphAlignment(vAlign);
                if (ellipsis) {
                    ComPtr<IDWriteInlineObject> trimSign;
                    if (SUCCEEDED(m_dwriteFactory->CreateEllipsisTrimmingSign(outFmt.Get(), &trimSign))) {
                        DWRITE_TRIMMING trim = { DWRITE_TRIMMING_GRANULARITY_CHARACTER, 0, 0 };
                        outFmt->SetTrimming(&trim, trimSign.Get());
                    }
                }
            }
        };

        MakeFmt(L"Segoe UI", 16.0f, DWRITE_FONT_WEIGHT_BOLD,      DWRITE_TEXT_ALIGNMENT_LEADING,  DWRITE_PARAGRAPH_ALIGNMENT_CENTER, true,  m_fmtTitle);
        MakeFmt(L"Segoe UI", 10.5f, DWRITE_FONT_WEIGHT_NORMAL,    DWRITE_TEXT_ALIGNMENT_LEADING,  DWRITE_PARAGRAPH_ALIGNMENT_CENTER, true,  m_fmtSubTitle);
        MakeFmt(L"Segoe UI", 13.5f, DWRITE_FONT_WEIGHT_SEMI_BOLD, DWRITE_TEXT_ALIGNMENT_LEADING,  DWRITE_PARAGRAPH_ALIGNMENT_CENTER, true,  m_fmtCardTitle);
        MakeFmt(L"Segoe UI", 12.0f, DWRITE_FONT_WEIGHT_SEMI_BOLD, DWRITE_TEXT_ALIGNMENT_CENTER,   DWRITE_PARAGRAPH_ALIGNMENT_CENTER, true,  m_fmtButton);
        MakeFmt(L"Segoe UI", 11.8f, DWRITE_FONT_WEIGHT_NORMAL,    DWRITE_TEXT_ALIGNMENT_LEADING,  DWRITE_PARAGRAPH_ALIGNMENT_CENTER, true,  m_fmtLabel);
        MakeFmt(L"Segoe UI", 11.2f, DWRITE_FONT_WEIGHT_NORMAL,    DWRITE_TEXT_ALIGNMENT_LEADING,  DWRITE_PARAGRAPH_ALIGNMENT_NEAR,   false, m_fmtBody);
        MakeFmt(L"Segoe UI", 10.5f, DWRITE_FONT_WEIGHT_SEMI_BOLD, DWRITE_TEXT_ALIGNMENT_CENTER,   DWRITE_PARAGRAPH_ALIGNMENT_CENTER, true,  m_fmtBadge);
        MakeFmt(L"Consolas", 11.2f, DWRITE_FONT_WEIGHT_SEMI_BOLD, DWRITE_TEXT_ALIGNMENT_CENTER,   DWRITE_PARAGRAPH_ALIGNMENT_CENTER, true,  m_fmtMono);
    }

    void Destroy() {
        ResetTarget();
        DestroyDib();
        m_fmtTitle.Reset(); m_fmtSubTitle.Reset(); m_fmtCardTitle.Reset(); m_fmtButton.Reset();
        m_fmtLabel.Reset(); m_fmtBody.Reset(); m_fmtBadge.Reset(); m_fmtMono.Reset();
        m_dwriteFactory.Reset();
        m_d2dFactory.Reset();
    }

    IDWriteTextFormat* FmtTitle()     const { return m_fmtTitle.Get(); }
    IDWriteTextFormat* FmtSubTitle()  const { return m_fmtSubTitle.Get(); }
    IDWriteTextFormat* FmtCardTitle() const { return m_fmtCardTitle.Get(); }
    IDWriteTextFormat* FmtButton()    const { return m_fmtButton.Get(); }
    IDWriteTextFormat* FmtLabel()     const { return m_fmtLabel.Get(); }
    IDWriteTextFormat* FmtBody()      const { return m_fmtBody.Get(); }
    IDWriteTextFormat* FmtBadge()     const { return m_fmtBadge.Get(); }
    IDWriteTextFormat* FmtMono()      const { return m_fmtMono.Get(); }

private:
    bool EnsureResources(HWND hwnd, uint32_t width, uint32_t height) {
        if (!m_d2dFactory) {
            if (FAILED(D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED, __uuidof(ID2D1Factory),
                                         nullptr, reinterpret_cast<void**>(m_d2dFactory.GetAddressOf()))))
                return false;
        }
        if (!m_dwriteFactory) {
            if (FAILED(DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED, __uuidof(IDWriteFactory),
                                           reinterpret_cast<IUnknown**>(m_dwriteFactory.GetAddressOf()))))
                return false;
        }
        UpdateFontsForDpi(GetDpiForWindow(hwnd));

        if (!m_dcTarget) {
            D2D1_RENDER_TARGET_PROPERTIES props = D2D1::RenderTargetProperties(
                D2D1_RENDER_TARGET_TYPE_DEFAULT,
                D2D1::PixelFormat(DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_PREMULTIPLIED),
                96.0f, 96.0f,
                D2D1_RENDER_TARGET_USAGE_NONE,
                D2D1_FEATURE_LEVEL_DEFAULT
            );
            if (FAILED(m_d2dFactory->CreateDCRenderTarget(&props, &m_dcTarget)))
                return false;
            m_dcTarget->SetTextAntialiasMode(D2D1_TEXT_ANTIALIAS_MODE_GRAYSCALE);
        }

        if (!m_memDC || !m_dib || m_width != width || m_height != height) {
            DestroyDib();
            HDC screenDC = GetDC(hwnd);
            m_memDC = CreateCompatibleDC(screenDC);
            ReleaseDC(hwnd, screenDC);
            if (!m_memDC) return false;

            BITMAPINFO bmi = {};
            bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
            bmi.bmiHeader.biWidth = (LONG)width;
            bmi.bmiHeader.biHeight = -(LONG)height;
            bmi.bmiHeader.biPlanes = 1;
            bmi.bmiHeader.biBitCount = 32;
            bmi.bmiHeader.biCompression = BI_RGB;

            void* bits = nullptr;
            m_dib = CreateDIBSection(m_memDC, &bmi, DIB_RGB_COLORS, &bits, nullptr, 0);
            if (!m_dib) {
                DeleteDC(m_memDC);
                m_memDC = nullptr;
                return false;
            }
            m_oldBmp = SelectObject(m_memDC, m_dib);
            m_width = width;
            m_height = height;
        }
        return true;
    }

    void ResetTarget() {
        m_brush.Reset();
        m_dcTarget.Reset();
    }

    void DestroyDib() {
        if (m_memDC) {
            if (m_oldBmp) SelectObject(m_memDC, m_oldBmp);
            DeleteDC(m_memDC);
            m_memDC = nullptr;
            m_oldBmp = nullptr;
        }
        if (m_dib) {
            DeleteObject(m_dib);
            m_dib = nullptr;
        }
        m_width = 0;
        m_height = 0;
    }

    ComPtr<ID2D1Factory>          m_d2dFactory;
    ComPtr<IDWriteFactory>        m_dwriteFactory;
    ComPtr<ID2D1DCRenderTarget>   m_dcTarget;
    ComPtr<ID2D1SolidColorBrush>  m_brush;
    ComPtr<IDWriteTextFormat>     m_fmtTitle, m_fmtSubTitle, m_fmtCardTitle, m_fmtButton, m_fmtLabel, m_fmtBody, m_fmtBadge, m_fmtMono;
    HDC     m_memDC = nullptr;
    HBITMAP m_dib = nullptr;
    HGDIOBJ m_oldBmp = nullptr;
    uint32_t m_width = 0, m_height = 0;
    UINT     m_fontDpi = 0;
};

// ============================================================================
// МОДЕЛЬ КНОПОК, ПОЛЕЙ И МОДАЛЬНЫХ ОКОН В ТЁМНОЙ ТЕМЕ
// ============================================================================
enum ButtonVariant : uint8_t {
    BTN_VAR_SECONDARY = 0,
    BTN_VAR_PRIMARY_BLUE,
    BTN_VAR_PRIMARY_GREEN,
    BTN_VAR_DANGER,
    BTN_VAR_GHOST
};

struct CanvasButton {
    int           id = 0;
    D2D1_RECT_F   rect = {};
    std::wstring  text;
    ButtonVariant variant = BTN_VAR_SECONDARY;
    bool          enabled = true;
    float         hoverT = 0.0f;
    float         pressT = 0.0f;
};

struct CanvasToggle {
    D2D1_RECT_F  hitRect = {};
    D2D1_RECT_F  trackRect = {};
    std::wstring label;
    bool         checked = false;
    float        hoverT = 0.0f;
    float        knobT = 0.0f;
};

struct InputFrameBox {
    HWND         hwnd = nullptr;
    D2D1_RECT_F  rect = {};
    std::wstring label;
    D2D1_RECT_F  labelRect = {};
    float        focusT = 0.0f;
};

enum class ModalPinMode {
    VerifyStartHost,
    VerifyStopHost,
    ConfirmExitHostSession
};

enum GuiControlIds : int {
    IDC_EDIT_SRV_NAME    = 102,
    IDC_EDIT_SRV_PASS    = 104,
    IDC_EDIT_SRV_PORT    = 106,
    IDC_BTN_SRV_TOGGLE   = 108,
    IDC_BTN_SRV_TRAY     = 109,
    IDC_BTN_SRV_SENDFILE = 110,

    IDC_TAB_HOST_STREAM  = 120,
    IDC_TAB_HOST_SEC     = 121,
    IDC_EDIT_SEC_CUR_PIN = 122,
    IDC_EDIT_SEC_CONN_PW = 123,
    IDC_EDIT_SEC_NEW_PIN = 124,
    IDC_BTN_SEC_APPLY    = 125,

    IDC_BTN_CLI_SCAN     = 201,
    IDC_LIST_HOSTS       = 202,
    IDC_EDIT_CLI_IP      = 204,
    IDC_EDIT_CLI_PORT    = 205,
    IDC_EDIT_CLI_PASS    = 207,
    IDC_BTN_CLI_CONNECT  = 208,
    IDC_BTN_CLI_SENDFILE = 209,

    IDM_TRAY_RESTORE     = 301,
    IDM_TRAY_STOP_SRV    = 302,
    IDM_TRAY_EXIT        = 303,

    IDC_MODAL_EDIT_PIN   = 401,
    IDC_MODAL_BTN_OK     = 402,
    IDC_MODAL_BTN_CANCEL = 403,
    IDC_MODAL_BTN_EYE    = 404,

    IDC_WIZ_EDIT_CONN_PW = 501,
    IDC_WIZ_EDIT_CTRL_PW = 502,
    IDC_WIZ_BTN_SAVE     = 503,
    IDC_WIZ_BTN_EYE      = 504
};

static constexpr UINT WM_APP_UPDATE_UI     = WM_APP + 10;
static constexpr UINT WM_APP_HOST_FOUND    = WM_APP + 11;
static constexpr UINT WM_APP_CLIENT_LOST   = WM_APP + 12;
static constexpr UINT WM_APP_TRAY_ICON     = WM_APP + 13;
static constexpr UINT WM_APP_AUTO_MINIMIZE = WM_APP + 14;

struct DiscoveredHostInfo {
    std::string name, ip;
    uint16_t    port;
    uint32_t    width, height;
};

struct OutboundEncodedFrame {
    uint32_t             frameId = 0;
    uint8_t              flags = 0;
    uint16_t             width = 0;
    uint16_t             height = 0;
    uint32_t             encodeUs = 0;
    uint64_t             captureQpcUs = 0;
    std::vector<uint8_t> bitstream;
};

class RemoteDesktopApp {
public:
    HWND  m_hwndMain = nullptr;
    HWND  m_hwndViewer = nullptr;
    HFONT m_hEditFont = nullptr;
    HFONT m_hListFont = nullptr;
    HFONT m_hListFontBold = nullptr;
    HBRUSH m_hDarkInputBrush = nullptr;
    HBRUSH m_hDarkListBrush  = nullptr;
    HHOOK m_hKeyboardHook = nullptr;
    bool  m_trayAdded = false;
    bool  m_runningAsService = false;

    // Редактируемые Win32-контролы (внутри кастомных рамок Direct2D)
    HWND m_editSrvName = nullptr, m_editSrvPass = nullptr, m_editSrvPort = nullptr;
    HWND m_editSecCurPin = nullptr, m_editSecConnPw = nullptr, m_editSecNewPin = nullptr;
    HWND m_listHosts   = nullptr;
    HWND m_editCliIp   = nullptr, m_editCliPort = nullptr, m_editCliPass = nullptr;

    // Рендеринг, вкладки и pacer главного меню
    UiFramePacer       m_framePacer;
    D2DOffscreenTarget m_mainCanvas;
    int                m_hostActiveTab = 0; // 0 = Трансляция, 1 = Security & Startup
    float              m_pulsePhase = 0.0f;
    float              m_srvCardGlow = 0.0f;
    float              m_cliCardGlow = 0.0f;
    float              m_listFocusT  = 0.0f;
    D2D1_RECT_F        m_srvCardRect = {};
    D2D1_RECT_F        m_cliCardRect = {};
    D2D1_RECT_F        m_listFrameRect = {};
    D2D1_RECT_F        m_srvStatusBoxRect = {};
    D2D1_RECT_F        m_cliStatusBoxRect = {};
    D2D1_RECT_F        m_headerRect = {};
    std::array<InputFrameBox, 9> m_inputFrames;
    std::array<CanvasButton, 9>  m_buttons; // 0..5 основные + 6,7 вкладки + 8 применить настройки
    CanvasToggle       m_autoMinToggle;
    CanvasToggle       m_autoStartToggle;
    CanvasToggle       m_hevcToggle;
    std::wstring       m_secStatusText;
    bool               m_secStatusOk = true;
    int                m_hoveredBtnId = -1;
    int                m_pressedBtnId = -1;
    int                m_hoveredToggleIdx = -1;
    int                m_pressedToggleIdx = -1;
    bool               m_trackingMouse = false;

    // Состояние модального диалога пароля управления сессией
    struct PinModalState {
        bool               active = false;
        ModalPinMode       mode = ModalPinMode::VerifyStopHost;
        HWND               hwnd = nullptr;
        HWND               hwndEdit = nullptr;
        D2DOffscreenTarget canvas;
        std::wstring       verifiedPin;
        std::wstring       errorText;
        float              shakeTimer = 0.0f;
        bool               showPassword = false;
        bool               confirmed = false;
        bool               trackingMouse = false;
        int                hoveredBtnId = -1;
        int                pressedBtnId = -1;
        D2D1_RECT_F        editFrameRect = {};
        std::array<CanvasButton, 3> buttons; // OK, Cancel, Show/Hide
    } m_modal;

    // Состояние мастера первичной настройки (First-Time Setup Wizard)
    struct SetupWizardState {
        bool               active = false;
        HWND               hwnd = nullptr;
        HWND               editConnPw = nullptr;
        HWND               editCtrlPw = nullptr;
        D2DOffscreenTarget canvas;
        CanvasToggle       autoStartToggle;
        std::array<InputFrameBox, 2> frames;
        std::array<CanvasButton, 2>  buttons; // Save, Eye
        std::wstring       errorText;
        float              shakeTimer = 0.0f;
        bool               showPasswords = false;
        bool               confirmed = false;
        bool               trackingMouse = false;
        int                hoveredBtnId = -1;
        int                pressedBtnId = -1;
        bool               hoveredToggle = false;
        bool               pressedToggle = false;
    } m_wizard;

    // Конфигурация DPAPI и солёный SHA-256 пароль управления сессией
    std::mutex          m_configMutex;
    PersistentAppConfig m_config;
    bool                m_configLoaded = false;

    std::mutex m_pinMutex;
    bool       m_hasSessionPin = false;
    uint8_t    m_sessionPinSalt[32] = {};
    uint8_t    m_sessionPinHash[32] = {};

    // Named Pipe IPC (\\.\pipe\RadminUltraRD_IPC) для управления службой
    std::atomic<bool>   m_ipcServerRunning{ false };
    std::atomic<bool>   m_remoteServiceAttached{ false };
    std::atomic<bool>   m_serviceStopAuthorized{ false };
    HANDLE              m_hServiceStopEvent = nullptr;
    std::thread         m_ipcServerThread;
    uint64_t            m_lastIpcPollUs = 0;

    // Состояние Сервера и выделенной сетевой очереди
    std::atomic<bool>     m_serverRunning{ false };
    std::atomic<bool>     m_clientAuthorized{ false };
    std::atomic<bool>     m_autoMinimize{ false };
    std::atomic<bool>     m_preferHevc{ false };
    std::atomic<bool>     m_gpuZeroCopyActive{ true };
    std::atomic<bool>     m_forceIdrNextFrame{ true };
    std::atomic<uint32_t> m_srvFps{ 0 }, m_srvEncodeUs{ 0 }, m_srvClientDecodeUs{ 0 }, m_srvRttUs{ 0 };
    std::mutex            m_srvInfoMutex;
    std::string           m_radminIp, m_connectedClientIp;
    uint16_t              m_serverPort = DEFAULT_STREAM_PORT;

    SOCKET                m_srvListenTcp = INVALID_SOCKET, m_srvClientTcp = INVALID_SOCKET;
    SOCKET                m_srvVideoUdp  = INVALID_SOCKET, m_srvDiscUdp   = INVALID_SOCKET;
    std::mutex            m_srvTcpSendMutex, m_srvClientUdpMutex;
    sockaddr_in           m_srvClientUdpAddr = {};
    bool                  m_hasClientUdpAddr = false;
    uint64_t              m_activeUdpToken = 0;
    uint8_t               m_srvSessionKey[32] = {};
    std::thread           m_srvAcceptThread, m_srvDiscoveryThread, m_srvCaptureThread, m_srvNetworkThread;

    std::mutex                        m_netQueueMutex;
    std::condition_variable           m_netQueueCv;
    std::deque<OutboundEncodedFrame>  m_netOutQueue;

    // Состояние Клиента
    std::atomic<bool>     m_clientRunning{ false };
    std::atomic<bool>     m_viewerVisible{ false };
    std::atomic<bool>     m_scanInProgress{ false };
    std::atomic<uint32_t> m_cliFps{ 0 }, m_cliEncodeUs{ 0 }, m_cliDecodeUs{ 0 }, m_cliRttUs{ 0 };
    SOCKET                m_cliTcpSock = INVALID_SOCKET, m_cliUdpSock = INVALID_SOCKET;
    std::mutex            m_cliTcpSendMutex;
    uint8_t               m_cliSessionKey[32] = {};
    uint64_t              m_cliUdpToken = 0, m_lastIdrReqUs = 0;
    std::thread           m_cliTcpThread, m_cliUdpThread;
    D3D11ClientRenderer   m_renderer;
    InputAndClipboardManager m_inputAndClip;

    // Состояние передачи файлов
    std::atomic<bool>     m_srvSendingFile{ false };
    std::atomic<bool>     m_cliSendingFile{ false };
    std::mutex            m_fileStatusMutex;
    std::wstring          m_srvFileStatus = L"Файлы: готово (сохранение на Рабочий стол)";
    std::wstring          m_cliFileStatus = L"Файлы: готово (сохранение на Рабочий стол)";
    float                 m_srvFilePct = 0.0f;
    float                 m_cliFilePct = 0.0f;

    std::mutex                      m_hostsMutex;
    std::vector<DiscoveredHostInfo> m_discoveredHosts;
    bool m_isViewerFullscreen = false;
    WINDOWPLACEMENT m_viewerPrevPlacement = { sizeof(WINDOWPLACEMENT) };

    // ========================================================================
    // УПРАВЛЕНИЕ DPAPI-КОНФИГОМ И СОЛЁНЫМ SHA-256 ПАРОЛЕМ УПРАВЛЕНИЯ СЕССИЕЙ
    // ========================================================================
    void LoadPersistentConfigIntoState() {
        PersistentAppConfig loaded = {};
        if (DpapiConfigStore::Load(loaded)) {
            {
                std::lock_guard<std::mutex> lock(m_configMutex);
                m_config = loaded;
                m_configLoaded = true;
                m_serverPort = m_config.serverPort ? m_config.serverPort : DEFAULT_STREAM_PORT;
                m_autoMinimize = (m_config.autoMinimize != 0);
                m_preferHevc = (m_config.preferHevc != 0);
            }
            {
                std::lock_guard<std::mutex> plock(m_pinMutex);
                memcpy(m_sessionPinSalt, loaded.controlSalt, 32);
                memcpy(m_sessionPinHash, loaded.controlHash, 32);
                m_hasSessionPin = true;
            }
        }
    }

    void SyncUiControlsFromConfig() {
        std::lock_guard<std::mutex> lock(m_configMutex);
        if (!m_configLoaded) return;
        if (IsWindow(m_editSrvName)) SetWindowTextW(m_editSrvName, m_config.serverName);
        std::wstring wViewerPw = Utf8ToWide(m_config.viewerPassword);
        if (IsWindow(m_editSrvPass)) SetWindowTextW(m_editSrvPass, wViewerPw.c_str());
        if (IsWindow(m_editSecConnPw)) SetWindowTextW(m_editSecConnPw, wViewerPw.c_str());
        SecureZeroMemory(wViewerPw.data(), wViewerPw.size() * sizeof(wchar_t));
        if (IsWindow(m_editSrvPort)) SetWindowTextW(m_editSrvPort, std::to_wstring(m_config.serverPort).c_str());
        m_autoMinToggle.checked = (m_config.autoMinimize != 0);
        m_autoMinToggle.knobT = m_autoMinToggle.checked ? 1.0f : 0.0f;
        m_autoStartToggle.checked = (m_config.autoStartWithWindows != 0);
        m_autoStartToggle.knobT = m_autoStartToggle.checked ? 1.0f : 0.0f;
        m_hevcToggle.checked = (m_config.preferHevc != 0);
        m_hevcToggle.knobT = m_hevcToggle.checked ? 1.0f : 0.0f;
    }

    bool VerifyRuntimeSessionPin(const wchar_t* pinChars, size_t charCount) {
        if (!pinChars || charCount == 0) return false;
        uint8_t saltCopy[32] = {}, expectedCopy[32] = {};
        {
            std::lock_guard<std::mutex> lock(m_pinMutex);
            if (!m_hasSessionPin) return false;
            memcpy(saltCopy, m_sessionPinSalt, 32);
            memcpy(expectedCopy, m_sessionPinHash, 32);
        }

        uint8_t actual[32] = {};
        bool ok = CryptoEngine::ComputeSaltedPasswordHash(pinChars, charCount, saltCopy, actual);
        bool match = ok && CryptoEngine::ConstantTimeEqual32(actual, expectedCopy);

        SecureZeroMemory(actual, sizeof(actual));
        SecureZeroMemory(saltCopy, sizeof(saltCopy));
        SecureZeroMemory(expectedCopy, sizeof(expectedCopy));
        return match;
    }

    bool SaveNewCredentialsToDpapi(const wchar_t* viewerPw, const wchar_t* controlPw, size_t controlPwLen, bool autoStart, bool preferHevc) {
        uint8_t newSalt[32] = {}, newHash[32] = {};
        if (controlPw && controlPwLen > 0) {
            if (!CryptoEngine::RandomBytes(newSalt, 32)) return false;
            if (!CryptoEngine::ComputeSaltedPasswordHash(controlPw, controlPwLen, newSalt, newHash)) return false;
        }

        PersistentAppConfig updated = {};
        {
            std::lock_guard<std::mutex> lock(m_configMutex);
            if (m_configLoaded) updated = m_config;
            else {
                DWORD compLen = _countof(updated.serverName);
                GetComputerNameW(updated.serverName, &compLen);
                updated.serverPort = DEFAULT_STREAM_PORT;
            }
            if (IsWindow(m_editSrvName)) {
                wchar_t wName[64] = {};
                GetWindowTextW(m_editSrvName, wName, _countof(wName));
                if (wName[0]) wcsncpy_s(updated.serverName, wName, _TRUNCATE);
            }
            if (IsWindow(m_editSrvPort)) {
                wchar_t wPort[16] = {};
                GetWindowTextW(m_editSrvPort, wPort, _countof(wPort));
                int p = _wtoi(wPort);
                if (p > 0 && p <= 65535) updated.serverPort = (uint16_t)p;
            }
            updated.autoMinimize = m_autoMinimize.load() ? 1 : 0;
            updated.autoStartWithWindows = autoStart ? 1 : 0;
            updated.preferHevc = preferHevc ? 1 : 0;

            if (viewerPw && viewerPw[0]) {
                std::string utf8Pw = WideToUtf8(viewerPw);
                strncpy_s(updated.viewerPassword, utf8Pw.c_str(), _TRUNCATE);
                SecureZeroMemory(utf8Pw.data(), utf8Pw.size());
            }
            if (controlPw && controlPwLen > 0) {
                memcpy(updated.controlSalt, newSalt, 32);
                memcpy(updated.controlHash, newHash, 32);
            }
            m_config = updated;
            m_configLoaded = true;
            m_preferHevc = preferHevc;
        }

        if (controlPw && controlPwLen > 0) {
            std::lock_guard<std::mutex> plock(m_pinMutex);
            memcpy(m_sessionPinSalt, newSalt, 32);
            memcpy(m_sessionPinHash, newHash, 32);
            m_hasSessionPin = true;
        }

        bool saved = DpapiConfigStore::Save(updated);
        SecureZeroMemory(&updated, sizeof(updated));
        SecureZeroMemory(newSalt, sizeof(newSalt));
        SecureZeroMemory(newHash, sizeof(newHash));
        return saved;
    }

    // ========================================================================
    // NAMED PIPE IPC (\\.\pipe\RadminUltraRD_IPC) ДЛЯ РЕЖИМА WINDOWS SERVICE
    // ========================================================================
    static bool SendIpcRequest(uint8_t command, const wchar_t* sessionPassword, IpcResponsePacket& outResp, DWORD timeoutMs = 800) {
        outResp = {};
        if (!WaitNamedPipeW(IPC_PIPE_NAME, timeoutMs)) return false;
        HANDLE hPipe = CreateFileW(IPC_PIPE_NAME, GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr);
        if (hPipe == INVALID_HANDLE_VALUE) return false;

        DWORD mode = PIPE_READMODE_MESSAGE;
        SetNamedPipeHandleState(hPipe, &mode, nullptr, nullptr);

        IpcRequestPacket req = {};
        req.magic = MAGIC_IPC;
        req.command = command;
        if (sessionPassword) wcsncpy_s(req.sessionPassword, sessionPassword, _TRUNCATE);

        DWORD written = 0, readBytes = 0;
        bool ok = WriteFile(hPipe, &req, sizeof(req), &written, nullptr) && written == sizeof(req) &&
                  ReadFile(hPipe, &outResp, sizeof(outResp), &readBytes, nullptr) &&
                  readBytes == sizeof(outResp) && outResp.magic == MAGIC_IPC;

        SecureZeroMemory(&req, sizeof(req));
        CloseHandle(hPipe);
        return ok;
    }

    void StartIpcPipeServer() {
        if (m_ipcServerRunning.exchange(true)) return;
        m_ipcServerThread = std::thread([this]() {
            PSECURITY_DESCRIPTOR pSD = nullptr;
            SECURITY_ATTRIBUTES sa = { sizeof(SECURITY_ATTRIBUTES), nullptr, FALSE };
            if (ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    L"D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)(A;;GRGW;;;AU)",
                    SDDL_REVISION_1, &pSD, nullptr)) {
                sa.lpSecurityDescriptor = pSD;
            }

            while (m_ipcServerRunning) {
                HANDLE hPipe = CreateNamedPipeW(
                    IPC_PIPE_NAME,
                    PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                    PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                    4, sizeof(IpcResponsePacket), sizeof(IpcRequestPacket), 500,
                    sa.lpSecurityDescriptor ? &sa : nullptr);
                if (hPipe == INVALID_HANDLE_VALUE) {
                    Sleep(250);
                    continue;
                }

                OVERLAPPED ov = {};
                ov.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
                BOOL connected = ConnectNamedPipe(hPipe, &ov);
                if (!connected) {
                    DWORD err = GetLastError();
                    if (err == ERROR_IO_PENDING) {
                        while (m_ipcServerRunning) {
                            DWORD w = WaitForSingleObject(ov.hEvent, 250);
                            if (w == WAIT_OBJECT_0) { connected = TRUE; break; }
                        }
                        if (!connected) CancelIo(hPipe);
                    } else if (err == ERROR_PIPE_CONNECTED) {
                        connected = TRUE;
                    }
                }

                if (connected && m_ipcServerRunning) {
                    IpcRequestPacket req = {};
                    DWORD rd = 0;
                    OVERLAPPED rov = {};
                    rov.hEvent = ov.hEvent;
                    ResetEvent(rov.hEvent);
                    if (ReadFile(hPipe, &req, sizeof(req), &rd, &rov) ||
                        (GetLastError() == ERROR_IO_PENDING && WaitForSingleObject(rov.hEvent, 1500) == WAIT_OBJECT_0 &&
                         GetOverlappedResult(hPipe, &rov, &rd, FALSE))) {
                        if (rd == sizeof(req) && req.magic == MAGIC_IPC) {
                            IpcResponsePacket resp = {};
                            resp.magic = MAGIC_IPC;
                            HandleIncomingIpcCommand(req, resp);

                            DWORD wr = 0;
                            ResetEvent(rov.hEvent);
                            if (!WriteFile(hPipe, &resp, sizeof(resp), &wr, &rov) && GetLastError() == ERROR_IO_PENDING) {
                                WaitForSingleObject(rov.hEvent, 1500);
                            }
                            FlushFileBuffers(hPipe);
                        }
                    }
                    SecureZeroMemory(&req, sizeof(req));
                    DisconnectNamedPipe(hPipe);
                }

                CloseHandle(ov.hEvent);
                CloseHandle(hPipe);
            }

            if (pSD) LocalFree(pSD);
        });
    }

    void StopIpcPipeServer() {
        if (!m_ipcServerRunning.exchange(false)) return;
        if (m_ipcServerThread.joinable()) m_ipcServerThread.join();
    }

    void HandleIncomingIpcCommand(const IpcRequestPacket& req, IpcResponsePacket& resp) {
        size_t pwLen = wcsnlen(req.sessionPassword, _countof(req.sessionPassword));
        if (req.command == IPC_CMD_QUERY_STATUS) {
            resp.ok = 1;
        } else if (req.command == IPC_CMD_START_HOST) {
            LoadPersistentConfigIntoState();
            if (pwLen == 0 || !VerifyRuntimeSessionPin(req.sessionPassword, pwLen)) {
                resp.ok = 0;
                wcscpy_s(resp.message, L"Неверный пароль управления сессией!");
            } else {
                if (!m_serverRunning) StartServerUnattended();
                resp.ok = m_serverRunning ? 1 : 0;
                wcscpy_s(resp.message, resp.ok ? L"Хост запущен" : L"Ошибка привязки порта");
            }
        } else if (req.command == IPC_CMD_STOP_HOST) {
            // Проверка солёного SHA-256 хеша пароля управления сессией перед остановкой хоста
            LoadPersistentConfigIntoState();
            if (pwLen == 0 || !VerifyRuntimeSessionPin(req.sessionPassword, pwLen)) {
                resp.ok = 0;
                wcscpy_s(resp.message, L"Отказано: неверный пароль управления сессией!");
            } else {
                StopServerInternal();
                resp.ok = 1;
                wcscpy_s(resp.message, L"Хост остановлен");
                if (m_runningAsService && m_hServiceStopEvent) {
                    m_serviceStopAuthorized = true;
                    SetEvent(m_hServiceStopEvent);
                }
            }
        } else if (req.command == IPC_CMD_RELOAD_CONFIG) {
            if (pwLen == 0 || !VerifyRuntimeSessionPin(req.sessionPassword, pwLen)) {
                resp.ok = 0;
                wcscpy_s(resp.message, L"Неверный пароль сессии!");
            } else {
                LoadPersistentConfigIntoState();
                resp.ok = 1;
                wcscpy_s(resp.message, L"Конфигурация обновлена");
            }
        }

        resp.hostRunning = m_serverRunning.load() ? 1 : 0;
        resp.clientAuthorized = m_clientAuthorized.load() ? 1 : 0;
        resp.serverPort = m_serverPort;
        resp.srvFps = m_srvFps.load();
        resp.srvEncodeUs = m_srvEncodeUs.load();
        resp.srvClientDecodeUs = m_srvClientDecodeUs.load();
        resp.srvRttUs = m_srvRttUs.load();
        {
            std::lock_guard<std::mutex> lock(m_srvInfoMutex);
            strncpy_s(resp.radminIp, m_radminIp.c_str(), _TRUNCATE);
            strncpy_s(resp.connectedClientIp, m_connectedClientIp.c_str(), _TRUNCATE);
        }
    }

    void PollExternalServiceStatusIfNeeded() {
        if (m_ipcServerRunning.load()) return;
        uint64_t now = NowMicros();
        if (now - m_lastIpcPollUs < 350000ULL) return;
        m_lastIpcPollUs = now;

        IpcResponsePacket resp = {};
        if (SendIpcRequest(IPC_CMD_QUERY_STATUS, nullptr, resp, 60)) {
            m_remoteServiceAttached = true;
            bool prevRun = m_serverRunning.exchange(resp.hostRunning != 0);
            bool prevAuth = m_clientAuthorized.exchange(resp.clientAuthorized != 0);
            m_serverPort = resp.serverPort ? resp.serverPort : m_serverPort;
            m_srvFps = resp.srvFps;
            m_srvEncodeUs = resp.srvEncodeUs;
            m_srvClientDecodeUs = resp.srvClientDecodeUs;
            m_srvRttUs = resp.srvRttUs;
            {
                std::lock_guard<std::mutex> lock(m_srvInfoMutex);
                if (resp.radminIp[0]) m_radminIp = resp.radminIp;
                m_connectedClientIp = resp.connectedClientIp;
            }
            if (prevRun != (resp.hostRunning != 0) || prevAuth != (resp.clientAuthorized != 0)) {
                UpdateTrayTooltip();
                RefreshButtonVisualStates();
            }
        } else if (m_remoteServiceAttached.exchange(false)) {
            m_serverRunning = false;
            m_clientAuthorized = false;
            UpdateTrayTooltip();
            RefreshButtonVisualStates();
        }
    }

    bool RunPinModalDialog(ModalPinMode mode);
    bool RunFirstTimeSetupWizard();
    void HandleCloseRequest();
    void TickAndRenderUi(float dt);
    void PaintMainWindow(HWND hwnd);
    void PaintModalWindow(HWND hwnd);
    void PaintWizardWindow(HWND hwnd);

    void SetFileStatus(bool forServer, const std::wstring& text, float pct = -1.0f) {
        {
            std::lock_guard<std::mutex> lock(m_fileStatusMutex);
            if (forServer) {
                m_srvFileStatus = text;
                if (pct >= 0.0f) m_srvFilePct = pct;
            } else {
                m_cliFileStatus = text;
                if (pct >= 0.0f) m_cliFilePct = pct;
            }
        }
        if (m_hwndMain) PostMessageW(m_hwndMain, WM_APP_UPDATE_UI, 0, 0);
    }

    void PromptAndSendFile(bool fromServer) {
        if (fromServer) {
            if (!m_serverRunning || !m_clientAuthorized || m_srvClientTcp == INVALID_SOCKET) {
                MessageBoxW(m_hwndMain, L"Нет подключенного клиента для отправки файла!", L"Отправка файла", MB_ICONWARNING);
                return;
            }
            if (m_srvSendingFile) {
                MessageBoxW(m_hwndMain, L"Дождитесь завершения текущей отправки файла!", L"Отправка файла", MB_ICONINFORMATION);
                return;
            }
        } else {
            if (!m_clientRunning || m_cliTcpSock == INVALID_SOCKET) {
                MessageBoxW(m_hwndMain, L"Сначала подключитесь к удаленному ПК!", L"Отправка файла", MB_ICONWARNING);
                return;
            }
            if (m_cliSendingFile) {
                MessageBoxW(m_hwndMain, L"Дождитесь завершения текущей отправки файла!", L"Отправка файла", MB_ICONINFORMATION);
                return;
            }
        }

        wchar_t filePath[MAX_PATH] = {};
        OPENFILENAMEW ofn = { sizeof(OPENFILENAMEW) };
        ofn.hwndOwner = m_hwndMain;
        ofn.lpstrFilter = L"Все файлы (*.*)\0*.*\0";
        ofn.lpstrFile = filePath;
        ofn.nMaxFile = MAX_PATH;
        ofn.lpstrTitle = fromServer ? L"Выберите файл для отправки клиенту" : L"Выберите файл для отправки на удаленный ПК";
        ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;

        if (GetOpenFileNameW(&ofn)) {
            SendFileAsync(filePath, fromServer);
        }
    }

    void SendFileAsync(const std::wstring& filePath, bool fromServer) {
        if (fromServer) {
            if (m_srvSendingFile.exchange(true)) return;
        } else {
            if (m_cliSendingFile.exchange(true)) return;
        }

        std::thread([this, filePath, fromServer]() {
            HANDLE hFile = CreateFileW(filePath.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                                       OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
            if (hFile == INVALID_HANDLE_VALUE) {
                SetFileStatus(fromServer, L"Ошибка открытия файла для отправки!", 0.0f);
                if (fromServer) m_srvSendingFile = false; else m_cliSendingFile = false;
                return;
            }

            LARGE_INTEGER fileSizeLi = {};
            GetFileSizeEx(hFile, &fileSizeLi);
            uint64_t totalSize = (uint64_t)fileSizeLi.QuadPart;

            std::wstring baseName = filePath;
            size_t slash = baseName.find_last_of(L"\\/");
            if (slash != std::wstring::npos) baseName = baseName.substr(slash + 1);

            uint32_t transferId = (uint32_t)(NowMicros() & 0xFFFFFFFFu);
            if (transferId == 0) transferId = 1;

            SOCKET& sockRef = fromServer ? m_srvClientTcp : m_cliTcpSock;
            std::mutex& mtxRef = fromServer ? m_srvTcpSendMutex : m_cliTcpSendMutex;
            const uint8_t* keyPtr = fromServer ? m_srvSessionKey : m_cliSessionKey;

            FileStartPayload startPkt = {};
            startPkt.transferId = transferId;
            startPkt.totalSize = totalSize;
            wcsncpy_s(startPkt.fileName, baseName.c_str(), _TRUNCATE);

            FileStartPayload encStart = startPkt;
            CryptoEngine::StreamCrypt(reinterpret_cast<uint8_t*>(&encStart), sizeof(encStart), keyPtr, 4);

            ControlHeader startHdr = { MAGIC_CONTROL, CTRL_FILE_START, sizeof(encStart) };
            bool sendOk = false;
            {
                std::lock_guard<std::mutex> lock(mtxRef);
                sendOk = SendAllTcp(sockRef, &startHdr, sizeof(startHdr)) &&
                         SendAllTcp(sockRef, &encStart, sizeof(encStart));
            }

            SetFileStatus(fromServer, L"Отправка: " + baseName + L" (0%)", 0.0f);

            std::vector<uint8_t> chunkBuf(sizeof(FileChunkHeaderPayload) + FILE_CHUNK_SIZE);
            uint64_t sentBytes = 0;
            uint64_t lastUiUs = 0;

            while (sendOk && sentBytes < totalSize) {
                if (fromServer && (!m_serverRunning || !m_clientAuthorized)) { sendOk = false; break; }
                if (!fromServer && !m_clientRunning) { sendOk = false; break; }

                DWORD toRead = (DWORD)std::min<uint64_t>(FILE_CHUNK_SIZE, totalSize - sentBytes);
                DWORD bytesRead = 0;
                if (!ReadFile(hFile, chunkBuf.data() + sizeof(FileChunkHeaderPayload), toRead, &bytesRead, nullptr) || bytesRead == 0) {
                    sendOk = false;
                    break;
                }

                auto* cHdr = reinterpret_cast<FileChunkHeaderPayload*>(chunkBuf.data());
                cHdr->transferId = transferId;
                cHdr->offset = sentBytes;
                cHdr->chunkSize = bytesRead;

                CryptoEngine::StreamCrypt(chunkBuf.data() + sizeof(FileChunkHeaderPayload), bytesRead, keyPtr, 5 ^ sentBytes);

                uint32_t totalPayload = sizeof(FileChunkHeaderPayload) + bytesRead;
                ControlHeader pktHdr = { MAGIC_CONTROL, CTRL_FILE_CHUNK, totalPayload };
                {
                    std::lock_guard<std::mutex> lock(mtxRef);
                    sendOk = SendAllTcp(sockRef, &pktHdr, sizeof(pktHdr)) &&
                             SendAllTcp(sockRef, chunkBuf.data(), totalPayload);
                }
                if (!sendOk) break;

                sentBytes += bytesRead;
                uint64_t now = NowMicros();
                if (now - lastUiUs > 100000ULL || sentBytes == totalSize) {
                    lastUiUs = now;
                    float frac = (totalSize > 0) ? std::clamp((float)sentBytes / (float)totalSize, 0.0f, 1.0f) : 1.0f;
                    int pct = (int)(frac * 100.0f);
                    std::wstringstream ss;
                    ss << L"Отправка: " << baseName << L" [" << pct << L"%, "
                       << std::fixed << std::setprecision(1) << (sentBytes / 1048576.0)
                       << L" / " << (totalSize / 1048576.0) << L" МБ]";
                    SetFileStatus(fromServer, ss.str(), frac);
                }
            }

            CloseHandle(hFile);

            if (sockRef != INVALID_SOCKET) {
                FileEndPayload endPkt = { transferId, (uint8_t)(sendOk ? 1 : 0) };
                ControlHeader endHdr = { MAGIC_CONTROL, CTRL_FILE_END, sizeof(endPkt) };
                std::lock_guard<std::mutex> lock(mtxRef);
                SendAllTcp(sockRef, &endHdr, sizeof(endHdr));
                SendAllTcp(sockRef, &endPkt, sizeof(endPkt));
            }

            SetFileStatus(fromServer,
                sendOk ? (L"Файл успешно отправлен: " + baseName) : (L"Ошибка при отправке файла: " + baseName),
                sendOk ? 1.0f : 0.0f);

            if (fromServer) m_srvSendingFile = false;
            else            m_cliSendingFile = false;
        }).detach();
    }

    // ========================================================================
    // СИСТЕМНЫЙ ТРЕЙ
    // ========================================================================
    void ShowInTray(bool hideWindow) {
        if (!m_trayAdded) {
            NOTIFYICONDATAW nid = { sizeof(NOTIFYICONDATAW) };
            nid.hWnd = m_hwndMain;
            nid.uID = 1;
            nid.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP;
            nid.uCallbackMessage = WM_APP_TRAY_ICON;
            nid.hIcon = LoadIconW(nullptr, IDI_APPLICATION);
            wcscpy_s(nid.szTip, L"Radmin Ultra RD");
            Shell_NotifyIconW(NIM_ADD, &nid);
            m_trayAdded = true;
        }
        UpdateTrayTooltip();
        if (hideWindow) ShowWindow(m_hwndMain, SW_HIDE);
    }

    void UpdateTrayTooltip() {
        if (!m_trayAdded) return;
        NOTIFYICONDATAW nid = { sizeof(NOTIFYICONDATAW) };
        nid.hWnd = m_hwndMain;
        nid.uID = 1;
        nid.uFlags = NIF_TIP;
        wcscpy_s(nid.szTip, m_serverRunning
            ? L"Radmin Ultra RD (Хост активен · защищено PIN-кодом)"
            : L"Radmin Ultra RD (Ожидание)");
        Shell_NotifyIconW(NIM_MODIFY, &nid);
    }

    void RestoreFromTray() {
        ShowWindow(m_hwndMain, SW_RESTORE);
        ShowWindow(m_hwndMain, SW_SHOW);
        SetForegroundWindow(m_hwndMain);
        m_framePacer.ResetTiming();
    }

    void RemoveTrayIcon() {
        if (m_trayAdded) {
            NOTIFYICONDATAW nid = { sizeof(NOTIFYICONDATAW) };
            nid.hWnd = m_hwndMain;
            nid.uID = 1;
            Shell_NotifyIconW(NIM_DELETE, &nid);
            m_trayAdded = false;
        }
    }

    // ========================================================================
    // СЕРВЕРНАЯ ЛОГИКА (ZERO-COPY GPU + ВЫДЕЛЕННЫЙ СЕТЕВОЙ ПОТОК + IPC ЗАЩИТА)
    // ========================================================================
    void StartServerWithPinPrompt() {
        if (m_serverRunning) return;
        LoadPersistentConfigIntoState();
        if (!m_configLoaded) {
            if (!RunFirstTimeSetupWizard()) return;
        } else {
            if (!RunPinModalDialog(ModalPinMode::VerifyStartHost)) return;
        }

        if (m_remoteServiceAttached.load()) {
            IpcResponsePacket resp = {};
            if (SendIpcRequest(IPC_CMD_START_HOST, m_modal.verifiedPin.c_str(), resp, 1500) && resp.ok) {
                SecureZeroMemory(m_modal.verifiedPin.data(), m_modal.verifiedPin.size() * sizeof(wchar_t));
                m_modal.verifiedPin.clear();
                m_serverRunning = true;
                UpdateTrayTooltip();
                RefreshButtonVisualStates();
                return;
            }
        }
        SecureZeroMemory(m_modal.verifiedPin.data(), m_modal.verifiedPin.size() * sizeof(wchar_t));
        m_modal.verifiedPin.clear();
        StartServerUnattended();
    }

    bool RequestAuthenticatedStopServer() {
        if (!m_serverRunning.load()) return true;
        LoadPersistentConfigIntoState();
        if (!RunPinModalDialog(ModalPinMode::VerifyStopHost)) {
            return false;
        }

        if (m_remoteServiceAttached.load()) {
            IpcResponsePacket resp = {};
            bool ipcOk = SendIpcRequest(IPC_CMD_STOP_HOST, m_modal.verifiedPin.c_str(), resp, 2000) && resp.ok;
            SecureZeroMemory(m_modal.verifiedPin.data(), m_modal.verifiedPin.size() * sizeof(wchar_t));
            m_modal.verifiedPin.clear();
            if (!ipcOk) {
                MessageBoxW(m_hwndMain, resp.message[0] ? resp.message : L"Не удалось остановить службу по IPC!",
                            L"Отказ остановки", MB_ICONERROR);
                return false;
            }
            m_serverRunning = false;
            m_clientAuthorized = false;
            UpdateTrayTooltip();
            RefreshButtonVisualStates();
            return true;
        }

        SecureZeroMemory(m_modal.verifiedPin.data(), m_modal.verifiedPin.size() * sizeof(wchar_t));
        m_modal.verifiedPin.clear();
        StopServerInternal();
        return true;
    }

    void StartServerUnattended() {
        if (m_serverRunning) return;
        LoadPersistentConfigIntoState();

        std::string serverName = "Radmin-Host";
        std::string serverPass = "12345";
        {
            std::lock_guard<std::mutex> lock(m_configMutex);
            if (m_configLoaded) {
                if (m_config.serverName[0]) serverName = WideToUtf8(m_config.serverName);
                if (m_config.viewerPassword[0]) serverPass = m_config.viewerPassword;
                m_serverPort = m_config.serverPort ? m_config.serverPort : DEFAULT_STREAM_PORT;
                m_autoMinimize = (m_config.autoMinimize != 0);
                m_preferHevc = (m_config.preferHevc != 0);
            }
        }

        if (IsWindow(m_editSrvName) && IsWindow(m_editSrvPort)) {
            wchar_t wNameBuf[64] = {}, wPortBuf[16] = {};
            GetWindowTextW(m_editSrvName, wNameBuf, _countof(wNameBuf));
            GetWindowTextW(m_editSrvPort, wPortBuf, _countof(wPortBuf));
            if (wNameBuf[0]) serverName = WideToUtf8(wNameBuf);
            int parsedPort = _wtoi(wPortBuf);
            if (parsedPort > 0 && parsedPort <= 65535) m_serverPort = (uint16_t)parsedPort;
        }

        {
            std::lock_guard<std::mutex> lock(m_srvInfoMutex);
            m_radminIp = DetectRadminVpnIP();
        }

        m_srvListenTcp = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        BOOL reuse = TRUE;
        setsockopt(m_srvListenTcp, SOL_SOCKET, SO_REUSEADDR, (const char*)&reuse, sizeof(reuse));
        ConfigureLowLatencySocket(m_srvListenTcp, true, false);

        sockaddr_in bindAddr = {};
        bindAddr.sin_family = AF_INET;
        bindAddr.sin_addr.s_addr = INADDR_ANY;
        bindAddr.sin_port = htons(m_serverPort);

        if (bind(m_srvListenTcp, (sockaddr*)&bindAddr, sizeof(bindAddr)) == SOCKET_ERROR ||
            listen(m_srvListenTcp, 2) == SOCKET_ERROR) {
            closesocket(m_srvListenTcp);
            m_srvListenTcp = INVALID_SOCKET;
            SecureZeroMemory(serverPass.data(), serverPass.size());
            if (m_hwndMain && !m_runningAsService) {
                MessageBoxW(m_hwndMain, L"Не удалось занять порт сервера!", L"Ошибка", MB_ICONERROR);
            }
            return;
        }

        m_srvVideoUdp = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        ConfigureLowLatencySocket(m_srvVideoUdp, false, true);
        bind(m_srvVideoUdp, (sockaddr*)&bindAddr, sizeof(bindAddr));

        m_srvDiscUdp = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        setsockopt(m_srvDiscUdp, SOL_SOCKET, SO_REUSEADDR, (const char*)&reuse, sizeof(reuse));
        ConfigureLowLatencySocket(m_srvDiscUdp, false, true);

        sockaddr_in discAddr = {};
        discAddr.sin_family = AF_INET;
        discAddr.sin_addr.s_addr = INADDR_ANY;
        discAddr.sin_port = htons(DISCOVERY_UDP_PORT);
        bind(m_srvDiscUdp, (sockaddr*)&discAddr, sizeof(discAddr));

        {
            std::lock_guard<std::mutex> qlock(m_netQueueMutex);
            m_netOutQueue.clear();
        }

        m_serverRunning = true;
        if (IsWindow(m_editSrvName)) SendMessageW(m_editSrvName, EM_SETREADONLY, TRUE, 0);
        if (IsWindow(m_editSrvPass)) SendMessageW(m_editSrvPass, EM_SETREADONLY, TRUE, 0);
        if (IsWindow(m_editSrvPort)) SendMessageW(m_editSrvPort, EM_SETREADONLY, TRUE, 0);
        UpdateTrayTooltip();

        m_srvDiscoveryThread = std::thread(&RemoteDesktopApp::ServerDiscoveryLoop, this, serverName);
        m_srvAcceptThread    = std::thread(&RemoteDesktopApp::ServerAcceptAndControlLoop, this, serverPass);
        m_srvNetworkThread   = std::thread(&RemoteDesktopApp::ServerNetworkWorkerLoop, this);
        m_srvCaptureThread   = std::thread(&RemoteDesktopApp::ServerCaptureAndEncodeLoop, this);
        SecureZeroMemory(serverPass.data(), serverPass.size());

        if (!m_ipcServerRunning.load()) {
            StartIpcPipeServer();
        }

        RefreshButtonVisualStates();
        if (m_autoMinimize.load() && IsWindow(m_hwndMain)) {
            ShowWindow(m_hwndMain, SW_MINIMIZE);
        }
    }

    void StopServerInternal() {
        if (!m_serverRunning.exchange(false)) return;
        m_clientAuthorized = false;
        m_netQueueCv.notify_all();

        if (m_srvListenTcp != INVALID_SOCKET) { closesocket(m_srvListenTcp); m_srvListenTcp = INVALID_SOCKET; }
        if (m_srvClientTcp != INVALID_SOCKET) { closesocket(m_srvClientTcp); m_srvClientTcp = INVALID_SOCKET; }
        if (m_srvVideoUdp  != INVALID_SOCKET) { closesocket(m_srvVideoUdp);  m_srvVideoUdp  = INVALID_SOCKET; }
        if (m_srvDiscUdp   != INVALID_SOCKET) { closesocket(m_srvDiscUdp);   m_srvDiscUdp   = INVALID_SOCKET; }

        if (m_srvDiscoveryThread.joinable()) m_srvDiscoveryThread.join();
        if (m_srvAcceptThread.joinable())    m_srvAcceptThread.join();
        if (m_srvCaptureThread.joinable())   m_srvCaptureThread.join();
        if (m_srvNetworkThread.joinable())   m_srvNetworkThread.join();

        {
            std::lock_guard<std::mutex> qlock(m_netQueueMutex);
            m_netOutQueue.clear();
        }

        m_inputAndClip.ReleaseAllHeldKeys();
        {
            std::lock_guard<std::mutex> lock(m_srvInfoMutex);
            m_connectedClientIp.clear();
        }
        m_srvFps = 0;
        m_srvEncodeUs = 0;
        m_srvClientDecodeUs = 0;
        m_srvRttUs = 0;

        if (IsWindow(m_editSrvName)) SendMessageW(m_editSrvName, EM_SETREADONLY, FALSE, 0);
        if (IsWindow(m_editSrvPort)) SendMessageW(m_editSrvPort, EM_SETREADONLY, FALSE, 0);
        UpdateTrayTooltip();
        RefreshButtonVisualStates();
        if (m_hwndMain) PostMessageW(m_hwndMain, WM_APP_UPDATE_UI, 0, 0);
    }

    void ServerDiscoveryLoop(std::string serverName) {
        while (m_serverRunning) {
            if (!WaitSocketReady(m_srvDiscUdp, false, 200)) continue;
            DiscoveryPacket pkt = {};
            sockaddr_in from = {};
            int fromLen = sizeof(from);
            int r = recvfrom(m_srvDiscUdp, (char*)&pkt, sizeof(pkt), 0, (sockaddr*)&from, &fromLen);
            if (r == sizeof(DiscoveryPacket) && pkt.magic == MAGIC_DISCOVERY && pkt.isResponse == 0) {
                DiscoveryPacket resp = {};
                resp.magic = MAGIC_DISCOVERY;
                resp.isResponse = 1;
                strncpy_s(resp.serverName, serverName.c_str(), _TRUNCATE);
                std::string curIp = DetectRadminVpnIP();
                strncpy_s(resp.serverIp, curIp.c_str(), _TRUNCATE);
                resp.port = m_serverPort;
                resp.width = GetSystemMetrics(SM_CXSCREEN);
                resp.height = GetSystemMetrics(SM_CYSCREEN);
                sendto(m_srvDiscUdp, (const char*)&resp, sizeof(resp), 0, (sockaddr*)&from, fromLen);
            }
        }
    }

    void ServerNetworkWorkerLoop() {
        SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_TIME_CRITICAL);
        DWORD mmcssIdx = 0;
        HANDLE hMmcss = AvSetMmThreadCharacteristicsW(L"Games", &mmcssIdx);

        uint8_t packetBuf[sizeof(UdpVideoHeader) + MAX_UDP_PAYLOAD];
        char ctrlUdpBuf[64];

        while (m_serverRunning) {
            // Неблокирующий приём UDP Hello и PLI (мгновенный запрос IDR при потере пакетов)
            while (m_srvVideoUdp != INVALID_SOCKET) {
                sockaddr_in from = {};
                int fromLen = sizeof(from);
                int r = recvfrom(m_srvVideoUdp, ctrlUdpBuf, sizeof(ctrlUdpBuf), 0, (sockaddr*)&from, &fromLen);
                if (r < 12) break;
                uint32_t magic = *reinterpret_cast<const uint32_t*>(ctrlUdpBuf);
                uint64_t token = *reinterpret_cast<const uint64_t*>(ctrlUdpBuf + 4);
                if (token == m_activeUdpToken && token != 0) {
                    if (magic == MAGIC_VIDEO) {
                        std::lock_guard<std::mutex> lock(m_srvClientUdpMutex);
                        m_srvClientUdpAddr = from;
                        m_hasClientUdpAddr = true;
                        m_forceIdrNextFrame = true;
                    } else if (magic == MAGIC_VIDEO_PLI) {
                        m_forceIdrNextFrame = true;
                    }
                }
            }

            OutboundEncodedFrame frame;
            bool hasFrame = false;
            {
                std::unique_lock<std::mutex> qlock(m_netQueueMutex);
                if (m_netOutQueue.empty()) {
                    m_netQueueCv.wait_for(qlock, std::chrono::milliseconds(4));
                }
                if (!m_netOutQueue.empty()) {
                    frame = std::move(m_netOutQueue.front());
                    m_netOutQueue.pop_front();
                    hasFrame = true;
                }
            }

            if (!hasFrame || !m_serverRunning) continue;

            sockaddr_in targetAddr = {};
            bool canSendUdp = false;
            {
                std::lock_guard<std::mutex> lock(m_srvClientUdpMutex);
                targetAddr = m_srvClientUdpAddr;
                canSendUdp = m_hasClientUdpAddr;
            }
            if (!canSendUdp || frame.bitstream.empty()) continue;

            size_t totalBytes = frame.bitstream.size();
            uint16_t totalChunks = (uint16_t)((totalBytes + MAX_UDP_PAYLOAD - 1) / MAX_UDP_PAYLOAD);

            for (uint16_t idx = 0; idx < totalChunks && m_serverRunning; ++idx) {
                size_t offset = (size_t)idx * MAX_UDP_PAYLOAD;
                uint16_t chunkLen = (uint16_t)std::min<size_t>(MAX_UDP_PAYLOAD, totalBytes - offset);

                auto* vHdr = reinterpret_cast<UdpVideoHeader*>(packetBuf);
                vHdr->magic = MAGIC_VIDEO;
                vHdr->sessionToken = m_activeUdpToken;
                vHdr->frameId = frame.frameId;
                vHdr->chunkIdx = idx;
                vHdr->totalChunks = totalChunks;
                vHdr->flags = frame.flags;
                vHdr->width = frame.width;
                vHdr->height = frame.height;
                vHdr->encodeUs = frame.encodeUs;
                vHdr->captureQpcUs = frame.captureQpcUs;
                vHdr->payloadSize = chunkLen;

                memcpy(packetBuf + sizeof(UdpVideoHeader), frame.bitstream.data() + offset, chunkLen);
                int sent = sendto(m_srvVideoUdp, (const char*)packetBuf, sizeof(UdpVideoHeader) + chunkLen,
                                  0, (sockaddr*)&targetAddr, sizeof(targetAddr));
                if (sent == SOCKET_ERROR && WSAGetLastError() == WSAEWOULDBLOCK) {
                    WaitSocketReady(m_srvVideoUdp, true, 5);
                    sendto(m_srvVideoUdp, (const char*)packetBuf, sizeof(UdpVideoHeader) + chunkLen,
                           0, (sockaddr*)&targetAddr, sizeof(targetAddr));
                }
                if ((idx & 31) == 31) MicroSpinWait(45);
            }
        }

        if (hMmcss) AvRevertMmThreadCharacteristics(hMmcss);
    }

    void ServerAcceptAndControlLoop(std::string fallbackPassword) {
        while (m_serverRunning) {
            sockaddr_in cliAddr = {};
            int addrLen = sizeof(cliAddr);
            SOCKET clientSock = accept(m_srvListenTcp, (sockaddr*)&cliAddr, &addrLen);
            if (clientSock == INVALID_SOCKET) break;

            // TCP_NODELAY + 4MB SO_SNDBUF/SO_RCVBUF + неблокирующий ввод-вывод
            ConfigureLowLatencySocket(clientSock, true, true);

            std::string activePassword = fallbackPassword;
            {
                std::lock_guard<std::mutex> lock(m_configMutex);
                if (m_configLoaded && m_config.viewerPassword[0]) {
                    activePassword = m_config.viewerPassword;
                }
            }

            AuthChallengePayload chal = {};
            CryptoEngine::RandomBytes(chal.salt, 32);
            CryptoEngine::RandomBytes(chal.challenge, 32);
            chal.screenWidth = GetSystemMetrics(SM_CXSCREEN);
            chal.screenHeight = GetSystemMetrics(SM_CYSCREEN);

            ControlHeader hdr = { MAGIC_CONTROL, CTRL_AUTH_CHALLENGE, sizeof(chal) };
            if (!SendAllTcp(clientSock, &hdr, sizeof(hdr)) || !SendAllTcp(clientSock, &chal, sizeof(chal))) {
                closesocket(clientSock);
                SecureZeroMemory(activePassword.data(), activePassword.size());
                continue;
            }

            ControlHeader respHdr = {};
            AuthResponsePayload resp = {};
            if (!RecvAllTcp(clientSock, &respHdr, sizeof(respHdr)) ||
                respHdr.magic != MAGIC_CONTROL || respHdr.type != CTRL_AUTH_RESPONSE ||
                respHdr.payloadSize != sizeof(resp) ||
                !RecvAllTcp(clientSock, &resp, sizeof(resp))) {
                closesocket(clientSock);
                SecureZeroMemory(activePassword.data(), activePassword.size());
                continue;
            }

            std::vector<uint8_t> pwdSalt(activePassword.begin(), activePassword.end());
            SecureZeroMemory(activePassword.data(), activePassword.size());
            pwdSalt.insert(pwdSalt.end(), chal.salt, chal.salt + 32);
            uint8_t pwdHash[32] = {}, expectedHmac[32] = {};
            CryptoEngine::ComputeSHA256(pwdSalt.data(), pwdSalt.size(), pwdHash);
            SecureZeroMemory(pwdSalt.data(), pwdSalt.size());
            CryptoEngine::ComputeHMACSHA256(pwdHash, 32, chal.challenge, 32, expectedHmac);

            bool authOk = CryptoEngine::ConstantTimeEqual32(expectedHmac, resp.hmac);

            AuthResultPayload resPayload = {};
            resPayload.authenticated = authOk ? 1 : 0;
            CryptoEngine::RandomBytes(reinterpret_cast<uint8_t*>(&resPayload.udpSessionToken), 8);
            if (resPayload.udpSessionToken == 0) resPayload.udpSessionToken = 1;

            std::string clientIpStr;
            if (authOk) {
                CryptoEngine::ComputeHMACSHA256(pwdHash, 32, chal.salt, 32, m_srvSessionKey);
                m_activeUdpToken = resPayload.udpSessionToken;

                char ipStr[INET_ADDRSTRLEN] = {};
                inet_ntop(AF_INET, &cliAddr.sin_addr, ipStr, sizeof(ipStr));
                clientIpStr = ipStr;
                {
                    std::lock_guard<std::mutex> lock(m_srvInfoMutex);
                    m_connectedClientIp = clientIpStr;
                }

                {
                    std::lock_guard<std::mutex> lock(m_srvClientUdpMutex);
                    m_srvClientUdpAddr = cliAddr;
                    m_srvClientUdpAddr.sin_port = htons(resp.clientUdpPort);
                    m_hasClientUdpAddr = (resp.clientUdpPort != 0);
                }

                m_srvClientTcp = clientSock;
                m_forceIdrNextFrame = true; // Немедленный IDR при подключении клиента
                m_clientAuthorized = true;

                if (m_autoMinimize.load() && m_hwndMain) {
                    PostMessageW(m_hwndMain, WM_APP_AUTO_MINIMIZE, 0, 0);
                }
            }
            SecureZeroMemory(pwdHash, sizeof(pwdHash));

            ControlHeader resHdr = { MAGIC_CONTROL, CTRL_AUTH_RESULT, sizeof(resPayload) };
            SendAllTcp(clientSock, &resHdr, sizeof(resHdr));
            SendAllTcp(clientSock, &resPayload, sizeof(resPayload));

            if (!authOk) {
                closesocket(clientSock);
                continue;
            }

            if (m_hwndMain) PostMessageW(m_hwndMain, WM_APP_UPDATE_UI, 0, 0);

            bool isLoopbackTest = (clientIpStr == "127.0.0.1" ||
                                   (m_clientRunning.load() && clientIpStr == DetectRadminVpnIP()));
            FileTransferReceiver fileReceiver;

            while (m_serverRunning && m_clientAuthorized) {
                ControlHeader cHdr = {};
                if (!RecvAllTcp(clientSock, &cHdr, sizeof(cHdr)) || cHdr.magic != MAGIC_CONTROL) break;

                RECT deskRect = { 0, 0, GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN) };
                bool blockSelfInput = isLoopbackTest || (m_clientRunning.load() && m_viewerVisible.load());

                if (cHdr.type == CTRL_MOUSE_EVENT && cHdr.payloadSize == sizeof(MouseEventPayload)) {
                    MouseEventPayload mev = {};
                    if (!RecvAllTcp(clientSock, &mev, sizeof(mev))) break;
                    CryptoEngine::StreamCrypt(reinterpret_cast<uint8_t*>(&mev), sizeof(mev), m_srvSessionKey, 1);
                    m_inputAndClip.InjectMouseEvent(mev, deskRect, blockSelfInput);
                } else if (cHdr.type == CTRL_KEY_EVENT && cHdr.payloadSize == sizeof(KeyEventPayload)) {
                    KeyEventPayload kev = {};
                    if (!RecvAllTcp(clientSock, &kev, sizeof(kev))) break;
                    CryptoEngine::StreamCrypt(reinterpret_cast<uint8_t*>(&kev), sizeof(kev), m_srvSessionKey, 2);
                    m_inputAndClip.InjectKeyEvent(kev, blockSelfInput);
                } else if (cHdr.type == CTRL_RELEASE_ALL_KEYS) {
                    m_inputAndClip.ReleaseAllHeldKeys();
                } else if (cHdr.type == CTRL_REQ_IDR) {
                    m_forceIdrNextFrame = true;
                } else if (cHdr.type == CTRL_PING && cHdr.payloadSize == sizeof(PingPongPayload)) {
                    PingPongPayload ping = {};
                    if (!RecvAllTcp(clientSock, &ping, sizeof(ping))) break;
                    m_srvClientDecodeUs = ping.lastDecodeUs;
                    ControlHeader pongHdr = { MAGIC_CONTROL, CTRL_PONG, sizeof(ping) };
                    std::lock_guard<std::mutex> sendLock(m_srvTcpSendMutex);
                    SendAllTcp(clientSock, &pongHdr, sizeof(pongHdr));
                    SendAllTcp(clientSock, &ping, sizeof(ping));
                } else if (cHdr.type == CTRL_PONG && cHdr.payloadSize == sizeof(PingPongPayload)) {
                    PingPongPayload pong = {};
                    if (!RecvAllTcp(clientSock, &pong, sizeof(pong))) break;
                    m_srvRttUs = (uint32_t)(NowMicros() - pong.timestampUs);
                } else if (cHdr.type == CTRL_CLIPBOARD_DATA && cHdr.payloadSize >= sizeof(ClipboardHeaderPayload)) {
                    ClipboardHeaderPayload clipHdr = {};
                    if (!RecvAllTcp(clientSock, &clipHdr, sizeof(clipHdr))) break;
                    uint32_t rawLen = cHdr.payloadSize - sizeof(ClipboardHeaderPayload);
                    if (rawLen > 0 && rawLen <= MAX_CLIPBOARD_BYTES && rawLen == clipHdr.dataSize) {
                        std::vector<uint8_t> clipData(rawLen);
                        if (!RecvAllTcp(clientSock, clipData.data(), rawLen)) break;
                        CryptoEngine::StreamCrypt(clipData.data(), clipData.size(), m_srvSessionKey, 3);
                        m_inputAndClip.ApplyRemoteClipboard(m_hwndMain, clipHdr.dataType, clipData, clipHdr.sha256);
                    }
                } else if (cHdr.type == CTRL_FILE_START && cHdr.payloadSize == sizeof(FileStartPayload)) {
                    FileStartPayload fStart = {};
                    if (!RecvAllTcp(clientSock, &fStart, sizeof(fStart))) break;
                    CryptoEngine::StreamCrypt(reinterpret_cast<uint8_t*>(&fStart), sizeof(fStart), m_srvSessionKey, 4);
                    std::wstring status;
                    float pct = 0.0f;
                    fileReceiver.OnFileStart(fStart, status, pct);
                    SetFileStatus(true, status, pct);
                } else if (cHdr.type == CTRL_FILE_CHUNK && cHdr.payloadSize > sizeof(FileChunkHeaderPayload)) {
                    FileChunkHeaderPayload chunkHdr = {};
                    if (!RecvAllTcp(clientSock, &chunkHdr, sizeof(chunkHdr))) break;
                    uint32_t dataLen = cHdr.payloadSize - sizeof(FileChunkHeaderPayload);
                    if (dataLen != chunkHdr.chunkSize || dataLen > FILE_CHUNK_SIZE * 2) break;
                    std::vector<uint8_t> chunkData(dataLen);
                    if (!RecvAllTcp(clientSock, chunkData.data(), dataLen)) break;
                    CryptoEngine::StreamCrypt(chunkData.data(), dataLen, m_srvSessionKey, 5 ^ chunkHdr.offset);
                    std::wstring status;
                    float pct = 0.0f;
                    bool notifyUi = false;
                    fileReceiver.OnFileChunk(chunkHdr, chunkData.data(), status, pct, notifyUi);
                    if (notifyUi) SetFileStatus(true, status, pct);
                } else if (cHdr.type == CTRL_FILE_END && cHdr.payloadSize == sizeof(FileEndPayload)) {
                    FileEndPayload fEnd = {};
                    if (!RecvAllTcp(clientSock, &fEnd, sizeof(fEnd))) break;
                    std::wstring status;
                    float pct = 0.0f;
                    fileReceiver.OnFileEnd(fEnd, status, pct);
                    SetFileStatus(true, status, pct);
                } else if (cHdr.payloadSize > 0) {
                    std::vector<uint8_t> skip(std::min<uint32_t>(cHdr.payloadSize, MAX_CLIPBOARD_BYTES));
                    if (!RecvAllTcp(clientSock, skip.data(), skip.size())) break;
                }
            }

            fileReceiver.CloseActiveFile();
            m_inputAndClip.ReleaseAllHeldKeys();
            m_clientAuthorized = false;
            {
                std::lock_guard<std::mutex> lock(m_srvInfoMutex);
                m_connectedClientIp.clear();
            }
            closesocket(clientSock);
            m_srvClientTcp = INVALID_SOCKET;
            if (m_hwndMain) PostMessageW(m_hwndMain, WM_APP_UPDATE_UI, 0, 0);
        }

        SecureZeroMemory(fallbackPassword.data(), fallbackPassword.size());
    }

    void ServerCaptureAndEncodeLoop() {
        CoInitializeEx(nullptr, COINIT_MULTITHREADED);
        SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_HIGHEST);

        DxgiScreenCapturer capturer;
        capturer.Initialize(1920, 1080);

        LowLatencyH264Encoder encoder;
        bool encoderReady = false;
        bool lastPreferHevc = m_preferHevc.load();

        uint32_t frameId = 1, framesInSec = 0;
        uint64_t secTimer = NowMicros(), lastPingUs = 0;

        while (m_serverRunning) {
            if (!m_clientAuthorized) { Sleep(10); continue; }

            uint64_t loopStartUs = NowMicros();
            if (loopStartUs - lastPingUs > 500000 && m_srvClientTcp != INVALID_SOCKET) {
                lastPingUs = loopStartUs;
                PingPongPayload ping = { loopStartUs, 0 };
                ControlHeader pHdr = { MAGIC_CONTROL, CTRL_PING, sizeof(ping) };
                std::lock_guard<std::mutex> sendLock(m_srvTcpSendMutex);
                SendAllTcp(m_srvClientTcp, &pHdr, sizeof(pHdr));
                SendAllTcp(m_srvClientTcp, &ping, sizeof(ping));
            }

            bool needIdr = m_forceIdrNextFrame.load();
            bool wantHevc = m_preferHevc.load();
            ComPtr<ID3D11Texture2D> nv12GpuTex;
            uint32_t capW = 0, capH = 0;

            // Zero-Copy захват: пропускает дубликаты при AccumulatedFrames == 0
            if (!capturer.CaptureGpuNv12(nv12GpuTex, capW, capH, needIdr)) {
                uint64_t now = NowMicros();
                if (now - secTimer >= 1000000ULL) {
                    m_srvFps = framesInSec;
                    framesInSec = 0;
                    secTimer = now;
                    if (m_hwndMain) PostMessageW(m_hwndMain, WM_APP_UPDATE_UI, 0, 0);
                }
                Sleep(1);
                continue;
            }

            if (!encoderReady || encoder.GetWidth() != capW || encoder.GetHeight() != capH || wantHevc != lastPreferHevc) {
                lastPreferHevc = wantHevc;
                encoderReady = encoder.Initialize(capW, capH, 60, capturer.GetDxgiDeviceManager(), wantHevc);
                m_gpuZeroCopyActive = encoder.IsHardwareGpu();
                needIdr = true;
            }
            if (!encoderReady) { Sleep(10); continue; }

            if (needIdr) {
                m_forceIdrNextFrame = false;
                encoder.ForceKeyFrame();
            }

            uint64_t encStartUs = NowMicros();
            std::vector<uint8_t> bitStream;
            bool isKeyFrame = false;
            if (encoder.EncodeGpuFrame(nv12GpuTex.Get(), capturer.GetDevice(), capturer.GetContext(), bitStream, isKeyFrame) &&
                !bitStream.empty()) {
                uint32_t encElapsedUs = (uint32_t)(NowMicros() - encStartUs);
                m_srvEncodeUs = encElapsedUs;

                OutboundEncodedFrame outPkt;
                outPkt.frameId = frameId++;
                outPkt.flags = (isKeyFrame ? VID_FLAG_KEYFRAME : 0) | (encoder.IsHevc() ? VID_FLAG_HEVC : 0);
                outPkt.width = (uint16_t)capW;
                outPkt.height = (uint16_t)capH;
                outPkt.encodeUs = encElapsedUs;
                outPkt.captureQpcUs = loopStartUs;
                outPkt.bitstream = std::move(bitStream);

                {
                    std::lock_guard<std::mutex> qlock(m_netQueueMutex);
                    if (m_netOutQueue.size() >= 2) {
                        m_netOutQueue.clear();
                        m_forceIdrNextFrame = true;
                    }
                    m_netOutQueue.push_back(std::move(outPkt));
                }
                m_netQueueCv.notify_one();
                framesInSec++;
            }

            uint64_t now = NowMicros();
            if (now - secTimer >= 1000000ULL) {
                m_srvFps = framesInSec;
                framesInSec = 0;
                secTimer = now;
                if (m_hwndMain) PostMessageW(m_hwndMain, WM_APP_UPDATE_UI, 0, 0);
            }
        }

        encoder.Shutdown();
        capturer.Shutdown();
        CoUninitialize();
    }

    // ========================================================================
    // КЛИЕНТСКАЯ ЛОГИКА (4MB RING BUFFERS + TCP_NODELAY + НЕБЛОКИРУЮЩИЙ UDP)
    // ========================================================================
    void ScanNetworkForServers() {
        if (m_scanInProgress.exchange(true)) return;
        SendMessageW(m_listHosts, LB_RESETCONTENT, 0, 0);
        {
            std::lock_guard<std::mutex> lock(m_hostsMutex);
            m_discoveredHosts.clear();
        }
        RefreshButtonVisualStates();

        std::thread([this]() {
            SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
            if (s != INVALID_SOCKET) {
                BOOL bcast = TRUE;
                setsockopt(s, SOL_SOCKET, SO_BROADCAST, (const char*)&bcast, sizeof(bcast));
                DWORD timeoutMs = 450;
                setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char*)&timeoutMs, sizeof(timeoutMs));
                DisableUdpConnReset(s);

                std::vector<std::string> bcastTargets;
                DetectRadminVpnIP(&bcastTargets);

                DiscoveryPacket req = { MAGIC_DISCOVERY, 0 };
                for (const auto& addrStr : bcastTargets) {
                    sockaddr_in dst = {};
                    dst.sin_family = AF_INET;
                    dst.sin_port = htons(DISCOVERY_UDP_PORT);
                    inet_pton(AF_INET, addrStr.c_str(), &dst.sin_addr);
                    sendto(s, (const char*)&req, sizeof(req), 0, (sockaddr*)&dst, sizeof(dst));
                }

                uint64_t start = NowMicros();
                while (NowMicros() - start < 600000ULL) {
                    DiscoveryPacket resp = {};
                    sockaddr_in from = {};
                    int fromLen = sizeof(from);
                    int r = recvfrom(s, (char*)&resp, sizeof(resp), 0, (sockaddr*)&from, &fromLen);
                    if (r == sizeof(DiscoveryPacket) && resp.magic == MAGIC_DISCOVERY && resp.isResponse == 1) {
                        char fromIp[INET_ADDRSTRLEN] = {};
                        inet_ntop(AF_INET, &from.sin_addr, fromIp, sizeof(fromIp));

                        DiscoveredHostInfo info;
                        info.name = resp.serverName;
                        info.ip = (resp.serverIp[0] && strcmp(resp.serverIp, "127.0.0.1") != 0) ? resp.serverIp : fromIp;
                        info.port = resp.port;
                        info.width = resp.width;
                        info.height = resp.height;

                        bool exists = false;
                        {
                            std::lock_guard<std::mutex> lock(m_hostsMutex);
                            for (const auto& h : m_discoveredHosts) {
                                if (h.ip == info.ip && h.port == info.port) { exists = true; break; }
                            }
                            if (!exists) m_discoveredHosts.push_back(info);
                        }
                        if (!exists && m_hwndMain) PostMessageW(m_hwndMain, WM_APP_HOST_FOUND, 0, 0);
                    } else if (r <= 0) break;
                }
                closesocket(s);
            }
            m_scanInProgress = false;
            if (m_hwndMain) PostMessageW(m_hwndMain, WM_APP_UPDATE_UI, 0, 0);
        }).detach();
    }

    void ConnectToServer() {
        if (m_clientRunning) return;

        wchar_t wIpBuf[64] = {}, wPortBuf[16] = {}, wPassBuf[128] = {};
        GetWindowTextW(m_editCliIp, wIpBuf, _countof(wIpBuf));
        GetWindowTextW(m_editCliPort, wPortBuf, _countof(wPortBuf));
        GetWindowTextW(m_editCliPass, wPassBuf, _countof(wPassBuf));

        std::string hostIp = WideToUtf8(wIpBuf);
        std::string password = WideToUtf8(wPassBuf);
        SecureZeroMemory(wPassBuf, sizeof(wPassBuf));

        int parsedPort = _wtoi(wPortBuf);
        uint16_t port = (parsedPort > 0 && parsedPort <= 65535) ? (uint16_t)parsedPort : DEFAULT_STREAM_PORT;

        if (hostIp.empty()) {
            SecureZeroMemory(password.data(), password.size());
            MessageBoxW(m_hwndMain, L"Выберите сервер из списка или введите IP-адрес!", L"Внимание", MB_ICONWARNING);
            return;
        }

        SOCKET tcpSock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        ConfigureLowLatencySocket(tcpSock, true, false);

        sockaddr_in srvAddr = {};
        srvAddr.sin_family = AF_INET;
        srvAddr.sin_port = htons(port);
        if (inet_pton(AF_INET, hostIp.c_str(), &srvAddr.sin_addr) <= 0 ||
            connect(tcpSock, (sockaddr*)&srvAddr, sizeof(srvAddr)) == SOCKET_ERROR) {
            closesocket(tcpSock);
            SecureZeroMemory(password.data(), password.size());
            MessageBoxW(m_hwndMain, L"Не удалось подключиться к серверу по TCP!", L"Ошибка подключения", MB_ICONERROR);
            return;
        }

        ConfigureLowLatencySocket(tcpSock, true, true);

        SOCKET udpSock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        ConfigureLowLatencySocket(udpSock, false, true);

        sockaddr_in localUdp = { AF_INET, 0 };
        localUdp.sin_addr.s_addr = INADDR_ANY;
        bind(udpSock, (sockaddr*)&localUdp, sizeof(localUdp));

        sockaddr_in boundUdp = {};
        int boundLen = sizeof(boundUdp);
        getsockname(udpSock, (sockaddr*)&boundUdp, &boundLen);
        uint16_t localUdpPort = ntohs(boundUdp.sin_port);

        ControlHeader cHdr = {};
        AuthChallengePayload chal = {};
        if (!RecvAllTcp(tcpSock, &cHdr, sizeof(cHdr)) || cHdr.magic != MAGIC_CONTROL ||
            cHdr.type != CTRL_AUTH_CHALLENGE || !RecvAllTcp(tcpSock, &chal, sizeof(chal))) {
            closesocket(udpSock);
            closesocket(tcpSock);
            SecureZeroMemory(password.data(), password.size());
            MessageBoxW(m_hwndMain, L"Ошибка протокола рукопожатия!", L"Ошибка", MB_ICONERROR);
            return;
        }

        std::vector<uint8_t> pwdSalt(password.begin(), password.end());
        SecureZeroMemory(password.data(), password.size());
        pwdSalt.insert(pwdSalt.end(), chal.salt, chal.salt + 32);
        uint8_t pwdHash[32] = {};
        CryptoEngine::ComputeSHA256(pwdSalt.data(), pwdSalt.size(), pwdHash);
        SecureZeroMemory(pwdSalt.data(), pwdSalt.size());

        AuthResponsePayload authResp = {};
        CryptoEngine::ComputeHMACSHA256(pwdHash, 32, chal.challenge, 32, authResp.hmac);
        authResp.clientUdpPort = localUdpPort;

        ControlHeader respHdr = { MAGIC_CONTROL, CTRL_AUTH_RESPONSE, sizeof(authResp) };
        SendAllTcp(tcpSock, &respHdr, sizeof(respHdr));
        SendAllTcp(tcpSock, &authResp, sizeof(authResp));

        ControlHeader resHdr = {};
        AuthResultPayload resPayload = {};
        if (!RecvAllTcp(tcpSock, &resHdr, sizeof(resHdr)) || resHdr.type != CTRL_AUTH_RESULT ||
            !RecvAllTcp(tcpSock, &resPayload, sizeof(resPayload)) || !resPayload.authenticated) {
            closesocket(udpSock);
            closesocket(tcpSock);
            SecureZeroMemory(pwdHash, sizeof(pwdHash));
            MessageBoxW(m_hwndMain, L"Неверный пароль доступа!", L"Отказ в доступе", MB_ICONERROR);
            return;
        }

        CryptoEngine::ComputeHMACSHA256(pwdHash, 32, chal.salt, 32, m_cliSessionKey);
        SecureZeroMemory(pwdHash, sizeof(pwdHash));
        m_cliUdpToken = resPayload.udpSessionToken;
        m_cliTcpSock = tcpSock;
        m_cliUdpSock = udpSock;

        PositionViewerWindowAdaptively(chal.screenWidth, chal.screenHeight);
        ShowWindow(m_hwndViewer, SW_SHOW);
        m_viewerVisible = true;
        SetForegroundWindow(m_hwndViewer);
        m_renderer.Initialize(m_hwndViewer);

        m_clientRunning = true;
        RefreshButtonVisualStates();

        m_cliTcpThread = std::thread(&RemoteDesktopApp::ClientTcpControlLoop, this);
        m_cliUdpThread = std::thread(&RemoteDesktopApp::ClientUdpVideoLoop, this, srvAddr);
    }

    void PositionViewerWindowAdaptively(uint32_t remoteW, uint32_t remoteH) {
        if (m_isViewerFullscreen) ToggleViewerFullscreen();
        RECT workArea = {};
        SystemParametersInfoW(SPI_GETWORKAREA, 0, &workArea, 0);
        int maxW = (int)((workArea.right - workArea.left) * 0.88);
        int maxH = (int)((workArea.bottom - workArea.top) * 0.88);

        double aspect = (remoteW > 0 && remoteH > 0) ? ((double)remoteW / remoteH) : (16.0 / 9.0);
        int winW = maxW;
        int winH = (int)(winW / aspect);
        if (winH > maxH) { winH = maxH; winW = (int)(winH * aspect); }

        int posX = workArea.left + ((workArea.right - workArea.left) - winW) / 2;
        int posY = workArea.top + ((workArea.bottom - workArea.top) - winH) / 2;
        SetWindowPos(m_hwndViewer, HWND_TOP, posX, posY, winW, winH, SWP_NOACTIVATE);
    }

    void DisconnectClient() {
        if (!m_clientRunning.exchange(false)) return;
        SendClientReleaseAllKeys();

        if (m_cliTcpSock != INVALID_SOCKET) {
            shutdown(m_cliTcpSock, SD_BOTH);
            closesocket(m_cliTcpSock);
            m_cliTcpSock = INVALID_SOCKET;
        }
        if (m_cliUdpSock != INVALID_SOCKET) {
            closesocket(m_cliUdpSock);
            m_cliUdpSock = INVALID_SOCKET;
        }

        if (m_cliTcpThread.joinable()) m_cliTcpThread.join();
        if (m_cliUdpThread.joinable()) m_cliUdpThread.join();

        m_renderer.Shutdown();
        m_viewerVisible = false;
        if (IsWindow(m_hwndViewer)) ShowWindow(m_hwndViewer, SW_HIDE);
        m_cliFps = 0;
        m_cliEncodeUs = 0;
        m_cliDecodeUs = 0;
        m_cliRttUs = 0;
        RefreshButtonVisualStates();
    }

    void ClientTcpControlLoop() {
        uint64_t lastPingSent = 0;
        FileTransferReceiver fileReceiver;

        while (m_clientRunning) {
            ControlHeader cHdr = {};
            if (!RecvAllTcp(m_cliTcpSock, &cHdr, sizeof(cHdr)) || cHdr.magic != MAGIC_CONTROL) break;

            if (cHdr.type == CTRL_PING && cHdr.payloadSize == sizeof(PingPongPayload)) {
                PingPongPayload ping = {};
                if (!RecvAllTcp(m_cliTcpSock, &ping, sizeof(ping))) break;
                ping.lastDecodeUs = m_cliDecodeUs.load();

                ControlHeader pongHdr = { MAGIC_CONTROL, CTRL_PONG, sizeof(ping) };
                {
                    std::lock_guard<std::mutex> lock(m_cliTcpSendMutex);
                    SendAllTcp(m_cliTcpSock, &pongHdr, sizeof(pongHdr));
                    SendAllTcp(m_cliTcpSock, &ping, sizeof(ping));
                }

                uint64_t now = NowMicros();
                if (now - lastPingSent > 400000) {
                    lastPingSent = now;
                    PingPongPayload cliPing = { now, m_cliDecodeUs.load() };
                    ControlHeader cpHdr = { MAGIC_CONTROL, CTRL_PING, sizeof(cliPing) };
                    std::lock_guard<std::mutex> lock(m_cliTcpSendMutex);
                    SendAllTcp(m_cliTcpSock, &cpHdr, sizeof(cpHdr));
                    SendAllTcp(m_cliTcpSock, &cliPing, sizeof(cliPing));
                }
            } else if (cHdr.type == CTRL_PONG && cHdr.payloadSize == sizeof(PingPongPayload)) {
                PingPongPayload pong = {};
                if (!RecvAllTcp(m_cliTcpSock, &pong, sizeof(pong))) break;
                m_cliRttUs = (uint32_t)(NowMicros() - pong.timestampUs);
            } else if (cHdr.type == CTRL_CLIPBOARD_DATA && cHdr.payloadSize >= sizeof(ClipboardHeaderPayload)) {
                ClipboardHeaderPayload clipHdr = {};
                if (!RecvAllTcp(m_cliTcpSock, &clipHdr, sizeof(clipHdr))) break;
                uint32_t rawLen = cHdr.payloadSize - sizeof(ClipboardHeaderPayload);
                if (rawLen > 0 && rawLen <= MAX_CLIPBOARD_BYTES && rawLen == clipHdr.dataSize) {
                    std::vector<uint8_t> clipData(rawLen);
                    if (!RecvAllTcp(m_cliTcpSock, clipData.data(), rawLen)) break;
                    CryptoEngine::StreamCrypt(clipData.data(), clipData.size(), m_cliSessionKey, 3);
                    m_inputAndClip.ApplyRemoteClipboard(m_hwndMain, clipHdr.dataType, clipData, clipHdr.sha256);
                }
            } else if (cHdr.type == CTRL_FILE_START && cHdr.payloadSize == sizeof(FileStartPayload)) {
                FileStartPayload fStart = {};
                if (!RecvAllTcp(m_cliTcpSock, &fStart, sizeof(fStart))) break;
                CryptoEngine::StreamCrypt(reinterpret_cast<uint8_t*>(&fStart), sizeof(fStart), m_cliSessionKey, 4);
                std::wstring status;
                float pct = 0.0f;
                fileReceiver.OnFileStart(fStart, status, pct);
                SetFileStatus(false, status, pct);
            } else if (cHdr.type == CTRL_FILE_CHUNK && cHdr.payloadSize > sizeof(FileChunkHeaderPayload)) {
                FileChunkHeaderPayload chunkHdr = {};
                if (!RecvAllTcp(m_cliTcpSock, &chunkHdr, sizeof(chunkHdr))) break;
                uint32_t dataLen = cHdr.payloadSize - sizeof(FileChunkHeaderPayload);
                if (dataLen != chunkHdr.chunkSize || dataLen > FILE_CHUNK_SIZE * 2) break;
                std::vector<uint8_t> chunkData(dataLen);
                if (!RecvAllTcp(m_cliTcpSock, chunkData.data(), dataLen)) break;
                CryptoEngine::StreamCrypt(chunkData.data(), dataLen, m_cliSessionKey, 5 ^ chunkHdr.offset);
                std::wstring status;
                float pct = 0.0f;
                bool notifyUi = false;
                fileReceiver.OnFileChunk(chunkHdr, chunkData.data(), status, pct, notifyUi);
                if (notifyUi) SetFileStatus(false, status, pct);
            } else if (cHdr.type == CTRL_FILE_END && cHdr.payloadSize == sizeof(FileEndPayload)) {
                FileEndPayload fEnd = {};
                if (!RecvAllTcp(m_cliTcpSock, &fEnd, sizeof(fEnd))) break;
                std::wstring status;
                float pct = 0.0f;
                fileReceiver.OnFileEnd(fEnd, status, pct);
                SetFileStatus(false, status, pct);
            } else if (cHdr.payloadSize > 0) {
                std::vector<uint8_t> skip(std::min<uint32_t>(cHdr.payloadSize, MAX_CLIPBOARD_BYTES));
                if (!RecvAllTcp(m_cliTcpSock, skip.data(), skip.size())) break;
            }
        }

        fileReceiver.CloseActiveFile();
        if (m_clientRunning && m_hwndMain) PostMessageW(m_hwndMain, WM_APP_CLIENT_LOST, 0, 0);
    }

    void ClientUdpVideoLoop(sockaddr_in srvUdpAddr) {
        CoInitializeEx(nullptr, COINIT_MULTITHREADED);
        SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_TIME_CRITICAL);
        DWORD mmcssIdx = 0;
        HANDLE hMmcss = AvSetMmThreadCharacteristicsW(L"Games", &mmcssIdx);

        #pragma pack(push, 1)
        struct UdpHello { uint32_t magic; uint64_t token; } hello = { MAGIC_VIDEO, m_cliUdpToken };
        #pragma pack(pop)
        for (int i = 0; i < 4; ++i) {
            sendto(m_cliUdpSock, (const char*)&hello, sizeof(hello), 0, (sockaddr*)&srvUdpAddr, sizeof(srvUdpAddr));
        }

        LowLatencyH264Decoder decoder;
        DecodedNv12Frame decodedFrame;

        struct FrameReassembly {
            uint32_t frameId = 0;
            uint16_t totalChunks = 0, receivedChunks = 0;
            uint8_t  flags = 0;
            uint16_t width = 0, height = 0;
            uint32_t encodeUs = 0;
            std::vector<bool> chunkMask;
            std::vector<uint8_t> buffer;
        } currentFrame;

        uint8_t recvBuf[2048];
        uint32_t expectedFrameId = 0, fpsCounter = 0;
        bool waitingForKeyframe = true;
        uint64_t fpsTimer = NowMicros(), lastHelloUs = NowMicros();

        auto SendFastUdpPli = [&](uint32_t fid) {
            UdpPliPacket pli = { MAGIC_VIDEO_PLI, m_cliUdpToken, fid };
            sendto(m_cliUdpSock, (const char*)&pli, sizeof(pli), 0, (sockaddr*)&srvUdpAddr, sizeof(srvUdpAddr));
            RequestServerKeyframe();
        };

        while (m_clientRunning) {
            sockaddr_in from = {};
            int fromLen = sizeof(from);
            int r = recvfrom(m_cliUdpSock, (char*)recvBuf, sizeof(recvBuf), 0, (sockaddr*)&from, &fromLen);

            uint64_t now = NowMicros();
            if (r <= 0) {
                if (WSAGetLastError() == WSAEWOULDBLOCK) {
                    WaitSocketReady(m_cliUdpSock, false, 120);
                }
                now = NowMicros();
                if (now - lastHelloUs > 350000ULL) {
                    lastHelloUs = now;
                    sendto(m_cliUdpSock, (const char*)&hello, sizeof(hello), 0, (sockaddr*)&srvUdpAddr, sizeof(srvUdpAddr));
                    if (waitingForKeyframe) SendFastUdpPli(expectedFrameId);
                }
                continue;
            }

            if (r < (int)sizeof(UdpVideoHeader)) continue;
            const auto* hdr = reinterpret_cast<const UdpVideoHeader*>(recvBuf);
            if (hdr->magic != MAGIC_VIDEO || hdr->sessionToken != m_cliUdpToken) continue;
            if (hdr->chunkIdx >= hdr->totalChunks || hdr->totalChunks == 0) continue;
            if (r < (int)(sizeof(UdpVideoHeader) + hdr->payloadSize)) continue;

            if (hdr->frameId != currentFrame.frameId) {
                if (currentFrame.frameId != 0 && currentFrame.receivedChunks < currentFrame.totalChunks) {
                    waitingForKeyframe = true;
                    SendFastUdpPli(currentFrame.frameId);
                }
                currentFrame.frameId = hdr->frameId;
                currentFrame.totalChunks = hdr->totalChunks;
                currentFrame.receivedChunks = 0;
                currentFrame.flags = hdr->flags;
                currentFrame.width = hdr->width;
                currentFrame.height = hdr->height;
                currentFrame.encodeUs = hdr->encodeUs;
                currentFrame.chunkMask.assign(hdr->totalChunks, false);
                currentFrame.buffer.resize((size_t)hdr->totalChunks * MAX_UDP_PAYLOAD);
            }

            if (!currentFrame.chunkMask[hdr->chunkIdx]) {
                currentFrame.chunkMask[hdr->chunkIdx] = true;
                currentFrame.receivedChunks++;

                size_t dstOffset = (size_t)hdr->chunkIdx * MAX_UDP_PAYLOAD;
                memcpy(currentFrame.buffer.data() + dstOffset, recvBuf + sizeof(UdpVideoHeader), hdr->payloadSize);
                if (hdr->chunkIdx == hdr->totalChunks - 1) {
                    currentFrame.buffer.resize(dstOffset + hdr->payloadSize);
                }
            }

            if (currentFrame.receivedChunks == currentFrame.totalChunks) {
                bool isIdr = (currentFrame.flags & VID_FLAG_KEYFRAME) != 0;
                bool isHevc = (currentFrame.flags & VID_FLAG_HEVC) != 0;
                if (!isIdr && expectedFrameId != 0 && currentFrame.frameId != expectedFrameId) {
                    waitingForKeyframe = true;
                    SendFastUdpPli(currentFrame.frameId);
                }

                if (isIdr || !waitingForKeyframe) {
                    waitingForKeyframe = false;
                    expectedFrameId = currentFrame.frameId + 1;
                    m_cliEncodeUs = currentFrame.encodeUs;

                    uint64_t decStart = NowMicros();
                    if (decoder.DecodeAccessUnit(currentFrame.buffer.data(), currentFrame.buffer.size(),
                                                 currentFrame.width, currentFrame.height, isHevc, decodedFrame)) {
                        m_cliDecodeUs = (uint32_t)(NowMicros() - decStart);
                        m_renderer.RenderFrame(decodedFrame);
                        fpsCounter++;
                    } else {
                        waitingForKeyframe = true;
                        SendFastUdpPli(currentFrame.frameId);
                    }
                } else {
                    SendFastUdpPli(currentFrame.frameId);
                }
                currentFrame.frameId = 0;
            }

            if (now - fpsTimer >= 1000000ULL) {
                m_cliFps = fpsCounter;
                fpsCounter = 0;
                fpsTimer = now;
                if (m_hwndMain) PostMessageW(m_hwndMain, WM_APP_UPDATE_UI, 0, 0);
            }
        }

        if (hMmcss) AvRevertMmThreadCharacteristics(hMmcss);
        CoUninitialize();
    }

    void RequestServerKeyframe() {
        if (!m_clientRunning || m_cliTcpSock == INVALID_SOCKET) return;
        uint64_t now = NowMicros();
        if (now - m_lastIdrReqUs < 100000ULL) return;
        m_lastIdrReqUs = now;
        ControlHeader hdr = { MAGIC_CONTROL, CTRL_REQ_IDR, 0 };
        std::lock_guard<std::mutex> lock(m_cliTcpSendMutex);
        SendAllTcp(m_cliTcpSock, &hdr, sizeof(hdr));
    }

    void SendClientMouseEvent(int clientX, int clientY, int wheelDelta, uint32_t buttonFlags) {
        if (!m_clientRunning || m_cliTcpSock == INVALID_SOCKET) return;
        float normX = 0.0f, normY = 0.0f;
        if (!m_renderer.MapWindowPointToNormalized(clientX, clientY, normX, normY)) return;

        MouseEventPayload ev = { normX, normY, 0, 0, wheelDelta, buttonFlags };
        CryptoEngine::StreamCrypt(reinterpret_cast<uint8_t*>(&ev), sizeof(ev), m_cliSessionKey, 1);
        ControlHeader hdr = { MAGIC_CONTROL, CTRL_MOUSE_EVENT, sizeof(ev) };
        std::lock_guard<std::mutex> lock(m_cliTcpSendMutex);
        SendAllTcp(m_cliTcpSock, &hdr, sizeof(hdr));
        SendAllTcp(m_cliTcpSock, &ev, sizeof(ev));
    }

    void SendClientKeyEvent(uint16_t scanCode, uint16_t vKey, bool isDown, bool isExtended) {
        if (!m_clientRunning || m_cliTcpSock == INVALID_SOCKET) return;
        KeyEventPayload ev = { scanCode, vKey, (uint8_t)(isDown ? 1 : 0), (uint8_t)(isExtended ? 1 : 0) };
        CryptoEngine::StreamCrypt(reinterpret_cast<uint8_t*>(&ev), sizeof(ev), m_cliSessionKey, 2);
        ControlHeader hdr = { MAGIC_CONTROL, CTRL_KEY_EVENT, sizeof(ev) };
        std::lock_guard<std::mutex> lock(m_cliTcpSendMutex);
        SendAllTcp(m_cliTcpSock, &hdr, sizeof(hdr));
        SendAllTcp(m_cliTcpSock, &ev, sizeof(ev));
    }

    void SendClientReleaseAllKeys() {
        if (!m_clientRunning || m_cliTcpSock == INVALID_SOCKET) return;
        ControlHeader hdr = { MAGIC_CONTROL, CTRL_RELEASE_ALL_KEYS, 0 };
        std::lock_guard<std::mutex> lock(m_cliTcpSendMutex);
        SendAllTcp(m_cliTcpSock, &hdr, sizeof(hdr));
    }

    void BroadcastLocalClipboardChange() {
        uint8_t fmt = 0;
        std::vector<uint8_t> data;
        uint8_t hash[32] = {};
        if (!m_inputAndClip.CaptureClipboardIfChanged(m_hwndMain, fmt, data, hash)) return;

        ClipboardHeaderPayload clipHdr = { fmt };
        memcpy(clipHdr.sha256, hash, 32);
        clipHdr.dataSize = (uint32_t)data.size();
        ControlHeader hdr = { MAGIC_CONTROL, CTRL_CLIPBOARD_DATA, (uint32_t)(sizeof(clipHdr) + data.size()) };

        if (m_serverRunning && m_clientAuthorized && m_srvClientTcp != INVALID_SOCKET) {
            std::vector<uint8_t> encData = data;
            CryptoEngine::StreamCrypt(encData.data(), encData.size(), m_srvSessionKey, 3);
            std::lock_guard<std::mutex> lock(m_srvTcpSendMutex);
            SendAllTcp(m_srvClientTcp, &hdr, sizeof(hdr));
            SendAllTcp(m_srvClientTcp, &clipHdr, sizeof(clipHdr));
            SendAllTcp(m_srvClientTcp, encData.data(), encData.size());
        }
        if (m_clientRunning && m_cliTcpSock != INVALID_SOCKET) {
            std::vector<uint8_t> encData = data;
            CryptoEngine::StreamCrypt(encData.data(), encData.size(), m_cliSessionKey, 3);
            std::lock_guard<std::mutex> lock(m_cliTcpSendMutex);
            SendAllTcp(m_cliTcpSock, &hdr, sizeof(hdr));
            SendAllTcp(m_cliTcpSock, &clipHdr, sizeof(clipHdr));
            SendAllTcp(m_cliTcpSock, encData.data(), encData.size());
        }
    }

    void ToggleViewerFullscreen() {
        if (!m_hwndViewer) return;
        DWORD style = GetWindowLongW(m_hwndViewer, GWL_STYLE);
        if (!m_isViewerFullscreen) {
            GetWindowPlacement(m_hwndViewer, &m_viewerPrevPlacement);
            HMONITOR hMon = MonitorFromWindow(m_hwndViewer, MONITOR_DEFAULTTONEAREST);
            MONITORINFO mi = { sizeof(mi) };
            GetMonitorInfoW(hMon, &mi);
            SetWindowLongW(m_hwndViewer, GWL_STYLE, style & ~WS_OVERLAPPEDWINDOW);
            SetWindowPos(m_hwndViewer, HWND_TOP, mi.rcMonitor.left, mi.rcMonitor.top,
                         mi.rcMonitor.right - mi.rcMonitor.left, mi.rcMonitor.bottom - mi.rcMonitor.top,
                         SWP_NOOWNERZORDER | SWP_FRAMECHANGED);
            m_isViewerFullscreen = true;
        } else {
            SetWindowLongW(m_hwndViewer, GWL_STYLE, style | WS_OVERLAPPEDWINDOW);
            SetWindowPlacement(m_hwndViewer, &m_viewerPrevPlacement);
            SetWindowPos(m_hwndViewer, nullptr, 0, 0, 0, 0,
                         SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOOWNERZORDER | SWP_FRAMECHANGED);
            m_isViewerFullscreen = false;
        }
    }

    // ========================================================================
    // АДАПТИВНАЯ КОМПОНОВКА, ВКЛАДКА "SECURITY & STARTUP" И КНОПКИ МЕНЮ
    // ========================================================================
    void InitCanvasWidgets() {
        m_buttons[0] = { IDC_BTN_SRV_TOGGLE,   {}, L"Запустить сервер",                  BTN_VAR_PRIMARY_GREEN, true };
        m_buttons[1] = { IDC_BTN_SRV_TRAY,     {}, L"Свернуть в трей",                   BTN_VAR_SECONDARY,     true };
        m_buttons[2] = { IDC_BTN_SRV_SENDFILE, {}, L"Отправить файл клиенту...",         BTN_VAR_SECONDARY,     false };
        m_buttons[3] = { IDC_BTN_CLI_SCAN,     {}, L"Поиск серверов в сети Radmin VPN",  BTN_VAR_SECONDARY,     true };
        m_buttons[4] = { IDC_BTN_CLI_CONNECT,  {}, L"Подключиться",                      BTN_VAR_PRIMARY_BLUE,  true };
        m_buttons[5] = { IDC_BTN_CLI_SENDFILE, {}, L"Отправить файл...",                 BTN_VAR_SECONDARY,     false };
        m_buttons[6] = { IDC_TAB_HOST_STREAM,  {}, L"Трансляция",                        BTN_VAR_PRIMARY_BLUE,  true };
        m_buttons[7] = { IDC_TAB_HOST_SEC,     {}, L"Безопасность и Автозапуск",         BTN_VAR_SECONDARY,     true };
        m_buttons[8] = { IDC_BTN_SEC_APPLY,    {}, L"Сохранить и применить (DPAPI)",     BTN_VAR_PRIMARY_GREEN, true };

        m_autoMinToggle.label   = L"Сворачивать панель при подключении клиента";
        m_autoMinToggle.checked = false;
        m_autoMinToggle.knobT   = 0.0f;

        m_autoStartToggle.label   = L"Запускать хост автоматически с Windows (Service)";
        m_autoStartToggle.checked = false;
        m_autoStartToggle.knobT   = 0.0f;

        m_hevcToggle.label   = L"Предпочитать аппаратный кодек HEVC (H.265)";
        m_hevcToggle.checked = false;
        m_hevcToggle.knobT   = 0.0f;

        RefreshButtonVisualStates();
    }

    void SwitchHostTab(int tabIdx) {
        m_hostActiveTab = (tabIdx == 1) ? 1 : 0;
        m_secStatusText.clear();

        int showStream = (m_hostActiveTab == 0) ? SW_SHOW : SW_HIDE;
        int showSec    = (m_hostActiveTab == 1) ? SW_SHOW : SW_HIDE;
        if (IsWindow(m_editSrvName))   ShowWindow(m_editSrvName, showStream);
        if (IsWindow(m_editSrvPass))   ShowWindow(m_editSrvPass, showStream);
        if (IsWindow(m_editSrvPort))   ShowWindow(m_editSrvPort, showStream);
        if (IsWindow(m_editSecCurPin)) ShowWindow(m_editSecCurPin, showSec);
        if (IsWindow(m_editSecConnPw)) ShowWindow(m_editSecConnPw, showSec);
        if (IsWindow(m_editSecNewPin)) ShowWindow(m_editSecNewPin, showSec);

        RefreshButtonVisualStates();
        RelayoutMainWindow();
    }

    void ApplySecurityTabChanges() {
        LoadPersistentConfigIntoState();
        wchar_t curPin[128] = {}, newConnPw[128] = {}, newCtrlPin[128] = {};
        int curLen  = GetWindowTextW(m_editSecCurPin, curPin, _countof(curPin));
        int connLen = GetWindowTextW(m_editSecConnPw, newConnPw, _countof(newConnPw));
        int newLen  = GetWindowTextW(m_editSecNewPin, newCtrlPin, _countof(newCtrlPin));

        if (m_configLoaded && (curLen < 1 || !VerifyRuntimeSessionPin(curPin, (size_t)curLen))) {
            m_secStatusOk = false;
            m_secStatusText = L"Ошибка: неверный текущий пароль управления сессией!";
            SetWindowTextW(m_editSecCurPin, L"");
            SetFocus(m_editSecCurPin);
            SecureZeroMemory(curPin, sizeof(curPin));
            SecureZeroMemory(newConnPw, sizeof(newConnPw));
            SecureZeroMemory(newCtrlPin, sizeof(newCtrlPin));
            return;
        }

        if (connLen < 1) {
            m_secStatusOk = false;
            m_secStatusText = L"Укажите непустой пароль подключения зрителя!";
            SecureZeroMemory(curPin, sizeof(curPin));
            SecureZeroMemory(newConnPw, sizeof(newConnPw));
            SecureZeroMemory(newCtrlPin, sizeof(newCtrlPin));
            return;
        }

        bool wantAutoStart = m_autoStartToggle.checked;
        bool wantHevc = m_hevcToggle.checked;
        const wchar_t* ctrlToStore = (newLen > 0) ? newCtrlPin : (!m_configLoaded ? curPin : nullptr);
        size_t ctrlToStoreLen = (newLen > 0) ? (size_t)newLen : (!m_configLoaded ? (size_t)curLen : 0);

        if (!SaveNewCredentialsToDpapi(newConnPw, ctrlToStore, ctrlToStoreLen, wantAutoStart, wantHevc)) {
            m_secStatusOk = false;
            m_secStatusText = L"Ошибка сохранения DPAPI config.dat!";
        } else {
            bool scmOk = ServiceManagerHelper::ApplyServiceStartupMode(wantAutoStart, m_hwndMain);
            if (m_remoteServiceAttached.load()) {
                IpcResponsePacket resp = {};
                SendIpcRequest(IPC_CMD_RELOAD_CONFIG, (newLen > 0) ? newCtrlPin : curPin, resp, 1000);
            }
            SyncUiControlsFromConfig();
            SetWindowTextW(m_editSecCurPin, L"");
            SetWindowTextW(m_editSecNewPin, L"");
            m_secStatusOk = true;
            m_secStatusText = scmOk
                ? L"Сохранено в config.dat (DPAPI) · Служба Windows обновлена!"
                : L"Сохранено в config.dat (DPAPI) · Для SCM требуются права администратора.";
        }

        SecureZeroMemory(curPin, sizeof(curPin));
        SecureZeroMemory(newConnPw, sizeof(newConnPw));
        SecureZeroMemory(newCtrlPin, sizeof(newCtrlPin));
    }

    void RefreshButtonVisualStates() {
        bool srvRun   = m_serverRunning.load();
        bool srvAuth  = m_clientAuthorized.load();
        bool cliRun   = m_clientRunning.load();
        bool scanning = m_scanInProgress.load();
        bool onStreamTab = (m_hostActiveTab == 0);

        m_buttons[0].text    = srvRun ? L"Остановить сервер" : L"Запустить сервер";
        m_buttons[0].variant = srvRun ? BTN_VAR_DANGER : BTN_VAR_PRIMARY_GREEN;
        m_buttons[0].enabled = onStreamTab;

        m_buttons[1].enabled = onStreamTab;
        m_buttons[2].enabled = onStreamTab && (srvRun && srvAuth && !m_remoteServiceAttached.load());
        m_buttons[2].variant = (srvRun && srvAuth && !m_remoteServiceAttached.load()) ? BTN_VAR_PRIMARY_BLUE : BTN_VAR_SECONDARY;

        m_buttons[3].text    = scanning ? L"Поиск серверов в сети..." : L"Поиск серверов в сети Radmin VPN";
        m_buttons[3].enabled = !scanning;

        m_buttons[4].text    = cliRun ? L"Отключиться" : L"Подключиться";
        m_buttons[4].variant = cliRun ? BTN_VAR_DANGER : BTN_VAR_PRIMARY_BLUE;

        m_buttons[5].enabled = cliRun;
        m_buttons[5].variant = cliRun ? BTN_VAR_PRIMARY_BLUE : BTN_VAR_SECONDARY;

        m_buttons[6].variant = (m_hostActiveTab == 0) ? BTN_VAR_PRIMARY_BLUE : BTN_VAR_SECONDARY;
        m_buttons[7].variant = (m_hostActiveTab == 1) ? BTN_VAR_PRIMARY_BLUE : BTN_VAR_SECONDARY;
        m_buttons[8].enabled = !onStreamTab;

        UpdateViewerTitle();
    }

    void UpdateViewerTitle() {
        if (!m_clientRunning || !IsWindow(m_hwndViewer)) return;
        std::wstringstream titleSs;
        titleSs << L"Radmin Ultra-Low Latency Viewer — FPS: " << m_cliFps.load()
                << L" | Enc: " << std::fixed << std::setprecision(1) << (m_cliEncodeUs.load() / 1000.0) << L"ms"
                << L" | Dec: " << (m_cliDecodeUs.load() / 1000.0) << L"ms"
                << L" | RTT: " << (m_cliRttUs.load() / 1000.0) << L"ms"
                << L" | [Ctrl+Alt+F - Полный экран | Drag&Drop файла]";
        SetWindowTextW(m_hwndViewer, titleSs.str().c_str());
    }

    void UpdateFontsForDpi(UINT dpi) {
        int editH = -MulDiv(10, dpi, 72);
        int listH = -MulDiv(9, dpi, 72);
        HFONT newEditFont = CreateFontW(editH, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                                        DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                                        CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_SWISS, L"Segoe UI");
        HFONT newListFont = CreateFontW(listH, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                                        DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                                        CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_SWISS, L"Segoe UI");
        HFONT newListBold = CreateFontW(listH, 0, 0, 0, FW_SEMIBOLD, FALSE, FALSE, FALSE,
                                        DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                                        CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_SWISS, L"Segoe UI");

        HWND edits[] = {
            m_editSrvName, m_editSrvPass, m_editSrvPort,
            m_editSecCurPin, m_editSecConnPw, m_editSecNewPin,
            m_editCliIp, m_editCliPort, m_editCliPass
        };
        for (HWND h : edits) if (h) SendMessageW(h, WM_SETFONT, (WPARAM)newEditFont, TRUE);
        if (m_listHosts) {
            SendMessageW(m_listHosts, WM_SETFONT, (WPARAM)newListFont, TRUE);
            SendMessageW(m_listHosts, LB_SETITEMHEIGHT, 0, MulDiv(28, dpi, 96));
        }

        if (m_hEditFont) DeleteObject(m_hEditFont);
        if (m_hListFont) DeleteObject(m_hListFont);
        if (m_hListFontBold) DeleteObject(m_hListFontBold);
        m_hEditFont = newEditFont;
        m_hListFont = newListFont;
        m_hListFontBold = newListBold;
        m_mainCanvas.UpdateFontsForDpi(dpi);
    }

    void RelayoutMainWindow() {
        if (!m_hwndMain || !m_editSrvName) return;
        RECT rc = {};
        GetClientRect(m_hwndMain, &rc);
        int cw = rc.right - rc.left, ch = rc.bottom - rc.top;
        if (cw <= 50 || ch <= 50) return;

        UINT dpi = GetDpiForWindow(m_hwndMain);
        auto S = [&](int v) { return (float)MulDiv(v, dpi, 96); };
        auto Si = [&](int v) { return MulDiv(v, dpi, 96); };

        float headerH = S(62);
        m_headerRect = D2D1::RectF(0.0f, 0.0f, (float)cw, headerH);

        float margin = S(16);
        float gap = S(16);
        float colW = ((float)cw - margin * 2.0f - gap) * 0.5f;
        float cardTop = headerH + S(14);
        float cardH = (float)ch - cardTop - margin;
        float leftX = margin;
        float rightX = margin + colW + gap;
        float pad = S(18);
        float sw = colW - pad * 2.0f;

        m_srvCardRect = D2D1::RectF(leftX, cardTop, leftX + colW, cardTop + cardH);
        m_cliCardRect = D2D1::RectF(rightX, cardTop, rightX + colW, cardTop + cardH);

        int editInsetX = Si(9);
        int editInsetY = Si(6);
        float rowH = S(31);
        float rowStep = S(38);
        float btnH = S(33);

        HDWP hdwp = BeginDeferWindowPos(12);
        auto PlaceInput = [&](size_t idx, HWND hEdit, const std::wstring& lbl,
                              float x, float y, float lblW, float boxW) {
            m_inputFrames[idx].hwnd = hEdit;
            m_inputFrames[idx].label = lbl;
            m_inputFrames[idx].labelRect = D2D1::RectF(x, y, x + lblW, y + rowH);
            float bx = x + lblW + S(8);
            m_inputFrames[idx].rect = D2D1::RectF(bx, y, bx + boxW, y + rowH);
            if (hEdit) {
                hdwp = DeferWindowPos(hdwp, hEdit, nullptr,
                    (int)bx + editInsetX, (int)y + editInsetY,
                    std::max(10, (int)boxW - editInsetX * 2),
                    std::max(10, (int)rowH - editInsetY * 2),
                    SWP_NOZORDER | SWP_NOACTIVATE);
            }
        };

        // --- ЛЕВАЯ КАРТОЧКА: СЕРВЕР + ПЕРЕКЛЮЧАТЕЛЬ ВКЛАДОК ---
        float sx = leftX + pad;
        float sy = cardTop + S(48);
        float tabGap = S(8);
        float tab1W = sw * 0.36f;
        float tab2W = sw - tab1W - tabGap;
        float tabH = S(28);
        m_buttons[6].rect = D2D1::RectF(sx, sy, sx + tab1W, sy + tabH);
        m_buttons[7].rect = D2D1::RectF(sx + tab1W + tabGap, sy, sx + sw, sy + tabH);
        sy += tabH + S(12);

        float srvLblW = std::min(S(172), sw * 0.46f);
        float srvBoxW = sw - srvLblW - S(8);
        float toggleH = S(23);
        float trackW = S(38), trackH = S(19);

        float streamY = sy;
        PlaceInput(0, m_editSrvName, L"Имя машины / сервера:", sx, streamY, srvLblW, srvBoxW); streamY += rowStep;
        PlaceInput(1, m_editSrvPass, L"Пароль зрителя (DPAPI):", sx, streamY, srvLblW, srvBoxW); streamY += rowStep;
        PlaceInput(2, m_editSrvPort, L"Порт (TCP + UDP):",     sx, streamY, srvLblW, srvBoxW); streamY += rowStep;

        m_autoMinToggle.hitRect = D2D1::RectF(sx, streamY, sx + sw, streamY + toggleH);
        m_autoMinToggle.trackRect = D2D1::RectF(sx, streamY + (toggleH - trackH) * 0.5f,
                                                sx + trackW, streamY + (toggleH + trackH) * 0.5f);
        streamY += toggleH + S(10);

        float halfW = (sw - S(10)) * 0.5f;
        m_buttons[0].rect = D2D1::RectF(sx, streamY, sx + halfW, streamY + btnH);
        m_buttons[1].rect = D2D1::RectF(sx + halfW + S(10), streamY, sx + sw, streamY + btnH);
        streamY += btnH + S(9);

        m_buttons[2].rect = D2D1::RectF(sx, streamY, sx + sw, streamY + btnH);
        streamY += btnH + S(12);

        // Вкладка 2: Security & Startup
        float secY = sy;
        PlaceInput(6, m_editSecCurPin, L"Текущий пароль сессии:", sx, secY, srvLblW, srvBoxW); secY += rowStep;
        PlaceInput(7, m_editSecConnPw, L"Новый пароль зрителя:",  sx, secY, srvLblW, srvBoxW); secY += rowStep;
        PlaceInput(8, m_editSecNewPin, L"Новый пароль сессии:",   sx, secY, srvLblW, srvBoxW); secY += rowStep;

        m_autoStartToggle.hitRect = D2D1::RectF(sx, secY, sx + sw, secY + toggleH);
        m_autoStartToggle.trackRect = D2D1::RectF(sx, secY + (toggleH - trackH) * 0.5f,
                                                  sx + trackW, secY + (toggleH + trackH) * 0.5f);
        secY += toggleH + S(6);

        m_hevcToggle.hitRect = D2D1::RectF(sx, secY, sx + sw, secY + toggleH);
        m_hevcToggle.trackRect = D2D1::RectF(sx, secY + (toggleH - trackH) * 0.5f,
                                             sx + trackW, secY + (toggleH + trackH) * 0.5f);
        secY += toggleH + S(10);

        m_buttons[8].rect = D2D1::RectF(sx, secY, sx + sw, secY + btnH);
        secY += btnH + S(26);

        float statusTop = (m_hostActiveTab == 0) ? streamY : secY;
        m_srvStatusBoxRect = D2D1::RectF(sx, statusTop, sx + sw, std::max(statusTop + S(64), cardTop + cardH - pad));

        // --- ПРАВАЯ КАРТОЧКА: КЛИЕНТ ---
        float cx = rightX + pad;
        float cy = cardTop + S(52);
        m_buttons[3].rect = D2D1::RectF(cx, cy, cx + sw, cy + S(32));
        cy += S(42);

        float reservedCliBottom = rowStep * 2.0f + btnH + S(14) + S(86) + pad;
        float listH = std::max(S(68), (cardTop + cardH) - cy - reservedCliBottom);
        m_listFrameRect = D2D1::RectF(cx, cy, cx + sw, cy + listH);
        if (m_listHosts) {
            int listPad = Si(4);
            hdwp = DeferWindowPos(hdwp, m_listHosts, nullptr,
                (int)cx + listPad, (int)cy + listPad,
                std::max(10, (int)sw - listPad * 2), std::max(10, (int)listH - listPad * 2),
                SWP_NOZORDER | SWP_NOACTIVATE);
        }
        cy += listH + S(12);

        float cliLblW = std::min(S(130), sw * 0.34f);
        float portBoxW = S(76);
        float ipBoxW = sw - cliLblW - portBoxW - S(16);
        PlaceInput(3, m_editCliIp, L"IP и порт хоста:", cx, cy, cliLblW, ipBoxW);

        float portX = cx + cliLblW + S(8) + ipBoxW + S(8);
        m_inputFrames[4].hwnd = m_editCliPort;
        m_inputFrames[4].label.clear();
        m_inputFrames[4].rect = D2D1::RectF(portX, cy, portX + portBoxW, cy + rowH);
        if (m_editCliPort) {
            hdwp = DeferWindowPos(hdwp, m_editCliPort, nullptr,
                (int)portX + editInsetX, (int)cy + editInsetY,
                std::max(10, (int)portBoxW - editInsetX * 2),
                std::max(10, (int)rowH - editInsetY * 2),
                SWP_NOZORDER | SWP_NOACTIVATE);
        }
        cy += rowStep;

        PlaceInput(5, m_editCliPass, L"Пароль сервера:", cx, cy, cliLblW, sw - cliLblW - S(8));
        cy += rowStep;

        float cliHalfW = (sw - S(10)) * 0.5f;
        m_buttons[4].rect = D2D1::RectF(cx, cy, cx + cliHalfW, cy + btnH);
        m_buttons[5].rect = D2D1::RectF(cx + cliHalfW + S(10), cy, cx + sw, cy + btnH);
        cy += btnH + S(14);

        m_cliStatusBoxRect = D2D1::RectF(cx, cy, cx + sw, std::max(cy + S(70), cardTop + cardH - pad));

        EndDeferWindowPos(hdwp);
        InvalidateRect(m_hwndMain, nullptr, FALSE);
    }

    bool IsMainButtonVisible(int id) const {
        if (id == IDC_BTN_SRV_TOGGLE || id == IDC_BTN_SRV_TRAY || id == IDC_BTN_SRV_SENDFILE)
            return m_hostActiveTab == 0;
        if (id == IDC_BTN_SEC_APPLY)
            return m_hostActiveTab == 1;
        return true;
    }

    int HitTestMainButton(POINT pt) const {
        for (const auto& b : m_buttons) {
            if (!IsMainButtonVisible(b.id)) continue;
            if (b.enabled && pt.x >= b.rect.left && pt.x <= b.rect.right &&
                pt.y >= b.rect.top && pt.y <= b.rect.bottom) {
                return b.id;
            }
        }
        return -1;
    }

    int HitTestMainToggle(POINT pt) const {
        auto InRect = [&](const D2D1_RECT_F& r) {
            return pt.x >= r.left && pt.x <= r.right && pt.y >= r.top && pt.y <= r.bottom;
        };
        if (m_hostActiveTab == 0) {
            if (InRect(m_autoMinToggle.hitRect)) return 0;
        } else {
            if (InRect(m_autoStartToggle.hitRect)) return 1;
            if (InRect(m_hevcToggle.hitRect)) return 2;
        }
        return -1;
    }

    void OnMainCanvasButtonClick(int id) {
        switch (id) {
        case IDC_TAB_HOST_STREAM:
            SwitchHostTab(0);
            break;
        case IDC_TAB_HOST_SEC:
            SwitchHostTab(1);
            break;
        case IDC_BTN_SEC_APPLY:
            ApplySecurityTabChanges();
            break;
        case IDC_BTN_SRV_TOGGLE:
            if (!m_serverRunning) StartServerWithPinPrompt();
            else                  RequestAuthenticatedStopServer();
            break;
        case IDC_BTN_SRV_TRAY:
            ShowInTray(true);
            break;
        case IDC_BTN_SRV_SENDFILE:
            PromptAndSendFile(true);
            break;
        case IDC_BTN_CLI_SCAN:
            ScanNetworkForServers();
            break;
        case IDC_BTN_CLI_CONNECT:
            if (!m_clientRunning) ConnectToServer(); else DisconnectClient();
            break;
        case IDC_BTN_CLI_SENDFILE:
            PromptAndSendFile(false);
            break;
        }
    }

    void DrawToggleSwitch(D2DOffscreenTarget& target, ID2D1DCRenderTarget* rt, const CanvasToggle& tgl, float scale) {
        const auto& tr = tgl.trackRect;
        float r = (tr.bottom - tr.top) * 0.5f;
        D2D1_COLOR_F trackCol = LerpColor(HexColor(0x1E293B), HexColor(0x10B981), tgl.knobT);
        D2D1_COLOR_F trackBdr = LerpColor(HexColor(0x334155), HexColor(0x34D399, 0.7f), tgl.knobT);
        rt->FillRoundedRectangle(D2D1::RoundedRect(tr, r, r), target.Brush(trackCol));
        rt->DrawRoundedRectangle(D2D1::RoundedRect(tr, r, r), target.Brush(trackBdr), 1.0f * scale);

        float knobR = r - 3.0f * scale;
        float minX = tr.left + r;
        float maxX = tr.right - r;
        float knobX = minX + (maxX - minX) * tgl.knobT;
        float knobY = (tr.top + tr.bottom) * 0.5f;
        rt->FillEllipse(D2D1::Ellipse(D2D1::Point2F(knobX, knobY), knobR, knobR),
                        target.Brush(HexColor(0xF8FAFC)));

        D2D1_RECT_F lblRect = D2D1::RectF(tr.right + 10.0f * scale, tgl.hitRect.top,
                                          tgl.hitRect.right, tgl.hitRect.bottom);
        D2D1_COLOR_F lblCol = LerpColor(HexColor(0x94A3B8), HexColor(0xE2E8F0), tgl.hoverT * 0.7f + tgl.knobT * 0.3f);
        target.DrawTextBox(tgl.label, target.FmtLabel(), lblRect, lblCol);
    }

    void DrawStyledButton(D2DOffscreenTarget& target, ID2D1DCRenderTarget* rt, const CanvasButton& btn, float scale) {
        D2D1_COLOR_F baseBg = HexColor(0x1E2638);
        D2D1_COLOR_F hoverBg = HexColor(0x28334A);
        D2D1_COLOR_F pressBg = HexColor(0x161D2B);
        D2D1_COLOR_F borderCol = HexColor(0x31405C);
        D2D1_COLOR_F txtCol = HexColor(0xE2E8F0);

        if (!btn.enabled) {
            baseBg = hoverBg = pressBg = HexColor(0x151B28);
            borderCol = HexColor(0x20293B);
            txtCol = HexColor(0x52607A);
        } else if (btn.variant == BTN_VAR_PRIMARY_BLUE) {
            baseBg = HexColor(0x2563EB);
            hoverBg = HexColor(0x3B82F6);
            pressBg = HexColor(0x1D4ED8);
            borderCol = HexColor(0x60A5FA, 0.55f);
            txtCol = HexColor(0xFFFFFF);
        } else if (btn.variant == BTN_VAR_PRIMARY_GREEN) {
            baseBg = HexColor(0x059669);
            hoverBg = HexColor(0x10B981);
            pressBg = HexColor(0x047857);
            borderCol = HexColor(0x34D399, 0.55f);
            txtCol = HexColor(0xFFFFFF);
        } else if (btn.variant == BTN_VAR_DANGER) {
            baseBg = HexColor(0xDC2626);
            hoverBg = HexColor(0xEF4444);
            pressBg = HexColor(0xB91C1C);
            borderCol = HexColor(0xFCA5A5, 0.5f);
            txtCol = HexColor(0xFFFFFF);
        } else if (btn.variant == BTN_VAR_GHOST) {
            baseBg = HexColor(0x141A27, 0.0f);
            hoverBg = HexColor(0x253047);
            pressBg = HexColor(0x1C2538);
            borderCol = HexColor(0x2C3852, btn.hoverT);
            txtCol = LerpColor(HexColor(0x94A3B8), HexColor(0xF8FAFC), btn.hoverT);
        }

        D2D1_COLOR_F fill = LerpColor(baseBg, hoverBg, btn.hoverT);
        fill = LerpColor(fill, pressBg, btn.pressT);

        float radius = 8.0f * scale;
        D2D1_ROUNDED_RECT rr = D2D1::RoundedRect(btn.rect, radius, radius);
        rt->FillRoundedRectangle(rr, target.Brush(fill));
        if (borderCol.a > 0.01f) {
            rt->DrawRoundedRectangle(rr, target.Brush(borderCol), 1.0f * scale);
        }

        if (btn.enabled && btn.hoverT > 0.02f && btn.variant != BTN_VAR_GHOST) {
            D2D1_ROUNDED_RECT topHighlight = D2D1::RoundedRect(
                D2D1::RectF(btn.rect.left + 1.0f, btn.rect.top + 1.0f, btn.rect.right - 1.0f, btn.rect.bottom - 1.0f),
                radius, radius);
            rt->DrawRoundedRectangle(topHighlight, target.Brush(HexColor(0xFFFFFF, 0.08f * btn.hoverT)), 1.0f);
        }

        target.DrawTextBox(btn.text, target.FmtButton(), btn.rect, txtCol);
    }

    void DrawBadgePill(D2DOffscreenTarget& target, ID2D1DCRenderTarget* rt, float rightX, float centerY,
                       const std::wstring& text, const D2D1_COLOR_F& dotCol, const D2D1_COLOR_F& bgCol,
                       const D2D1_COLOR_F& borderCol, const D2D1_COLOR_F& txtCol, float scale, float pulseAlpha) {
        float w = (float)(text.size() * 6.5 + 34.0) * scale;
        float h = 24.0f * scale;
        D2D1_RECT_F pill = D2D1::RectF(rightX - w, centerY - h * 0.5f, rightX, centerY + h * 0.5f);
        D2D1_ROUNDED_RECT rr = D2D1::RoundedRect(pill, h * 0.5f, h * 0.5f);
        rt->FillRoundedRectangle(rr, target.Brush(bgCol));
        rt->DrawRoundedRectangle(rr, target.Brush(borderCol), 1.0f * scale);

        float dotX = pill.left + 12.0f * scale;
        if (pulseAlpha > 0.01f) {
            D2D1_COLOR_F halo = dotCol;
            halo.a = pulseAlpha * 0.35f;
            rt->FillEllipse(D2D1::Ellipse(D2D1::Point2F(dotX, centerY), 6.5f * scale, 6.5f * scale), target.Brush(halo));
        }
        rt->FillEllipse(D2D1::Ellipse(D2D1::Point2F(dotX, centerY), 3.6f * scale, 3.6f * scale), target.Brush(dotCol));

        D2D1_RECT_F txtRect = D2D1::RectF(dotX + 7.0f * scale, pill.top, pill.right - 8.0f * scale, pill.bottom);
        target.DrawTextBox(text, target.FmtBadge(), txtRect, txtCol);
    }
};

static RemoteDesktopApp g_app;

// ============================================================================
// РЕАЛИЗАЦИЯ КАДРОВОГО ТИКА, ОТРИСОВКИ ГЛАВНОГО МЕНЮ И МОДАЛЬНЫХ ОКОН
// ============================================================================
void RemoteDesktopApp::TickAndRenderUi(float dt) {
    PollExternalServiceStatusIfNeeded();

    m_pulsePhase += dt * 3.4f;
    if (m_pulsePhase > 6.283185f) m_pulsePhase -= 6.283185f;

    float srvTargetGlow = m_serverRunning.load() ? (m_clientAuthorized.load() ? 1.0f : 0.65f) : 0.0f;
    float cliTargetGlow = m_clientRunning.load() ? 1.0f : 0.0f;
    m_srvCardGlow = SmoothApproach(m_srvCardGlow, srvTargetGlow, 9.0f, dt);
    m_cliCardGlow = SmoothApproach(m_cliCardGlow, cliTargetGlow, 9.0f, dt);

    bool anyModal = m_modal.active || m_wizard.active;
    HWND focused = GetFocus();
    for (auto& inp : m_inputFrames) {
        float target = (inp.hwnd && focused == inp.hwnd) ? 1.0f : 0.0f;
        inp.focusT = SmoothApproach(inp.focusT, target, 16.0f, dt);
    }
    m_listFocusT = SmoothApproach(m_listFocusT, (m_listHosts && focused == m_listHosts) ? 1.0f : 0.0f, 16.0f, dt);

    for (auto& b : m_buttons) {
        bool vis = IsMainButtonVisible(b.id);
        float hTarget = (vis && b.enabled && m_hoveredBtnId == b.id && !anyModal) ? 1.0f : 0.0f;
        float pTarget = (vis && b.enabled && m_pressedBtnId == b.id && m_hoveredBtnId == b.id && !anyModal) ? 1.0f : 0.0f;
        b.hoverT = SmoothApproach(b.hoverT, hTarget, 18.0f, dt);
        b.pressT = SmoothApproach(b.pressT, pTarget, 26.0f, dt);
    }

    m_autoMinToggle.hoverT   = SmoothApproach(m_autoMinToggle.hoverT,   (m_hoveredToggleIdx == 0 && !anyModal) ? 1.0f : 0.0f, 18.0f, dt);
    m_autoMinToggle.knobT    = SmoothApproach(m_autoMinToggle.knobT,    m_autoMinToggle.checked ? 1.0f : 0.0f, 20.0f, dt);
    m_autoStartToggle.hoverT = SmoothApproach(m_autoStartToggle.hoverT, (m_hoveredToggleIdx == 1 && !anyModal) ? 1.0f : 0.0f, 18.0f, dt);
    m_autoStartToggle.knobT  = SmoothApproach(m_autoStartToggle.knobT,  m_autoStartToggle.checked ? 1.0f : 0.0f, 20.0f, dt);
    m_hevcToggle.hoverT      = SmoothApproach(m_hevcToggle.hoverT,      (m_hoveredToggleIdx == 2 && !anyModal) ? 1.0f : 0.0f, 18.0f, dt);
    m_hevcToggle.knobT       = SmoothApproach(m_hevcToggle.knobT,       m_hevcToggle.checked ? 1.0f : 0.0f, 20.0f, dt);

    if (m_hwndMain && IsWindowVisible(m_hwndMain) && !IsIconic(m_hwndMain)) {
        RedrawWindow(m_hwndMain, nullptr, nullptr, RDW_INVALIDATE | RDW_UPDATENOW | RDW_NOCHILDREN | RDW_NOERASE);
    }

    if (m_modal.active && m_modal.hwnd && IsWindowVisible(m_modal.hwnd)) {
        if (m_modal.shakeTimer > 0.0f) m_modal.shakeTimer = std::max(0.0f, m_modal.shakeTimer - dt);
        for (auto& mb : m_modal.buttons) {
            float hTarget = (m_modal.hoveredBtnId == mb.id) ? 1.0f : 0.0f;
            float pTarget = (m_modal.pressedBtnId == mb.id && m_modal.hoveredBtnId == mb.id) ? 1.0f : 0.0f;
            mb.hoverT = SmoothApproach(mb.hoverT, hTarget, 18.0f, dt);
            mb.pressT = SmoothApproach(mb.pressT, pTarget, 26.0f, dt);
        }
        RedrawWindow(m_modal.hwnd, nullptr, nullptr, RDW_INVALIDATE | RDW_UPDATENOW | RDW_NOCHILDREN | RDW_NOERASE);
    }

    if (m_wizard.active && m_wizard.hwnd && IsWindowVisible(m_wizard.hwnd)) {
        if (m_wizard.shakeTimer > 0.0f) m_wizard.shakeTimer = std::max(0.0f, m_wizard.shakeTimer - dt);
        for (auto& wf : m_wizard.frames) {
            wf.focusT = SmoothApproach(wf.focusT, (wf.hwnd && focused == wf.hwnd) ? 1.0f : 0.0f, 16.0f, dt);
        }
        for (auto& wb : m_wizard.buttons) {
            float hTarget = (m_wizard.hoveredBtnId == wb.id) ? 1.0f : 0.0f;
            float pTarget = (m_wizard.pressedBtnId == wb.id && m_wizard.hoveredBtnId == wb.id) ? 1.0f : 0.0f;
            wb.hoverT = SmoothApproach(wb.hoverT, hTarget, 18.0f, dt);
            wb.pressT = SmoothApproach(wb.pressT, pTarget, 26.0f, dt);
        }
        m_wizard.autoStartToggle.hoverT = SmoothApproach(m_wizard.autoStartToggle.hoverT, m_wizard.hoveredToggle ? 1.0f : 0.0f, 18.0f, dt);
        m_wizard.autoStartToggle.knobT  = SmoothApproach(m_wizard.autoStartToggle.knobT, m_wizard.autoStartToggle.checked ? 1.0f : 0.0f, 20.0f, dt);
        RedrawWindow(m_wizard.hwnd, nullptr, nullptr, RDW_INVALIDATE | RDW_UPDATENOW | RDW_NOCHILDREN | RDW_NOERASE);
    }
}

void RemoteDesktopApp::PaintMainWindow(HWND hwnd) {
    PAINTSTRUCT ps = {};
    HDC hdc = BeginPaint(hwnd, &ps);

    RECT rc = {};
    GetClientRect(hwnd, &rc);
    uint32_t w = (uint32_t)std::max<LONG>(1, rc.right - rc.left);
    uint32_t h = (uint32_t)std::max<LONG>(1, rc.bottom - rc.top);

    ID2D1DCRenderTarget* rt = nullptr;
    if (!m_mainCanvas.BeginFrame(hwnd, w, h, &rt)) {
        EndPaint(hwnd, &ps);
        return;
    }

    UINT dpi = GetDpiForWindow(hwnd);
    float scale = (float)dpi / 96.0f;
    float pulseWave = 0.5f + 0.5f * std::sin(m_pulsePhase);

    // 1. Фон и верхняя панель заголовка
    rt->Clear(HexColor(0x0B0F17));
    rt->FillRectangle(m_headerRect, m_mainCanvas.Brush(HexColor(0x0F1522)));
    rt->DrawLine(D2D1::Point2F(0.0f, m_headerRect.bottom - 0.5f),
                 D2D1::Point2F((float)w, m_headerRect.bottom - 0.5f),
                 m_mainCanvas.Brush(HexColor(0x1E293B)), 1.0f * scale);

    float logoSize = 34.0f * scale;
    float logoX = 16.0f * scale;
    float logoY = (m_headerRect.bottom - logoSize) * 0.5f;
    D2D1_ROUNDED_RECT logoBox = D2D1::RoundedRect(D2D1::RectF(logoX, logoY, logoX + logoSize, logoY + logoSize),
                                                  8.0f * scale, 8.0f * scale);
    rt->FillRoundedRectangle(logoBox, m_mainCanvas.Brush(HexColor(0x1D4ED8, 0.28f)));
    rt->DrawRoundedRectangle(logoBox, m_mainCanvas.Brush(HexColor(0x3B82F6, 0.75f)), 1.2f * scale);

    float mPad = 7.0f * scale;
    D2D1_ROUNDED_RECT monitorGlyph = D2D1::RoundedRect(
        D2D1::RectF(logoX + mPad, logoY + mPad + 1.0f * scale, logoX + logoSize - mPad, logoY + logoSize - mPad - 3.0f * scale),
        2.5f * scale, 2.5f * scale);
    rt->DrawRoundedRectangle(monitorGlyph, m_mainCanvas.Brush(HexColor(0x60A5FA)), 1.6f * scale);
    rt->DrawLine(D2D1::Point2F(logoX + logoSize * 0.35f, logoY + logoSize - mPad + 0.5f * scale),
                 D2D1::Point2F(logoX + logoSize * 0.65f, logoY + logoSize - mPad + 0.5f * scale),
                 m_mainCanvas.Brush(HexColor(0x60A5FA)), 1.6f * scale);

    float titleX = logoX + logoSize + 12.0f * scale;
    m_mainCanvas.DrawTextBox(L"Radmin Ultra RD", m_mainCanvas.FmtTitle(),
                             D2D1::RectF(titleX, 8.0f * scale, (float)w * 0.55f, 34.0f * scale), HexColor(0xF8FAFC));
    m_mainCanvas.DrawTextBox(L"Zero-Copy DXGI VRAM · H.264/HEVC LowDelayVBR · 4MB Non-Blocking UDP · DPAPI Service",
                             m_mainCanvas.FmtSubTitle(),
                             D2D1::RectF(titleX, 34.0f * scale, (float)w * 0.62f, 54.0f * scale), HexColor(0x64748B));

    float pillH = 28.0f * scale;
    float pillY = (m_headerRect.bottom - pillH) * 0.5f;
    float fpsPillW = 205.0f * scale;
    float fpsPillX = (float)w - 16.0f * scale - fpsPillW;
    D2D1_RECT_F fpsPillRect = D2D1::RectF(fpsPillX, pillY, fpsPillX + fpsPillW, pillY + pillH);
    D2D1_ROUNDED_RECT fpsPillRR = D2D1::RoundedRect(fpsPillRect, 7.0f * scale, 7.0f * scale);
    rt->FillRoundedRectangle(fpsPillRR, m_mainCanvas.Brush(HexColor(0x131B2B)));
    rt->DrawRoundedRectangle(fpsPillRR, m_mainCanvas.Brush(HexColor(0x253248)), 1.0f * scale);

    float uiFps = m_framePacer.GetDisplayFps();
    float uiMs  = m_framePacer.GetDisplayFrameMs();
    bool smoothOk = (uiMs <= (1000.0f / std::max(30u, m_framePacer.GetTargetHz())) * 1.45f);
    D2D1_COLOR_F pacingDotCol = smoothOk ? HexColor(0x10B981) : HexColor(0xF59E0B);
    rt->FillEllipse(D2D1::Ellipse(D2D1::Point2F(fpsPillX + 11.0f * scale, pillY + pillH * 0.5f),
                                  3.5f * scale, 3.5f * scale), m_mainCanvas.Brush(pacingDotCol));

    std::wstringstream fpsSs;
    fpsSs << std::fixed << std::setprecision(1) << uiFps << L" FPS · " << std::setprecision(1) << uiMs << L" ms";
    m_mainCanvas.DrawTextBox(fpsSs.str(), m_mainCanvas.FmtMono(),
                             D2D1::RectF(fpsPillX + 17.0f * scale, pillY, fpsPillX + 148.0f * scale, pillY + pillH),
                             HexColor(0xE2E8F0));

    const auto& hist = m_framePacer.GetHistoryMs();
    size_t cursor = m_framePacer.GetHistoryCursor();
    float sparkX = fpsPillX + 150.0f * scale;
    float sparkW = 48.0f * scale;
    float sparkBaseY = pillY + pillH - 6.0f * scale;
    float sparkMaxH = pillH - 12.0f * scale;
    float barW = sparkW / (float)UiFramePacer::HISTORY_SIZE;
    float refMs = 1000.0f / (float)std::max(30u, m_framePacer.GetTargetHz());
    for (size_t i = 0; i < UiFramePacer::HISTORY_SIZE; ++i) {
        float msVal = hist[(cursor + i) % UiFramePacer::HISTORY_SIZE];
        float norm = std::clamp(msVal / (refMs * 2.0f), 0.12f, 1.0f);
        float bh = norm * sparkMaxH;
        D2D1_COLOR_F bCol = (msVal <= refMs * 1.35f) ? HexColor(0x10B981, 0.85f) : HexColor(0xF59E0B, 0.9f);
        rt->FillRectangle(D2D1::RectF(sparkX + i * barW, sparkBaseY - bh,
                                      sparkX + (i + 1) * barW - 0.6f * scale, sparkBaseY),
                          m_mainCanvas.Brush(bCol));
    }

    std::string radminIpCopy;
    {
        std::lock_guard<std::mutex> lock(m_srvInfoMutex);
        if (m_radminIp.empty()) m_radminIp = DetectRadminVpnIP();
        radminIpCopy = m_radminIp;
    }
    std::wstringstream ipPillSs;
    ipPillSs << L"VPN: " << Utf8ToWide(radminIpCopy) << L":" << m_serverPort;
    float ipPillW = 165.0f * scale;
    float ipPillX = fpsPillX - 10.0f * scale - ipPillW;
    if (ipPillX > (float)w * 0.56f) {
        D2D1_RECT_F ipRect = D2D1::RectF(ipPillX, pillY, ipPillX + ipPillW, pillY + pillH);
        D2D1_ROUNDED_RECT ipRR = D2D1::RoundedRect(ipRect, 7.0f * scale, 7.0f * scale);
        rt->FillRoundedRectangle(ipRR, m_mainCanvas.Brush(HexColor(0x131B2B)));
        rt->DrawRoundedRectangle(ipRR, m_mainCanvas.Brush(HexColor(0x253248)), 1.0f * scale);
        m_mainCanvas.DrawTextBox(ipPillSs.str(), m_mainCanvas.FmtMono(), ipRect, HexColor(0x93C5FD));
    }

    // 2. Карточки Хоста и Клиента
    auto DrawCard = [&](const D2D1_RECT_F& r, float glowT, const D2D1_COLOR_F& glowBorder,
                        const std::wstring& cardTitle, const std::wstring& badgeText,
                        const D2D1_COLOR_F& dotCol, const D2D1_COLOR_F& badgeBg,
                        const D2D1_COLOR_F& badgeBorder, const D2D1_COLOR_F& badgeTxt, float pulseAlpha) {
        D2D1_ROUNDED_RECT rr = D2D1::RoundedRect(r, 12.0f * scale, 12.0f * scale);
        rt->FillRoundedRectangle(rr, m_mainCanvas.Brush(HexColor(0x121926)));
        D2D1_COLOR_F bCol = LerpColor(HexColor(0x222D42), glowBorder, glowT);
        rt->DrawRoundedRectangle(rr, m_mainCanvas.Brush(bCol), (1.0f + 0.5f * glowT) * scale);

        float hdrBottom = r.top + 42.0f * scale;
        rt->DrawLine(D2D1::Point2F(r.left + 16.0f * scale, hdrBottom),
                     D2D1::Point2F(r.right - 16.0f * scale, hdrBottom),
                     m_mainCanvas.Brush(HexColor(0x1E293B)), 1.0f * scale);

        m_mainCanvas.DrawTextBox(cardTitle, m_mainCanvas.FmtCardTitle(),
                                 D2D1::RectF(r.left + 18.0f * scale, r.top + 6.0f * scale, r.right - 150.0f * scale, hdrBottom),
                                 HexColor(0xF1F5F9));

        DrawBadgePill(m_mainCanvas, rt, r.right - 16.0f * scale, r.top + 24.0f * scale,
                      badgeText, dotCol, badgeBg, badgeBorder, badgeTxt, scale, pulseAlpha);
    };

    bool srvRun = m_serverRunning.load();
    bool srvAuth = m_clientAuthorized.load();
    if (!srvRun) {
        DrawCard(m_srvCardRect, m_srvCardGlow, HexColor(0x10B981),
                 L"[1] Режим Хоста (Сервер)", L"Остановлен",
                 HexColor(0x64748B), HexColor(0x182030), HexColor(0x28344B), HexColor(0x94A3B8), 0.0f);
    } else if (!srvAuth) {
        DrawCard(m_srvCardRect, m_srvCardGlow, HexColor(0xF59E0B, 0.7f),
                 L"[1] Режим Хоста (Сервер)", m_remoteServiceAttached.load() ? L"Служба активна" : L"Ожидание · Защищён",
                 HexColor(0xF59E0B), HexColor(0x2A1F0D), HexColor(0x784B10), HexColor(0xFCD34D), pulseWave);
    } else {
        DrawCard(m_srvCardRect, m_srvCardGlow, HexColor(0x10B981, 0.85f),
                 L"[1] Режим Хоста (Сервер)", L"Zero-Copy Стрим",
                 HexColor(0x10B981), HexColor(0x0B291E), HexColor(0x065F46), HexColor(0x6EE7B7), pulseWave);
    }

    bool cliRun = m_clientRunning.load();
    if (!cliRun) {
        DrawCard(m_cliCardRect, m_cliCardGlow, HexColor(0x3B82F6),
                 L"[2] Режим Клиента (Просмотр)", L"Отключен",
                 HexColor(0x64748B), HexColor(0x182030), HexColor(0x28344B), HexColor(0x94A3B8), 0.0f);
    } else {
        DrawCard(m_cliCardRect, m_cliCardGlow, HexColor(0x3B82F6, 0.85f),
                 L"[2] Режим Клиента (Просмотр)", L"Трансляция активна",
                 HexColor(0x38BDF8), HexColor(0x0C223B), HexColor(0x0369A1), HexColor(0x7DD3FC), pulseWave);
    }

    // 3. Рамки полей ввода (в зависимости от активной вкладки Хоста)
    for (size_t i = 0; i < m_inputFrames.size(); ++i) {
        if (i <= 2 && m_hostActiveTab != 0) continue;
        if (i >= 6 && m_hostActiveTab != 1) continue;
        const auto& inp = m_inputFrames[i];
        if (!inp.label.empty()) {
            m_mainCanvas.DrawTextBox(inp.label, m_mainCanvas.FmtLabel(), inp.labelRect, HexColor(0x94A3B8));
        }
        D2D1_ROUNDED_RECT ir = D2D1::RoundedRect(inp.rect, 7.0f * scale, 7.0f * scale);
        rt->FillRoundedRectangle(ir, m_mainCanvas.Brush(HexColor(0x131824)));
        D2D1_COLOR_F bCol = LerpColor(HexColor(0x253047), HexColor(0x3B82F6), inp.focusT);
        rt->DrawRoundedRectangle(ir, m_mainCanvas.Brush(bCol), (1.0f + 0.5f * inp.focusT) * scale);
    }

    // 4. Рамка списка обнаруженных хостов
    {
        D2D1_ROUNDED_RECT lr = D2D1::RoundedRect(m_listFrameRect, 8.0f * scale, 8.0f * scale);
        rt->FillRoundedRectangle(lr, m_mainCanvas.Brush(HexColor(0x0F141F)));
        D2D1_COLOR_F lbCol = LerpColor(HexColor(0x232E45), HexColor(0x3B82F6), m_listFocusT);
        rt->DrawRoundedRectangle(lr, m_mainCanvas.Brush(lbCol), (1.0f + 0.4f * m_listFocusT) * scale);
    }

    // 5. Тумблеры активной вкладки
    if (m_hostActiveTab == 0) {
        DrawToggleSwitch(m_mainCanvas, rt, m_autoMinToggle, scale);
    } else {
        DrawToggleSwitch(m_mainCanvas, rt, m_autoStartToggle, scale);
        DrawToggleSwitch(m_mainCanvas, rt, m_hevcToggle, scale);
        if (!m_secStatusText.empty()) {
            D2D1_RECT_F msgR = D2D1::RectF(m_buttons[8].rect.left, m_buttons[8].rect.bottom + 3.0f * scale,
                                           m_buttons[8].rect.right, m_srvStatusBoxRect.top - 2.0f * scale);
            m_mainCanvas.DrawTextBox(m_secStatusText, m_mainCanvas.FmtLabel(), msgR,
                                     m_secStatusOk ? HexColor(0x34D399) : HexColor(0xF87171));
        }
    }

    // 6. Кнопки
    for (const auto& btn : m_buttons) {
        if (IsMainButtonVisible(btn.id)) {
            DrawStyledButton(m_mainCanvas, rt, btn, scale);
        }
    }

    // 7. Нижние панели телеметрии и статуса файлов
    std::wstring srvFileStr, cliFileStr;
    float srvPct = 0.0f, cliPct = 0.0f;
    {
        std::lock_guard<std::mutex> lock(m_fileStatusMutex);
        srvFileStr = m_srvFileStatus;
        cliFileStr = m_cliFileStatus;
        srvPct = m_srvFilePct;
        cliPct = m_cliFilePct;
    }

    std::string cliIpCopy;
    {
        std::lock_guard<std::mutex> lock(m_srvInfoMutex);
        cliIpCopy = m_connectedClientIp;
    }

    // Телеметрия сервера
    {
        D2D1_ROUNDED_RECT sr = D2D1::RoundedRect(m_srvStatusBoxRect, 8.0f * scale, 8.0f * scale);
        rt->FillRoundedRectangle(sr, m_mainCanvas.Brush(HexColor(0x0C111B)));
        rt->DrawRoundedRectangle(sr, m_mainCanvas.Brush(HexColor(0x1C2538)), 1.0f * scale);

        std::wstringstream ss;
        ss << L"Radmin VPN: " << Utf8ToWide(radminIpCopy) << L":" << m_serverPort
           << (m_remoteServiceAttached.load() ? L" · [Windows Service IPC]" : L" · [IPC Pipe Активен]") << L"\n";
        if (!srvRun) {
            ss << L"Статус: Хост остановлен · Конфиг зашифрован DPAPI (config.dat)\n";
        } else if (!srvAuth) {
            ss << L"Статус: Ожидание зрителя (UDP:" << DISCOVERY_UDP_PORT << L") · Остановка по паролю сессии\n";
        } else {
            ss << L"Зритель: " << Utf8ToWide(cliIpCopy)
               << L" | FPS: " << m_srvFps.load()
               << L" | " << (m_gpuZeroCopyActive.load() ? L"GPU Zero-Copy: " : L"Enc: ")
               << std::fixed << std::setprecision(1) << (m_srvEncodeUs.load() / 1000.0) << L"ms"
               << L" | RTT: " << (m_srvRttUs.load() / 1000.0) << L"ms\n";
        }
        ss << srvFileStr;

        D2D1_RECT_F tr = D2D1::RectF(m_srvStatusBoxRect.left + 12.0f * scale, m_srvStatusBoxRect.top + 8.0f * scale,
                                     m_srvStatusBoxRect.right - 12.0f * scale, m_srvStatusBoxRect.bottom - 8.0f * scale);
        m_mainCanvas.DrawTextBox(ss.str(), m_mainCanvas.FmtBody(), tr, HexColor(0x94A3B8));

        if (m_srvSendingFile.load() && srvPct > 0.0f && srvPct < 1.0f) {
            float barY = m_srvStatusBoxRect.bottom - 5.0f * scale;
            float barW = (m_srvStatusBoxRect.right - m_srvStatusBoxRect.left - 24.0f * scale) * srvPct;
            rt->FillRectangle(D2D1::RectF(m_srvStatusBoxRect.left + 12.0f * scale, barY,
                                          m_srvStatusBoxRect.left + 12.0f * scale + barW, barY + 2.5f * scale),
                              m_mainCanvas.Brush(HexColor(0x3B82F6)));
        }
    }

    // Телеметрия клиента
    {
        D2D1_ROUNDED_RECT cr = D2D1::RoundedRect(m_cliStatusBoxRect, 8.0f * scale, 8.0f * scale);
        rt->FillRoundedRectangle(cr, m_mainCanvas.Brush(HexColor(0x0C111B)));
        rt->DrawRoundedRectangle(cr, m_mainCanvas.Brush(HexColor(0x1C2538)), 1.0f * scale);

        std::wstringstream ss;
        if (!cliRun) {
            ss << L"Статус: Отключен. Нажмите «Поиск серверов» или введите IP.\n"
               << L"Подсказка: перетащите файл в окно просмотра для быстрой отправки\n";
        } else {
            ss << L"Статус: Трансляция активна (Ctrl+Alt+F — полный экран)\n"
               << L"Stream FPS: " << m_cliFps.load()
               << L" | Enc: " << std::fixed << std::setprecision(1) << (m_cliEncodeUs.load() / 1000.0) << L"ms"
               << L" | Dec: " << (m_cliDecodeUs.load() / 1000.0) << L"ms"
               << L" | RTT: " << (m_cliRttUs.load() / 1000.0) << L"ms\n";
        }
        ss << cliFileStr;

        D2D1_RECT_F tr = D2D1::RectF(m_cliStatusBoxRect.left + 12.0f * scale, m_cliStatusBoxRect.top + 9.0f * scale,
                                     m_cliStatusBoxRect.right - 12.0f * scale, m_cliStatusBoxRect.bottom - 10.0f * scale);
        m_mainCanvas.DrawTextBox(ss.str(), m_mainCanvas.FmtBody(), tr, HexColor(0x94A3B8));

        if (m_cliSendingFile.load() && cliPct > 0.0f && cliPct < 1.0f) {
            float barY = m_cliStatusBoxRect.bottom - 5.0f * scale;
            float barW = (m_cliStatusBoxRect.right - m_cliStatusBoxRect.left - 24.0f * scale) * cliPct;
            rt->FillRectangle(D2D1::RectF(m_cliStatusBoxRect.left + 12.0f * scale, barY,
                                          m_cliStatusBoxRect.left + 12.0f * scale + barW, barY + 2.5f * scale),
                              m_mainCanvas.Brush(HexColor(0x3B82F6)));
        }
    }

    m_mainCanvas.EndFrameAndBlit(hdc, w, h);
    EndPaint(hwnd, &ps);
}

void RemoteDesktopApp::PaintModalWindow(HWND hwnd) {
    PAINTSTRUCT ps = {};
    HDC hdc = BeginPaint(hwnd, &ps);

    RECT rc = {};
    GetClientRect(hwnd, &rc);
    uint32_t w = (uint32_t)std::max<LONG>(1, rc.right - rc.left);
    uint32_t h = (uint32_t)std::max<LONG>(1, rc.bottom - rc.top);

    ID2D1DCRenderTarget* rt = nullptr;
    if (!m_modal.canvas.BeginFrame(hwnd, w, h, &rt)) {
        EndPaint(hwnd, &ps);
        return;
    }

    UINT dpi = GetDpiForWindow(hwnd);
    float scale = (float)dpi / 96.0f;
    bool isDanger = (m_modal.mode != ModalPinMode::VerifyStartHost);

    rt->Clear(HexColor(0x111723));
    D2D1_RECT_F outer = D2D1::RectF(0.5f, 0.5f, (float)w - 0.5f, (float)h - 0.5f);
    rt->DrawRectangle(outer, m_modal.canvas.Brush(HexColor(0x2B3852)), 1.0f * scale);

    D2D1_COLOR_F accent = isDanger ? HexColor(0xEF4444) : HexColor(0x10B981);
    rt->FillRectangle(D2D1::RectF(0.0f, 0.0f, (float)w, 3.5f * scale), m_modal.canvas.Brush(accent));

    float pad = 22.0f * scale;
    float iconSize = 32.0f * scale;
    D2D1_ROUNDED_RECT iconBox = D2D1::RoundedRect(D2D1::RectF(pad, 20.0f * scale, pad + iconSize, 20.0f * scale + iconSize),
                                                  8.0f * scale, 8.0f * scale);
    D2D1_COLOR_F iconBg = isDanger ? HexColor(0xEF4444, 0.16f) : HexColor(0x10B981, 0.16f);
    rt->FillRoundedRectangle(iconBox, m_modal.canvas.Brush(iconBg));
    rt->DrawRoundedRectangle(iconBox, m_modal.canvas.Brush(accent), 1.1f * scale);

    float lx = pad + iconSize * 0.5f;
    float ly = 20.0f * scale + iconSize * 0.54f;
    rt->DrawRoundedRectangle(D2D1::RoundedRect(D2D1::RectF(lx - 5.5f * scale, ly - 3.0f * scale, lx + 5.5f * scale, ly + 5.5f * scale),
                                               1.8f * scale, 1.8f * scale),
                             m_modal.canvas.Brush(accent), 1.6f * scale);
    rt->DrawEllipse(D2D1::Ellipse(D2D1::Point2F(lx, ly - 5.0f * scale), 3.2f * scale, 3.5f * scale),
                    m_modal.canvas.Brush(accent), 1.5f * scale);

    std::wstring title = (m_modal.mode == ModalPinMode::VerifyStartHost)
        ? L"Подтверждение запуска хоста"
        : ((m_modal.mode == ModalPinMode::VerifyStopHost) ? L"Подтверждение остановки хоста" : L"Подтверждение выхода из хост-сессии");
    std::wstring subtitle = (m_modal.mode == ModalPinMode::VerifyStartHost)
        ? L"Введите пароль управления сессией (Session Control Password) для запуска сервера:"
        : L"Введите пароль управления сессией (проверка SHA-256 по IPC) для остановки хоста:";

    m_modal.canvas.DrawTextBox(title, m_modal.canvas.FmtCardTitle(),
                               D2D1::RectF(pad + iconSize + 12.0f * scale, 18.0f * scale, (float)w - pad, 52.0f * scale),
                               HexColor(0xF8FAFC));
    m_modal.canvas.DrawTextBox(subtitle, m_modal.canvas.FmtBody(),
                               D2D1::RectF(pad, 62.0f * scale, (float)w - pad, 108.0f * scale),
                               HexColor(0x94A3B8));

    float shakeX = 0.0f;
    if (m_modal.shakeTimer > 0.0f) {
        shakeX = std::sin(m_modal.shakeTimer * 52.0f) * 6.0f * scale * (m_modal.shakeTimer / 0.35f);
    }

    D2D1_RECT_F er = m_modal.editFrameRect;
    er.left += shakeX; er.right += shakeX;
    D2D1_ROUNDED_RECT editRR = D2D1::RoundedRect(er, 8.0f * scale, 8.0f * scale);
    rt->FillRoundedRectangle(editRR, m_modal.canvas.Brush(HexColor(0x161D2C)));
    bool hasErr = !m_modal.errorText.empty();
    D2D1_COLOR_F editBorder = hasErr ? HexColor(0xEF4444) : HexColor(0x3B82F6);
    rt->DrawRoundedRectangle(editRR, m_modal.canvas.Brush(editBorder), 1.4f * scale);

    if (hasErr) {
        m_modal.canvas.DrawTextBox(m_modal.errorText, m_modal.canvas.FmtLabel(),
                                   D2D1::RectF(pad, er.bottom + 6.0f * scale, (float)w - pad, er.bottom + 28.0f * scale),
                                   HexColor(0xF87171));
    }

    for (const auto& mb : m_modal.buttons) {
        DrawStyledButton(m_modal.canvas, rt, mb, scale);
    }

    m_modal.canvas.EndFrameAndBlit(hdc, w, h);
    EndPaint(hwnd, &ps);
}

void RemoteDesktopApp::PaintWizardWindow(HWND hwnd) {
    PAINTSTRUCT ps = {};
    HDC hdc = BeginPaint(hwnd, &ps);

    RECT rc = {};
    GetClientRect(hwnd, &rc);
    uint32_t w = (uint32_t)std::max<LONG>(1, rc.right - rc.left);
    uint32_t h = (uint32_t)std::max<LONG>(1, rc.bottom - rc.top);

    ID2D1DCRenderTarget* rt = nullptr;
    if (!m_wizard.canvas.BeginFrame(hwnd, w, h, &rt)) {
        EndPaint(hwnd, &ps);
        return;
    }

    UINT dpi = GetDpiForWindow(hwnd);
    float scale = (float)dpi / 96.0f;
    float pad = 22.0f * scale;

    rt->Clear(HexColor(0x111723));
    rt->DrawRectangle(D2D1::RectF(0.5f, 0.5f, (float)w - 0.5f, (float)h - 0.5f),
                      m_wizard.canvas.Brush(HexColor(0x2B3852)), 1.0f * scale);
    rt->FillRectangle(D2D1::RectF(0.0f, 0.0f, (float)w, 3.5f * scale),
                      m_wizard.canvas.Brush(HexColor(0x3B82F6)));

    m_wizard.canvas.DrawTextBox(L"Мастер первичной настройки · Radmin Ultra RD",
                                m_wizard.canvas.FmtCardTitle(),
                                D2D1::RectF(pad, 16.0f * scale, (float)w - pad, 46.0f * scale),
                                HexColor(0xF8FAFC));
    m_wizard.canvas.DrawTextBox(
        L"Файл config.dat не найден. Задайте пароль подключения зрителя, пароль управления хостом и параметры автозапуска (шифрование Windows DPAPI):",
        m_wizard.canvas.FmtBody(),
        D2D1::RectF(pad, 48.0f * scale, (float)w - pad, 92.0f * scale),
        HexColor(0x94A3B8));

    float shakeX = (m_wizard.shakeTimer > 0.0f)
        ? (std::sin(m_wizard.shakeTimer * 52.0f) * 6.0f * scale * (m_wizard.shakeTimer / 0.35f))
        : 0.0f;

    for (const auto& f : m_wizard.frames) {
        m_wizard.canvas.DrawTextBox(f.label, m_wizard.canvas.FmtLabel(), f.labelRect, HexColor(0xCBD5E1));
        D2D1_RECT_F er = f.rect;
        er.left += shakeX; er.right += shakeX;
        D2D1_ROUNDED_RECT rr = D2D1::RoundedRect(er, 7.0f * scale, 7.0f * scale);
        rt->FillRoundedRectangle(rr, m_wizard.canvas.Brush(HexColor(0x161D2C)));
        D2D1_COLOR_F bCol = !m_wizard.errorText.empty() ? HexColor(0xEF4444)
                          : LerpColor(HexColor(0x2B3852), HexColor(0x3B82F6), f.focusT);
        rt->DrawRoundedRectangle(rr, m_wizard.canvas.Brush(bCol), 1.3f * scale);
    }

    DrawToggleSwitch(m_wizard.canvas, rt, m_wizard.autoStartToggle, scale);

    if (!m_wizard.errorText.empty()) {
        float errTop = m_wizard.autoStartToggle.hitRect.bottom + 6.0f * scale;
        m_wizard.canvas.DrawTextBox(m_wizard.errorText, m_wizard.canvas.FmtLabel(),
                                    D2D1::RectF(pad, errTop, (float)w - pad, errTop + 24.0f * scale),
                                    HexColor(0xF87171));
    }

    for (const auto& wb : m_wizard.buttons) {
        DrawStyledButton(m_wizard.canvas, rt, wb, scale);
    }

    m_wizard.canvas.EndFrameAndBlit(hdc, w, h);
    EndPaint(hwnd, &ps);
}

// ============================================================================
// ПРОЦЕДУРЫ МОДАЛЬНЫХ ОКОН (ПАРОЛЬ СЕССИИ И МАСТЕР ПЕРВИЧНОЙ НАСТРОЙКИ)
// ============================================================================
LRESULT CALLBACK ModalPinWndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    auto HitModalBtn = [](POINT pt) -> int {
        for (const auto& b : g_app.m_modal.buttons) {
            if (pt.x >= b.rect.left && pt.x <= b.rect.right && pt.y >= b.rect.top && pt.y <= b.rect.bottom) {
                return b.id;
            }
        }
        return -1;
    };

    auto SubmitModal = []() {
        if (!g_app.m_modal.hwndEdit) return;
        wchar_t pinBuf[128] = {};
        int len = GetWindowTextW(g_app.m_modal.hwndEdit, pinBuf, (int)_countof(pinBuf));

        if (len < 1 || !g_app.VerifyRuntimeSessionPin(pinBuf, (size_t)len)) {
            g_app.m_modal.errorText = L"Неверный пароль управления сессией! Попробуйте снова или Esc.";
            g_app.m_modal.shakeTimer = 0.35f;
            SetWindowTextW(g_app.m_modal.hwndEdit, L"");
            SetFocus(g_app.m_modal.hwndEdit);
            SecureZeroMemory(pinBuf, sizeof(pinBuf));
            return;
        }

        g_app.m_modal.verifiedPin.assign(pinBuf, (size_t)len);
        SecureZeroMemory(pinBuf, sizeof(pinBuf));
        g_app.m_modal.confirmed = true;
        g_app.m_modal.active = false;
    };

    switch (msg) {
    case WM_CTLCOLOREDIT: {
        HDC hdc = (HDC)wParam;
        SetTextColor(hdc, RGB(241, 245, 249));
        SetBkColor(hdc, RGB(22, 29, 44));
        static HBRUSH s_modalEditBrush = CreateSolidBrush(RGB(22, 29, 44));
        return (LRESULT)s_modalEditBrush;
    }

    case WM_NCHITTEST: {
        POINT pt = { GET_X_LPARAM(lParam), GET_Y_LPARAM(lParam) };
        ScreenToClient(hwnd, &pt);
        if (HitModalBtn(pt) != -1) return HTCLIENT;
        if (pt.x >= g_app.m_modal.editFrameRect.left && pt.x <= g_app.m_modal.editFrameRect.right &&
            pt.y >= g_app.m_modal.editFrameRect.top  && pt.y <= g_app.m_modal.editFrameRect.bottom) {
            return HTCLIENT;
        }
        if (pt.y < 60) return HTCAPTION;
        return HTCLIENT;
    }

    case WM_SETCURSOR:
        if ((HWND)wParam == hwnd && LOWORD(lParam) == HTCLIENT) {
            POINT pt = {};
            GetCursorPos(&pt);
            ScreenToClient(hwnd, &pt);
            if (HitModalBtn(pt) != -1) {
                SetCursor(LoadCursorW(nullptr, IDC_HAND));
                return TRUE;
            }
        }
        break;

    case WM_PAINT:
        g_app.PaintModalWindow(hwnd);
        return 0;

    case WM_ERASEBKGND:
        return 1;

    case WM_MOUSEMOVE: {
        if (!g_app.m_modal.trackingMouse) {
            TRACKMOUSEEVENT tme = { sizeof(tme), TME_LEAVE, hwnd, 0 };
            TrackMouseEvent(&tme);
            g_app.m_modal.trackingMouse = true;
        }
        POINT pt = { GET_X_LPARAM(lParam), GET_Y_LPARAM(lParam) };
        g_app.m_modal.hoveredBtnId = HitModalBtn(pt);
        return 0;
    }

    case WM_MOUSELEAVE:
        g_app.m_modal.trackingMouse = false;
        g_app.m_modal.hoveredBtnId = -1;
        return 0;

    case WM_LBUTTONDOWN: {
        POINT pt = { GET_X_LPARAM(lParam), GET_Y_LPARAM(lParam) };
        int hit = HitModalBtn(pt);
        g_app.m_modal.hoveredBtnId = hit;
        if (hit != -1) {
            g_app.m_modal.pressedBtnId = hit;
            SetCapture(hwnd);
        }
        return 0;
    }

    case WM_LBUTTONUP: {
        POINT pt = { GET_X_LPARAM(lParam), GET_Y_LPARAM(lParam) };
        int releaseHit = HitModalBtn(pt);
        int pressed = g_app.m_modal.pressedBtnId;
        g_app.m_modal.pressedBtnId = -1;
        g_app.m_modal.hoveredBtnId = releaseHit;
        if (GetCapture() == hwnd) ReleaseCapture();

        if (pressed != -1 && pressed == releaseHit) {
            if (pressed == IDC_MODAL_BTN_OK) {
                SubmitModal();
            } else if (pressed == IDC_MODAL_BTN_CANCEL) {
                g_app.m_modal.confirmed = false;
                g_app.m_modal.active = false;
            } else if (pressed == IDC_MODAL_BTN_EYE) {
                g_app.m_modal.showPassword = !g_app.m_modal.showPassword;
                g_app.m_modal.buttons[2].text = g_app.m_modal.showPassword ? L"Скрыть" : L"Показать";
                SendMessageW(g_app.m_modal.hwndEdit, EM_SETPASSWORDCHAR,
                             g_app.m_modal.showPassword ? 0 : L'\x25CF', 0);
                InvalidateRect(g_app.m_modal.hwndEdit, nullptr, TRUE);
                SetFocus(g_app.m_modal.hwndEdit);
            }
        }
        return 0;
    }

    case WM_CAPTURECHANGED:
        g_app.m_modal.pressedBtnId = -1;
        return 0;

    case WM_COMMAND:
        if (LOWORD(wParam) == IDC_MODAL_EDIT_PIN && HIWORD(wParam) == EN_CHANGE) {
            g_app.m_modal.errorText.clear();
        }
        return 0;

    case WM_KEYDOWN:
        if (wParam == VK_ESCAPE) {
            g_app.m_modal.confirmed = false;
            g_app.m_modal.active = false;
            return 0;
        } else if (wParam == VK_RETURN) {
            SubmitModal();
            return 0;
        }
        return 0;

    case WM_CLOSE:
        g_app.m_modal.confirmed = false;
        g_app.m_modal.active = false;
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

LRESULT CALLBACK WizardModalWndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    auto HitWizBtn = [](POINT pt) -> int {
        for (const auto& b : g_app.m_wizard.buttons) {
            if (pt.x >= b.rect.left && pt.x <= b.rect.right && pt.y >= b.rect.top && pt.y <= b.rect.bottom)
                return b.id;
        }
        return -1;
    };
    auto HitWizToggle = [](POINT pt) -> bool {
        const auto& r = g_app.m_wizard.autoStartToggle.hitRect;
        return pt.x >= r.left && pt.x <= r.right && pt.y >= r.top && pt.y <= r.bottom;
    };

    auto SubmitWizard = [hwnd]() {
        wchar_t connPw[128] = {}, ctrlPw[128] = {};
        int connLen = GetWindowTextW(g_app.m_wizard.editConnPw, connPw, _countof(connPw));
        int ctrlLen = GetWindowTextW(g_app.m_wizard.editCtrlPw, ctrlPw, _countof(ctrlPw));

        if (connLen < 1 || ctrlLen < 1) {
            g_app.m_wizard.errorText = L"Заполните оба пароля (подключения и управления сессией)!";
            g_app.m_wizard.shakeTimer = 0.35f;
            SecureZeroMemory(connPw, sizeof(connPw));
            SecureZeroMemory(ctrlPw, sizeof(ctrlPw));
            return;
        }

        bool autoStart = g_app.m_wizard.autoStartToggle.checked;
        if (!g_app.SaveNewCredentialsToDpapi(connPw, ctrlPw, (size_t)ctrlLen, autoStart, false)) {
            g_app.m_wizard.errorText = L"Ошибка шифрования config.dat через Windows DPAPI!";
            g_app.m_wizard.shakeTimer = 0.35f;
            SecureZeroMemory(connPw, sizeof(connPw));
            SecureZeroMemory(ctrlPw, sizeof(ctrlPw));
            return;
        }

        if (autoStart) {
            ServiceManagerHelper::ApplyServiceStartupMode(true, hwnd);
        }

        g_app.SyncUiControlsFromConfig();
        SecureZeroMemory(connPw, sizeof(connPw));
        SecureZeroMemory(ctrlPw, sizeof(ctrlPw));
        g_app.m_wizard.confirmed = true;
        g_app.m_wizard.active = false;
    };

    switch (msg) {
    case WM_CTLCOLOREDIT: {
        HDC hdc = (HDC)wParam;
        SetTextColor(hdc, RGB(241, 245, 249));
        SetBkColor(hdc, RGB(22, 29, 44));
        static HBRUSH s_wizEditBrush = CreateSolidBrush(RGB(22, 29, 44));
        return (LRESULT)s_wizEditBrush;
    }
    case WM_NCHITTEST: {
        POINT pt = { GET_X_LPARAM(lParam), GET_Y_LPARAM(lParam) };
        ScreenToClient(hwnd, &pt);
        if (HitWizBtn(pt) != -1 || HitWizToggle(pt)) return HTCLIENT;
        if (pt.y < 52) return HTCAPTION;
        return HTCLIENT;
    }
    case WM_PAINT:
        g_app.PaintWizardWindow(hwnd);
        return 0;
    case WM_ERASEBKGND:
        return 1;
    case WM_MOUSEMOVE: {
        if (!g_app.m_wizard.trackingMouse) {
            TRACKMOUSEEVENT tme = { sizeof(tme), TME_LEAVE, hwnd, 0 };
            TrackMouseEvent(&tme);
            g_app.m_wizard.trackingMouse = true;
        }
        POINT pt = { GET_X_LPARAM(lParam), GET_Y_LPARAM(lParam) };
        g_app.m_wizard.hoveredBtnId = HitWizBtn(pt);
        g_app.m_wizard.hoveredToggle = (g_app.m_wizard.hoveredBtnId == -1) && HitWizToggle(pt);
        return 0;
    }
    case WM_MOUSELEAVE:
        g_app.m_wizard.trackingMouse = false;
        g_app.m_wizard.hoveredBtnId = -1;
        g_app.m_wizard.hoveredToggle = false;
        return 0;
    case WM_LBUTTONDOWN: {
        POINT pt = { GET_X_LPARAM(lParam), GET_Y_LPARAM(lParam) };
        int hit = HitWizBtn(pt);
        g_app.m_wizard.hoveredBtnId = hit;
        g_app.m_wizard.hoveredToggle = (hit == -1) && HitWizToggle(pt);
        if (hit != -1) { g_app.m_wizard.pressedBtnId = hit; SetCapture(hwnd); }
        else if (g_app.m_wizard.hoveredToggle) { g_app.m_wizard.pressedToggle = true; SetCapture(hwnd); }
        return 0;
    }
    case WM_LBUTTONUP: {
        POINT pt = { GET_X_LPARAM(lParam), GET_Y_LPARAM(lParam) };
        int relBtn = HitWizBtn(pt);
        bool relTgl = (relBtn == -1) && HitWizToggle(pt);
        int pressedBtn = g_app.m_wizard.pressedBtnId;
        bool pressedTgl = g_app.m_wizard.pressedToggle;
        g_app.m_wizard.pressedBtnId = -1;
        g_app.m_wizard.pressedToggle = false;
        if (GetCapture() == hwnd) ReleaseCapture();

        if (pressedBtn != -1 && pressedBtn == relBtn) {
            if (pressedBtn == IDC_WIZ_BTN_SAVE) {
                SubmitWizard();
            } else if (pressedBtn == IDC_WIZ_BTN_EYE) {
                g_app.m_wizard.showPasswords = !g_app.m_wizard.showPasswords;
                g_app.m_wizard.buttons[1].text = g_app.m_wizard.showPasswords ? L"Скрыть пароли" : L"Показать пароли";
                WPARAM ch = g_app.m_wizard.showPasswords ? 0 : L'\x25CF';
                SendMessageW(g_app.m_wizard.editConnPw, EM_SETPASSWORDCHAR, ch, 0);
                SendMessageW(g_app.m_wizard.editCtrlPw, EM_SETPASSWORDCHAR, ch, 0);
                InvalidateRect(g_app.m_wizard.editConnPw, nullptr, TRUE);
                InvalidateRect(g_app.m_wizard.editCtrlPw, nullptr, TRUE);
            }
        } else if (pressedTgl && relTgl) {
            g_app.m_wizard.autoStartToggle.checked = !g_app.m_wizard.autoStartToggle.checked;
        }
        return 0;
    }
    case WM_COMMAND:
        if (HIWORD(wParam) == EN_CHANGE) g_app.m_wizard.errorText.clear();
        return 0;
    case WM_KEYDOWN:
        if (wParam == VK_RETURN) { SubmitWizard(); return 0; }
        if (wParam == VK_ESCAPE) { g_app.m_wizard.confirmed = false; g_app.m_wizard.active = false; return 0; }
        return 0;
    case WM_CLOSE:
        g_app.m_wizard.confirmed = false;
        g_app.m_wizard.active = false;
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

bool RemoteDesktopApp::RunFirstTimeSetupWizard() {
    if (m_wizard.active) return false;
    if (!IsWindowVisible(m_hwndMain) || IsIconic(m_hwndMain)) RestoreFromTray();

    UINT dpi = GetDpiForWindow(m_hwndMain);
    auto S = [&](int v) { return (float)MulDiv(v, dpi, 96); };
    auto Si = [&](int v) { return MulDiv(v, dpi, 96); };

    int dlgW = Si(510);
    int dlgH = Si(338);

    RECT ownerRc = {};
    GetWindowRect(m_hwndMain, &ownerRc);
    int posX = ownerRc.left + ((ownerRc.right - ownerRc.left) - dlgW) / 2;
    int posY = ownerRc.top  + ((ownerRc.bottom - ownerRc.top) - dlgH) / 2;

    m_wizard.errorText.clear();
    m_wizard.shakeTimer = 0.0f;
    m_wizard.showPasswords = false;
    m_wizard.confirmed = false;
    m_wizard.hoveredBtnId = -1;
    m_wizard.pressedBtnId = -1;
    m_wizard.hoveredToggle = false;
    m_wizard.pressedToggle = false;
    m_wizard.trackingMouse = false;

    HINSTANCE hInst = GetModuleHandleW(nullptr);
    HWND hDlg = CreateWindowExW(
        WS_EX_DLGMODALFRAME, L"RadminUltraRD_SetupModal", L"Мастер первичной настройки",
        WS_POPUP | WS_CLIPCHILDREN, posX, posY, dlgW, dlgH, m_hwndMain, nullptr, hInst, nullptr);
    if (!hDlg) return false;

    ApplyWindowDarkChrome(hDlg, true);
    m_wizard.hwnd = hDlg;

    float pad = S(22);
    float innerW = (float)dlgW - pad * 2.0f;
    float lblW = S(210);
    float boxW = innerW - lblW - S(8);
    float rowH = S(34);
    int inX = Si(10), inY = Si(7);

    float y = S(104);
    m_wizard.frames[0].label = L"Пароль подключения зрителя:";
    m_wizard.frames[0].labelRect = D2D1::RectF(pad, y, pad + lblW, y + rowH);
    m_wizard.frames[0].rect = D2D1::RectF(pad + lblW + S(8), y, pad + innerW, y + rowH);
    m_wizard.editConnPw = CreateWindowExW(0, L"EDIT", L"", WS_CHILD | WS_VISIBLE | ES_PASSWORD | ES_AUTOHSCROLL,
        (int)(pad + lblW + S(8)) + inX, (int)y + inY, (int)boxW - inX * 2, (int)rowH - inY * 2,
        hDlg, (HMENU)(INT_PTR)IDC_WIZ_EDIT_CONN_PW, hInst, nullptr);
    m_wizard.frames[0].hwnd = m_wizard.editConnPw;

    y += S(46);
    m_wizard.frames[1].label = L"Пароль управления сессией:";
    m_wizard.frames[1].labelRect = D2D1::RectF(pad, y, pad + lblW, y + rowH);
    m_wizard.frames[1].rect = D2D1::RectF(pad + lblW + S(8), y, pad + innerW, y + rowH);
    m_wizard.editCtrlPw = CreateWindowExW(0, L"EDIT", L"", WS_CHILD | WS_VISIBLE | ES_PASSWORD | ES_AUTOHSCROLL,
        (int)(pad + lblW + S(8)) + inX, (int)y + inY, (int)boxW - inX * 2, (int)rowH - inY * 2,
        hDlg, (HMENU)(INT_PTR)IDC_WIZ_EDIT_CTRL_PW, hInst, nullptr);
    m_wizard.frames[1].hwnd = m_wizard.editCtrlPw;

    for (HWND he : { m_wizard.editConnPw, m_wizard.editCtrlPw }) {
        SendMessageW(he, WM_SETFONT, (WPARAM)m_hEditFont, TRUE);
        SendMessageW(he, EM_LIMITTEXT, 64, 0);
        SendMessageW(he, EM_SETPASSWORDCHAR, L'\x25CF', 0);
    }

    y += S(48);
    float tglH = S(24), trW = S(38), trH = S(20);
    m_wizard.autoStartToggle.label = L"Запускать хост автоматически вместе с Windows";
    m_wizard.autoStartToggle.checked = false;
    m_wizard.autoStartToggle.knobT = 0.0f;
    m_wizard.autoStartToggle.hitRect = D2D1::RectF(pad, y, pad + innerW, y + tglH);
    m_wizard.autoStartToggle.trackRect = D2D1::RectF(pad, y + (tglH - trH) * 0.5f, pad + trW, y + (tglH + trH) * 0.5f);

    float btnY = (float)dlgH - S(54);
    float btnH = S(34);
    m_wizard.buttons[0] = {
        IDC_WIZ_BTN_SAVE,
        D2D1::RectF((float)dlgW - pad - S(210), btnY, (float)dlgW - pad, btnY + btnH),
        L"Сохранить в config.dat",
        BTN_VAR_PRIMARY_GREEN,
        true
    };
    m_wizard.buttons[1] = {
        IDC_WIZ_BTN_EYE,
        D2D1::RectF(pad, btnY, pad + S(148), btnY + btnH),
        L"Показать пароли",
        BTN_VAR_SECONDARY,
        true
    };

    m_wizard.canvas.UpdateFontsForDpi(dpi);
    m_wizard.active = true;

    EnableWindow(m_hwndMain, FALSE);
    ShowWindow(hDlg, SW_SHOW);
    SetForegroundWindow(hDlg);
    SetFocus(m_wizard.editConnPw);
    m_framePacer.ResetTiming();

    MSG msg = {};
    while (m_wizard.active) {
        while (PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE)) {
            if (msg.message == WM_QUIT) {
                PostQuitMessage((int)msg.wParam);
                m_wizard.confirmed = false;
                m_wizard.active = false;
                break;
            }
            if (msg.message == WM_KEYDOWN && msg.wParam == VK_TAB) {
                HWND cur = GetFocus();
                SetFocus((cur == m_wizard.editConnPw) ? m_wizard.editCtrlPw : m_wizard.editConnPw);
                continue;
            }
            if ((msg.message == WM_KEYDOWN || msg.message == WM_SYSKEYDOWN) &&
                (msg.wParam == VK_ESCAPE || msg.wParam == VK_RETURN)) {
                SendMessageW(hDlg, msg.message, msg.wParam, msg.lParam);
                continue;
            }
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        if (!m_wizard.active) break;
        float dt = 0.0f;
        if (m_framePacer.WaitOrCheckFrameReady(true, dt)) TickAndRenderUi(dt);
    }

    if (IsWindow(m_wizard.editConnPw)) SetWindowTextW(m_wizard.editConnPw, L"");
    if (IsWindow(m_wizard.editCtrlPw)) SetWindowTextW(m_wizard.editCtrlPw, L"");
    EnableWindow(m_hwndMain, TRUE);
    DestroyWindow(hDlg);
    m_wizard.canvas.Destroy();
    m_wizard.hwnd = nullptr;
    m_wizard.editConnPw = nullptr;
    m_wizard.editCtrlPw = nullptr;
    SetForegroundWindow(m_hwndMain);
    m_framePacer.ResetTiming();
    return m_wizard.confirmed;
}

bool RemoteDesktopApp::RunPinModalDialog(ModalPinMode mode) {
    if (m_modal.active || m_wizard.active) return false;
    if (!IsWindowVisible(m_hwndMain) || IsIconic(m_hwndMain)) {
        RestoreFromTray();
    }

    UINT dpi = GetDpiForWindow(m_hwndMain);
    auto S = [&](int v) { return (float)MulDiv(v, dpi, 96); };
    auto Si = [&](int v) { return MulDiv(v, dpi, 96); };

    int dlgW = Si(464);
    int dlgH = Si(238);

    RECT ownerRc = {};
    GetWindowRect(m_hwndMain, &ownerRc);
    int posX = ownerRc.left + ((ownerRc.right - ownerRc.left) - dlgW) / 2;
    int posY = ownerRc.top  + ((ownerRc.bottom - ownerRc.top) - dlgH) / 2;

    m_modal.mode = mode;
    SecureZeroMemory(m_modal.verifiedPin.data(), m_modal.verifiedPin.size() * sizeof(wchar_t));
    m_modal.verifiedPin.clear();
    m_modal.errorText.clear();
    m_modal.shakeTimer = 0.0f;
    m_modal.showPassword = false;
    m_modal.confirmed = false;
    m_modal.hoveredBtnId = -1;
    m_modal.pressedBtnId = -1;
    m_modal.trackingMouse = false;

    HINSTANCE hInst = GetModuleHandleW(nullptr);
    HWND hDlg = CreateWindowExW(
        WS_EX_DLGMODALFRAME,
        L"RadminUltraRD_PinModal",
        (mode == ModalPinMode::VerifyStartHost) ? L"Запуск хоста" : L"Подтверждение остановки хоста",
        WS_POPUP | WS_CLIPCHILDREN,
        posX, posY, dlgW, dlgH,
        m_hwndMain, nullptr, hInst, nullptr);
    if (!hDlg) return false;

    ApplyWindowDarkChrome(hDlg, true);
    m_modal.hwnd = hDlg;

    float pad = S(22);
    float eyeW = S(86);
    float editTop = S(116);
    float editH = S(36);
    float editW = (float)dlgW - pad * 2.0f - eyeW - S(8);
    m_modal.editFrameRect = D2D1::RectF(pad, editTop, pad + editW, editTop + editH);

    int insetX = Si(10), insetY = Si(8);
    m_modal.hwndEdit = CreateWindowExW(
        0, L"EDIT", L"",
        WS_CHILD | WS_VISIBLE | ES_PASSWORD | ES_AUTOHSCROLL,
        (int)pad + insetX, (int)editTop + insetY,
        std::max(20, (int)editW - insetX * 2), std::max(16, (int)editH - insetY * 2),
        hDlg, (HMENU)(INT_PTR)IDC_MODAL_EDIT_PIN, hInst, nullptr);
    SendMessageW(m_modal.hwndEdit, WM_SETFONT, (WPARAM)m_hEditFont, TRUE);
    SendMessageW(m_modal.hwndEdit, EM_LIMITTEXT, 64, 0);
    SendMessageW(m_modal.hwndEdit, EM_SETPASSWORDCHAR, L'\x25CF', 0);

    float btnY = (float)dlgH - S(54);
    float btnH = S(34);
    bool isStart = (mode == ModalPinMode::VerifyStartHost);
    float okW = isStart ? S(142) : S(168);
    float cancelW = S(112);

    m_modal.buttons[0] = {
        IDC_MODAL_BTN_OK,
        D2D1::RectF((float)dlgW - pad - okW, btnY, (float)dlgW - pad, btnY + btnH),
        isStart ? L"Запустить хост" : ((mode == ModalPinMode::VerifyStopHost) ? L"Остановить хост" : L"Остановить и выйти"),
        isStart ? BTN_VAR_PRIMARY_GREEN : BTN_VAR_DANGER,
        true
    };
    m_modal.buttons[1] = {
        IDC_MODAL_BTN_CANCEL,
        D2D1::RectF((float)dlgW - pad - okW - S(10) - cancelW, btnY, (float)dlgW - pad - okW - S(10), btnY + btnH),
        L"Отмена (Esc)",
        BTN_VAR_SECONDARY,
        true
    };
    m_modal.buttons[2] = {
        IDC_MODAL_BTN_EYE,
        D2D1::RectF(pad + editW + S(8), editTop, (float)dlgW - pad, editTop + editH),
        L"Показать",
        BTN_VAR_SECONDARY,
        true
    };

    m_modal.canvas.UpdateFontsForDpi(dpi);
    m_modal.active = true;

    EnableWindow(m_hwndMain, FALSE);
    ShowWindow(hDlg, SW_SHOW);
    SetForegroundWindow(hDlg);
    SetFocus(m_modal.hwndEdit);
    m_framePacer.ResetTiming();

    MSG msg = {};
    while (m_modal.active) {
        while (PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE)) {
            if (msg.message == WM_QUIT) {
                PostQuitMessage((int)msg.wParam);
                m_modal.confirmed = false;
                m_modal.active = false;
                break;
            }
            if ((msg.message == WM_KEYDOWN || msg.message == WM_SYSKEYDOWN) &&
                (msg.wParam == VK_ESCAPE || msg.wParam == VK_RETURN)) {
                SendMessageW(hDlg, msg.message, msg.wParam, msg.lParam);
                continue;
            }
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }

        if (!m_modal.active) break;

        float dt = 0.0f;
        if (m_framePacer.WaitOrCheckFrameReady(true, dt)) {
            TickAndRenderUi(dt);
        }
    }

    if (IsWindow(m_modal.hwndEdit)) {
        SetWindowTextW(m_modal.hwndEdit, L"");
        SendMessageW(m_modal.hwndEdit, EM_EMPTYUNDOBUFFER, 0, 0);
    }
    EnableWindow(m_hwndMain, TRUE);
    DestroyWindow(hDlg);
    m_modal.canvas.Destroy();
    m_modal.hwnd = nullptr;
    m_modal.hwndEdit = nullptr;
    SetForegroundWindow(m_hwndMain);
    m_framePacer.ResetTiming();
    return m_modal.confirmed;
}

void RemoteDesktopApp::HandleCloseRequest() {
    if (m_modal.active || m_wizard.active) return;

    if (m_serverRunning.load() && !m_remoteServiceAttached.load()) {
        LoadPersistentConfigIntoState();
        if (RunPinModalDialog(ModalPinMode::ConfirmExitHostSession)) {
            SecureZeroMemory(m_modal.verifiedPin.data(), m_modal.verifiedPin.size() * sizeof(wchar_t));
            m_modal.verifiedPin.clear();
            StopServerInternal();
            DestroyWindow(m_hwndMain);
        }
    } else {
        DestroyWindow(m_hwndMain);
    }
}

// ============================================================================
// ХУК КЛАВИШИ WINDOWS И ОКОННЫЕ ПРОЦЕДУРЫ WIN32
// ============================================================================
LRESULT CALLBACK LowLevelKeyboardProc(int nCode, WPARAM wParam, LPARAM lParam) {
    if (nCode == HC_ACTION && g_app.m_clientRunning) {
        auto* kb = reinterpret_cast<KBDLLHOOKSTRUCT*>(lParam);
        if (kb && kb->dwExtraInfo != INJECTED_SIGNATURE) {
            if ((kb->vkCode == VK_LWIN || kb->vkCode == VK_RWIN) &&
                GetForegroundWindow() == g_app.m_hwndViewer) {
                bool isDown = (wParam == WM_KEYDOWN || wParam == WM_SYSKEYDOWN);
                g_app.SendClientKeyEvent((uint16_t)kb->scanCode, (uint16_t)kb->vkCode, isDown, true);
                return 1;
            }
        }
    }
    return CallNextHookEx(g_app.m_hKeyboardHook, nCode, wParam, lParam);
}

LRESULT CALLBACK ViewerWndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    if ((msg >= WM_MOUSEFIRST && msg <= WM_MOUSELAST) || (msg >= WM_KEYFIRST && msg <= WM_KEYLAST)) {
        if (GetMessageExtraInfo() == INJECTED_SIGNATURE) return 0;
    }

    switch (msg) {
    case WM_SIZE:
        if (wParam != SIZE_MINIMIZED) g_app.m_renderer.OnResize(LOWORD(lParam), HIWORD(lParam));
        return 0;

    case WM_DROPFILES: {
        HDROP hDrop = (HDROP)wParam;
        wchar_t droppedPath[MAX_PATH] = {};
        if (DragQueryFileW(hDrop, 0, droppedPath, MAX_PATH)) {
            g_app.SendFileAsync(droppedPath, false);
        }
        DragFinish(hDrop);
        return 0;
    }

    case WM_KILLFOCUS:
        g_app.SendClientReleaseAllKeys();
        return 0;

    case WM_ACTIVATE:
        if (LOWORD(wParam) == WA_INACTIVE) g_app.SendClientReleaseAllKeys();
        return 0;

    case WM_CLOSE:
        g_app.DisconnectClient();
        return 0;

    case WM_MOUSEMOVE:
        g_app.SendClientMouseEvent(GET_X_LPARAM(lParam), GET_Y_LPARAM(lParam), 0, MBTN_MOVE);
        return 0;
    case WM_LBUTTONDOWN:
        SetFocus(hwnd);
        g_app.SendClientMouseEvent(GET_X_LPARAM(lParam), GET_Y_LPARAM(lParam), 0, MBTN_MOVE | MBTN_LEFT_DOWN);
        return 0;
    case WM_LBUTTONUP:
        g_app.SendClientMouseEvent(GET_X_LPARAM(lParam), GET_Y_LPARAM(lParam), 0, MBTN_MOVE | MBTN_LEFT_UP);
        return 0;
    case WM_RBUTTONDOWN:
        SetFocus(hwnd);
        g_app.SendClientMouseEvent(GET_X_LPARAM(lParam), GET_Y_LPARAM(lParam), 0, MBTN_MOVE | MBTN_RIGHT_DOWN);
        return 0;
    case WM_RBUTTONUP:
        g_app.SendClientMouseEvent(GET_X_LPARAM(lParam), GET_Y_LPARAM(lParam), 0, MBTN_MOVE | MBTN_RIGHT_UP);
        return 0;
    case WM_MBUTTONDOWN:
        SetFocus(hwnd);
        g_app.SendClientMouseEvent(GET_X_LPARAM(lParam), GET_Y_LPARAM(lParam), 0, MBTN_MOVE | MBTN_MID_DOWN);
        return 0;
    case WM_MBUTTONUP:
        g_app.SendClientMouseEvent(GET_X_LPARAM(lParam), GET_Y_LPARAM(lParam), 0, MBTN_MOVE | MBTN_MID_UP);
        return 0;
    case WM_MOUSEWHEEL: {
        POINT pt = { GET_X_LPARAM(lParam), GET_Y_LPARAM(lParam) };
        ScreenToClient(hwnd, &pt);
        g_app.SendClientMouseEvent(pt.x, pt.y, GET_WHEEL_DELTA_WPARAM(wParam), MBTN_WHEEL_V);
        return 0;
    }
    case WM_MOUSEHWHEEL: {
        POINT pt = { GET_X_LPARAM(lParam), GET_Y_LPARAM(lParam) };
        ScreenToClient(hwnd, &pt);
        g_app.SendClientMouseEvent(pt.x, pt.y, GET_WHEEL_DELTA_WPARAM(wParam), MBTN_WHEEL_H);
        return 0;
    }

    case WM_KEYDOWN:
    case WM_SYSKEYDOWN: {
        if (wParam == 'F' && (GetKeyState(VK_CONTROL) & 0x8000) && (GetKeyState(VK_MENU) & 0x8000)) {
            g_app.ToggleViewerFullscreen();
            return 0;
        }
        g_app.SendClientKeyEvent((uint16_t)((lParam >> 16) & 0xFF), (uint16_t)wParam, true, (lParam & (1 << 24)) != 0);
        return 0;
    }

    case WM_KEYUP:
    case WM_SYSKEYUP:
        g_app.SendClientKeyEvent((uint16_t)((lParam >> 16) & 0xFF), (uint16_t)wParam, false, (lParam & (1 << 24)) != 0);
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

LRESULT CALLBACK MainWndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
    case WM_CREATE: {
        g_app.m_hwndMain = hwnd;
        ApplyWindowDarkChrome(hwnd, false);

        g_app.m_hDarkInputBrush = CreateSolidBrush(RGB(19, 24, 36));
        g_app.m_hDarkListBrush  = CreateSolidBrush(RGB(15, 20, 31));

        HINSTANCE hInst = GetModuleHandleW(nullptr);
        auto MakeCtrl = [&](LPCWSTR cls, LPCWSTR txt, DWORD style, int id, bool visible = true) {
            return CreateWindowExW(0, cls, txt, WS_CHILD | (visible ? WS_VISIBLE : 0) | style,
                                   0, 0, 10, 10, hwnd, (HMENU)(INT_PTR)id, hInst, nullptr);
        };

        wchar_t compName[64] = L"Radmin-PC";
        DWORD compLen = _countof(compName);
        GetComputerNameW(compName, &compLen);

        g_app.m_editSrvName   = MakeCtrl(L"EDIT", compName, ES_AUTOHSCROLL, IDC_EDIT_SRV_NAME, true);
        g_app.m_editSrvPass   = MakeCtrl(L"EDIT", L"12345", ES_PASSWORD | ES_AUTOHSCROLL | ES_READONLY, IDC_EDIT_SRV_PASS, true);
        g_app.m_editSrvPort   = MakeCtrl(L"EDIT", L"27000", ES_NUMBER, IDC_EDIT_SRV_PORT, true);

        g_app.m_editSecCurPin = MakeCtrl(L"EDIT", L"", ES_PASSWORD | ES_AUTOHSCROLL, IDC_EDIT_SEC_CUR_PIN, false);
        g_app.m_editSecConnPw = MakeCtrl(L"EDIT", L"", ES_PASSWORD | ES_AUTOHSCROLL, IDC_EDIT_SEC_CONN_PW, false);
        g_app.m_editSecNewPin = MakeCtrl(L"EDIT", L"", ES_PASSWORD | ES_AUTOHSCROLL, IDC_EDIT_SEC_NEW_PIN, false);

        for (HWND he : { g_app.m_editSrvPass, g_app.m_editSecCurPin, g_app.m_editSecConnPw, g_app.m_editSecNewPin }) {
            SendMessageW(he, EM_SETPASSWORDCHAR, L'\x25CF', 0);
        }

        g_app.m_listHosts   = MakeCtrl(L"LISTBOX", L"", WS_VSCROLL | LBS_NOTIFY | LBS_OWNERDRAWFIXED | LBS_HASSTRINGS | LBS_NOINTEGRALHEIGHT, IDC_LIST_HOSTS, true);
        ApplyDarkScrollbarTheme(g_app.m_listHosts);

        g_app.m_editCliIp   = MakeCtrl(L"EDIT", L"", ES_AUTOHSCROLL, IDC_EDIT_CLI_IP, true);
        g_app.m_editCliPort = MakeCtrl(L"EDIT", L"27000", ES_NUMBER, IDC_EDIT_CLI_PORT, true);
        g_app.m_editCliPass = MakeCtrl(L"EDIT", L"12345", ES_PASSWORD | ES_AUTOHSCROLL, IDC_EDIT_CLI_PASS, true);
        SendMessageW(g_app.m_editCliPass, EM_SETPASSWORDCHAR, L'\x25CF', 0);

        g_app.InitCanvasWidgets();
        g_app.LoadPersistentConfigIntoState();
        g_app.SyncUiControlsFromConfig();
        g_app.UpdateFontsForDpi(GetDpiForWindow(hwnd));
        g_app.RelayoutMainWindow();
        g_app.ShowInTray(false);

        AddClipboardFormatListener(hwnd);
        return 0;
    }

    case WM_GETMINMAXINFO: {
        auto* mmi = reinterpret_cast<MINMAXINFO*>(lParam);
        UINT dpi = GetDpiForWindow(hwnd);
        mmi->ptMinTrackSize.x = MulDiv(860, dpi, 96);
        mmi->ptMinTrackSize.y = MulDiv(530, dpi, 96);
        return 0;
    }

    case WM_CTLCOLOREDIT: {
        HDC hdc = (HDC)wParam;
        SetTextColor(hdc, RGB(241, 245, 249));
        SetBkColor(hdc, RGB(19, 24, 36));
        return (LRESULT)g_app.m_hDarkInputBrush;
    }

    case WM_CTLCOLORSTATIC: {
        HDC hdc = (HDC)wParam;
        SetTextColor(hdc, RGB(148, 163, 184));
        SetBkColor(hdc, RGB(19, 24, 36));
        return (LRESULT)g_app.m_hDarkInputBrush;
    }

    case WM_CTLCOLORLISTBOX: {
        HDC hdc = (HDC)wParam;
        SetTextColor(hdc, RGB(226, 232, 240));
        SetBkColor(hdc, RGB(15, 20, 31));
        return (LRESULT)g_app.m_hDarkListBrush;
    }

    case WM_MEASUREITEM: {
        auto* mis = reinterpret_cast<MEASUREITEMSTRUCT*>(lParam);
        if (mis->CtlID == IDC_LIST_HOSTS) {
            mis->itemHeight = MulDiv(28, GetDpiForWindow(hwnd), 96);
            return TRUE;
        }
        break;
    }

    case WM_DRAWITEM: {
        auto* dis = reinterpret_cast<DRAWITEMSTRUCT*>(lParam);
        if (dis->CtlID == IDC_LIST_HOSTS) {
            HDC hdc = dis->hDC;
            RECT r = dis->rcItem;
            bool selected = (dis->itemState & ODS_SELECTED) != 0;

            HBRUSH bgBrush = CreateSolidBrush(selected ? RGB(30, 58, 118) : RGB(15, 20, 31));
            FillRect(hdc, &r, bgBrush);
            DeleteObject(bgBrush);

            if (dis->itemID != (UINT)-1) {
                LRESULT len = SendMessageW(g_app.m_listHosts, LB_GETTEXTLEN, dis->itemID, 0);
                if (len > 0 && len < 512) {
                    std::wstring itemText((size_t)len, L'\0');
                    SendMessageW(g_app.m_listHosts, LB_GETTEXT, dis->itemID, (LPARAM)itemText.data());

                    if (selected) {
                        HBRUSH barBrush = CreateSolidBrush(RGB(59, 130, 246));
                        RECT bar = { r.left + 2, r.top + 4, r.left + 5, r.bottom - 4 };
                        FillRect(hdc, &bar, barBrush);
                        DeleteObject(barBrush);
                    }

                    SetBkMode(hdc, TRANSPARENT);
                    SetTextColor(hdc, selected ? RGB(248, 250, 252) : RGB(203, 213, 225));
                    HGDIOBJ oldFont = SelectObject(hdc, selected ? g_app.m_hListFontBold : g_app.m_hListFont);
                    RECT txtRc = { r.left + 12, r.top, r.right - 8, r.bottom };
                    DrawTextW(hdc, itemText.c_str(), (int)itemText.size(), &txtRc,
                              DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
                    SelectObject(hdc, oldFont);
                }
            }
            return TRUE;
        }
        break;
    }

    case WM_PAINT:
        g_app.PaintMainWindow(hwnd);
        return 0;

    case WM_ERASEBKGND:
        return 1;

    case WM_SETCURSOR:
        if ((HWND)wParam == hwnd && LOWORD(lParam) == HTCLIENT) {
            POINT pt = {};
            GetCursorPos(&pt);
            ScreenToClient(hwnd, &pt);
            if (g_app.HitTestMainButton(pt) != -1 || g_app.HitTestMainToggle(pt) != -1) {
                SetCursor(LoadCursorW(nullptr, IDC_HAND));
                return TRUE;
            }
        }
        break;

    case WM_MOUSEMOVE: {
        if (!g_app.m_trackingMouse) {
            TRACKMOUSEEVENT tme = { sizeof(tme), TME_LEAVE, hwnd, 0 };
            TrackMouseEvent(&tme);
            g_app.m_trackingMouse = true;
        }
        POINT pt = { GET_X_LPARAM(lParam), GET_Y_LPARAM(lParam) };
        g_app.m_hoveredBtnId = g_app.HitTestMainButton(pt);
        g_app.m_hoveredToggleIdx = (g_app.m_hoveredBtnId == -1) ? g_app.HitTestMainToggle(pt) : -1;
        return 0;
    }

    case WM_MOUSELEAVE:
        g_app.m_trackingMouse = false;
        g_app.m_hoveredBtnId = -1;
        g_app.m_hoveredToggleIdx = -1;
        return 0;

    case WM_LBUTTONDOWN: {
        POINT pt = { GET_X_LPARAM(lParam), GET_Y_LPARAM(lParam) };
        int hit = g_app.HitTestMainButton(pt);
        g_app.m_hoveredBtnId = hit;
        g_app.m_hoveredToggleIdx = (hit == -1) ? g_app.HitTestMainToggle(pt) : -1;
        if (hit != -1) {
            g_app.m_pressedBtnId = hit;
            SetCapture(hwnd);
            return 0;
        }
        if (g_app.m_hoveredToggleIdx != -1) {
            g_app.m_pressedToggleIdx = g_app.m_hoveredToggleIdx;
            SetCapture(hwnd);
            return 0;
        }
        SetFocus(hwnd);
        return 0;
    }

    case WM_LBUTTONUP: {
        POINT pt = { GET_X_LPARAM(lParam), GET_Y_LPARAM(lParam) };
        int releaseHitBtn = g_app.HitTestMainButton(pt);
        int releaseHitTgl = (releaseHitBtn == -1) ? g_app.HitTestMainToggle(pt) : -1;

        int pressedBtn = g_app.m_pressedBtnId;
        int pressedTgl = g_app.m_pressedToggleIdx;
        g_app.m_pressedBtnId = -1;
        g_app.m_pressedToggleIdx = -1;
        g_app.m_hoveredBtnId = releaseHitBtn;
        g_app.m_hoveredToggleIdx = releaseHitTgl;
        if (GetCapture() == hwnd) ReleaseCapture();

        if (pressedBtn != -1 && pressedBtn == releaseHitBtn) {
            g_app.OnMainCanvasButtonClick(pressedBtn);
        } else if (pressedTgl != -1 && pressedTgl == releaseHitTgl) {
            if (pressedTgl == 0) {
                g_app.m_autoMinToggle.checked = !g_app.m_autoMinToggle.checked;
                g_app.m_autoMinimize = g_app.m_autoMinToggle.checked;
            } else if (pressedTgl == 1) {
                g_app.m_autoStartToggle.checked = !g_app.m_autoStartToggle.checked;
                g_app.m_secStatusOk = true;
                g_app.m_secStatusText = L"Введите текущий пароль сессии и нажмите «Сохранить и применить»";
            } else if (pressedTgl == 2) {
                g_app.m_hevcToggle.checked = !g_app.m_hevcToggle.checked;
                g_app.m_secStatusOk = true;
                g_app.m_secStatusText = L"Введите текущий пароль сессии и нажмите «Сохранить и применить»";
            }
        }
        return 0;
    }

    case WM_CAPTURECHANGED:
        g_app.m_pressedBtnId = -1;
        g_app.m_pressedToggleIdx = -1;
        return 0;

    case WM_SIZE:
        if (wParam != SIZE_MINIMIZED) g_app.RelayoutMainWindow();
        return 0;

    case WM_EXITSIZEMOVE:
    case WM_DISPLAYCHANGE:
        g_app.m_framePacer.RefreshTargetHz();
        g_app.m_framePacer.ResetTiming();
        return 0;

    case WM_DPICHANGED: {
        g_app.UpdateFontsForDpi(HIWORD(wParam));
        const RECT* suggested = reinterpret_cast<const RECT*>(lParam);
        SetWindowPos(hwnd, nullptr, suggested->left, suggested->top,
                     suggested->right - suggested->left, suggested->bottom - suggested->top,
                     SWP_NOZORDER | SWP_NOACTIVATE);
        g_app.RelayoutMainWindow();
        g_app.m_framePacer.ResetTiming();
        return 0;
    }

    case WM_APP_TRAY_ICON: {
        if (lParam == WM_LBUTTONDBLCLK) {
            g_app.RestoreFromTray();
        } else if (lParam == WM_RBUTTONUP) {
            POINT pt = {};
            GetCursorPos(&pt);
            HMENU hMenu = CreatePopupMenu();
            AppendMenuW(hMenu, MF_STRING, IDM_TRAY_RESTORE, L"Развернуть панель управления");
            if (g_app.m_serverRunning) AppendMenuW(hMenu, MF_STRING, IDM_TRAY_STOP_SRV, L"Остановить сервер (по паролю)...");
            AppendMenuW(hMenu, MF_SEPARATOR, 0, nullptr);
            AppendMenuW(hMenu, MF_STRING, IDM_TRAY_EXIT, L"Выход");
            SetForegroundWindow(hwnd);
            TrackPopupMenu(hMenu, TPM_BOTTOMALIGN | TPM_LEFTALIGN, pt.x, pt.y, 0, hwnd, nullptr);
            DestroyMenu(hMenu);
        }
        return 0;
    }

    case WM_COMMAND: {
        int id = LOWORD(wParam), code = HIWORD(wParam);
        if (id == IDM_TRAY_RESTORE) {
            g_app.RestoreFromTray();
        } else if (id == IDM_TRAY_STOP_SRV) {
            g_app.RestoreFromTray();
            g_app.RequestAuthenticatedStopServer();
        } else if (id == IDM_TRAY_EXIT) {
            g_app.HandleCloseRequest();
        } else if (id == IDC_LIST_HOSTS && code == LBN_SELCHANGE) {
            int sel = (int)SendMessageW(g_app.m_listHosts, LB_GETCURSEL, 0, 0);
            std::lock_guard<std::mutex> lock(g_app.m_hostsMutex);
            if (sel >= 0 && sel < (int)g_app.m_discoveredHosts.size()) {
                SetWindowTextW(g_app.m_editCliIp, Utf8ToWide(g_app.m_discoveredHosts[sel].ip).c_str());
                SetWindowTextW(g_app.m_editCliPort, std::to_wstring(g_app.m_discoveredHosts[sel].port).c_str());
            }
        } else if (id == IDC_LIST_HOSTS && code == LBN_DBLCLK) {
            if (!g_app.m_clientRunning) g_app.ConnectToServer();
        }
        return 0;
    }

    case WM_CLIPBOARDUPDATE:
        g_app.BroadcastLocalClipboardChange();
        return 0;

    case WM_APP_UPDATE_UI:
        g_app.RefreshButtonVisualStates();
        return 0;

    case WM_APP_AUTO_MINIMIZE:
        ShowWindow(hwnd, SW_MINIMIZE);
        return 0;

    case WM_APP_CLIENT_LOST:
        g_app.DisconnectClient();
        return 0;

    case WM_APP_HOST_FOUND: {
        SendMessageW(g_app.m_listHosts, LB_RESETCONTENT, 0, 0);
        std::lock_guard<std::mutex> lock(g_app.m_hostsMutex);
        for (const auto& h : g_app.m_discoveredHosts) {
            std::ostringstream oss;
            oss << h.name << "  [" << h.ip << ":" << h.port << "]  (" << h.width << "x" << h.height << ")";
            std::wstring ws = Utf8ToWide(oss.str());
            SendMessageW(g_app.m_listHosts, LB_ADDSTRING, 0, (LPARAM)ws.c_str());
        }
        if (!g_app.m_discoveredHosts.empty()) {
            SendMessageW(g_app.m_listHosts, LB_SETCURSEL, 0, 0);
            SetWindowTextW(g_app.m_editCliIp, Utf8ToWide(g_app.m_discoveredHosts[0].ip).c_str());
            SetWindowTextW(g_app.m_editCliPort, std::to_wstring(g_app.m_discoveredHosts[0].port).c_str());
        }
        return 0;
    }

    case WM_SYSCOMMAND:
        if ((wParam & 0xFFF0) == SC_CLOSE) {
            g_app.HandleCloseRequest();
            return 0;
        }
        break;

    case WM_CLOSE:
        g_app.HandleCloseRequest();
        return 0;

    case WM_DESTROY:
        RemoveClipboardFormatListener(hwnd);
        g_app.RemoveTrayIcon();
        g_app.DisconnectClient();
        g_app.StopServerInternal();
        g_app.StopIpcPipeServer();
        g_app.m_mainCanvas.Destroy();
        if (g_app.m_hEditFont) DeleteObject(g_app.m_hEditFont);
        if (g_app.m_hListFont) DeleteObject(g_app.m_hListFont);
        if (g_app.m_hListFontBold) DeleteObject(g_app.m_hListFontBold);
        if (g_app.m_hDarkInputBrush) DeleteObject(g_app.m_hDarkInputBrush);
        if (g_app.m_hDarkListBrush)  DeleteObject(g_app.m_hDarkListBrush);
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

// ============================================================================
// РЕЖИМ СЛУЖБЫ WINDOWS (--service) И ТОЧКА ВХОДА ПРИЛОЖЕНИЯ
// ============================================================================
static SERVICE_STATUS_HANDLE g_hSvcStatus = nullptr;
static SERVICE_STATUS        g_svcStatus  = {};

static void ReportWindowsServiceStatus(DWORD currentState, DWORD win32ExitCode = NO_ERROR, DWORD waitHint = 0) {
    static DWORD s_checkPoint = 1;
    g_svcStatus.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    g_svcStatus.dwCurrentState = currentState;
    g_svcStatus.dwWin32ExitCode = win32ExitCode;
    g_svcStatus.dwWaitHint = waitHint;
    if (currentState == SERVICE_START_PENDING) {
        g_svcStatus.dwControlsAccepted = 0;
    } else {
        g_svcStatus.dwControlsAccepted = SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN;
    }
    g_svcStatus.dwCheckPoint = (currentState == SERVICE_RUNNING || currentState == SERVICE_STOPPED) ? 0 : s_checkPoint++;
    if (g_hSvcStatus) SetServiceStatus(g_hSvcStatus, &g_svcStatus);
}

static DWORD WINAPI WindowsServiceCtrlHandler(DWORD dwControl, DWORD, LPVOID, LPVOID) {
    switch (dwControl) {
    case SERVICE_CONTROL_STOP:
    case SERVICE_CONTROL_SHUTDOWN:
        ReportWindowsServiceStatus(SERVICE_STOP_PENDING, NO_ERROR, 3000);
        if (g_app.m_hServiceStopEvent) SetEvent(g_app.m_hServiceStopEvent);
        return NO_ERROR;
    case SERVICE_CONTROL_INTERROGATE:
        return NO_ERROR;
    default:
        return ERROR_CALL_NOT_IMPLEMENTED;
    }
}

static void WINAPI WindowsServiceMain(DWORD, LPWSTR*) {
    g_hSvcStatus = RegisterServiceCtrlHandlerExW(SERVICE_INTERNAL_W, WindowsServiceCtrlHandler, nullptr);
    if (!g_hSvcStatus) return;

    ReportWindowsServiceStatus(SERVICE_START_PENDING, NO_ERROR, 3000);
    DisableBackgroundPowerThrottling();

    WSADATA wsa = {};
    WSAStartup(MAKEWORD(2, 2), &wsa);
    CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    MFStartup(MF_VERSION);

    g_app.m_runningAsService = true;
    g_app.m_hServiceStopEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    g_app.LoadPersistentConfigIntoState();
    g_app.StartIpcPipeServer();
    g_app.StartServerUnattended();

    ReportWindowsServiceStatus(SERVICE_RUNNING);

    WaitForSingleObject(g_app.m_hServiceStopEvent, INFINITE);

    g_app.StopServerInternal();
    g_app.StopIpcPipeServer();
    CloseHandle(g_app.m_hServiceStopEvent);
    g_app.m_hServiceStopEvent = nullptr;

    timeEndPeriod(1);
    MFShutdown();
    CoUninitialize();
    WSACleanup();

    ReportWindowsServiceStatus(SERVICE_STOPPED);
}

int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE, LPWSTR lpCmdLine, int nCmdShow) {
    std::wstring cmdArgs = lpCmdLine ? lpCmdLine : L"";
    if (cmdArgs.find(L"--configure-service") != std::wstring::npos) {
        bool enableAuto = (cmdArgs.find(L"auto") != std::wstring::npos);
        return ServiceManagerHelper::ConfigureServiceInScm(enableAuto) ? 0 : 1;
    }
    if (cmdArgs.find(L"--service") != std::wstring::npos) {
        wchar_t svcNameBuf[64] = {};
        wcscpy_s(svcNameBuf, SERVICE_INTERNAL_W);
        SERVICE_TABLE_ENTRYW dispatchTable[] = {
            { svcNameBuf, WindowsServiceMain },
            { nullptr, nullptr }
        };
        StartServiceCtrlDispatcherW(dispatchTable);
        return 0;
    }

    SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    DisableBackgroundPowerThrottling();

    WSADATA wsa = {};
    WSAStartup(MAKEWORD(2, 2), &wsa);
    CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    MFStartup(MF_VERSION);

    WNDCLASSEXW wcMain = { sizeof(WNDCLASSEXW) };
    wcMain.style = CS_HREDRAW | CS_VREDRAW;
    wcMain.lpfnWndProc = MainWndProc;
    wcMain.hInstance = hInstance;
    wcMain.hIcon = LoadIconW(nullptr, IDI_APPLICATION);
    wcMain.hCursor = LoadCursor(nullptr, IDC_ARROW);
    wcMain.hbrBackground = nullptr;
    wcMain.lpszClassName = L"RadminUltraRD_Main";
    RegisterClassExW(&wcMain);

    WNDCLASSEXW wcModal = { sizeof(WNDCLASSEXW) };
    wcModal.style = CS_HREDRAW | CS_VREDRAW | CS_DROPSHADOW;
    wcModal.lpfnWndProc = ModalPinWndProc;
    wcModal.hInstance = hInstance;
    wcModal.hIcon = LoadIconW(nullptr, IDI_APPLICATION);
    wcModal.hCursor = LoadCursor(nullptr, IDC_ARROW);
    wcModal.hbrBackground = nullptr;
    wcModal.lpszClassName = L"RadminUltraRD_PinModal";
    RegisterClassExW(&wcModal);

    WNDCLASSEXW wcWizard = { sizeof(WNDCLASSEXW) };
    wcWizard.style = CS_HREDRAW | CS_VREDRAW | CS_DROPSHADOW;
    wcWizard.lpfnWndProc = WizardModalWndProc;
    wcWizard.hInstance = hInstance;
    wcWizard.hIcon = LoadIconW(nullptr, IDI_APPLICATION);
    wcWizard.hCursor = LoadCursor(nullptr, IDC_ARROW);
    wcWizard.hbrBackground = nullptr;
    wcWizard.lpszClassName = L"RadminUltraRD_SetupModal";
    RegisterClassExW(&wcWizard);

    WNDCLASSEXW wcViewer = { sizeof(WNDCLASSEXW) };
    wcViewer.style = CS_HREDRAW | CS_VREDRAW;
    wcViewer.lpfnWndProc = ViewerWndProc;
    wcViewer.hInstance = hInstance;
    wcViewer.hIcon = LoadIconW(nullptr, IDI_APPLICATION);
    wcViewer.hCursor = LoadCursor(nullptr, IDC_ARROW);
    wcViewer.hbrBackground = (HBRUSH)GetStockObject(BLACK_BRUSH);
    wcViewer.lpszClassName = L"RadminUltraRD_Viewer";
    RegisterClassExW(&wcViewer);

    RECT workArea = {};
    SystemParametersInfoW(SPI_GETWORKAREA, 0, &workArea, 0);
    int screenW = workArea.right - workArea.left;
    int screenH = workArea.bottom - workArea.top;

    UINT dpi = GetDpiForSystem();
    int initW = std::min(screenW - 40, MulDiv(1010, dpi, 96));
    int initH = std::min(screenH - 40, MulDiv(590, dpi, 96));
    int initX = workArea.left + (screenW - initW) / 2;
    int initY = workArea.top + (screenH - initH) / 2;

    g_app.m_hwndViewer = CreateWindowExW(
        WS_EX_ACCEPTFILES, L"RadminUltraRD_Viewer", L"Radmin Ultra-Low Latency Viewer",
        WS_OVERLAPPEDWINDOW, CW_USEDEFAULT, CW_USEDEFAULT, 1280, 720,
        nullptr, nullptr, hInstance, nullptr);
    DragAcceptFiles(g_app.m_hwndViewer, TRUE);

    HWND hwndMain = CreateWindowExW(
        0, L"RadminUltraRD_Main",
        L"Radmin Ultra RD — Zero-Copy Remote Desktop & KVM Host",
        WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN,
        initX, initY, initW, initH,
        nullptr, nullptr, hInstance, nullptr);

    g_app.m_hKeyboardHook = SetWindowsHookExW(WH_KEYBOARD_LL, LowLevelKeyboardProc, hInstance, 0);
    g_app.m_framePacer.Initialize();

    ShowWindow(hwndMain, nCmdShow);
    UpdateWindow(hwndMain);

    // Первый запуск: если зашифрованный DPAPI config.dat отсутствует — открываем Мастер настройки
    if (!DpapiConfigStore::ConfigExists()) {
        g_app.RunFirstTimeSetupWizard();
    } else {
        g_app.LoadPersistentConfigIntoState();
        g_app.SyncUiControlsFromConfig();
    }

    // Подключение к запущенной службе по IPC или автоматический старт хоста при включённом автозапуске
    g_app.PollExternalServiceStatusIfNeeded();
    if (!g_app.m_remoteServiceAttached.load() && g_app.m_configLoaded && g_app.m_config.autoStartWithWindows != 0) {
        g_app.StartServerUnattended();
    }

    HWND tabOrderStream[] = {
        g_app.m_editSrvName, g_app.m_editSrvPort,
        g_app.m_listHosts, g_app.m_editCliIp, g_app.m_editCliPort, g_app.m_editCliPass
    };
    HWND tabOrderSec[] = {
        g_app.m_editSecCurPin, g_app.m_editSecConnPw, g_app.m_editSecNewPin,
        g_app.m_listHosts, g_app.m_editCliIp, g_app.m_editCliPort, g_app.m_editCliPass
    };

    MSG msg = {};
    bool running = true;
    while (running) {
        while (PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE)) {
            if (msg.message == WM_QUIT) {
                running = false;
                break;
            }
            if (msg.message == WM_KEYDOWN && msg.wParam == VK_TAB) {
                HWND cur = GetFocus();
                HWND* order = (g_app.m_hostActiveTab == 0) ? tabOrderStream : tabOrderSec;
                int count = (g_app.m_hostActiveTab == 0) ? (int)_countof(tabOrderStream) : (int)_countof(tabOrderSec);
                for (int i = 0; i < count; ++i) {
                    if (cur == order[i]) {
                        int step = (GetKeyState(VK_SHIFT) & 0x8000) ? -1 : 1;
                        int next = (i + step + count) % count;
                        SetFocus(order[next]);
                        cur = nullptr;
                        break;
                    }
                }
                if (cur == nullptr) continue;
            }
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }

        if (!running) break;

        bool visibleAndActive = (IsWindow(hwndMain) && IsWindowVisible(hwndMain) && !IsIconic(hwndMain));
        float dt = 0.0f;
        if (g_app.m_framePacer.WaitOrCheckFrameReady(visibleAndActive, dt)) {
            g_app.TickAndRenderUi(dt);
        }
    }

    if (g_app.m_hKeyboardHook) UnhookWindowsHookEx(g_app.m_hKeyboardHook);
    timeEndPeriod(1);
    MFShutdown();
    CoUninitialize();
    WSACleanup();
    return (int)msg.wParam;
}
