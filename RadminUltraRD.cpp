// ============================================================================
// RadminUltraRD.cpp — Minimal-Footprint Zero-Copy Remote Desktop & KVM Utility
// Build (x64 Native Tools Command Prompt for VS 2022+):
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
#include <psapi.h>
#include <commdlg.h>
#include <shlobj.h>
#include <shellapi.h>
#include <mmsystem.h>
#include <commctrl.h>
#include <bcrypt.h>
#include <dwmapi.h>
#include <avrt.h>

#if __has_include(<SDL3/SDL.h>)
#define RADMIN_HAS_SDL3 1
#include <SDL3/SDL.h>
#pragma comment(lib, "SDL3.lib")
#else
#define RADMIN_HAS_SDL3 0
#endif

#include <d3d11.h>
#include <d3d11_1.h>
#include <dxgi1_2.h>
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

#include <vector>
#include <array>
#include <memory>
#include <string>
#include <thread>
#include <mutex>
#include <atomic>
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
#pragma comment(lib, "avrt.lib")
#pragma comment(lib, "d3d11.lib")
#pragma comment(lib, "dxgi.lib")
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
static constexpr uint32_t  MAGIC_CONFIG_FILE   = 0x52444347; // 'RDCG'
static constexpr ULONG_PTR INJECTED_SIGNATURE  = 0x52444D4E;
static constexpr size_t    MAX_UDP_PAYLOAD     = 1340;
static constexpr size_t    MAX_CLIPBOARD_BYTES = 16 * 1024 * 1024;
static constexpr size_t    FILE_CHUNK_SIZE     = 64 * 1024;

enum VideoFrameFlags : uint8_t {
    VID_FLAG_KEYFRAME = 0x01,
    VID_FLAG_HEVC     = 0x02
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

struct PersistentAppConfig {
    uint32_t magic = MAGIC_CONFIG_FILE;
    uint32_t version = 3;
    wchar_t  serverName[64] = L"WORKSTATION";
    uint16_t serverPort = DEFAULT_STREAM_PORT;
    uint8_t  hostAccessEnabled = 0; // Strictly Viewer-Only (0) by default
    uint8_t  launchOnStartup = 0;
    uint8_t  preferHevc = 0;
    uint8_t  minimizeOnConnect = 0;
    uint8_t  hasControlPassword = 0;
    char     viewerPassword[128] = {};
    uint8_t  controlSalt[32] = {};
    uint8_t  controlHash[32] = {};
};
#pragma pack(pop)

// ============================================================================
// FIXED-SIZE PRE-ALLOCATED PACKET RING BUFFER POOL (ZERO HEAP ALLOCATIONS)
// ============================================================================
template <size_t Capacity>
class FixedPacketRingPool {
public:
    static constexpr size_t MAX_DGRAM_BYTES = sizeof(UdpVideoHeader) + MAX_UDP_PAYLOAD;

    struct PacketSlot {
        uint32_t    frameId = 0;
        uint16_t    length = 0;
        alignas(16) uint8_t bytes[MAX_DGRAM_BYTES];
    };

    void Clear() noexcept {
        std::lock_guard<std::mutex> lock(m_mtx);
        m_head = 0;
        m_tail = 0;
        m_count = 0;
    }

    bool PushDropOldestNonKey(uint32_t frameId, const void* hdr, size_t hdrLen,
                              const void* payload, size_t payloadLen, bool& outDropped) noexcept {
        outDropped = false;
        if (hdrLen + payloadLen > MAX_DGRAM_BYTES) return false;
        std::lock_guard<std::mutex> lock(m_mtx);
        if (m_count == Capacity) {
            m_head = (m_head + 1) % Capacity;
            m_count--;
            outDropped = true;
        }
        PacketSlot& s = m_slots[m_tail];
        s.frameId = frameId;
        s.length = static_cast<uint16_t>(hdrLen + payloadLen);
        memcpy(s.bytes, hdr, hdrLen);
        if (payloadLen > 0) memcpy(s.bytes + hdrLen, payload, payloadLen);
        m_tail = (m_tail + 1) % Capacity;
        m_count++;
        return true;
    }

    bool Pop(PacketSlot& outSlot) noexcept {
        std::lock_guard<std::mutex> lock(m_mtx);
        if (m_count == 0) return false;
        const PacketSlot& src = m_slots[m_head];
        outSlot.frameId = src.frameId;
        outSlot.length = src.length;
        memcpy(outSlot.bytes, src.bytes, src.length);
        m_head = (m_head + 1) % Capacity;
        m_count--;
        return true;
    }

private:
    std::mutex                        m_mtx;
    size_t                            m_head = 0;
    size_t                            m_tail = 0;
    size_t                            m_count = 0;
    std::array<PacketSlot, Capacity>  m_slots;
};

// ============================================================================
// TIME, ENCODING, POWER STATE, AND WINDOW CHROME HELPERS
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

// Enabled strictly during active streaming sessions; idle state keeps normal OS power & timer coalescing
static void SetStreamingPowerMode(bool activeStream) {
    static std::atomic<int> s_activeRefs{ 0 };
    if (activeStream) {
        if (s_activeRefs.fetch_add(1) == 0) {
            PROCESS_POWER_THROTTLING_STATE state = {};
            state.Version = PROCESS_POWER_THROTTLING_CURRENT_VERSION;
            state.ControlMask = PROCESS_POWER_THROTTLING_EXECUTION_SPEED |
                                PROCESS_POWER_THROTTLING_IGNORE_TIMER_RESOLUTION;
            state.StateMask = 0;
            SetProcessInformation(GetCurrentProcess(), ProcessPowerThrottling, &state, sizeof(state));
            SetPriorityClass(GetCurrentProcess(), ABOVE_NORMAL_PRIORITY_CLASS);
        }
    } else {
        int prev = s_activeRefs.fetch_sub(1);
        if (prev <= 1) {
            s_activeRefs = 0;
            SetPriorityClass(GetCurrentProcess(), NORMAL_PRIORITY_CLASS);
            EmptyWorkingSet(GetCurrentProcess());
        }
    }
}

static void ApplyWindowDarkChrome(HWND hwnd, bool isModal = false) {
    if (!hwnd) return;
    BOOL dark = TRUE;
    if (FAILED(DwmSetWindowAttribute(hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE, &dark, sizeof(dark)))) {
        DwmSetWindowAttribute(hwnd, 19, &dark, sizeof(dark));
    }
    DWORD pref = isModal ? 3 : 2; // DWMWCP_ROUNDSMALL for crisp engineering dialogs
    DwmSetWindowAttribute(hwnd, DWMWA_WINDOW_CORNER_PREFERENCE, &pref, sizeof(pref));
    COLORREF borderCol = RGB(32, 35, 42);
    DwmSetWindowAttribute(hwnd, DWMWA_BORDER_COLOR, &borderCol, sizeof(borderCol));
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
// DPAPI CREDENTIAL & SETTINGS PERSISTENCE (CRYPTPROTECT_UI_FORBIDDEN)
// ============================================================================
class DpapiConfigStore {
public:
    static std::wstring GetExecutablePath() {
        wchar_t buf[MAX_PATH] = {};
        GetModuleFileNameW(nullptr, buf, MAX_PATH);
        return buf;
    }

    static std::wstring GetConfigPath() {
        std::wstring exe = GetExecutablePath();
        size_t pos = exe.find_last_of(L"\\/");
        std::wstring dir = (pos != std::wstring::npos) ? exe.substr(0, pos) : L".";
        return dir + L"\\config.dat";
    }

    static bool Save(const PersistentAppConfig& cfg) {
        static const uint8_t kAppEntropy[16] = {
            0x52, 0x41, 0x44, 0x4D, 0x49, 0x4E, 0x5F, 0x56,
            0x32, 0x5F, 0x44, 0x50, 0x41, 0x50, 0x49, 0x31
        };
        DATA_BLOB inBlob = { (DWORD)sizeof(PersistentAppConfig), (BYTE*)const_cast<PersistentAppConfig*>(&cfg) };
        DATA_BLOB entBlob = { (DWORD)sizeof(kAppEntropy), (BYTE*)const_cast<uint8_t*>(kAppEntropy) };
        DATA_BLOB outBlob = {};

        if (!CryptProtectData(&inBlob, L"RadminUltraRD_v2", &entBlob, nullptr, nullptr,
                              CRYPTPROTECT_UI_FORBIDDEN, &outBlob)) {
            return false;
        }

        std::wstring path = GetConfigPath();
        HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h == INVALID_HANDLE_VALUE) {
            LocalFree(outBlob.pbData);
            return false;
        }
        DWORD written = 0;
        bool ok = WriteFile(h, outBlob.pbData, outBlob.cbData, &written, nullptr) && written == outBlob.cbData;
        CloseHandle(h);
        LocalFree(outBlob.pbData);
        return ok;
    }

    static bool Load(PersistentAppConfig& outCfg) {
        std::wstring path = GetConfigPath();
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
            0x52, 0x41, 0x44, 0x4D, 0x49, 0x4E, 0x5F, 0x56,
            0x32, 0x5F, 0x44, 0x50, 0x41, 0x50, 0x49, 0x31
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
            if (parsed->magic == MAGIC_CONFIG_FILE && parsed->version == 3) {
                outCfg = *parsed;
                valid = true;
            }
        }
        SecureZeroMemory(decBlob.pbData, decBlob.cbData);
        LocalFree(decBlob.pbData);
        return valid;
    }
};

// ============================================================================
// USER STARTUP PREFERENCE HELPER (HKCU RUN KEY, QUIET TRAY LAUNCH)
// ============================================================================
class WindowsStartupRegistry {
public:
    static constexpr const wchar_t* kRunSubKey = L"Software\\Microsoft\\Windows\\CurrentVersion\\Run";
    static constexpr const wchar_t* kValueName = L"RadminUltraRD";

    static bool SetEnabled(bool enable) {
        HKEY hKey = nullptr;
        if (RegOpenKeyExW(HKEY_CURRENT_USER, kRunSubKey, 0, KEY_SET_VALUE | KEY_QUERY_VALUE, &hKey) != ERROR_SUCCESS) {
            return false;
        }
        LSTATUS st = ERROR_SUCCESS;
        if (enable) {
            std::wstring cmd = L"\"" + DpapiConfigStore::GetExecutablePath() + L"\" --minimized";
            DWORD cb = static_cast<DWORD>((cmd.size() + 1) * sizeof(wchar_t));
            st = RegSetValueExW(hKey, kValueName, 0, REG_SZ, reinterpret_cast<const BYTE*>(cmd.c_str()), cb);
        } else {
            st = RegDeleteValueW(hKey, kValueName);
            if (st == ERROR_FILE_NOT_FOUND) st = ERROR_SUCCESS;
        }
        RegCloseKey(hKey);
        return st == ERROR_SUCCESS;
    }

    static bool IsEnabled() {
        HKEY hKey = nullptr;
        if (RegOpenKeyExW(HKEY_CURRENT_USER, kRunSubKey, 0, KEY_QUERY_VALUE, &hKey) != ERROR_SUCCESS) {
            return false;
        }
        DWORD type = 0, cb = 0;
        bool exists = (RegQueryValueExW(hKey, kValueName, nullptr, &type, nullptr, &cb) == ERROR_SUCCESS &&
                       type == REG_SZ && cb > sizeof(wchar_t));
        RegCloseKey(hKey);
        return exists;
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

static void ConfigureLowLatencySocket(SOCKET s, bool isTcp, bool nonBlocking = false) {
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

// Reusable per-thread WSAEVENT to avoid kernel object churn during streaming I/O
struct ThreadLocalWsaEvent {
    WSAEVENT hEvent = WSA_INVALID_EVENT;
    ThreadLocalWsaEvent() noexcept { hEvent = WSACreateEvent(); }
    ~ThreadLocalWsaEvent() noexcept {
        if (hEvent != WSA_INVALID_EVENT) WSACloseEvent(hEvent);
    }
};

static WSAEVENT GetThreadIoEvent() noexcept {
    thread_local ThreadLocalWsaEvent tlEvent;
    if (tlEvent.hEvent != WSA_INVALID_EVENT) WSAResetEvent(tlEvent.hEvent);
    return tlEvent.hEvent;
}

// RAII wrapper for WSAEventSelect-driven sockets (listener, discovery, and UDP video channels)
class WsaSocketEvent {
public:
    WsaSocketEvent() noexcept : m_event(WSACreateEvent()) {}
    ~WsaSocketEvent() noexcept {
        if (m_event != WSA_INVALID_EVENT) WSACloseEvent(m_event);
    }
    WsaSocketEvent(const WsaSocketEvent&) = delete;
    WsaSocketEvent& operator=(const WsaSocketEvent&) = delete;

    bool Bind(SOCKET s, long networkEvents) noexcept {
        if (s == INVALID_SOCKET || m_event == WSA_INVALID_EVENT) return false;
        WSAResetEvent(m_event);
        return WSAEventSelect(s, m_event, networkEvents) == 0;
    }

    void Signal() noexcept {
        if (m_event != WSA_INVALID_EVENT) WSASetEvent(m_event);
    }

    void Reset() noexcept {
        if (m_event != WSA_INVALID_EVENT) WSAResetEvent(m_event);
    }

    WSAEVENT Handle() const noexcept { return m_event; }

private:
    WSAEVENT m_event = WSA_INVALID_EVENT;
};

static bool SendAllTcp(SOCKET s, const void* data, size_t len, WSAEVENT hStopEvent = WSA_INVALID_EVENT, DWORD timeoutMs = 10000) {
    if (s == INVALID_SOCKET) return false;
    const char* ptr = static_cast<const char*>(data);
    size_t total = 0;
    WSAEVENT hIoEvent = GetThreadIoEvent();
    if (hIoEvent == WSA_INVALID_EVENT) return false;

    while (total < len) {
        WSABUF buf = { static_cast<ULONG>(len - total), const_cast<char*>(ptr + total) };
        DWORD sent = 0;
        WSAOVERLAPPED ov = {};
        ov.hEvent = hIoEvent;
        WSAResetEvent(hIoEvent);

        int rc = WSASend(s, &buf, 1, &sent, 0, &ov, nullptr);
        if (rc == 0) {
            if (sent == 0) return false;
            total += sent;
            continue;
        }
        if (WSAGetLastError() != WSA_IO_PENDING) return false;

        WSAEVENT waits[2] = { hIoEvent, hStopEvent };
        DWORD waitCount = (hStopEvent != WSA_INVALID_EVENT) ? 2 : 1;
        DWORD w = WSAWaitForMultipleEvents(waitCount, waits, FALSE, timeoutMs, FALSE);
        if (w != WSA_WAIT_EVENT_0) {
            CancelIoEx(reinterpret_cast<HANDLE>(s), reinterpret_cast<LPOVERLAPPED>(&ov));
            DWORD dummyBytes = 0, dummyFlags = 0;
            WSAGetOverlappedResult(s, &ov, &dummyBytes, TRUE, &dummyFlags);
            return false;
        }

        DWORD flags = 0;
        if (!WSAGetOverlappedResult(s, &ov, &sent, FALSE, &flags) || sent == 0) return false;
        total += sent;
    }
    return true;
}

static bool RecvAllTcp(SOCKET s, void* data, size_t len, WSAEVENT hStopEvent = WSA_INVALID_EVENT, DWORD timeoutMs = 60000) {
    if (s == INVALID_SOCKET) return false;
    char* ptr = static_cast<char*>(data);
    size_t total = 0;
    WSAEVENT hIoEvent = GetThreadIoEvent();
    if (hIoEvent == WSA_INVALID_EVENT) return false;

    while (total < len) {
        WSABUF buf = { static_cast<ULONG>(len - total), ptr + total };
        DWORD rcvd = 0;
        DWORD flags = 0;
        WSAOVERLAPPED ov = {};
        ov.hEvent = hIoEvent;
        WSAResetEvent(hIoEvent);

        int rc = WSARecv(s, &buf, 1, &rcvd, &flags, &ov, nullptr);
        if (rc == 0) {
            if (rcvd == 0) return false;
            total += rcvd;
            continue;
        }
        if (WSAGetLastError() != WSA_IO_PENDING) return false;

        WSAEVENT waits[2] = { hIoEvent, hStopEvent };
        DWORD waitCount = (hStopEvent != WSA_INVALID_EVENT) ? 2 : 1;
        DWORD w = WSAWaitForMultipleEvents(waitCount, waits, FALSE, timeoutMs, FALSE);
        if (w != WSA_WAIT_EVENT_0) {
            CancelIoEx(reinterpret_cast<HANDLE>(s), reinterpret_cast<LPOVERLAPPED>(&ov));
            DWORD dummyBytes = 0, dummyFlags = 0;
            WSAGetOverlappedResult(s, &ov, &dummyBytes, TRUE, &dummyFlags);
            return false;
        }

        if (!WSAGetOverlappedResult(s, &ov, &rcvd, FALSE, &flags) || rcvd == 0) return false;
        total += rcvd;
    }
    return true;
}

static bool ConnectTcpWithTimeout(SOCKET s, const sockaddr_in& addr, DWORD timeoutMs) {
    WsaSocketEvent connEv;
    if (!connEv.Bind(s, FD_CONNECT)) return false;

    int rc = connect(s, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr));
    if (rc == SOCKET_ERROR) {
        if (WSAGetLastError() != WSAEWOULDBLOCK) return false;
        WSAEVENT ev = connEv.Handle();
        DWORD w = WSAWaitForMultipleEvents(1, &ev, FALSE, timeoutMs, FALSE);
        if (w != WSA_WAIT_EVENT_0) return false;
        WSANETWORKEVENTS ne = {};
        if (WSAEnumNetworkEvents(s, ev, &ne) != 0) return false;
        if (!(ne.lNetworkEvents & FD_CONNECT) || ne.iErrorCode[FD_CONNECT_BIT] != 0) return false;
    }

    // Restore blocking/overlapped semantics after non-blocking connect handshake
    WSAEventSelect(s, nullptr, 0);
    u_long nb = 0;
    ioctlsocket(s, FIONBIO, &nb);
    return true;
}

// ============================================================================
// FILE TRANSFER RECEIVER (SAVES TO DESKTOP WITH PROGRESS)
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
            outStatus = L"File create failed: " + rawName;
            return false;
        }

        m_activeTransferId = start.transferId;
        m_totalBytes = start.totalSize;
        m_receivedBytes = 0;
        m_fileName = rawName;
        outStatus = L"Receiving: " + m_fileName + L" (0%)";
        return true;
    }

    bool OnFileChunk(const FileChunkHeaderPayload& hdr, const uint8_t* data, std::wstring& outStatus, float& outPct, bool& notifyUi) {
        notifyUi = false;
        if (m_hFile == INVALID_HANDLE_VALUE || hdr.transferId != m_activeTransferId) return false;

        DWORD written = 0;
        if (!WriteFile(m_hFile, data, hdr.chunkSize, &written, nullptr) || written != hdr.chunkSize) {
            CloseActiveFile();
            outStatus = L"File write error: " + m_fileName;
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
            ss << L"Receiving: " << m_fileName << L" [" << pct << L"%, "
               << std::fixed << std::setprecision(1) << (m_receivedBytes / 1048576.0)
               << L" / " << (m_totalBytes / 1048576.0) << L" MB]";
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
                ? (L"Saved to Desktop: " + m_fileName)
                : (L"Transfer interrupted: " + m_fileName);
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
// DXGI DESKTOP DUPLICATION CAPTURER (ZERO-COPY GPU VRAM -> NV12)
// ============================================================================
enum class CaptureStatus : uint8_t {
    FrameReady = 0,
    IdleSkipped,
    TransientFailure
};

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

    CaptureStatus CaptureGpuNv12(ComPtr<ID3D11Texture2D>& outNv12GpuTex, uint32_t& outWidth, uint32_t& outHeight,
                                 bool forceEvenOnTimeout, UINT waitTimeoutMs = 8) {
        outNv12GpuTex.Reset();
        if (!m_device && !Initialize(m_maxEncodeW, m_maxEncodeH)) return CaptureStatus::TransientFailure;
        if (!m_dupl) {
            if (!InitDuplication()) return CaptureStatus::TransientFailure;
            m_vpReady = InitVideoProcessor();
        }
        if (!m_vpReady) return CaptureStatus::TransientFailure;

        DXGI_OUTDUPL_FRAME_INFO frameInfo = {};
        ComPtr<IDXGIResource> desktopRes;
        UINT timeoutMs = (!m_hasCachedFrame) ? 45 : waitTimeoutMs;
        HRESULT hr = m_dupl->AcquireNextFrame(timeoutMs, &frameInfo, &desktopRes);

        if (hr == DXGI_ERROR_WAIT_TIMEOUT) {
            if (!m_hasCachedFrame) SeedInitialDesktopTexture();
            else if (!forceEvenOnTimeout) return CaptureStatus::IdleSkipped;
        } else if (hr == DXGI_ERROR_ACCESS_LOST || hr == DXGI_ERROR_INVALID_CALL) {
            m_dupl.Reset();
            return CaptureStatus::TransientFailure;
        } else if (FAILED(hr)) {
            return CaptureStatus::TransientFailure;
        } else {
            // Skip encoding completely when DXGI reports AccumulatedFrames == 0
            if (frameInfo.AccumulatedFrames == 0) {
                m_dupl->ReleaseFrame();
                if (m_hasCachedFrame && !forceEvenOnTimeout) {
                    return CaptureStatus::IdleSkipped;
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

        if (!m_hasCachedFrame) return CaptureStatus::TransientFailure;
        outWidth = m_encodeWidth;
        outHeight = m_encodeHeight;

        size_t slot = m_ringIndex;
        m_ringIndex = (m_ringIndex + 1) % SURFACE_RING_COUNT;
        if (!ConvertOnGpuToSlot(slot)) return CaptureStatus::TransientFailure;

        outNv12GpuTex = m_nv12GpuRing[slot];
        return outNv12GpuTex ? CaptureStatus::FrameReady : CaptureStatus::TransientFailure;
    }

    IMFDXGIDeviceManager* GetDxgiDeviceManager() const noexcept { return m_dxgiManager.Get(); }
    ID3D11Device*         GetDevice()            const noexcept { return m_device.Get(); }
    ID3D11DeviceContext*  GetContext()           const noexcept { return m_context.Get(); }
    RECT                  GetDesktopRect()       const noexcept { return m_desktopRect; }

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
        desc.CPUAccessFlags = 0; // Strictly GPU VRAM, zero CPU staging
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
        nv12Desc.CPUAccessFlags = 0; // Zero-Copy VRAM texture for MFCreateDXGISurfaceBuffer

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
// ZERO-COPY HARDWARE H.264 / HEVC ENCODER (REUSABLE IMFSAMPLE POOL)
// ============================================================================
class LowLatencyH264Encoder {
public:
    static constexpr size_t SAMPLE_POOL_COUNT = 4;

    ~LowLatencyH264Encoder() { Shutdown(); }

    void Shutdown() {
        if (m_encoder) {
            m_encoder->ProcessMessage(MFT_MESSAGE_NOTIFY_END_OF_STREAM, 0);
            m_encoder->ProcessMessage(MFT_MESSAGE_COMMAND_FLUSH, 0);
        }
        for (auto& s : m_reusableInSamples) {
            if (s) s->RemoveAllBuffers();
            s.Reset();
        }
        if (m_reusableOutSample) m_reusableOutSample->RemoveAllBuffers();
        m_reusableOutSample.Reset();
        m_reusableOutBuf.Reset();
        m_reusableOutCap = 0;
        m_sampleCursor = 0;

        m_eventGen.Reset();
        m_codecApi.Reset();
        m_encoder.Reset();
        m_fallbackStagingTex.Reset();
        m_spsPpsHeader.clear();
        m_isAsyncMft = false;
        m_isHardwareMft = false;
        m_useHevc = false;
        m_needInputCount = 0;
        m_currentMeanBps = 0;
        m_currentMaxBps = 0;
    }

    bool Initialize(uint32_t width, uint32_t height, uint32_t fps, IMFDXGIDeviceManager* dxgiManager, bool preferHevc = false) {
        Shutdown();
        m_width = width;
        m_height = height;
        m_fps = fps;
        m_pts = 0;

        if (preferHevc && TryInitTransform(width, height, fps, dxgiManager, true, true)) {
            return true;
        }
        if (TryInitTransform(width, height, fps, dxgiManager, false, true)) {
            return true;
        }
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

    void UpdateDynamicBitrateCap(uint32_t rttUs) {
        if (!m_codecApi) return;
        double pixelScale = std::clamp(((double)m_width * m_height) / (1920.0 * 1080.0), 0.35, 2.0);
        uint32_t targetMean = static_cast<uint32_t>(10000000.0 * pixelScale);
        if (rttUs > 80000)      targetMean = static_cast<uint32_t>(targetMean * 0.45);
        else if (rttUs > 35000) targetMean = static_cast<uint32_t>(targetMean * 0.70);
        targetMean = std::clamp<uint32_t>(targetMean, 2500000u, 22000000u);
        uint32_t targetMax = targetMean * 2;

        if (m_currentMeanBps != 0 &&
            std::abs(static_cast<int64_t>(targetMean) - static_cast<int64_t>(m_currentMeanBps)) < 1500000) {
            return;
        }
        m_currentMeanBps = targetMean;
        m_currentMaxBps = targetMax;

        VARIANT var = {};
        var.vt = VT_UI4;
        var.ulVal = targetMean;
        m_codecApi->SetValue(&CODECAPI_AVEncCommonMeanBitRate, &var);
        var.ulVal = targetMax;
        m_codecApi->SetValue(&CODECAPI_AVEncCommonMaxBitRate, &var);
    }

    bool EncodeGpuFrame(ID3D11Texture2D* nv12GpuTex, ID3D11Device* dev, ID3D11DeviceContext* ctx,
                        std::vector<uint8_t>& outBitStream, bool& outIsKeyFrame) {
        outBitStream.clear();
        outIsKeyFrame = false;
        if (!m_encoder || !nv12GpuTex) return false;

        ComPtr<IMFMediaBuffer> inBuf;
        if (m_isHardwareMft) {
            // Pass ID3D11Texture2D directly into Media Foundation via MFCreateDXGISurfaceBuffer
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
            if (!BuildSoftwareFallbackBuffer(nv12GpuTex, dev, ctx, inBuf)) return false;
        }

        // Reuse pre-allocated IMFSample slot (zero heap allocation per frame)
        ComPtr<IMFSample>& inSample = m_reusableInSamples[m_sampleCursor];
        m_sampleCursor = (m_sampleCursor + 1) % SAMPLE_POOL_COUNT;
        if (!inSample && FAILED(MFCreateSample(&inSample))) return false;
        inSample->RemoveAllBuffers();
        inSample->AddBuffer(inBuf.Get());

        int64_t duration = 10000000LL / std::max<uint32_t>(1, m_fps);
        inSample->SetSampleTime(m_pts);
        inSample->SetSampleDuration(duration);
        m_pts += duration;

        if (m_isAsyncMft && m_eventGen) {
            PumpAsyncEventsNonBlocking(outBitStream, outIsKeyFrame);
            while (m_needInputCount == 0) {
                if (!WaitAndProcessSingleAsyncEvent(outBitStream, outIsKeyFrame)) return false;
            }
            m_needInputCount--;
            outBitStream.clear();
            outIsKeyFrame = false;

            if (FAILED(m_encoder->ProcessInput(0, inSample.Get(), 0))) {
                inSample->RemoveAllBuffers();
                return false;
            }

            PumpAsyncEventsNonBlocking(outBitStream, outIsKeyFrame);
            while (outBitStream.empty() && m_needInputCount == 0) {
                if (!WaitAndProcessSingleAsyncEvent(outBitStream, outIsKeyFrame)) break;
            }
            inSample->RemoveAllBuffers();
            return !outBitStream.empty();
        }

        if (FAILED(m_encoder->ProcessInput(0, inSample.Get(), 0))) {
            inSample->RemoveAllBuffers();
            return false;
        }
        while (DrainSingleOutput(outBitStream, outIsKeyFrame)) {}
        inSample->RemoveAllBuffers();
        return !outBitStream.empty();
    }

    uint32_t GetWidth()      const noexcept { return m_width; }
    uint32_t GetHeight()     const noexcept { return m_height; }
    bool     IsHevc()        const noexcept { return m_useHevc; }
    bool     IsHardwareGpu() const noexcept { return m_isHardwareMft; }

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

        m_currentMeanBps = 10000000;
        m_currentMaxBps  = 20000000;
        var.ulVal = m_currentMeanBps;
        m_codecApi->SetValue(&CODECAPI_AVEncCommonMeanBitRate, &var);
        var.ulVal = m_currentMaxBps;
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
        outType->SetUINT32(MF_MT_AVG_BITRATE, 10000000);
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

        for (auto& s : m_reusableInSamples) MFCreateSample(&s);

        m_encoder->ProcessMessage(MFT_MESSAGE_NOTIFY_BEGIN_STREAMING, 0);
        m_encoder->ProcessMessage(MFT_MESSAGE_NOTIFY_START_OF_STREAM, 0);
        return true;
    }

    void HandleMediaEvent(IMFMediaEvent* ev, std::vector<uint8_t>& outBitStream, bool& outIsKeyFrame) {
        MediaEventType met = MEUnknown;
        ev->GetType(&met);
        if (met == METransformNeedInput) {
            m_needInputCount++;
        } else if (met == METransformHaveOutput) {
            DrainSingleOutput(outBitStream, outIsKeyFrame);
        }
    }

    void PumpAsyncEventsNonBlocking(std::vector<uint8_t>& outBitStream, bool& outIsKeyFrame) {
        if (!m_eventGen) return;
        while (true) {
            ComPtr<IMFMediaEvent> ev;
            if (FAILED(m_eventGen->GetEvent(MF_EVENT_FLAG_NO_WAIT, &ev)) || !ev) break;
            HandleMediaEvent(ev.Get(), outBitStream, outIsKeyFrame);
        }
    }

    bool WaitAndProcessSingleAsyncEvent(std::vector<uint8_t>& outBitStream, bool& outIsKeyFrame) {
        if (!m_eventGen) return false;
        ComPtr<IMFMediaEvent> ev;
        if (FAILED(m_eventGen->GetEvent(0, &ev)) || !ev) return false;
        HandleMediaEvent(ev.Get(), outBitStream, outIsKeyFrame);
        return true;
    }

    bool DrainSingleOutput(std::vector<uint8_t>& outBitStream, bool& outIsKeyFrame) {
        MFT_OUTPUT_STREAM_INFO streamInfo = {};
        m_encoder->GetOutputStreamInfo(0, &streamInfo);
        bool providesSamples = (streamInfo.dwFlags & MFT_OUTPUT_STREAM_PROVIDES_SAMPLES) != 0;

        if (!providesSamples) {
            DWORD needed = streamInfo.cbSize ? streamInfo.cbSize : (m_width * m_height);
            if (!m_reusableOutBuf || m_reusableOutCap < needed) {
                m_reusableOutBuf.Reset();
                if (FAILED(MFCreateMemoryBuffer(needed, &m_reusableOutBuf))) return false;
                m_reusableOutCap = needed;
            }
            m_reusableOutBuf->SetCurrentLength(0);
            if (!m_reusableOutSample && FAILED(MFCreateSample(&m_reusableOutSample))) return false;
            m_reusableOutSample->RemoveAllBuffers();
            m_reusableOutSample->AddBuffer(m_reusableOutBuf.Get());
        }

        MFT_OUTPUT_DATA_BUFFER outData = {};
        outData.pSample = providesSamples ? nullptr : m_reusableOutSample.Get();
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
        else                 resultSample = m_reusableOutSample;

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

    ComPtr<IMFTransform>                                m_encoder;
    ComPtr<ICodecAPI>                                   m_codecApi;
    ComPtr<IMFMediaEventGenerator>                      m_eventGen;
    ComPtr<ID3D11Texture2D>                             m_fallbackStagingTex;
    std::array<ComPtr<IMFSample>, SAMPLE_POOL_COUNT>    m_reusableInSamples;
    ComPtr<IMFSample>                                   m_reusableOutSample;
    ComPtr<IMFMediaBuffer>                              m_reusableOutBuf;
    DWORD                                               m_reusableOutCap = 0;
    size_t                                              m_sampleCursor = 0;
    std::vector<uint8_t>                                m_spsPpsHeader;
    uint32_t                                            m_width = 0, m_height = 0, m_fps = 60;
    uint32_t                                            m_needInputCount = 0;
    uint32_t                                            m_currentMeanBps = 0, m_currentMaxBps = 0;
    int64_t                                             m_pts = 0;
    bool                                                m_isAsyncMft = false;
    bool                                                m_isHardwareMft = false;
    bool                                                m_useHevc = false;
};

// ============================================================================
// VIEWER ZERO-COPY HARDWARE D3D11 DECODER + GPU VIDEO PROCESSOR PRESENTER
// Decodes H.264/HEVC via IMFDXGIDeviceManager into GPU NV12 surfaces, converts
// NV12 -> BGRA on GPU via ID3D11VideoProcessorBlt with zero CPU readback, and
// binds directly to SDL3 renderer (or D3D11 FLIP_DISCARD swapchain).
// ============================================================================
class ViewerGpuVideoPipeline {
public:
    ~ViewerGpuVideoPipeline() { Shutdown(); }

    bool Initialize(HWND hwnd) {
        std::lock_guard<std::mutex> lock(m_renderMutex);
        ShutdownInternal();
        if (!IsWindow(hwnd)) return false;
        m_hwnd = hwnd;

        RECT rc = {};
        GetClientRect(hwnd, &rc);
        m_winWidth  = std::max<uint32_t>(64, rc.right - rc.left);
        m_winHeight = std::max<uint32_t>(64, rc.bottom - rc.top);

#if RADMIN_HAS_SDL3
        SDL_PropertiesID winProps = SDL_CreateProperties();
        SDL_SetPointerProperty(winProps, SDL_PROP_WINDOW_CREATE_WIN32_HWND_POINTER, hwnd);
        m_sdlWindow = SDL_CreateWindowWithProperties(winProps);
        SDL_DestroyProperties(winProps);
        if (m_sdlWindow) {
            m_sdlRenderer = SDL_CreateRenderer(m_sdlWindow, "direct3d11");
            if (m_sdlRenderer) {
                SDL_PropertiesID rProps = SDL_GetRendererProperties(m_sdlRenderer);
                auto* rawDev = static_cast<ID3D11Device*>(
                    SDL_GetPointerProperty(rProps, SDL_PROP_RENDERER_D3D11_DEVICE_POINTER, nullptr));
                if (rawDev) {
                    m_device = rawDev;
                    m_device->GetImmediateContext(&m_context);
                }
            }
        }
#endif

        if (!m_device) {
            D3D_FEATURE_LEVEL levels[] = { D3D_FEATURE_LEVEL_11_1, D3D_FEATURE_LEVEL_11_0 };
            D3D_FEATURE_LEVEL achieved;
            UINT devFlags = D3D11_CREATE_DEVICE_BGRA_SUPPORT | D3D11_CREATE_DEVICE_VIDEO_SUPPORT;
            if (FAILED(D3D11CreateDevice(nullptr, D3D_DRIVER_TYPE_HARDWARE, nullptr, devFlags,
                                         levels, _countof(levels), D3D11_SDK_VERSION,
                                         &m_device, &achieved, &m_context))) {
                if (FAILED(D3D11CreateDevice(nullptr, D3D_DRIVER_TYPE_HARDWARE, nullptr, D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                                             levels, _countof(levels), D3D11_SDK_VERSION,
                                             &m_device, &achieved, &m_context))) {
                    return false;
                }
            }

            ComPtr<IDXGIDevice1> dxgiDev;
            if (SUCCEEDED(m_device.As(&dxgiDev))) {
                dxgiDev->SetMaximumFrameLatency(1);
                ComPtr<IDXGIAdapter> adapter;
                if (SUCCEEDED(dxgiDev->GetAdapter(&adapter))) {
                    ComPtr<IDXGIFactory2> factory;
                    if (SUCCEEDED(adapter->GetParent(IID_PPV_ARGS(&factory)))) {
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
                            if (FAILED(factory->CreateSwapChainForHwnd(m_device.Get(), hwnd, &scDesc, nullptr, nullptr, &m_swapChain))) {
                                ShutdownInternal();
                                return false;
                            }
                        }
                        factory->MakeWindowAssociation(hwnd, DXGI_MWA_NO_ALT_ENTER);
                    }
                }
            }
        }

        ComPtr<ID3D10Multithread> mt;
        if (SUCCEEDED(m_device.As(&mt))) mt->SetMultithreadProtected(TRUE);

        m_device.As(&m_videoDevice);
        m_context.As(&m_videoContext);

        if (SUCCEEDED(MFCreateDXGIDeviceManager(&m_dxgiToken, &m_dxgiManager))) {
            m_dxgiManager->ResetDevice(m_device.Get(), m_dxgiToken);
        }

        return RecreateOutputSurfaceLocked();
    }

    void Shutdown() {
        std::lock_guard<std::mutex> lock(m_renderMutex);
        ShutdownInternal();
    }

    void OnResize(uint32_t newWidth, uint32_t newHeight) {
        std::lock_guard<std::mutex> lock(m_renderMutex);
        if (!m_device || newWidth == 0 || newHeight == 0) return;
        if (newWidth == m_winWidth && newHeight == m_winHeight) return;
        m_winWidth = newWidth;
        m_winHeight = newHeight;

        m_vpOutView.Reset();
        m_bgraRenderTex.Reset();
#if RADMIN_HAS_SDL3
        if (m_sdlTexture) {
            SDL_DestroyTexture(m_sdlTexture);
            m_sdlTexture = nullptr;
        }
#endif
        if (m_swapChain) {
            m_context->OMSetRenderTargets(0, nullptr, nullptr);
            m_swapChain->ResizeBuffers(0, newWidth, newHeight, DXGI_FORMAT_UNKNOWN, 0);
        }
        RecreateOutputSurfaceLocked();
        if (m_streamWidth > 0 && m_streamHeight > 0) {
            EnsureVideoProcessorLocked(m_alignedWidth ? m_alignedWidth : m_streamWidth,
                                       m_alignedHeight ? m_alignedHeight : m_streamHeight);
        }
    }

    bool DecodeAndPresent(const uint8_t* bitData, size_t len, uint32_t dispW, uint32_t dispH, bool isHevc) {
        if (!bitData || len == 0 || dispW == 0 || dispH == 0) return false;
        std::lock_guard<std::mutex> lock(m_renderMutex);
        if (!m_device) return false;

        if (!m_decoder || dispW != m_streamWidth || dispH != m_streamHeight || isHevc != m_isHevc) {
            if (!InitDecoderLocked(dispW, dispH, isHevc)) return false;
        }

        if (!m_reusableInBuf || m_reusableInCap < len) {
            DWORD allocCap = static_cast<DWORD>(std::max<size_t>(len + 65536, 262144));
            m_reusableInBuf.Reset();
            if (FAILED(MFCreateMemoryBuffer(allocCap, &m_reusableInBuf))) return false;
            m_reusableInCap = allocCap;
        }

        BYTE* dst = nullptr;
        if (FAILED(m_reusableInBuf->Lock(&dst, nullptr, nullptr))) return false;
        memcpy(dst, bitData, len);
        m_reusableInBuf->Unlock();
        m_reusableInBuf->SetCurrentLength(static_cast<DWORD>(len));

        if (!m_reusableInSample && FAILED(MFCreateSample(&m_reusableInSample))) return false;
        m_reusableInSample->RemoveAllBuffers();
        m_reusableInSample->AddBuffer(m_reusableInBuf.Get());
        m_reusableInSample->SetSampleTime(m_pts);
        m_reusableInSample->SetSampleDuration(166666);
        m_pts += 166666;

        HRESULT inHr = m_decoder->ProcessInput(0, m_reusableInSample.Get(), 0);
        m_reusableInSample->RemoveAllBuffers();
        if (FAILED(inHr)) return false;

        bool presentedAny = false;
        while (true) {
            MFT_OUTPUT_STREAM_INFO streamInfo = {};
            m_decoder->GetOutputStreamInfo(0, &streamInfo);
            bool providesSamples = (streamInfo.dwFlags & MFT_OUTPUT_STREAM_PROVIDES_SAMPLES) != 0;

            if (!providesSamples) {
                DWORD needed = streamInfo.cbSize ? streamInfo.cbSize : (m_alignedWidth * m_alignedHeight * 2);
                if (!m_reusableSwOutBuf || m_reusableSwOutCap < needed) {
                    m_reusableSwOutBuf.Reset();
                    if (FAILED(MFCreateMemoryBuffer(needed, &m_reusableSwOutBuf))) break;
                    m_reusableSwOutCap = needed;
                }
                m_reusableSwOutBuf->SetCurrentLength(0);
                if (!m_reusableSwOutSample && FAILED(MFCreateSample(&m_reusableSwOutSample))) break;
                m_reusableSwOutSample->RemoveAllBuffers();
                m_reusableSwOutSample->AddBuffer(m_reusableSwOutBuf.Get());
            }

            MFT_OUTPUT_DATA_BUFFER outData = {};
            outData.pSample = providesSamples ? nullptr : m_reusableSwOutSample.Get();
            DWORD status = 0;
            HRESULT hr = m_decoder->ProcessOutput(0, 1, &outData, &status);
            if (outData.pEvents) outData.pEvents->Release();

            if (hr == MF_E_TRANSFORM_STREAM_CHANGE) {
                NegotiateDecoderOutputLocked();
                continue;
            }
            if (hr == MF_E_TRANSFORM_NEED_MORE_INPUT || FAILED(hr)) {
                if (providesSamples && outData.pSample) outData.pSample->Release();
                break;
            }

            ComPtr<IMFSample> resultSample;
            if (providesSamples) resultSample.Attach(outData.pSample);
            else                 resultSample = m_reusableSwOutSample;

            if (resultSample) {
                ComPtr<IMFMediaBuffer> mediaBuf;
                if (SUCCEEDED(resultSample->GetBufferByIndex(0, &mediaBuf))) {
                    ComPtr<IMFDXGIBuffer> dxgiBuf;
                    ComPtr<ID3D11Texture2D> gpuNv12Tex;
                    UINT sliceIdx = 0;
                    if (SUCCEEDED(mediaBuf.As(&dxgiBuf)) &&
                        SUCCEEDED(dxgiBuf->GetResource(IID_PPV_ARGS(&gpuNv12Tex)))) {
                        dxgiBuf->GetSubresourceIndex(&sliceIdx);
                        if (BlitGpuNv12AndPresentLocked(gpuNv12Tex.Get(), sliceIdx)) {
                            presentedAny = true;
                        }
                    } else if (UploadSwNv12AndPresentLocked(mediaBuf.Get())) {
                        presentedAny = true;
                    }
                }
            }
        }
        return presentedAny;
    }

    bool MapWindowPointToNormalized(int clientX, int clientY, float& outNormX, float& outNormY) {
        std::lock_guard<std::mutex> lock(m_renderMutex);
        if (m_streamWidth == 0 || m_streamHeight == 0) return false;
        RECT dst = CalculateLetterboxRectLocked();
        float w = static_cast<float>(dst.right - dst.left);
        float h = static_cast<float>(dst.bottom - dst.top);
        if (w <= 1.0f || h <= 1.0f) return false;
        outNormX = std::clamp((static_cast<float>(clientX) - static_cast<float>(dst.left)) / w, 0.0f, 1.0f);
        outNormY = std::clamp((static_cast<float>(clientY) - static_cast<float>(dst.top))  / h, 0.0f, 1.0f);
        return true;
    }

private:
    void ShutdownInternal() {
        if (m_decoder) {
            m_decoder->ProcessMessage(MFT_MESSAGE_NOTIFY_END_OF_STREAM, 0);
            m_decoder->ProcessMessage(MFT_MESSAGE_COMMAND_FLUSH, 0);
        }
        if (m_reusableInSample) m_reusableInSample->RemoveAllBuffers();
        if (m_reusableSwOutSample) m_reusableSwOutSample->RemoveAllBuffers();
        m_reusableInSample.Reset();
        m_reusableInBuf.Reset();
        m_reusableInCap = 0;
        m_reusableSwOutSample.Reset();
        m_reusableSwOutBuf.Reset();
        m_reusableSwOutCap = 0;

        m_decoder.Reset();
        m_swUploadNv12Tex.Reset();
        m_vpOutView.Reset();
        m_videoProc.Reset();
        m_videoEnum.Reset();
        m_videoContext.Reset();
        m_videoDevice.Reset();
        m_bgraRenderTex.Reset();
        m_dxgiManager.Reset();
        m_dxgiToken = 0;

#if RADMIN_HAS_SDL3
        if (m_sdlTexture)  { SDL_DestroyTexture(m_sdlTexture);   m_sdlTexture = nullptr; }
        if (m_sdlRenderer) { SDL_DestroyRenderer(m_sdlRenderer); m_sdlRenderer = nullptr; }
        if (m_sdlWindow)   { SDL_DestroyWindow(m_sdlWindow);     m_sdlWindow = nullptr; }
#endif

        m_swapChain.Reset();
        m_context.Reset();
        m_device.Reset();
        m_streamWidth = 0;
        m_streamHeight = 0;
        m_alignedWidth = 0;
        m_alignedHeight = 0;
        m_vpInWidth = 0;
        m_vpInHeight = 0;
        m_d3d11HwDecode = false;
    }

    RECT CalculateLetterboxRectLocked() const noexcept {
        uint32_t sw = m_streamWidth ? m_streamWidth : 1920;
        uint32_t sh = m_streamHeight ? m_streamHeight : 1080;
        double winAspect = static_cast<double>(m_winWidth) / std::max<uint32_t>(1, m_winHeight);
        double streamAspect = static_cast<double>(sw) / std::max<uint32_t>(1, sh);

        int dstW = static_cast<int>(m_winWidth);
        int dstH = static_cast<int>(m_winHeight);
        int left = 0, top = 0;
        if (winAspect > streamAspect) {
            dstW = std::max(1, static_cast<int>(std::round(dstH * streamAspect)));
            left = (static_cast<int>(m_winWidth) - dstW) / 2;
        } else {
            dstH = std::max(1, static_cast<int>(std::round(dstW / streamAspect)));
            top = (static_cast<int>(m_winHeight) - dstH) / 2;
        }
        return RECT{ left, top, left + dstW, top + dstH };
    }

    bool RecreateOutputSurfaceLocked() {
        m_vpOutView.Reset();
        m_bgraRenderTex.Reset();

        D3D11_TEXTURE2D_DESC desc = {};
        desc.Width = m_winWidth;
        desc.Height = m_winHeight;
        desc.MipLevels = 1;
        desc.ArraySize = 1;
        desc.Format = DXGI_FORMAT_B8G8R8A8_UNORM;
        desc.SampleDesc.Count = 1;
        desc.Usage = D3D11_USAGE_DEFAULT;
        desc.CPUAccessFlags = 0;
        desc.BindFlags = D3D11_BIND_RENDER_TARGET | D3D11_BIND_SHADER_RESOURCE;
        if (FAILED(m_device->CreateTexture2D(&desc, nullptr, &m_bgraRenderTex))) {
            return false;
        }

#if RADMIN_HAS_SDL3
        if (m_sdlRenderer) {
            SDL_PropertiesID tProps = SDL_CreateProperties();
            SDL_SetNumberProperty(tProps, SDL_PROP_TEXTURE_CREATE_FORMAT_NUMBER, SDL_PIXELFORMAT_BGRA32);
            SDL_SetNumberProperty(tProps, SDL_PROP_TEXTURE_CREATE_ACCESS_NUMBER, SDL_TEXTUREACCESS_TARGET);
            SDL_SetNumberProperty(tProps, SDL_PROP_TEXTURE_CREATE_WIDTH_NUMBER, static_cast<Sint64>(m_winWidth));
            SDL_SetNumberProperty(tProps, SDL_PROP_TEXTURE_CREATE_HEIGHT_NUMBER, static_cast<Sint64>(m_winHeight));
            SDL_SetPointerProperty(tProps, SDL_PROP_TEXTURE_CREATE_D3D11_TEXTURE_POINTER, m_bgraRenderTex.Get());
            m_sdlTexture = SDL_CreateTextureWithProperties(m_sdlRenderer, tProps);
            SDL_DestroyProperties(tProps);
        }
#endif
        return true;
    }

    bool EnsureVideoProcessorLocked(uint32_t inSurfW, uint32_t inSurfH) {
        if (!m_videoDevice || !m_videoContext || !m_bgraRenderTex) return false;
        if (m_videoProc && m_vpOutView && m_vpInWidth == inSurfW && m_vpInHeight == inSurfH) {
            return true;
        }

        m_vpOutView.Reset();
        m_videoProc.Reset();
        m_videoEnum.Reset();

        D3D11_VIDEO_PROCESSOR_CONTENT_DESC cDesc = {};
        cDesc.InputFrameFormat = D3D11_VIDEO_FRAME_FORMAT_PROGRESSIVE;
        cDesc.InputWidth  = inSurfW;
        cDesc.InputHeight = inSurfH;
        cDesc.OutputWidth  = m_winWidth;
        cDesc.OutputHeight = m_winHeight;
        cDesc.Usage = D3D11_VIDEO_USAGE_OPTIMAL_SPEED;

        if (FAILED(m_videoDevice->CreateVideoProcessorEnumerator(&cDesc, &m_videoEnum))) return false;
        if (FAILED(m_videoDevice->CreateVideoProcessor(m_videoEnum.Get(), 0, &m_videoProc))) return false;
        m_videoContext->VideoProcessorSetStreamAutoProcessingMode(m_videoProc.Get(), 0, FALSE);

        D3D11_VIDEO_COLOR bg = {};
        bg.RGBA = { 0.039f, 0.039f, 0.051f, 1.0f };
        m_videoContext->VideoProcessorSetOutputBackgroundColor(m_videoProc.Get(), FALSE, &bg);

        D3D11_VIDEO_PROCESSOR_OUTPUT_VIEW_DESC outDesc = {};
        outDesc.ViewDimension = D3D11_VPOV_DIMENSION_TEXTURE2D;
        if (FAILED(m_videoDevice->CreateVideoProcessorOutputView(m_bgraRenderTex.Get(), m_videoEnum.Get(), &outDesc, &m_vpOutView))) {
            return false;
        }

        m_vpInWidth = inSurfW;
        m_vpInHeight = inSurfH;
        return true;
    }

    bool InitDecoderLocked(uint32_t width, uint32_t height, bool isHevc) {
        if (m_decoder) {
            m_decoder->ProcessMessage(MFT_MESSAGE_NOTIFY_END_OF_STREAM, 0);
            m_decoder->ProcessMessage(MFT_MESSAGE_COMMAND_FLUSH, 0);
            m_decoder.Reset();
        }
        m_streamWidth = width;
        m_streamHeight = height;
        m_isHevc = isHevc;
        m_alignedWidth = (width + 15) & ~15u;
        m_alignedHeight = (height + 15) & ~15u;
        m_stride = m_alignedWidth;
        m_d3d11HwDecode = false;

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
            if (FAILED(CoCreateInstance(CLSID_CMSH264DecoderMFT, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&m_decoder)))) {
                return false;
            }
        }

        ComPtr<IMFAttributes> attr;
        if (SUCCEEDED(m_decoder->GetAttributes(&attr))) {
            attr->SetUINT32(MF_LOW_LATENCY, TRUE);
            attr->SetUINT32(CODECAPI_AVLowLatencyMode, TRUE);
            UINT32 d3d11Aware = 0;
            if (m_dxgiManager && SUCCEEDED(attr->GetUINT32(MF_SA_D3D11_AWARE, &d3d11Aware)) && d3d11Aware) {
                if (SUCCEEDED(m_decoder->ProcessMessage(MFT_MESSAGE_SET_D3D_MANAGER,
                                                        reinterpret_cast<ULONG_PTR>(m_dxgiManager.Get())))) {
                    m_d3d11HwDecode = true;
                }
            }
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
        if (!NegotiateDecoderOutputLocked()) {
            if (m_d3d11HwDecode) {
                m_decoder->ProcessMessage(MFT_MESSAGE_SET_D3D_MANAGER, 0);
                m_d3d11HwDecode = false;
                if (!NegotiateDecoderOutputLocked()) return false;
            } else {
                return false;
            }
        }

        m_decoder->ProcessMessage(MFT_MESSAGE_NOTIFY_BEGIN_STREAMING, 0);
        m_decoder->ProcessMessage(MFT_MESSAGE_NOTIFY_START_OF_STREAM, 0);
        return true;
    }

    bool NegotiateDecoderOutputLocked() {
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
                        m_stride = static_cast<uint32_t>(std::abs(static_cast<int32_t>(stride)));
                    else
                        m_stride = m_alignedWidth;
                    return true;
                }
            }
        }
        return false;
    }

    bool BlitGpuNv12AndPresentLocked(ID3D11Texture2D* nv12Tex, UINT arraySlice) {
        if (!nv12Tex) return false;
        D3D11_TEXTURE2D_DESC texDesc = {};
        nv12Tex->GetDesc(&texDesc);
        if (!EnsureVideoProcessorLocked(texDesc.Width, texDesc.Height)) return false;

        D3D11_VIDEO_PROCESSOR_INPUT_VIEW_DESC inDesc = {};
        inDesc.FourCC = 0;
        inDesc.ViewDimension = D3D11_VPIV_DIMENSION_TEXTURE2D;
        inDesc.Texture2D.MipSlice = 0;
        inDesc.Texture2D.ArraySlice = arraySlice;

        ComPtr<ID3D11VideoProcessorInputView> inView;
        if (FAILED(m_videoDevice->CreateVideoProcessorInputView(nv12Tex, m_videoEnum.Get(), &inDesc, &inView))) {
            return false;
        }

        RECT srcRect = { 0, 0,
                         static_cast<LONG>(std::min(m_streamWidth, texDesc.Width)),
                         static_cast<LONG>(std::min(m_streamHeight, texDesc.Height)) };
        RECT dstRect = CalculateLetterboxRectLocked();
        RECT fullTarget = { 0, 0, static_cast<LONG>(m_winWidth), static_cast<LONG>(m_winHeight) };

        m_videoContext->VideoProcessorSetStreamSourceRect(m_videoProc.Get(), 0, TRUE, &srcRect);
        m_videoContext->VideoProcessorSetStreamDestRect(m_videoProc.Get(), 0, TRUE, &dstRect);
        m_videoContext->VideoProcessorSetOutputTargetRect(m_videoProc.Get(), TRUE, &fullTarget);

        D3D11_VIDEO_PROCESSOR_STREAM stream = {};
        stream.Enable = TRUE;
        stream.pInputSurface = inView.Get();
        if (FAILED(m_videoContext->VideoProcessorBlt(m_videoProc.Get(), m_vpOutView.Get(), 0, 1, &stream))) {
            return false;
        }

#if RADMIN_HAS_SDL3
        if (m_sdlRenderer && m_sdlTexture) {
            SDL_SetRenderDrawColor(m_sdlRenderer, 10, 10, 13, 255);
            SDL_RenderClear(m_sdlRenderer);
            SDL_RenderTexture(m_sdlRenderer, m_sdlTexture, nullptr, nullptr);
            SDL_RenderPresent(m_sdlRenderer);
            return true;
        }
#endif
        if (!m_swapChain) return false;
        ComPtr<ID3D11Texture2D> backBuffer;
        if (FAILED(m_swapChain->GetBuffer(0, IID_PPV_ARGS(&backBuffer)))) return false;
        m_context->CopyResource(backBuffer.Get(), m_bgraRenderTex.Get());
        m_swapChain->Present(0, 0);
        return true;
    }

    bool UploadSwNv12AndPresentLocked(IMFMediaBuffer* mediaBuf) {
        if (!mediaBuf) return false;
        BYTE* pRaw = nullptr;
        DWORD cbCur = 0;
        ComPtr<IMF2DBuffer> buf2D;
        LONG pitch2D = 0;
        bool locked2D = false;

        if (SUCCEEDED(mediaBuf->QueryInterface(IID_PPV_ARGS(&buf2D))) &&
            SUCCEEDED(buf2D->Lock2D(&pRaw, &pitch2D)) && pitch2D > 0) {
            locked2D = true;
            m_stride = static_cast<uint32_t>(pitch2D);
        } else if (FAILED(mediaBuf->Lock(&pRaw, nullptr, &cbCur)) || cbCur == 0) {
            return false;
        }

        uint32_t surfH = m_alignedHeight ? m_alignedHeight : m_streamHeight;
        if (!locked2D && m_stride > 0) {
            surfH = std::max<uint32_t>(m_streamHeight, (cbCur * 2) / (m_stride * 3));
        }

        D3D11_TEXTURE2D_DESC curDesc = {};
        if (m_swUploadNv12Tex) m_swUploadNv12Tex->GetDesc(&curDesc);
        if (!m_swUploadNv12Tex || curDesc.Width != m_stride || curDesc.Height != surfH) {
            m_swUploadNv12Tex.Reset();
            D3D11_TEXTURE2D_DESC nvDesc = {};
            nvDesc.Width = m_stride;
            nvDesc.Height = surfH;
            nvDesc.MipLevels = 1;
            nvDesc.ArraySize = 1;
            nvDesc.Format = DXGI_FORMAT_NV12;
            nvDesc.SampleDesc.Count = 1;
            nvDesc.Usage = D3D11_USAGE_DEFAULT;
            nvDesc.BindFlags = D3D11_BIND_SHADER_RESOURCE | D3D11_BIND_RENDER_TARGET;
            if (FAILED(m_device->CreateTexture2D(&nvDesc, nullptr, &m_swUploadNv12Tex))) {
                nvDesc.BindFlags = D3D11_BIND_RENDER_TARGET;
                if (FAILED(m_device->CreateTexture2D(&nvDesc, nullptr, &m_swUploadNv12Tex))) {
                    if (locked2D) buf2D->Unlock2D(); else mediaBuf->Unlock();
                    return false;
                }
            }
        }

        m_context->UpdateSubresource(m_swUploadNv12Tex.Get(), 0, nullptr, pRaw, m_stride, 0);
        if (locked2D) buf2D->Unlock2D(); else mediaBuf->Unlock();

        return BlitGpuNv12AndPresentLocked(m_swUploadNv12Tex.Get(), 0);
    }

    std::mutex                              m_renderMutex;
    HWND                                    m_hwnd = nullptr;
    ComPtr<ID3D11Device>                    m_device;
    ComPtr<ID3D11DeviceContext>             m_context;
    ComPtr<IDXGISwapChain1>                 m_swapChain;
    ComPtr<IMFDXGIDeviceManager>            m_dxgiManager;
    UINT                                    m_dxgiToken = 0;

    ComPtr<ID3D11VideoDevice>               m_videoDevice;
    ComPtr<ID3D11VideoContext>              m_videoContext;
    ComPtr<ID3D11VideoProcessorEnumerator>  m_videoEnum;
    ComPtr<ID3D11VideoProcessor>            m_videoProc;
    ComPtr<ID3D11Texture2D>                 m_bgraRenderTex;
    ComPtr<ID3D11VideoProcessorOutputView>  m_vpOutView;
    ComPtr<ID3D11Texture2D>                 m_swUploadNv12Tex;

    ComPtr<IMFTransform>                    m_decoder;
    ComPtr<IMFSample>                       m_reusableInSample;
    ComPtr<IMFMediaBuffer>                  m_reusableInBuf;
    DWORD                                   m_reusableInCap = 0;
    ComPtr<IMFSample>                       m_reusableSwOutSample;
    ComPtr<IMFMediaBuffer>                  m_reusableSwOutBuf;
    DWORD                                   m_reusableSwOutCap = 0;

#if RADMIN_HAS_SDL3
    SDL_Window*                             m_sdlWindow = nullptr;
    SDL_Renderer*                           m_sdlRenderer = nullptr;
    SDL_Texture*                            m_sdlTexture = nullptr;
#endif

    uint32_t m_winWidth = 1280, m_winHeight = 720;
    uint32_t m_streamWidth = 0, m_streamHeight = 0;
    uint32_t m_alignedWidth = 0, m_alignedHeight = 0, m_stride = 0;
    uint32_t m_vpInWidth = 0, m_vpInHeight = 0;
    int64_t  m_pts = 0;
    bool     m_isHevc = false;
    bool     m_d3d11HwDecode = false;
};

// ============================================================================
// INPUT INJECTION & CLIPBOARD SYNCHRONIZATION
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
// REF-COUNTED MEDIA FOUNDATION LIFECYCLE (UNLOADED WHEN IDLE)
// ============================================================================
static void AcquireMediaFoundation(bool acquire) {
    static std::mutex s_mfMutex;
    static int s_mfRefCount = 0;
    std::lock_guard<std::mutex> lock(s_mfMutex);
    if (acquire) {
        if (s_mfRefCount++ == 0) {
            MFStartup(MF_VERSION, MFSTARTUP_LITE);
        }
    } else if (s_mfRefCount > 0) {
        if (--s_mfRefCount == 0) {
            MFShutdown();
        }
    }
}

// ============================================================================
// STUDIO 90 / 9 / 1 ENGINEERING PALETTE & PIXEL-SNAPPED DIRECT2D CANVAS
// ============================================================================
static inline D2D1_COLOR_F HexColor(uint32_t rgb, float alpha = 1.0f) noexcept {
    return D2D1::ColorF(
        ((rgb >> 16) & 0xFF) / 255.0f,
        ((rgb >> 8)  & 0xFF) / 255.0f,
        (rgb & 0xFF)         / 255.0f,
        alpha
    );
}

namespace StudioPalette {
    // 90% Base: Deep obsidian background (#0A0A0D) and crisp dark surface panels (#111317)
    static const D2D1_COLOR_F BgObsidian      = HexColor(0x0A0A0D);
    static const D2D1_COLOR_F SurfacePanel    = HexColor(0x111317);
    static const D2D1_COLOR_F SurfaceWell     = HexColor(0x0C0D10);
    static const D2D1_COLOR_F SurfaceControl  = HexColor(0x161920);
    static const D2D1_COLOR_F SurfaceHover    = HexColor(0x1D212A);
    static const D2D1_COLOR_F SurfacePress    = HexColor(0x12141A);
    static const D2D1_COLOR_F SurfaceDisabled = HexColor(0x0E1014);

    // 9% Structure: Razor-sharp 1px borders and subtle 1px top edge highlight
    static const D2D1_COLOR_F BorderHairline  = D2D1::ColorF(1.0f, 1.0f, 1.0f, 0.08f);
    static const D2D1_COLOR_F BorderHover     = D2D1::ColorF(1.0f, 1.0f, 1.0f, 0.16f);
    static const D2D1_COLOR_F TopHighlight    = D2D1::ColorF(1.0f, 1.0f, 1.0f, 0.06f);
    static const D2D1_COLOR_F TextPrimary     = HexColor(0xF4F4F5);
    static const D2D1_COLOR_F TextSecondary   = HexColor(0xA1A1AA);
    static const D2D1_COLOR_F TextMuted       = HexColor(0x71717A);
    static const D2D1_COLOR_F TextDisabled    = HexColor(0x52525B);

    // 1% Accent: Single restrained functional accent (#2563EB) for primary action & active indicator
    static const D2D1_COLOR_F AccentPrimary   = HexColor(0x2563EB);
    static const D2D1_COLOR_F AccentHover     = HexColor(0x1D4ED8);
    static const D2D1_COLOR_F AccentPress     = HexColor(0x1E40AF);
    static const D2D1_COLOR_F ErrorLine       = HexColor(0xDC2626);
}

static inline D2D1_RECT_F SnapPixelRect(const D2D1_RECT_F& r) noexcept {
    return D2D1::RectF(
        std::floor(r.left) + 0.5f,
        std::floor(r.top) + 0.5f,
        std::max(std::floor(r.left) + 1.5f, std::floor(r.right) - 0.5f),
        std::max(std::floor(r.top) + 1.5f, std::floor(r.bottom) - 0.5f)
    );
}

static inline D2D1_RECT_F SnapFillRect(const D2D1_RECT_F& r) noexcept {
    return D2D1::RectF(
        std::floor(r.left),
        std::floor(r.top),
        std::floor(r.right),
        std::floor(r.bottom)
    );
}

class StudioCanvas {
public:
    ~StudioCanvas() { Destroy(); }

    bool BeginFrame(HWND hwnd, uint32_t width, uint32_t height, ID2D1HwndRenderTarget** outRt) {
        if (width == 0 || height == 0 || !IsWindow(hwnd)) return false;
        if (!EnsureResources(hwnd, width, height)) return false;
        m_rt->BeginDraw();
        *outRt = m_rt.Get();
        return true;
    }

    void EndFrame() {
        if (!m_rt) return;
        if (m_rt->EndDraw() == D2DERR_RECREATE_TARGET) {
            ReleaseRenderTarget();
        }
    }

    void ReleaseRenderTarget() {
        m_brush.Reset();
        m_rt.Reset();
        m_width = 0;
        m_height = 0;
    }

    void Destroy() {
        ReleaseRenderTarget();
        m_fmtTitle.Reset(); m_fmtSubTitle.Reset(); m_fmtSection.Reset();
        m_fmtButton.Reset(); m_fmtLabel.Reset(); m_fmtBadge.Reset();
        m_fmtMonoLine.Reset(); m_fmtMonoBlock.Reset();
        m_dwriteFactory.Reset();
        m_d2dFactory.Reset();
        m_fontDpi = 0;
    }

    ID2D1SolidColorBrush* Brush(const D2D1_COLOR_F& col) {
        if (!m_brush && m_rt) {
            m_rt->CreateSolidColorBrush(col, &m_brush);
        } else if (m_brush) {
            m_brush->SetColor(col);
        }
        return m_brush.Get();
    }

    void DrawSurfacePanel(const D2D1_RECT_F& r) {
        if (!m_rt) return;
        D2D1_RECT_F fill = SnapFillRect(r);
        D2D1_RECT_F stroke = SnapPixelRect(r);
        m_rt->FillRectangle(fill, Brush(StudioPalette::SurfacePanel));
        m_rt->DrawLine(D2D1::Point2F(fill.left + 1.0f, fill.top + 1.5f),
                       D2D1::Point2F(fill.right - 1.0f, fill.top + 1.5f),
                       Brush(StudioPalette::TopHighlight), 1.0f);
        m_rt->DrawRectangle(stroke, Brush(StudioPalette::BorderHairline), 1.0f);
    }

    void DrawRecessedWell(const D2D1_RECT_F& r, bool focused = false, bool error = false) {
        if (!m_rt) return;
        m_rt->FillRectangle(SnapFillRect(r), Brush(StudioPalette::SurfaceWell));
        D2D1_COLOR_F border = error ? StudioPalette::ErrorLine
                                    : (focused ? StudioPalette::AccentPrimary : StudioPalette::BorderHairline);
        m_rt->DrawRectangle(SnapPixelRect(r), Brush(border), 1.0f);
    }

    void DrawHairlineH(float x1, float x2, float y) {
        if (!m_rt) return;
        float sy = std::floor(y) + 0.5f;
        m_rt->DrawLine(D2D1::Point2F(std::floor(x1), sy), D2D1::Point2F(std::floor(x2), sy),
                       Brush(StudioPalette::BorderHairline), 1.0f);
    }

    void DrawTextBox(const std::wstring& text, IDWriteTextFormat* fmt, const D2D1_RECT_F& rect, const D2D1_COLOR_F& col) {
        if (!m_rt || !m_dwriteFactory || !fmt || text.empty()) return;
        float w = std::max(1.0f, rect.right - rect.left);
        float h = std::max(1.0f, rect.bottom - rect.top);
        ComPtr<IDWriteTextLayout> layout;
        if (SUCCEEDED(m_dwriteFactory->CreateTextLayout(text.c_str(), static_cast<UINT32>(text.size()), fmt, w, h, &layout))) {
            m_rt->DrawTextLayout(D2D1::Point2F(std::floor(rect.left), std::floor(rect.top)),
                                 layout.Get(), Brush(col), D2D1_DRAW_TEXT_OPTIONS_CLIP);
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
                           bool singleLineEllipsis, ComPtr<IDWriteTextFormat>& outFmt) {
            outFmt.Reset();
            float px = std::round(pt96 * (static_cast<float>(dpi) / 96.0f));
            if (SUCCEEDED(m_dwriteFactory->CreateTextFormat(
                    family, nullptr, weight, DWRITE_FONT_STYLE_NORMAL, DWRITE_FONT_STRETCH_NORMAL,
                    px, L"en-US", &outFmt))) {
                outFmt->SetTextAlignment(hAlign);
                outFmt->SetParagraphAlignment(vAlign);
                if (singleLineEllipsis) {
                    outFmt->SetWordWrapping(DWRITE_WORD_WRAPPING_NO_WRAP);
                    ComPtr<IDWriteInlineObject> trimSign;
                    if (SUCCEEDED(m_dwriteFactory->CreateEllipsisTrimmingSign(outFmt.Get(), &trimSign))) {
                        DWRITE_TRIMMING trim = { DWRITE_TRIMMING_GRANULARITY_CHARACTER, 0, 0 };
                        outFmt->SetTrimming(&trim, trimSign.Get());
                    }
                }
            }
        };

        MakeFmt(L"Segoe UI", 12.5f, DWRITE_FONT_WEIGHT_SEMI_BOLD, DWRITE_TEXT_ALIGNMENT_LEADING, DWRITE_PARAGRAPH_ALIGNMENT_CENTER, true,  m_fmtTitle);
        MakeFmt(L"Segoe UI", 9.2f,  DWRITE_FONT_WEIGHT_NORMAL,    DWRITE_TEXT_ALIGNMENT_LEADING, DWRITE_PARAGRAPH_ALIGNMENT_CENTER, true,  m_fmtSubTitle);
        MakeFmt(L"Segoe UI", 10.2f, DWRITE_FONT_WEIGHT_SEMI_BOLD, DWRITE_TEXT_ALIGNMENT_LEADING, DWRITE_PARAGRAPH_ALIGNMENT_CENTER, true,  m_fmtSection);
        MakeFmt(L"Segoe UI", 9.8f,  DWRITE_FONT_WEIGHT_SEMI_BOLD, DWRITE_TEXT_ALIGNMENT_CENTER,  DWRITE_PARAGRAPH_ALIGNMENT_CENTER, true,  m_fmtButton);
        MakeFmt(L"Segoe UI", 9.6f,  DWRITE_FONT_WEIGHT_NORMAL,    DWRITE_TEXT_ALIGNMENT_LEADING, DWRITE_PARAGRAPH_ALIGNMENT_CENTER, true,  m_fmtLabel);
        MakeFmt(L"Consolas", 8.8f,  DWRITE_FONT_WEIGHT_SEMI_BOLD, DWRITE_TEXT_ALIGNMENT_CENTER,  DWRITE_PARAGRAPH_ALIGNMENT_CENTER, true,  m_fmtBadge);
        MakeFmt(L"Consolas", 9.5f,  DWRITE_FONT_WEIGHT_NORMAL,    DWRITE_TEXT_ALIGNMENT_LEADING, DWRITE_PARAGRAPH_ALIGNMENT_CENTER, true,  m_fmtMonoLine);
        MakeFmt(L"Consolas", 9.4f,  DWRITE_FONT_WEIGHT_NORMAL,    DWRITE_TEXT_ALIGNMENT_LEADING, DWRITE_PARAGRAPH_ALIGNMENT_NEAR,   false, m_fmtMonoBlock);
    }

    IDWriteTextFormat* FmtTitle()     const noexcept { return m_fmtTitle.Get(); }
    IDWriteTextFormat* FmtSubTitle()  const noexcept { return m_fmtSubTitle.Get(); }
    IDWriteTextFormat* FmtSection()   const noexcept { return m_fmtSection.Get(); }
    IDWriteTextFormat* FmtButton()    const noexcept { return m_fmtButton.Get(); }
    IDWriteTextFormat* FmtLabel()     const noexcept { return m_fmtLabel.Get(); }
    IDWriteTextFormat* FmtBadge()     const noexcept { return m_fmtBadge.Get(); }
    IDWriteTextFormat* FmtMonoLine()  const noexcept { return m_fmtMonoLine.Get(); }
    IDWriteTextFormat* FmtMonoBlock() const noexcept { return m_fmtMonoBlock.Get(); }

private:
    bool EnsureResources(HWND hwnd, uint32_t width, uint32_t height) {
        if (!m_d2dFactory) {
            if (FAILED(D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED, __uuidof(ID2D1Factory),
                                         nullptr, reinterpret_cast<void**>(m_d2dFactory.GetAddressOf()))))
                return false;
        }
        UpdateFontsForDpi(GetDpiForWindow(hwnd));
        if (!m_rt) {
            D2D1_RENDER_TARGET_PROPERTIES rtProps = D2D1::RenderTargetProperties(
                D2D1_RENDER_TARGET_TYPE_DEFAULT,
                D2D1::PixelFormat(DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_IGNORE),
                96.0f, 96.0f
            );
            D2D1_HWND_RENDER_TARGET_PROPERTIES hwndProps = D2D1::HwndRenderTargetProperties(
                hwnd, D2D1::SizeU(width, height), D2D1_PRESENT_OPTIONS_IMMEDIATELY
            );
            if (FAILED(m_d2dFactory->CreateHwndRenderTarget(rtProps, hwndProps, &m_rt)))
                return false;
            m_rt->SetAntialiasMode(D2D1_ANTIALIAS_MODE_ALIASED);
            m_rt->SetTextAntialiasMode(D2D1_TEXT_ANTIALIAS_MODE_CLEARTYPE);
            m_width = width;
            m_height = height;
        } else if (m_width != width || m_height != height) {
            m_width = width;
            m_height = height;
            m_rt->Resize(D2D1::SizeU(width, height));
        }
        return true;
    }

    ComPtr<ID2D1Factory>          m_d2dFactory;
    ComPtr<IDWriteFactory>        m_dwriteFactory;
    ComPtr<ID2D1HwndRenderTarget> m_rt;
    ComPtr<ID2D1SolidColorBrush>  m_brush;
    ComPtr<IDWriteTextFormat>     m_fmtTitle, m_fmtSubTitle, m_fmtSection, m_fmtButton;
    ComPtr<IDWriteTextFormat>     m_fmtLabel, m_fmtBadge, m_fmtMonoLine, m_fmtMonoBlock;
    uint32_t m_width = 0, m_height = 0;
    UINT     m_fontDpi = 0;
};

// ============================================================================
// UI WIDGET MODELS & CONTROL IDS
// ============================================================================
enum ButtonVariant : uint8_t {
    BTN_VAR_SECONDARY = 0,
    BTN_VAR_ACCENT
};

struct CanvasButton {
    int           id = 0;
    D2D1_RECT_F   rect = {};
    std::wstring  text;
    ButtonVariant variant = BTN_VAR_SECONDARY;
    bool          enabled = true;
};

struct CanvasToggle {
    D2D1_RECT_F  hitRect = {};
    D2D1_RECT_F  trackRect = {};
    std::wstring label;
    bool         checked = false;
};

struct InputFrameBox {
    HWND         hwnd = nullptr;
    D2D1_RECT_F  rect = {};
    std::wstring label;
    D2D1_RECT_F  labelRect = {};
};

enum class ModalPinMode : uint8_t {
    DisableHostAccess = 0,
    ConfirmExitActiveHost
};

enum GuiControlIds : int {
    IDC_BTN_CFG_ACCESS   = 101,
    IDC_BTN_SRV_STOP     = 102,
    IDC_BTN_SRV_TRAY     = 103,
    IDC_BTN_SRV_SENDFILE = 104,

    IDC_BTN_CLI_SCAN     = 201,
    IDC_LIST_HOSTS       = 202,
    IDC_EDIT_CLI_IP      = 204,
    IDC_EDIT_CLI_PORT    = 205,
    IDC_EDIT_CLI_PASS    = 207,
    IDC_BTN_CLI_CONNECT  = 208,
    IDC_BTN_CLI_SENDFILE = 209,

    IDM_TRAY_RESTORE     = 301,
    IDM_TRAY_CFG_ACCESS  = 302,
    IDM_TRAY_STOP_SRV    = 303,
    IDM_TRAY_EXIT        = 304,

    IDC_MODAL_EDIT_PIN   = 401,
    IDC_MODAL_BTN_OK     = 402,
    IDC_MODAL_BTN_CANCEL = 403,
    IDC_MODAL_BTN_EYE    = 404,

    IDC_ACC_EDIT_NAME    = 501,
    IDC_ACC_EDIT_PORT    = 502,
    IDC_ACC_EDIT_CUR_PW  = 503,
    IDC_ACC_EDIT_CONN_PW = 504,
    IDC_ACC_EDIT_CTRL_PW = 505,
    IDC_ACC_BTN_SAVE     = 506,
    IDC_ACC_BTN_CANCEL   = 507,
    IDC_ACC_BTN_EYE      = 508
};

static constexpr UINT_PTR TIMER_TELEMETRY_1HZ  = 1;
static constexpr UINT     WM_APP_UPDATE_UI     = WM_APP + 10;
static constexpr UINT     WM_APP_HOST_FOUND    = WM_APP + 11;
static constexpr UINT     WM_APP_CLIENT_LOST   = WM_APP + 12;
static constexpr UINT     WM_APP_TRAY_ICON     = WM_APP + 13;
static constexpr UINT     WM_APP_AUTO_MINIMIZE = WM_APP + 14;
static constexpr UINT     WM_APP_SESSION_STATE = WM_APP + 15;

struct DiscoveredHostInfo {
    std::string name, ip;
    uint16_t    port = DEFAULT_STREAM_PORT;
    uint32_t    width = 0, height = 0;
};

// ============================================================================
// CORE APPLICATION CONTROLLER (VIEWER-ONLY DEFAULT + EVENT-DRIVEN SESSIONS)
// ============================================================================
class RemoteDesktopApp {
public:
    HWND   m_hwndMain = nullptr;
    HWND   m_hwndViewer = nullptr;
    HFONT  m_hEditFont = nullptr;
    HFONT  m_hMonoFont = nullptr;
    HBRUSH m_hDarkInputBrush = nullptr;
    HBRUSH m_hDarkListBrush  = nullptr;
    HHOOK  m_hKeyboardHook   = nullptr;
    bool   m_trayAdded = false;
    bool   m_telemetryTimerActive = false;

    // Client panel Win32 controls (clipped inside crisp 1px wells)
    HWND m_listHosts   = nullptr;
    HWND m_editCliIp   = nullptr;
    HWND m_editCliPort = nullptr;
    HWND m_editCliPass = nullptr;

    // Main window geometry & event-driven hover/press state
    StudioCanvas                 m_mainCanvas;
    D2D1_RECT_F                  m_headerRect = {};
    D2D1_RECT_F                  m_srvCardRect = {};
    D2D1_RECT_F                  m_cliCardRect = {};
    D2D1_RECT_F                  m_srvConfigWellRect = {};
    D2D1_RECT_F                  m_srvStatusWellRect = {};
    D2D1_RECT_F                  m_listFrameRect = {};
    D2D1_RECT_F                  m_cliStatusWellRect = {};
    std::array<InputFrameBox, 3> m_cliInputs;
    std::array<CanvasButton, 7>  m_buttons;
    int                          m_hoveredBtnId = -1;
    int                          m_pressedBtnId = -1;
    bool                         m_trackingMouse = false;

    // Session Control Password verification modal
    struct PinModalState {
        bool                        active = false;
        ModalPinMode                mode = ModalPinMode::DisableHostAccess;
        HWND                        hwnd = nullptr;
        HWND                        hwndEdit = nullptr;
        StudioCanvas                canvas;
        std::wstring                errorText;
        bool                        showPassword = false;
        bool                        confirmed = false;
        bool                        trackingMouse = false;
        int                         hoveredBtnId = -1;
        int                         pressedBtnId = -1;
        D2D1_RECT_F                 editFrameRect = {};
        std::array<CanvasButton, 3> buttons;
    } m_modal;

    // "Configure Access Settings" modal dialog
    struct AccessModalState {
        bool                         active = false;
        HWND                         hwnd = nullptr;
        HWND                         editName = nullptr;
        HWND                         editPort = nullptr;
        HWND                         editCurCtrlPw = nullptr;
        HWND                         editConnPw = nullptr;
        HWND                         editNewCtrlPw = nullptr;
        StudioCanvas                 canvas;
        std::array<CanvasToggle, 4>  toggles; // 0=EnableHost, 1=Startup, 2=HEVC, 3=MinOnConnect
        std::array<InputFrameBox, 5> frames;
        std::array<CanvasButton, 3>  buttons; // Save, Cancel, Show/Hide
        std::wstring                 errorText;
        bool                         showPasswords = false;
        bool                         confirmed = false;
        bool                         trackingMouse = false;
        int                          hoveredBtnId = -1;
        int                          pressedBtnId = -1;
        int                          hoveredToggle = -1;
        int                          pressedToggle = -1;
    } m_accessModal;

    // Persistent DPAPI configuration & salted SHA-256 Session Control Password
    std::mutex          m_configMutex;
    PersistentAppConfig m_config;
    bool                m_configLoaded = false;

    std::mutex          m_pinMutex;
    bool                m_hasSessionPin = false;
    uint8_t             m_sessionPinSalt[32] = {};
    uint8_t             m_sessionPinHash[32] = {};

    // Opt-In Host Listener & Session state (strictly unbound when Viewer-Only)
    std::atomic<bool>     m_serverRunning{ false };
    std::atomic<bool>     m_clientAuthorized{ false };
    std::atomic<bool>     m_autoMinimize{ false };
    std::atomic<bool>     m_preferHevc{ false };
    std::atomic<bool>     m_streamIsHevc{ false };
    std::atomic<bool>     m_gpuZeroCopyActive{ true };
    std::atomic<bool>     m_forceIdrNextFrame{ true };
    std::atomic<uint32_t> m_srvFps{ 0 }, m_srvBitrateKbps{ 0 };
    std::atomic<uint32_t> m_srvEncodeUs{ 0 }, m_srvClientDecodeUs{ 0 }, m_srvRttUs{ 0 };

    std::mutex            m_srvInfoMutex;
    std::string           m_radminIp;
    std::string           m_connectedClientIp;
    uint16_t              m_serverPort = DEFAULT_STREAM_PORT;

    SOCKET                m_srvListenTcp = INVALID_SOCKET;
    SOCKET                m_srvDiscUdp   = INVALID_SOCKET;
    SOCKET                m_srvClientTcp = INVALID_SOCKET;
    SOCKET                m_srvVideoUdp  = INVALID_SOCKET;
    WsaSocketEvent        m_hostStopEvent;
    std::thread           m_hostListenerThread;

    std::mutex            m_srvTcpSendMutex;
    std::mutex            m_srvClientUdpMutex;
    sockaddr_in           m_srvClientUdpAddr = {};
    bool                  m_hasClientUdpAddr = false;
    uint64_t              m_activeUdpToken = 0;
    uint8_t               m_srvSessionKey[32] = {};

    // Viewer state
    std::atomic<bool>     m_clientRunning{ false };
    std::atomic<bool>     m_viewerVisible{ false };
    std::atomic<bool>     m_scanInProgress{ false };
    std::atomic<uint32_t> m_cliFps{ 0 }, m_cliBitrateKbps{ 0 };
    std::atomic<uint32_t> m_cliEncodeUs{ 0 }, m_cliDecodeUs{ 0 }, m_cliRttUs{ 0 };
    SOCKET                m_cliTcpSock = INVALID_SOCKET;
    SOCKET                m_cliUdpSock = INVALID_SOCKET;
    WsaSocketEvent        m_cliStopEvent;
    std::mutex            m_cliTcpSendMutex;
    uint8_t               m_cliSessionKey[32] = {};
    uint64_t              m_cliUdpToken = 0, m_lastIdrReqUs = 0;
    std::thread           m_cliTcpThread, m_cliUdpThread;
    ViewerGpuVideoPipeline   m_renderer;
    InputAndClipboardManager m_inputAndClip;

    // File transfer status
    std::atomic<bool>     m_srvSendingFile{ false };
    std::atomic<bool>     m_cliSendingFile{ false };
    std::mutex            m_fileStatusMutex;
    std::wstring          m_srvFileStatus = L"Ready (incoming files save to Desktop)";
    std::wstring          m_cliFileStatus = L"Ready (drag & drop file into viewer)";
    float                 m_srvFilePct = 0.0f;
    float                 m_cliFilePct = 0.0f;

    std::mutex                      m_hostsMutex;
    std::vector<DiscoveredHostInfo> m_discoveredHosts;
    bool                            m_isViewerFullscreen = false;
    WINDOWPLACEMENT                 m_viewerPrevPlacement = { sizeof(WINDOWPLACEMENT) };

    // ========================================================================
    // DPAPI CONFIGURATION & CREDENTIAL MANAGEMENT
    // ========================================================================
    void InitDefaultConfigIfEmpty() {
        std::lock_guard<std::mutex> lock(m_configMutex);
        if (m_configLoaded) return;
        DWORD compLen = _countof(m_config.serverName);
        if (!GetComputerNameW(m_config.serverName, &compLen)) {
            wcscpy_s(m_config.serverName, L"WORKSTATION");
        }
        m_config.serverPort = DEFAULT_STREAM_PORT;
        m_config.hostAccessEnabled = 0; // Viewer-Only by default
        m_config.launchOnStartup = WindowsStartupRegistry::IsEnabled() ? 1 : 0;
        m_config.preferHevc = 0;
        m_config.minimizeOnConnect = 0;
        m_config.hasControlPassword = 0;
    }

    void LoadPersistentConfigIntoState() {
        PersistentAppConfig loaded = {};
        if (DpapiConfigStore::Load(loaded)) {
            {
                std::lock_guard<std::mutex> lock(m_configMutex);
                m_config = loaded;
                m_configLoaded = true;
                m_serverPort = m_config.serverPort ? m_config.serverPort : DEFAULT_STREAM_PORT;
                m_autoMinimize = (m_config.minimizeOnConnect != 0);
                m_preferHevc = (m_config.preferHevc != 0);
            }
            {
                std::lock_guard<std::mutex> plock(m_pinMutex);
                if (loaded.hasControlPassword != 0) {
                    memcpy(m_sessionPinSalt, loaded.controlSalt, 32);
                    memcpy(m_sessionPinHash, loaded.controlHash, 32);
                    m_hasSessionPin = true;
                } else {
                    m_hasSessionPin = false;
                }
            }
            SecureZeroMemory(&loaded, sizeof(loaded));
        } else {
            InitDefaultConfigIfEmpty();
        }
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

    bool SaveAccessConfiguration(const wchar_t* hostName, uint16_t port,
                                 bool enableHost, bool launchOnStartup, bool preferHevc, bool minOnConnect,
                                 const wchar_t* newConnPw, const wchar_t* newCtrlPw, size_t newCtrlPwLen) {
        uint8_t newSalt[32] = {}, newHash[32] = {};
        if (newCtrlPw && newCtrlPwLen > 0) {
            if (!CryptoEngine::RandomBytes(newSalt, 32)) return false;
            if (!CryptoEngine::ComputeSaltedPasswordHash(newCtrlPw, newCtrlPwLen, newSalt, newHash)) return false;
        }

        PersistentAppConfig updated = {};
        {
            std::lock_guard<std::mutex> lock(m_configMutex);
            updated = m_config;
            updated.magic = MAGIC_CONFIG_FILE;
            updated.version = 3;
            if (hostName && hostName[0]) wcsncpy_s(updated.serverName, hostName, _TRUNCATE);
            updated.serverPort = (port > 0) ? port : DEFAULT_STREAM_PORT;
            updated.hostAccessEnabled = enableHost ? 1 : 0;
            updated.launchOnStartup = launchOnStartup ? 1 : 0;
            updated.preferHevc = preferHevc ? 1 : 0;
            updated.minimizeOnConnect = minOnConnect ? 1 : 0;

            if (newConnPw && newConnPw[0]) {
                std::string utf8Pw = WideToUtf8(newConnPw);
                strncpy_s(updated.viewerPassword, utf8Pw.c_str(), _TRUNCATE);
                SecureZeroMemory(utf8Pw.data(), utf8Pw.size());
            }
            if (newCtrlPw && newCtrlPwLen > 0) {
                memcpy(updated.controlSalt, newSalt, 32);
                memcpy(updated.controlHash, newHash, 32);
                updated.hasControlPassword = 1;
            }

            m_config = updated;
            m_configLoaded = true;
            m_serverPort = updated.serverPort;
            m_autoMinimize = minOnConnect;
            m_preferHevc = preferHevc;
        }

        if (newCtrlPw && newCtrlPwLen > 0) {
            std::lock_guard<std::mutex> plock(m_pinMutex);
            memcpy(m_sessionPinSalt, newSalt, 32);
            memcpy(m_sessionPinHash, newHash, 32);
            m_hasSessionPin = true;
        }

        WindowsStartupRegistry::SetEnabled(launchOnStartup);
        bool saved = DpapiConfigStore::Save(updated);
        SecureZeroMemory(&updated, sizeof(updated));
        SecureZeroMemory(newSalt, sizeof(newSalt));
        SecureZeroMemory(newHash, sizeof(newHash));
        return saved;
    }

    bool RunPinModalDialog(ModalPinMode mode);
    bool RunAccessSettingsModal();
    void HandleCloseRequest();
    void PaintMainWindow(HWND hwnd);
    void PaintModalWindow(HWND hwnd);
    void PaintAccessModalWindow(HWND hwnd);
    void RelayoutMainWindow();
    void RefreshButtonVisualStates();
    void UpdateFontsForDpi(UINT dpi);
    int  HitTestMainButton(POINT pt) const;
    void OnMainCanvasButtonClick(int id);

    // ========================================================================
    // SYSTEM TRAY MANAGEMENT
    // ========================================================================
    void ShowInTray(bool hideWindow) {
        if (!m_trayAdded && IsWindow(m_hwndMain)) {
            NOTIFYICONDATAW nid = { sizeof(NOTIFYICONDATAW) };
            nid.hWnd = m_hwndMain;
            nid.uID = 1;
            nid.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP;
            nid.uCallbackMessage = WM_APP_TRAY_ICON;
            nid.hIcon = LoadIconW(nullptr, IDI_APPLICATION);
            wcscpy_s(nid.szTip, L"Radmin Ultra RD - Viewer-Only Mode");
            Shell_NotifyIconW(NIM_ADD, &nid);
            m_trayAdded = true;
        }
        UpdateTrayTooltip();
        if (hideWindow && IsWindow(m_hwndMain)) {
            ShowWindow(m_hwndMain, SW_HIDE);
            m_mainCanvas.ReleaseRenderTarget();
            if (!m_clientAuthorized.load() && !m_clientRunning.load()) {
                EmptyWorkingSet(GetCurrentProcess());
            }
        }
    }

    void UpdateTrayTooltip() {
        if (!m_trayAdded || !IsWindow(m_hwndMain)) return;
        NOTIFYICONDATAW nid = { sizeof(NOTIFYICONDATAW) };
        nid.hWnd = m_hwndMain;
        nid.uID = 1;
        nid.uFlags = NIF_TIP;
        if (!m_serverRunning.load()) {
            wcscpy_s(nid.szTip, L"Radmin Ultra RD - Viewer-Only Mode");
        } else if (m_clientAuthorized.load()) {
            wcscpy_s(nid.szTip, L"Radmin Ultra RD - Active Host Session");
        } else {
            wcscpy_s(nid.szTip, L"Radmin Ultra RD - Host Access Enabled");
        }
        Shell_NotifyIconW(NIM_MODIFY, &nid);
    }

    void RestoreFromTray() {
        if (!IsWindow(m_hwndMain)) return;
        ShowWindow(m_hwndMain, SW_SHOW);
        if (IsIconic(m_hwndMain)) ShowWindow(m_hwndMain, SW_RESTORE);
        SetForegroundWindow(m_hwndMain);
        RelayoutMainWindow();
        InvalidateRect(m_hwndMain, nullptr, FALSE);
    }

    void RemoveTrayIcon() {
        if (m_trayAdded && IsWindow(m_hwndMain)) {
            NOTIFYICONDATAW nid = { sizeof(NOTIFYICONDATAW) };
            nid.hWnd = m_hwndMain;
            nid.uID = 1;
            Shell_NotifyIconW(NIM_DELETE, &nid);
            m_trayAdded = false;
        }
    }

    // ========================================================================
    // ENCRYPTED FILE TRANSFER (DESKTOP SAVE)
    // ========================================================================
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
                MessageBoxW(m_hwndMain, L"No active viewer session is connected.", L"File Transfer", MB_ICONWARNING);
                return;
            }
            if (m_srvSendingFile) {
                MessageBoxW(m_hwndMain, L"A file transfer is already in progress.", L"File Transfer", MB_ICONINFORMATION);
                return;
            }
        } else {
            if (!m_clientRunning || m_cliTcpSock == INVALID_SOCKET) {
                MessageBoxW(m_hwndMain, L"Connect to a remote host first.", L"File Transfer", MB_ICONWARNING);
                return;
            }
            if (m_cliSendingFile) {
                MessageBoxW(m_hwndMain, L"A file transfer is already in progress.", L"File Transfer", MB_ICONINFORMATION);
                return;
            }
        }

        wchar_t filePath[MAX_PATH] = {};
        OPENFILENAMEW ofn = { sizeof(OPENFILENAMEW) };
        ofn.hwndOwner = m_hwndMain;
        ofn.lpstrFilter = L"All Files (*.*)\0*.*\0";
        ofn.lpstrFile = filePath;
        ofn.nMaxFile = MAX_PATH;
        ofn.lpstrTitle = fromServer ? L"Select File to Send to Viewer" : L"Select File to Send to Remote Host";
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
                SetFileStatus(fromServer, L"Failed to open source file.", 0.0f);
                if (fromServer) m_srvSendingFile = false; else m_cliSendingFile = false;
                return;
            }

            LARGE_INTEGER fileSizeLi = {};
            GetFileSizeEx(hFile, &fileSizeLi);
            uint64_t totalSize = static_cast<uint64_t>(fileSizeLi.QuadPart);

            std::wstring baseName = filePath;
            size_t slash = baseName.find_last_of(L"\\/");
            if (slash != std::wstring::npos) baseName = baseName.substr(slash + 1);

            uint32_t transferId = static_cast<uint32_t>(NowMicros() & 0xFFFFFFFFu);
            if (transferId == 0) transferId = 1;

            SOCKET& sockRef = fromServer ? m_srvClientTcp : m_cliTcpSock;
            std::mutex& mtxRef = fromServer ? m_srvTcpSendMutex : m_cliTcpSendMutex;
            const uint8_t* keyPtr = fromServer ? m_srvSessionKey : m_cliSessionKey;
            WSAEVENT stopEv = fromServer ? m_hostStopEvent.Handle() : m_cliStopEvent.Handle();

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
                sendOk = SendAllTcp(sockRef, &startHdr, sizeof(startHdr), stopEv) &&
                         SendAllTcp(sockRef, &encStart, sizeof(encStart), stopEv);
            }

            SetFileStatus(fromServer, L"Sending: " + baseName + L" (0%)", 0.0f);

            std::vector<uint8_t> chunkBuf(sizeof(FileChunkHeaderPayload) + FILE_CHUNK_SIZE);
            uint64_t sentBytes = 0;
            uint64_t lastUiUs = 0;

            while (sendOk && sentBytes < totalSize) {
                if (fromServer && (!m_serverRunning || !m_clientAuthorized)) { sendOk = false; break; }
                if (!fromServer && !m_clientRunning) { sendOk = false; break; }

                DWORD toRead = static_cast<DWORD>(std::min<uint64_t>(FILE_CHUNK_SIZE, totalSize - sentBytes));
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
                    sendOk = SendAllTcp(sockRef, &pktHdr, sizeof(pktHdr), stopEv) &&
                             SendAllTcp(sockRef, chunkBuf.data(), totalPayload, stopEv);
                }
                if (!sendOk) break;

                sentBytes += bytesRead;
                uint64_t now = NowMicros();
                if (now - lastUiUs > 100000ULL || sentBytes == totalSize) {
                    lastUiUs = now;
                    float frac = (totalSize > 0) ? std::clamp(static_cast<float>(sentBytes) / static_cast<float>(totalSize), 0.0f, 1.0f) : 1.0f;
                    int pct = static_cast<int>(frac * 100.0f);
                    std::wstringstream ss;
                    ss << L"Sending: " << baseName << L" [" << pct << L"%, "
                       << std::fixed << std::setprecision(1) << (sentBytes / 1048576.0)
                       << L" / " << (totalSize / 1048576.0) << L" MB]";
                    SetFileStatus(fromServer, ss.str(), frac);
                }
            }

            CloseHandle(hFile);

            if (sockRef != INVALID_SOCKET) {
                FileEndPayload endPkt = { transferId, static_cast<uint8_t>(sendOk ? 1 : 0) };
                ControlHeader endHdr = { MAGIC_CONTROL, CTRL_FILE_END, sizeof(endPkt) };
                std::lock_guard<std::mutex> lock(mtxRef);
                SendAllTcp(sockRef, &endHdr, sizeof(endHdr), stopEv);
                SendAllTcp(sockRef, &endPkt, sizeof(endPkt), stopEv);
            }

            SetFileStatus(fromServer,
                sendOk ? (L"Transfer complete: " + baseName) : (L"Transfer aborted: " + baseName),
                sendOk ? 1.0f : 0.0f);

            if (fromServer) m_srvSendingFile = false;
            else            m_cliSendingFile = false;
        }).detach();
    }

    // ========================================================================
    // OPT-IN HOST ENGINE (EVENT-DRIVEN LISTENER + LAZY ZERO-COPY SESSION)
    // ========================================================================
    bool StartHostListener() {
        if (m_serverRunning.load()) return true;
        LoadPersistentConfigIntoState();

        std::string serverName;
        bool hasCredentials = false;
        {
            std::lock_guard<std::mutex> lock(m_configMutex);
            if (!m_configLoaded || m_config.hostAccessEnabled == 0 || m_config.viewerPassword[0] == '\0') {
                return false;
            }
            serverName = WideToUtf8(m_config.serverName);
            if (serverName.empty()) serverName = "WORKSTATION";
            m_serverPort = m_config.serverPort ? m_config.serverPort : DEFAULT_STREAM_PORT;
            m_autoMinimize = (m_config.minimizeOnConnect != 0);
            m_preferHevc = (m_config.preferHevc != 0);
            hasCredentials = true;
        }
        if (!hasCredentials) return false;

        {
            std::lock_guard<std::mutex> lock(m_srvInfoMutex);
            m_radminIp = DetectRadminVpnIP();
        }

        SOCKET listenTcp = WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, nullptr, 0, WSA_FLAG_OVERLAPPED);
        if (listenTcp == INVALID_SOCKET) return false;

        BOOL reuse = TRUE;
        setsockopt(listenTcp, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&reuse), sizeof(reuse));
        ConfigureLowLatencySocket(listenTcp, true, false);

        sockaddr_in bindAddr = {};
        bindAddr.sin_family = AF_INET;
        bindAddr.sin_addr.s_addr = INADDR_ANY;
        bindAddr.sin_port = htons(m_serverPort);

        if (bind(listenTcp, reinterpret_cast<sockaddr*>(&bindAddr), sizeof(bindAddr)) == SOCKET_ERROR ||
            listen(listenTcp, 2) == SOCKET_ERROR) {
            closesocket(listenTcp);
            return false;
        }

        SOCKET discUdp = WSASocketW(AF_INET, SOCK_DGRAM, IPPROTO_UDP, nullptr, 0, WSA_FLAG_OVERLAPPED);
        if (discUdp != INVALID_SOCKET) {
            setsockopt(discUdp, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&reuse), sizeof(reuse));
            ConfigureLowLatencySocket(discUdp, false, true);
            sockaddr_in discAddr = {};
            discAddr.sin_family = AF_INET;
            discAddr.sin_addr.s_addr = INADDR_ANY;
            discAddr.sin_port = htons(DISCOVERY_UDP_PORT);
            if (bind(discUdp, reinterpret_cast<sockaddr*>(&discAddr), sizeof(discAddr)) == SOCKET_ERROR) {
                closesocket(discUdp);
                discUdp = INVALID_SOCKET;
            }
        }

        m_srvListenTcp = listenTcp;
        m_srvDiscUdp = discUdp;
        m_hostStopEvent.Reset();
        m_serverRunning = true;

        m_hostListenerThread = std::thread(&RemoteDesktopApp::HostListenerLoop, this, serverName);

        UpdateTrayTooltip();
        RefreshButtonVisualStates();
        if (m_hwndMain) PostMessageW(m_hwndMain, WM_APP_UPDATE_UI, 0, 0);
        return true;
    }

    void StopHostListener() {
        if (!m_serverRunning.exchange(false)) return;
        m_clientAuthorized = false;
        m_hostStopEvent.Signal();

        if (m_srvClientTcp != INVALID_SOCKET) {
            shutdown(m_srvClientTcp, SD_BOTH);
            closesocket(m_srvClientTcp);
            m_srvClientTcp = INVALID_SOCKET;
        }
        if (m_srvListenTcp != INVALID_SOCKET) {
            closesocket(m_srvListenTcp);
            m_srvListenTcp = INVALID_SOCKET;
        }
        if (m_srvDiscUdp != INVALID_SOCKET) {
            closesocket(m_srvDiscUdp);
            m_srvDiscUdp = INVALID_SOCKET;
        }

        if (m_hostListenerThread.joinable()) {
            m_hostListenerThread.join();
        }

        m_inputAndClip.ReleaseAllHeldKeys();
        {
            std::lock_guard<std::mutex> lock(m_srvInfoMutex);
            m_connectedClientIp.clear();
        }
        m_srvFps = 0;
        m_srvBitrateKbps = 0;
        m_srvEncodeUs = 0;
        m_srvClientDecodeUs = 0;
        m_srvRttUs = 0;

        UpdateTrayTooltip();
        RefreshButtonVisualStates();
        if (m_hwndMain) {
            PostMessageW(m_hwndMain, WM_APP_SESSION_STATE, 0, 0);
            PostMessageW(m_hwndMain, WM_APP_UPDATE_UI, 0, 0);
        }
    }

    bool RequestAuthenticatedDisableHost() {
        if (!m_serverRunning.load()) return true;
        LoadPersistentConfigIntoState();
        bool needPin = false;
        {
            std::lock_guard<std::mutex> plock(m_pinMutex);
            needPin = m_hasSessionPin;
        }
        if (needPin && !RunPinModalDialog(ModalPinMode::DisableHostAccess)) {
            return false;
        }

        StopHostListener();
        {
            std::lock_guard<std::mutex> lock(m_configMutex);
            m_config.hostAccessEnabled = 0;
            DpapiConfigStore::Save(m_config);
        }
        RefreshButtonVisualStates();
        if (m_hwndMain) InvalidateRect(m_hwndMain, nullptr, FALSE);
        return true;
    }

    void HostListenerLoop(std::string serverName) {
        WsaSocketEvent listenEv;
        WsaSocketEvent discEv;
        listenEv.Bind(m_srvListenTcp, FD_ACCEPT | FD_CLOSE);
        if (m_srvDiscUdp != INVALID_SOCKET) {
            discEv.Bind(m_srvDiscUdp, FD_READ);
        }

        while (m_serverRunning.load()) {
            WSAEVENT events[3] = { m_hostStopEvent.Handle(), listenEv.Handle(), discEv.Handle() };
            DWORD evCount = (m_srvDiscUdp != INVALID_SOCKET) ? 3 : 2;

            // Blocks in kernel at ~0% CPU until socket readiness or host shutdown
            DWORD w = WSAWaitForMultipleEvents(evCount, events, FALSE, WSA_INFINITE, FALSE);
            if (!m_serverRunning.load() || w == WSA_WAIT_EVENT_0 || w == WSA_WAIT_FAILED) {
                break;
            }

            if (w == WSA_WAIT_EVENT_0 + 2 && m_srvDiscUdp != INVALID_SOCKET) {
                WSANETWORKEVENTS ne = {};
                WSAEnumNetworkEvents(m_srvDiscUdp, discEv.Handle(), &ne);
                while (m_serverRunning.load()) {
                    DiscoveryPacket pkt = {};
                    sockaddr_in from = {};
                    int fromLen = sizeof(from);
                    int r = recvfrom(m_srvDiscUdp, reinterpret_cast<char*>(&pkt), sizeof(pkt), 0,
                                     reinterpret_cast<sockaddr*>(&from), &fromLen);
                    if (r <= 0) break;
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
                        sendto(m_srvDiscUdp, reinterpret_cast<const char*>(&resp), sizeof(resp), 0,
                               reinterpret_cast<sockaddr*>(&from), fromLen);
                    }
                }
            }

            if (w == WSA_WAIT_EVENT_0 + 1 && m_srvListenTcp != INVALID_SOCKET) {
                WSANETWORKEVENTS ne = {};
                WSAEnumNetworkEvents(m_srvListenTcp, listenEv.Handle(), &ne);
                if (ne.lNetworkEvents & FD_ACCEPT) {
                    sockaddr_in cliAddr = {};
                    int addrLen = sizeof(cliAddr);
                    SOCKET clientSock = accept(m_srvListenTcp, reinterpret_cast<sockaddr*>(&cliAddr), &addrLen);
                    if (clientSock != INVALID_SOCKET) {
                        WSAEventSelect(clientSock, nullptr, 0);
                        u_long nb = 0;
                        ioctlsocket(clientSock, FIONBIO, &nb);
                        ConfigureLowLatencySocket(clientSock, true, false);
                        AuthenticateAndRunHostSession(clientSock, cliAddr);
                    }
                }
            }
        }
    }

    void AuthenticateAndRunHostSession(SOCKET clientSock, const sockaddr_in& cliAddr) {
        std::string activePassword;
        {
            std::lock_guard<std::mutex> lock(m_configMutex);
            activePassword = m_config.viewerPassword;
        }
        if (activePassword.empty()) {
            closesocket(clientSock);
            return;
        }

        AuthChallengePayload chal = {};
        CryptoEngine::RandomBytes(chal.salt, 32);
        CryptoEngine::RandomBytes(chal.challenge, 32);
        chal.screenWidth = GetSystemMetrics(SM_CXSCREEN);
        chal.screenHeight = GetSystemMetrics(SM_CYSCREEN);

        ControlHeader hdr = { MAGIC_CONTROL, CTRL_AUTH_CHALLENGE, sizeof(chal) };
        if (!SendAllTcp(clientSock, &hdr, sizeof(hdr), m_hostStopEvent.Handle(), 8000) ||
            !SendAllTcp(clientSock, &chal, sizeof(chal), m_hostStopEvent.Handle(), 8000)) {
            closesocket(clientSock);
            SecureZeroMemory(activePassword.data(), activePassword.size());
            return;
        }

        ControlHeader respHdr = {};
        AuthResponsePayload resp = {};
        if (!RecvAllTcp(clientSock, &respHdr, sizeof(respHdr), m_hostStopEvent.Handle(), 8000) ||
            respHdr.magic != MAGIC_CONTROL || respHdr.type != CTRL_AUTH_RESPONSE ||
            respHdr.payloadSize != sizeof(resp) ||
            !RecvAllTcp(clientSock, &resp, sizeof(resp), m_hostStopEvent.Handle(), 8000)) {
            closesocket(clientSock);
            SecureZeroMemory(activePassword.data(), activePassword.size());
            return;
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

        if (authOk) {
            CryptoEngine::ComputeHMACSHA256(pwdHash, 32, chal.salt, 32, m_srvSessionKey);
            m_activeUdpToken = resPayload.udpSessionToken;
        }
        SecureZeroMemory(pwdHash, sizeof(pwdHash));

        ControlHeader resHdr = { MAGIC_CONTROL, CTRL_AUTH_RESULT, sizeof(resPayload) };
        SendAllTcp(clientSock, &resHdr, sizeof(resHdr), m_hostStopEvent.Handle(), 5000);
        SendAllTcp(clientSock, &resPayload, sizeof(resPayload), m_hostStopEvent.Handle(), 5000);

        if (!authOk) {
            closesocket(clientSock);
            return;
        }

        RunActiveHostSession(clientSock, cliAddr, resp.clientUdpPort);
    }

    void RunActiveHostSession(SOCKET clientSock, const sockaddr_in& cliAddr, uint16_t clientUdpPort) {
        SetStreamingPowerMode(true);
        AcquireMediaFoundation(true);

        char ipStr[INET_ADDRSTRLEN] = {};
        inet_ntop(AF_INET, &cliAddr.sin_addr, ipStr, sizeof(ipStr));
        std::string clientIpStr = ipStr;
        {
            std::lock_guard<std::mutex> lock(m_srvInfoMutex);
            m_connectedClientIp = clientIpStr;
        }
        {
            std::lock_guard<std::mutex> lock(m_srvClientUdpMutex);
            m_srvClientUdpAddr = cliAddr;
            m_srvClientUdpAddr.sin_port = htons(clientUdpPort);
            m_hasClientUdpAddr = (clientUdpPort != 0);
        }

        m_srvVideoUdp = WSASocketW(AF_INET, SOCK_DGRAM, IPPROTO_UDP, nullptr, 0, WSA_FLAG_OVERLAPPED);
        if (m_srvVideoUdp != INVALID_SOCKET) {
            BOOL reuse = TRUE;
            setsockopt(m_srvVideoUdp, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&reuse), sizeof(reuse));
            ConfigureLowLatencySocket(m_srvVideoUdp, false, true);
            sockaddr_in vBind = {};
            vBind.sin_family = AF_INET;
            vBind.sin_addr.s_addr = INADDR_ANY;
            vBind.sin_port = htons(m_serverPort);
            bind(m_srvVideoUdp, reinterpret_cast<sockaddr*>(&vBind), sizeof(vBind));
        }

        auto packetRing = std::make_unique<FixedPacketRingPool<256>>();
        WsaSocketEvent sessionStopEv;
        WsaSocketEvent udpWakeAndReadEv;
        if (m_srvVideoUdp != INVALID_SOCKET) {
            udpWakeAndReadEv.Bind(m_srvVideoUdp, FD_READ);
        }

        std::atomic<bool> sessionActive{ true };
        std::atomic<uint64_t> bytesSentThisSec{ 0 };
        std::atomic<LONG> deskLeft{ 0 }, deskTop{ 0 }, deskRight{ GetSystemMetrics(SM_CXSCREEN) }, deskBottom{ GetSystemMetrics(SM_CYSCREEN) };

        m_srvClientTcp = clientSock;
        m_forceIdrNextFrame = true;
        m_clientAuthorized = true;

        UpdateTrayTooltip();
        if (m_hwndMain) {
            PostMessageW(m_hwndMain, WM_APP_SESSION_STATE, 1, 0);
            PostMessageW(m_hwndMain, WM_APP_UPDATE_UI, 0, 0);
            if (m_autoMinimize.load()) {
                PostMessageW(m_hwndMain, WM_APP_AUTO_MINIMIZE, 0, 0);
            }
        }

        std::thread udpThread([&]() {
            SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_TIME_CRITICAL);
            DWORD mmcssIdx = 0;
            HANDLE hMmcss = AvSetMmThreadCharacteristicsW(L"Games", &mmcssIdx);

            FixedPacketRingPool<256>::PacketSlot slot;
            char ctrlUdpBuf[64];

            while (sessionActive.load() && m_serverRunning.load()) {
                WSAEVENT waits[3] = { m_hostStopEvent.Handle(), sessionStopEv.Handle(), udpWakeAndReadEv.Handle() };
                DWORD w = WSAWaitForMultipleEvents(3, waits, FALSE, WSA_INFINITE, FALSE);
                if (!sessionActive.load() || !m_serverRunning.load() || w == WSA_WAIT_EVENT_0 || w == WSA_WAIT_EVENT_0 + 1) {
                    break;
                }

                if (m_srvVideoUdp != INVALID_SOCKET) {
                    WSANETWORKEVENTS ne = {};
                    WSAEnumNetworkEvents(m_srvVideoUdp, udpWakeAndReadEv.Handle(), &ne);
                    while (true) {
                        sockaddr_in from = {};
                        int fromLen = sizeof(from);
                        int r = recvfrom(m_srvVideoUdp, ctrlUdpBuf, sizeof(ctrlUdpBuf), 0,
                                         reinterpret_cast<sockaddr*>(&from), &fromLen);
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
                }

                sockaddr_in targetAddr = {};
                bool canSendUdp = false;
                {
                    std::lock_guard<std::mutex> lock(m_srvClientUdpMutex);
                    targetAddr = m_srvClientUdpAddr;
                    canSendUdp = m_hasClientUdpAddr;
                }

                while (packetRing->Pop(slot)) {
                    if (!canSendUdp || m_srvVideoUdp == INVALID_SOCKET) continue;
                    int sent = sendto(m_srvVideoUdp, reinterpret_cast<const char*>(slot.bytes), slot.length,
                                      0, reinterpret_cast<sockaddr*>(&targetAddr), sizeof(targetAddr));
                    if (sent == SOCKET_ERROR && WSAGetLastError() == WSAEWOULDBLOCK) {
                        WsaSocketEvent wrEv;
                        if (wrEv.Bind(m_srvVideoUdp, FD_WRITE)) {
                            WSAEVENT ev = wrEv.Handle();
                            WSAWaitForMultipleEvents(1, &ev, FALSE, 5, FALSE);
                        }
                        udpWakeAndReadEv.Bind(m_srvVideoUdp, FD_READ);
                        sent = sendto(m_srvVideoUdp, reinterpret_cast<const char*>(slot.bytes), slot.length,
                                      0, reinterpret_cast<sockaddr*>(&targetAddr), sizeof(targetAddr));
                    }
                    if (sent > 0) {
                        bytesSentThisSec.fetch_add(static_cast<uint64_t>(sent), std::memory_order_relaxed);
                    }
                }
            }

            if (hMmcss) AvRevertMmThreadCharacteristics(hMmcss);
        });

        std::thread captureThread([&]() {
            CoInitializeEx(nullptr, COINIT_MULTITHREADED);
            SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_HIGHEST);

            DxgiScreenCapturer capturer;
            capturer.Initialize(1920, 1080);
            {
                RECT dr = capturer.GetDesktopRect();
                if (dr.right > dr.left && dr.bottom > dr.top) {
                    deskLeft = dr.left; deskTop = dr.top; deskRight = dr.right; deskBottom = dr.bottom;
                }
            }

            LowLatencyH264Encoder encoder;
            bool encoderReady = false;
            bool lastPreferHevc = m_preferHevc.load();

            std::vector<uint8_t> reusableBitStream;
            reusableBitStream.reserve(256 * 1024);

            uint32_t frameId = 1, framesInSec = 0, consecutiveIdleSkips = 0;
            uint64_t secTimer = NowMicros(), lastPingUs = 0, lastBitrateCheckUs = 0;

            while (sessionActive.load() && m_serverRunning.load()) {
                uint64_t loopStartUs = NowMicros();
                if (loopStartUs - lastPingUs > 500000ULL && m_srvClientTcp != INVALID_SOCKET) {
                    lastPingUs = loopStartUs;
                    PingPongPayload ping = { loopStartUs, 0 };
                    ControlHeader pHdr = { MAGIC_CONTROL, CTRL_PING, sizeof(ping) };
                    std::lock_guard<std::mutex> sendLock(m_srvTcpSendMutex);
                    SendAllTcp(m_srvClientTcp, &pHdr, sizeof(pHdr), sessionStopEv.Handle(), 2000);
                    SendAllTcp(m_srvClientTcp, &ping, sizeof(ping), sessionStopEv.Handle(), 2000);
                }

                bool needIdr = m_forceIdrNextFrame.load();
                bool wantHevc = m_preferHevc.load();
                UINT acquireWaitMs = (consecutiveIdleSkips > 20) ? 16 : 6;

                ComPtr<ID3D11Texture2D> nv12GpuTex;
                uint32_t capW = 0, capH = 0;
                CaptureStatus capStatus = capturer.CaptureGpuNv12(nv12GpuTex, capW, capH, needIdr, acquireWaitMs);

                if (capStatus != CaptureStatus::FrameReady) {
                    consecutiveIdleSkips++;
                    uint64_t now = NowMicros();
                    if (now - secTimer >= 1000000ULL) {
                        uint64_t sentB = bytesSentThisSec.exchange(0, std::memory_order_relaxed);
                        m_srvFps = framesInSec;
                        m_srvBitrateKbps = static_cast<uint32_t>((sentB * 8ULL) / 1000ULL);
                        framesInSec = 0;
                        secTimer = now;
                    }
                    DWORD backoffMs = (capStatus == CaptureStatus::TransientFailure) ? 15
                                    : ((consecutiveIdleSkips > 30) ? 20 : ((consecutiveIdleSkips > 8) ? 6 : 1));
                    WSAEVENT waits[2] = { m_hostStopEvent.Handle(), sessionStopEv.Handle() };
                    if (WSAWaitForMultipleEvents(2, waits, FALSE, backoffMs, FALSE) != WSA_WAIT_TIMEOUT) break;
                    continue;
                }

                consecutiveIdleSkips = 0;
                {
                    RECT dr = capturer.GetDesktopRect();
                    if (dr.right > dr.left && dr.bottom > dr.top) {
                        deskLeft = dr.left; deskTop = dr.top; deskRight = dr.right; deskBottom = dr.bottom;
                    }
                }

                if (!encoderReady || encoder.GetWidth() != capW || encoder.GetHeight() != capH || wantHevc != lastPreferHevc) {
                    lastPreferHevc = wantHevc;
                    encoderReady = encoder.Initialize(capW, capH, 60, capturer.GetDxgiDeviceManager(), wantHevc);
                    m_gpuZeroCopyActive = encoder.IsHardwareGpu();
                    m_streamIsHevc = encoder.IsHevc();
                    needIdr = true;
                }
                if (!encoderReady) {
                    WSAEVENT waits[2] = { m_hostStopEvent.Handle(), sessionStopEv.Handle() };
                    if (WSAWaitForMultipleEvents(2, waits, FALSE, 15, FALSE) != WSA_WAIT_TIMEOUT) break;
                    continue;
                }

                if (loopStartUs - lastBitrateCheckUs > 1000000ULL) {
                    lastBitrateCheckUs = loopStartUs;
                    encoder.UpdateDynamicBitrateCap(m_srvRttUs.load());
                }

                if (needIdr) {
                    m_forceIdrNextFrame = false;
                    encoder.ForceKeyFrame();
                }

                uint64_t encStartUs = NowMicros();
                bool isKeyFrame = false;
                if (encoder.EncodeGpuFrame(nv12GpuTex.Get(), capturer.GetDevice(), capturer.GetContext(),
                                           reusableBitStream, isKeyFrame) && !reusableBitStream.empty()) {
                    uint32_t encElapsedUs = static_cast<uint32_t>(NowMicros() - encStartUs);
                    m_srvEncodeUs = encElapsedUs;

                    uint32_t fid = frameId++;
                    uint8_t flags = (isKeyFrame ? VID_FLAG_KEYFRAME : 0) | (encoder.IsHevc() ? VID_FLAG_HEVC : 0);
                    size_t totalBytes = reusableBitStream.size();
                    uint16_t totalChunks = static_cast<uint16_t>((totalBytes + MAX_UDP_PAYLOAD - 1) / MAX_UDP_PAYLOAD);

                    bool anyDropped = false;
                    for (uint16_t idx = 0; idx < totalChunks; ++idx) {
                        size_t offset = static_cast<size_t>(idx) * MAX_UDP_PAYLOAD;
                        uint16_t chunkLen = static_cast<uint16_t>(std::min<size_t>(MAX_UDP_PAYLOAD, totalBytes - offset));

                        UdpVideoHeader vHdr = {};
                        vHdr.magic = MAGIC_VIDEO;
                        vHdr.sessionToken = m_activeUdpToken;
                        vHdr.frameId = fid;
                        vHdr.chunkIdx = idx;
                        vHdr.totalChunks = totalChunks;
                        vHdr.flags = flags;
                        vHdr.width = static_cast<uint16_t>(capW);
                        vHdr.height = static_cast<uint16_t>(capH);
                        vHdr.encodeUs = encElapsedUs;
                        vHdr.captureQpcUs = loopStartUs;
                        vHdr.payloadSize = chunkLen;

                        bool droppedOld = false;
                        packetRing->PushDropOldestNonKey(fid, &vHdr, sizeof(vHdr),
                                                         reusableBitStream.data() + offset, chunkLen, droppedOld);
                        if (droppedOld) anyDropped = true;
                    }
                    if (anyDropped) m_forceIdrNextFrame = true;

                    udpWakeAndReadEv.Signal();
                    framesInSec++;
                }

                uint64_t now = NowMicros();
                if (now - secTimer >= 1000000ULL) {
                    uint64_t sentB = bytesSentThisSec.exchange(0, std::memory_order_relaxed);
                    m_srvFps = framesInSec;
                    m_srvBitrateKbps = static_cast<uint32_t>((sentB * 8ULL) / 1000ULL);
                    framesInSec = 0;
                    secTimer = now;
                }
            }

            encoder.Shutdown();
            capturer.Shutdown();
            CoUninitialize();
        });

        bool isLoopbackTest = (clientIpStr == "127.0.0.1" ||
                               (m_clientRunning.load() && clientIpStr == DetectRadminVpnIP()));
        FileTransferReceiver fileReceiver;

        while (m_serverRunning.load() && m_clientAuthorized.load()) {
            ControlHeader cHdr = {};
            if (!RecvAllTcp(clientSock, &cHdr, sizeof(cHdr), m_hostStopEvent.Handle(), 60000) ||
                cHdr.magic != MAGIC_CONTROL) {
                break;
            }

            RECT deskRect = { deskLeft.load(), deskTop.load(), deskRight.load(), deskBottom.load() };
            bool blockSelfInput = isLoopbackTest || (m_clientRunning.load() && m_viewerVisible.load());

            if (cHdr.type == CTRL_MOUSE_EVENT && cHdr.payloadSize == sizeof(MouseEventPayload)) {
                MouseEventPayload mev = {};
                if (!RecvAllTcp(clientSock, &mev, sizeof(mev), m_hostStopEvent.Handle(), 5000)) break;
                CryptoEngine::StreamCrypt(reinterpret_cast<uint8_t*>(&mev), sizeof(mev), m_srvSessionKey, 1);
                m_inputAndClip.InjectMouseEvent(mev, deskRect, blockSelfInput);
            } else if (cHdr.type == CTRL_KEY_EVENT && cHdr.payloadSize == sizeof(KeyEventPayload)) {
                KeyEventPayload kev = {};
                if (!RecvAllTcp(clientSock, &kev, sizeof(kev), m_hostStopEvent.Handle(), 5000)) break;
                CryptoEngine::StreamCrypt(reinterpret_cast<uint8_t*>(&kev), sizeof(kev), m_srvSessionKey, 2);
                m_inputAndClip.InjectKeyEvent(kev, blockSelfInput);
            } else if (cHdr.type == CTRL_RELEASE_ALL_KEYS) {
                m_inputAndClip.ReleaseAllHeldKeys();
            } else if (cHdr.type == CTRL_REQ_IDR) {
                m_forceIdrNextFrame = true;
            } else if (cHdr.type == CTRL_PING && cHdr.payloadSize == sizeof(PingPongPayload)) {
                PingPongPayload ping = {};
                if (!RecvAllTcp(clientSock, &ping, sizeof(ping), m_hostStopEvent.Handle(), 5000)) break;
                m_srvClientDecodeUs = ping.lastDecodeUs;
                ControlHeader pongHdr = { MAGIC_CONTROL, CTRL_PONG, sizeof(ping) };
                std::lock_guard<std::mutex> sendLock(m_srvTcpSendMutex);
                SendAllTcp(clientSock, &pongHdr, sizeof(pongHdr), m_hostStopEvent.Handle(), 2000);
                SendAllTcp(clientSock, &ping, sizeof(ping), m_hostStopEvent.Handle(), 2000);
            } else if (cHdr.type == CTRL_PONG && cHdr.payloadSize == sizeof(PingPongPayload)) {
                PingPongPayload pong = {};
                if (!RecvAllTcp(clientSock, &pong, sizeof(pong), m_hostStopEvent.Handle(), 5000)) break;
                m_srvRttUs = static_cast<uint32_t>(NowMicros() - pong.timestampUs);
            } else if (cHdr.type == CTRL_CLIPBOARD_DATA && cHdr.payloadSize >= sizeof(ClipboardHeaderPayload)) {
                ClipboardHeaderPayload clipHdr = {};
                if (!RecvAllTcp(clientSock, &clipHdr, sizeof(clipHdr), m_hostStopEvent.Handle(), 8000)) break;
                uint32_t rawLen = cHdr.payloadSize - sizeof(ClipboardHeaderPayload);
                if (rawLen > 0 && rawLen <= MAX_CLIPBOARD_BYTES && rawLen == clipHdr.dataSize) {
                    std::vector<uint8_t> clipData(rawLen);
                    if (!RecvAllTcp(clientSock, clipData.data(), rawLen, m_hostStopEvent.Handle(), 15000)) break;
                    CryptoEngine::StreamCrypt(clipData.data(), clipData.size(), m_srvSessionKey, 3);
                    m_inputAndClip.ApplyRemoteClipboard(m_hwndMain, clipHdr.dataType, clipData, clipHdr.sha256);
                }
            } else if (cHdr.type == CTRL_FILE_START && cHdr.payloadSize == sizeof(FileStartPayload)) {
                FileStartPayload fStart = {};
                if (!RecvAllTcp(clientSock, &fStart, sizeof(fStart), m_hostStopEvent.Handle(), 8000)) break;
                CryptoEngine::StreamCrypt(reinterpret_cast<uint8_t*>(&fStart), sizeof(fStart), m_srvSessionKey, 4);
                std::wstring status;
                float pct = 0.0f;
                fileReceiver.OnFileStart(fStart, status, pct);
                SetFileStatus(true, status, pct);
            } else if (cHdr.type == CTRL_FILE_CHUNK && cHdr.payloadSize > sizeof(FileChunkHeaderPayload)) {
                FileChunkHeaderPayload chunkHdr = {};
                if (!RecvAllTcp(clientSock, &chunkHdr, sizeof(chunkHdr), m_hostStopEvent.Handle(), 8000)) break;
                uint32_t dataLen = cHdr.payloadSize - sizeof(FileChunkHeaderPayload);
                if (dataLen != chunkHdr.chunkSize || dataLen > FILE_CHUNK_SIZE * 2) break;
                std::vector<uint8_t> chunkData(dataLen);
                if (!RecvAllTcp(clientSock, chunkData.data(), dataLen, m_hostStopEvent.Handle(), 15000)) break;
                CryptoEngine::StreamCrypt(chunkData.data(), dataLen, m_srvSessionKey, 5 ^ chunkHdr.offset);
                std::wstring status;
                float pct = 0.0f;
                bool notifyUi = false;
                fileReceiver.OnFileChunk(chunkHdr, chunkData.data(), status, pct, notifyUi);
                if (notifyUi) SetFileStatus(true, status, pct);
            } else if (cHdr.type == CTRL_FILE_END && cHdr.payloadSize == sizeof(FileEndPayload)) {
                FileEndPayload fEnd = {};
                if (!RecvAllTcp(clientSock, &fEnd, sizeof(fEnd), m_hostStopEvent.Handle(), 8000)) break;
                std::wstring status;
                float pct = 0.0f;
                fileReceiver.OnFileEnd(fEnd, status, pct);
                SetFileStatus(true, status, pct);
            } else if (cHdr.payloadSize > 0) {
                std::vector<uint8_t> skip(std::min<uint32_t>(cHdr.payloadSize, MAX_CLIPBOARD_BYTES));
                if (!RecvAllTcp(clientSock, skip.data(), skip.size(), m_hostStopEvent.Handle(), 8000)) break;
            }
        }

        sessionActive = false;
        m_clientAuthorized = false;
        sessionStopEv.Signal();
        udpWakeAndReadEv.Signal();

        if (m_srvVideoUdp != INVALID_SOCKET) {
            closesocket(m_srvVideoUdp);
            m_srvVideoUdp = INVALID_SOCKET;
        }
        if (m_srvClientTcp != INVALID_SOCKET) {
            closesocket(m_srvClientTcp);
            m_srvClientTcp = INVALID_SOCKET;
        }

        if (captureThread.joinable()) captureThread.join();
        if (udpThread.joinable())     udpThread.join();

        fileReceiver.CloseActiveFile();
        m_inputAndClip.ReleaseAllHeldKeys();
        SecureZeroMemory(m_srvSessionKey, sizeof(m_srvSessionKey));

        {
            std::lock_guard<std::mutex> lock(m_srvInfoMutex);
            m_connectedClientIp.clear();
        }
        m_srvFps = 0;
        m_srvBitrateKbps = 0;
        m_srvEncodeUs = 0;
        m_srvClientDecodeUs = 0;
        m_srvRttUs = 0;

        AcquireMediaFoundation(false);
        SetStreamingPowerMode(false);
        UpdateTrayTooltip();
        if (m_hwndMain) {
            PostMessageW(m_hwndMain, WM_APP_SESSION_STATE, 0, 0);
            PostMessageW(m_hwndMain, WM_APP_UPDATE_UI, 0, 0);
        }
    }

    // ========================================================================
    // VIEWER ENGINE (EVENT-DRIVEN SOCKETS + HARDWARE D3D11 DECODING)
    // ========================================================================
    void ScanNetworkForServers() {
        if (m_scanInProgress.exchange(true)) return;
        if (IsWindow(m_listHosts)) SendMessageW(m_listHosts, LB_RESETCONTENT, 0, 0);
        {
            std::lock_guard<std::mutex> lock(m_hostsMutex);
            m_discoveredHosts.clear();
        }
        RefreshButtonVisualStates();
        if (m_hwndMain) InvalidateRect(m_hwndMain, nullptr, FALSE);

        std::thread([this]() {
            SOCKET s = WSASocketW(AF_INET, SOCK_DGRAM, IPPROTO_UDP, nullptr, 0, WSA_FLAG_OVERLAPPED);
            if (s != INVALID_SOCKET) {
                BOOL bcast = TRUE;
                setsockopt(s, SOL_SOCKET, SO_BROADCAST, reinterpret_cast<const char*>(&bcast), sizeof(bcast));
                DisableUdpConnReset(s);

                WsaSocketEvent readEv;
                readEv.Bind(s, FD_READ);

                std::vector<std::string> bcastTargets;
                DetectRadminVpnIP(&bcastTargets);

                DiscoveryPacket req = { MAGIC_DISCOVERY, 0 };
                for (const auto& addrStr : bcastTargets) {
                    sockaddr_in dst = {};
                    dst.sin_family = AF_INET;
                    dst.sin_port = htons(DISCOVERY_UDP_PORT);
                    inet_pton(AF_INET, addrStr.c_str(), &dst.sin_addr);
                    sendto(s, reinterpret_cast<const char*>(&req), sizeof(req), 0,
                           reinterpret_cast<sockaddr*>(&dst), sizeof(dst));
                }

                uint64_t startUs = NowMicros();
                while (NowMicros() - startUs < 550000ULL) {
                    WSAEVENT ev = readEv.Handle();
                    DWORD w = WSAWaitForMultipleEvents(1, &ev, FALSE, 200, FALSE);
                    if (w != WSA_WAIT_EVENT_0) break;

                    WSANETWORKEVENTS ne = {};
                    WSAEnumNetworkEvents(s, ev, &ne);
                    while (true) {
                        DiscoveryPacket resp = {};
                        sockaddr_in from = {};
                        int fromLen = sizeof(from);
                        int r = recvfrom(s, reinterpret_cast<char*>(&resp), sizeof(resp), 0,
                                         reinterpret_cast<sockaddr*>(&from), &fromLen);
                        if (r <= 0) break;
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
                        }
                    }
                }
                closesocket(s);
            }
            m_scanInProgress = false;
            if (m_hwndMain) PostMessageW(m_hwndMain, WM_APP_UPDATE_UI, 0, 0);
        }).detach();
    }

    void ConnectToServer() {
        if (m_clientRunning.load()) return;

        wchar_t wIpBuf[64] = {}, wPortBuf[16] = {}, wPassBuf[128] = {};
        GetWindowTextW(m_editCliIp, wIpBuf, _countof(wIpBuf));
        GetWindowTextW(m_editCliPort, wPortBuf, _countof(wPortBuf));
        GetWindowTextW(m_editCliPass, wPassBuf, _countof(wPassBuf));

        std::string hostIp = WideToUtf8(wIpBuf);
        std::string password = WideToUtf8(wPassBuf);
        SecureZeroMemory(wPassBuf, sizeof(wPassBuf));

        int parsedPort = _wtoi(wPortBuf);
        uint16_t port = (parsedPort > 0 && parsedPort <= 65535) ? static_cast<uint16_t>(parsedPort) : DEFAULT_STREAM_PORT;

        if (hostIp.empty()) {
            SecureZeroMemory(password.data(), password.size());
            MessageBoxW(m_hwndMain, L"Select a discovered host or enter a target IPv4 address.", L"Connection", MB_ICONWARNING);
            return;
        }

        SOCKET tcpSock = WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, nullptr, 0, WSA_FLAG_OVERLAPPED);
        ConfigureLowLatencySocket(tcpSock, true, false);

        sockaddr_in srvAddr = {};
        srvAddr.sin_family = AF_INET;
        srvAddr.sin_port = htons(port);
        if (inet_pton(AF_INET, hostIp.c_str(), &srvAddr.sin_addr) <= 0 ||
            !ConnectTcpWithTimeout(tcpSock, srvAddr, 4500)) {
            closesocket(tcpSock);
            SecureZeroMemory(password.data(), password.size());
            MessageBoxW(m_hwndMain, L"Unable to establish TCP connection to remote host.", L"Connection Failed", MB_ICONERROR);
            return;
        }

        SOCKET udpSock = WSASocketW(AF_INET, SOCK_DGRAM, IPPROTO_UDP, nullptr, 0, WSA_FLAG_OVERLAPPED);
        ConfigureLowLatencySocket(udpSock, false, true);

        sockaddr_in localUdp = { AF_INET, 0 };
        localUdp.sin_addr.s_addr = INADDR_ANY;
        bind(udpSock, reinterpret_cast<sockaddr*>(&localUdp), sizeof(localUdp));

        sockaddr_in boundUdp = {};
        int boundLen = sizeof(boundUdp);
        getsockname(udpSock, reinterpret_cast<sockaddr*>(&boundUdp), &boundLen);
        uint16_t localUdpPort = ntohs(boundUdp.sin_port);

        ControlHeader cHdr = {};
        AuthChallengePayload chal = {};
        if (!RecvAllTcp(tcpSock, &cHdr, sizeof(cHdr), WSA_INVALID_EVENT, 8000) || cHdr.magic != MAGIC_CONTROL ||
            cHdr.type != CTRL_AUTH_CHALLENGE || !RecvAllTcp(tcpSock, &chal, sizeof(chal), WSA_INVALID_EVENT, 8000)) {
            closesocket(udpSock);
            closesocket(tcpSock);
            SecureZeroMemory(password.data(), password.size());
            MessageBoxW(m_hwndMain, L"Protocol handshake failed.", L"Connection Error", MB_ICONERROR);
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
        SendAllTcp(tcpSock, &respHdr, sizeof(respHdr), WSA_INVALID_EVENT, 5000);
        SendAllTcp(tcpSock, &authResp, sizeof(authResp), WSA_INVALID_EVENT, 5000);

        ControlHeader resHdr = {};
        AuthResultPayload resPayload = {};
        if (!RecvAllTcp(tcpSock, &resHdr, sizeof(resHdr), WSA_INVALID_EVENT, 8000) || resHdr.type != CTRL_AUTH_RESULT ||
            !RecvAllTcp(tcpSock, &resPayload, sizeof(resPayload), WSA_INVALID_EVENT, 8000) || !resPayload.authenticated) {
            closesocket(udpSock);
            closesocket(tcpSock);
            SecureZeroMemory(pwdHash, sizeof(pwdHash));
            MessageBoxW(m_hwndMain, L"Authentication rejected: invalid Connection Password.", L"Access Denied", MB_ICONERROR);
            return;
        }

        CryptoEngine::ComputeHMACSHA256(pwdHash, 32, chal.salt, 32, m_cliSessionKey);
        SecureZeroMemory(pwdHash, sizeof(pwdHash));

        SetStreamingPowerMode(true);
        AcquireMediaFoundation(true);

        m_cliUdpToken = resPayload.udpSessionToken;
        m_cliTcpSock = tcpSock;
        m_cliUdpSock = udpSock;
        m_cliStopEvent.Reset();

        PositionViewerWindowAdaptively(chal.screenWidth, chal.screenHeight);
        ShowWindow(m_hwndViewer, SW_SHOW);
        m_viewerVisible = true;
        SetForegroundWindow(m_hwndViewer);
        m_renderer.Initialize(m_hwndViewer);

        m_clientRunning = true;
        RefreshButtonVisualStates();
        if (m_hwndMain) {
            PostMessageW(m_hwndMain, WM_APP_SESSION_STATE, 1, 0);
            InvalidateRect(m_hwndMain, nullptr, FALSE);
        }

        m_cliTcpThread = std::thread(&RemoteDesktopApp::ClientTcpControlLoop, this);
        m_cliUdpThread = std::thread(&RemoteDesktopApp::ClientUdpVideoLoop, this, srvAddr);
    }

    void PositionViewerWindowAdaptively(uint32_t remoteW, uint32_t remoteH) {
        if (m_isViewerFullscreen) ToggleViewerFullscreen();
        RECT workArea = {};
        SystemParametersInfoW(SPI_GETWORKAREA, 0, &workArea, 0);
        int maxW = static_cast<int>((workArea.right - workArea.left) * 0.88);
        int maxH = static_cast<int>((workArea.bottom - workArea.top) * 0.88);

        double aspect = (remoteW > 0 && remoteH > 0) ? (static_cast<double>(remoteW) / remoteH) : (16.0 / 9.0);
        int winW = maxW;
        int winH = static_cast<int>(winW / aspect);
        if (winH > maxH) { winH = maxH; winW = static_cast<int>(winH * aspect); }

        int posX = workArea.left + ((workArea.right - workArea.left) - winW) / 2;
        int posY = workArea.top + ((workArea.bottom - workArea.top) - winH) / 2;
        SetWindowPos(m_hwndViewer, HWND_TOP, posX, posY, winW, winH, SWP_NOACTIVATE);
    }

    void DisconnectClient() {
        if (!m_clientRunning.exchange(false)) return;
        SendClientReleaseAllKeys();
        m_cliStopEvent.Signal();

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
        SecureZeroMemory(m_cliSessionKey, sizeof(m_cliSessionKey));
        m_viewerVisible = false;
        if (IsWindow(m_hwndViewer)) ShowWindow(m_hwndViewer, SW_HIDE);

        m_cliFps = 0;
        m_cliBitrateKbps = 0;
        m_cliEncodeUs = 0;
        m_cliDecodeUs = 0;
        m_cliRttUs = 0;

        AcquireMediaFoundation(false);
        SetStreamingPowerMode(false);
        RefreshButtonVisualStates();
        if (m_hwndMain) {
            PostMessageW(m_hwndMain, WM_APP_SESSION_STATE, 0, 0);
            InvalidateRect(m_hwndMain, nullptr, FALSE);
        }
    }

    void ClientTcpControlLoop() {
        uint64_t lastPingSent = 0;
        FileTransferReceiver fileReceiver;

        while (m_clientRunning.load()) {
            ControlHeader cHdr = {};
            if (!RecvAllTcp(m_cliTcpSock, &cHdr, sizeof(cHdr), m_cliStopEvent.Handle(), 60000) ||
                cHdr.magic != MAGIC_CONTROL) {
                break;
            }

            if (cHdr.type == CTRL_PING && cHdr.payloadSize == sizeof(PingPongPayload)) {
                PingPongPayload ping = {};
                if (!RecvAllTcp(m_cliTcpSock, &ping, sizeof(ping), m_cliStopEvent.Handle(), 5000)) break;
                ping.lastDecodeUs = m_cliDecodeUs.load();

                ControlHeader pongHdr = { MAGIC_CONTROL, CTRL_PONG, sizeof(ping) };
                {
                    std::lock_guard<std::mutex> lock(m_cliTcpSendMutex);
                    SendAllTcp(m_cliTcpSock, &pongHdr, sizeof(pongHdr), m_cliStopEvent.Handle(), 2000);
                    SendAllTcp(m_cliTcpSock, &ping, sizeof(ping), m_cliStopEvent.Handle(), 2000);
                }

                uint64_t now = NowMicros();
                if (now - lastPingSent > 400000ULL) {
                    lastPingSent = now;
                    PingPongPayload cliPing = { now, m_cliDecodeUs.load() };
                    ControlHeader cpHdr = { MAGIC_CONTROL, CTRL_PING, sizeof(cliPing) };
                    std::lock_guard<std::mutex> lock(m_cliTcpSendMutex);
                    SendAllTcp(m_cliTcpSock, &cpHdr, sizeof(cpHdr), m_cliStopEvent.Handle(), 2000);
                    SendAllTcp(m_cliTcpSock, &cliPing, sizeof(cliPing), m_cliStopEvent.Handle(), 2000);
                }
            } else if (cHdr.type == CTRL_PONG && cHdr.payloadSize == sizeof(PingPongPayload)) {
                PingPongPayload pong = {};
                if (!RecvAllTcp(m_cliTcpSock, &pong, sizeof(pong), m_cliStopEvent.Handle(), 5000)) break;
                m_cliRttUs = static_cast<uint32_t>(NowMicros() - pong.timestampUs);
            } else if (cHdr.type == CTRL_CLIPBOARD_DATA && cHdr.payloadSize >= sizeof(ClipboardHeaderPayload)) {
                ClipboardHeaderPayload clipHdr = {};
                if (!RecvAllTcp(m_cliTcpSock, &clipHdr, sizeof(clipHdr), m_cliStopEvent.Handle(), 8000)) break;
                uint32_t rawLen = cHdr.payloadSize - sizeof(ClipboardHeaderPayload);
                if (rawLen > 0 && rawLen <= MAX_CLIPBOARD_BYTES && rawLen == clipHdr.dataSize) {
                    std::vector<uint8_t> clipData(rawLen);
                    if (!RecvAllTcp(m_cliTcpSock, clipData.data(), rawLen, m_cliStopEvent.Handle(), 15000)) break;
                    CryptoEngine::StreamCrypt(clipData.data(), clipData.size(), m_cliSessionKey, 3);
                    m_inputAndClip.ApplyRemoteClipboard(m_hwndMain, clipHdr.dataType, clipData, clipHdr.sha256);
                }
            } else if (cHdr.type == CTRL_FILE_START && cHdr.payloadSize == sizeof(FileStartPayload)) {
                FileStartPayload fStart = {};
                if (!RecvAllTcp(m_cliTcpSock, &fStart, sizeof(fStart), m_cliStopEvent.Handle(), 8000)) break;
                CryptoEngine::StreamCrypt(reinterpret_cast<uint8_t*>(&fStart), sizeof(fStart), m_cliSessionKey, 4);
                std::wstring status;
                float pct = 0.0f;
                fileReceiver.OnFileStart(fStart, status, pct);
                SetFileStatus(false, status, pct);
            } else if (cHdr.type == CTRL_FILE_CHUNK && cHdr.payloadSize > sizeof(FileChunkHeaderPayload)) {
                FileChunkHeaderPayload chunkHdr = {};
                if (!RecvAllTcp(m_cliTcpSock, &chunkHdr, sizeof(chunkHdr), m_cliStopEvent.Handle(), 8000)) break;
                uint32_t dataLen = cHdr.payloadSize - sizeof(FileChunkHeaderPayload);
                if (dataLen != chunkHdr.chunkSize || dataLen > FILE_CHUNK_SIZE * 2) break;
                std::vector<uint8_t> chunkData(dataLen);
                if (!RecvAllTcp(m_cliTcpSock, chunkData.data(), dataLen, m_cliStopEvent.Handle(), 15000)) break;
                CryptoEngine::StreamCrypt(chunkData.data(), dataLen, m_cliSessionKey, 5 ^ chunkHdr.offset);
                std::wstring status;
                float pct = 0.0f;
                bool notifyUi = false;
                fileReceiver.OnFileChunk(chunkHdr, chunkData.data(), status, pct, notifyUi);
                if (notifyUi) SetFileStatus(false, status, pct);
            } else if (cHdr.type == CTRL_FILE_END && cHdr.payloadSize == sizeof(FileEndPayload)) {
                FileEndPayload fEnd = {};
                if (!RecvAllTcp(m_cliTcpSock, &fEnd, sizeof(fEnd), m_cliStopEvent.Handle(), 8000)) break;
                std::wstring status;
                float pct = 0.0f;
                fileReceiver.OnFileEnd(fEnd, status, pct);
                SetFileStatus(false, status, pct);
            } else if (cHdr.payloadSize > 0) {
                std::vector<uint8_t> skip(std::min<uint32_t>(cHdr.payloadSize, MAX_CLIPBOARD_BYTES));
                if (!RecvAllTcp(m_cliTcpSock, skip.data(), skip.size(), m_cliStopEvent.Handle(), 8000)) break;
            }
        }

        fileReceiver.CloseActiveFile();
        if (m_clientRunning.load() && m_hwndMain) {
            PostMessageW(m_hwndMain, WM_APP_CLIENT_LOST, 0, 0);
        }
    }

    void ClientUdpVideoLoop(sockaddr_in srvUdpAddr) {
        CoInitializeEx(nullptr, COINIT_MULTITHREADED);
        SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_TIME_CRITICAL);
        DWORD mmcssIdx = 0;
        HANDLE hMmcss = AvSetMmThreadCharacteristicsW(L"Games", &mmcssIdx);

        WsaSocketEvent udpReadEv;
        udpReadEv.Bind(m_cliUdpSock, FD_READ);

        #pragma pack(push, 1)
        struct UdpHello { uint32_t magic; uint64_t token; } hello = { MAGIC_VIDEO, m_cliUdpToken };
        #pragma pack(pop)
        for (int i = 0; i < 4; ++i) {
            sendto(m_cliUdpSock, reinterpret_cast<const char*>(&hello), sizeof(hello), 0,
                   reinterpret_cast<sockaddr*>(&srvUdpAddr), sizeof(srvUdpAddr));
        }

        struct FrameReassembly {
            uint32_t frameId = 0;
            uint16_t totalChunks = 0, receivedChunks = 0;
            uint8_t  flags = 0;
            uint16_t width = 0, height = 0;
            uint32_t encodeUs = 0;
            size_t   exactBytes = 0;
            std::vector<uint8_t> chunkMask;
            std::vector<uint8_t> buffer;
        } currentFrame;
        currentFrame.chunkMask.resize(1024, 0);
        currentFrame.buffer.resize(1024 * MAX_UDP_PAYLOAD);

        alignas(16) uint8_t recvBuf[2048];
        uint32_t expectedFrameId = 0, fpsCounter = 0;
        uint64_t bytesRcvdThisSec = 0;
        bool waitingForKeyframe = true;
        uint64_t fpsTimer = NowMicros(), lastHelloUs = NowMicros();

        auto SendFastUdpPli = [&](uint32_t fid) {
            UdpPliPacket pli = { MAGIC_VIDEO_PLI, m_cliUdpToken, fid };
            sendto(m_cliUdpSock, reinterpret_cast<const char*>(&pli), sizeof(pli), 0,
                   reinterpret_cast<sockaddr*>(&srvUdpAddr), sizeof(srvUdpAddr));
            RequestServerKeyframe();
        };

        while (m_clientRunning.load()) {
            WSAEVENT waits[2] = { m_cliStopEvent.Handle(), udpReadEv.Handle() };
            DWORD waitMs = waitingForKeyframe ? 250 : 1000;
            DWORD w = WSAWaitForMultipleEvents(2, waits, FALSE, waitMs, FALSE);
            if (!m_clientRunning.load() || w == WSA_WAIT_EVENT_0) break;

            if (w == WSA_WAIT_EVENT_0 + 1) {
                WSANETWORKEVENTS ne = {};
                WSAEnumNetworkEvents(m_cliUdpSock, udpReadEv.Handle(), &ne);
            }

            while (m_clientRunning.load()) {
                sockaddr_in from = {};
                int fromLen = sizeof(from);
                int r = recvfrom(m_cliUdpSock, reinterpret_cast<char*>(recvBuf), sizeof(recvBuf), 0,
                                 reinterpret_cast<sockaddr*>(&from), &fromLen);
                if (r <= 0) break;
                bytesRcvdThisSec += static_cast<uint64_t>(r);

                if (r < static_cast<int>(sizeof(UdpVideoHeader))) continue;
                const auto* hdr = reinterpret_cast<const UdpVideoHeader*>(recvBuf);
                if (hdr->magic != MAGIC_VIDEO || hdr->sessionToken != m_cliUdpToken) continue;
                if (hdr->chunkIdx >= hdr->totalChunks || hdr->totalChunks == 0) continue;
                if (r < static_cast<int>(sizeof(UdpVideoHeader) + hdr->payloadSize)) continue;

                if (hdr->frameId != currentFrame.frameId) {
                    if (currentFrame.frameId != 0 && currentFrame.receivedChunks < currentFrame.totalChunks) {
                        waitingForKeyframe = true;
                        SendFastUdpPli(currentFrame.frameId);
                    }
                    if (hdr->totalChunks > currentFrame.chunkMask.size()) {
                        currentFrame.chunkMask.resize(hdr->totalChunks, 0);
                        currentFrame.buffer.resize(static_cast<size_t>(hdr->totalChunks) * MAX_UDP_PAYLOAD);
                    }
                    memset(currentFrame.chunkMask.data(), 0, hdr->totalChunks);
                    currentFrame.frameId = hdr->frameId;
                    currentFrame.totalChunks = hdr->totalChunks;
                    currentFrame.receivedChunks = 0;
                    currentFrame.flags = hdr->flags;
                    currentFrame.width = hdr->width;
                    currentFrame.height = hdr->height;
                    currentFrame.encodeUs = hdr->encodeUs;
                    currentFrame.exactBytes = static_cast<size_t>(hdr->totalChunks) * MAX_UDP_PAYLOAD;
                }

                if (!currentFrame.chunkMask[hdr->chunkIdx]) {
                    currentFrame.chunkMask[hdr->chunkIdx] = 1;
                    currentFrame.receivedChunks++;

                    size_t dstOffset = static_cast<size_t>(hdr->chunkIdx) * MAX_UDP_PAYLOAD;
                    memcpy(currentFrame.buffer.data() + dstOffset, recvBuf + sizeof(UdpVideoHeader), hdr->payloadSize);
                    if (hdr->chunkIdx == hdr->totalChunks - 1) {
                        currentFrame.exactBytes = dstOffset + hdr->payloadSize;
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
                        if (m_renderer.DecodeAndPresent(currentFrame.buffer.data(), currentFrame.exactBytes,
                                                        currentFrame.width, currentFrame.height, isHevc)) {
                            m_cliDecodeUs = static_cast<uint32_t>(NowMicros() - decStart);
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
            }

            uint64_t now = NowMicros();
            if (now - lastHelloUs > 1000000ULL || (waitingForKeyframe && now - lastHelloUs > 250000ULL)) {
                lastHelloUs = now;
                sendto(m_cliUdpSock, reinterpret_cast<const char*>(&hello), sizeof(hello), 0,
                       reinterpret_cast<sockaddr*>(&srvUdpAddr), sizeof(srvUdpAddr));
                if (waitingForKeyframe) SendFastUdpPli(expectedFrameId);
            }

            if (now - fpsTimer >= 1000000ULL) {
                m_cliFps = fpsCounter;
                m_cliBitrateKbps = static_cast<uint32_t>((bytesRcvdThisSec * 8ULL) / 1000ULL);
                fpsCounter = 0;
                bytesRcvdThisSec = 0;
                fpsTimer = now;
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
        SendAllTcp(m_cliTcpSock, &hdr, sizeof(hdr), m_cliStopEvent.Handle(), 1500);
    }

    void SendClientMouseEvent(int clientX, int clientY, int wheelDelta, uint32_t buttonFlags) {
        if (!m_clientRunning || m_cliTcpSock == INVALID_SOCKET) return;
        float normX = 0.0f, normY = 0.0f;
        if (!m_renderer.MapWindowPointToNormalized(clientX, clientY, normX, normY)) return;

        MouseEventPayload ev = { normX, normY, 0, 0, wheelDelta, buttonFlags };
        CryptoEngine::StreamCrypt(reinterpret_cast<uint8_t*>(&ev), sizeof(ev), m_cliSessionKey, 1);
        ControlHeader hdr = { MAGIC_CONTROL, CTRL_MOUSE_EVENT, sizeof(ev) };
        std::lock_guard<std::mutex> lock(m_cliTcpSendMutex);
        SendAllTcp(m_cliTcpSock, &hdr, sizeof(hdr), m_cliStopEvent.Handle(), 1500);
        SendAllTcp(m_cliTcpSock, &ev, sizeof(ev), m_cliStopEvent.Handle(), 1500);
    }

    void SendClientKeyEvent(uint16_t scanCode, uint16_t vKey, bool isDown, bool isExtended) {
        if (!m_clientRunning || m_cliTcpSock == INVALID_SOCKET) return;
        KeyEventPayload ev = { scanCode, vKey, static_cast<uint8_t>(isDown ? 1 : 0), static_cast<uint8_t>(isExtended ? 1 : 0) };
        CryptoEngine::StreamCrypt(reinterpret_cast<uint8_t*>(&ev), sizeof(ev), m_cliSessionKey, 2);
        ControlHeader hdr = { MAGIC_CONTROL, CTRL_KEY_EVENT, sizeof(ev) };
        std::lock_guard<std::mutex> lock(m_cliTcpSendMutex);
        SendAllTcp(m_cliTcpSock, &hdr, sizeof(hdr), m_cliStopEvent.Handle(), 1500);
        SendAllTcp(m_cliTcpSock, &ev, sizeof(ev), m_cliStopEvent.Handle(), 1500);
    }

    void SendClientReleaseAllKeys() {
        if (!m_clientRunning || m_cliTcpSock == INVALID_SOCKET) return;
        ControlHeader hdr = { MAGIC_CONTROL, CTRL_RELEASE_ALL_KEYS, 0 };
        std::lock_guard<std::mutex> lock(m_cliTcpSendMutex);
        SendAllTcp(m_cliTcpSock, &hdr, sizeof(hdr), m_cliStopEvent.Handle(), 1000);
    }

    void BroadcastLocalClipboardChange() {
        if ((!m_serverRunning || !m_clientAuthorized) && !m_clientRunning) return;
        uint8_t fmt = 0;
        std::vector<uint8_t> data;
        uint8_t hash[32] = {};
        if (!m_inputAndClip.CaptureClipboardIfChanged(m_hwndMain, fmt, data, hash)) return;

        ClipboardHeaderPayload clipHdr = { fmt };
        memcpy(clipHdr.sha256, hash, 32);
        clipHdr.dataSize = static_cast<uint32_t>(data.size());
        ControlHeader hdr = { MAGIC_CONTROL, CTRL_CLIPBOARD_DATA, static_cast<uint32_t>(sizeof(clipHdr) + data.size()) };

        if (m_serverRunning && m_clientAuthorized && m_srvClientTcp != INVALID_SOCKET) {
            std::vector<uint8_t> encData = data;
            CryptoEngine::StreamCrypt(encData.data(), encData.size(), m_srvSessionKey, 3);
            std::lock_guard<std::mutex> lock(m_srvTcpSendMutex);
            SendAllTcp(m_srvClientTcp, &hdr, sizeof(hdr), m_hostStopEvent.Handle(), 5000);
            SendAllTcp(m_srvClientTcp, &clipHdr, sizeof(clipHdr), m_hostStopEvent.Handle(), 5000);
            SendAllTcp(m_srvClientTcp, encData.data(), encData.size(), m_hostStopEvent.Handle(), 10000);
        }
        if (m_clientRunning && m_cliTcpSock != INVALID_SOCKET) {
            std::vector<uint8_t> encData = data;
            CryptoEngine::StreamCrypt(encData.data(), encData.size(), m_cliSessionKey, 3);
            std::lock_guard<std::mutex> lock(m_cliTcpSendMutex);
            SendAllTcp(m_cliTcpSock, &hdr, sizeof(hdr), m_cliStopEvent.Handle(), 5000);
            SendAllTcp(m_cliTcpSock, &clipHdr, sizeof(clipHdr), m_cliStopEvent.Handle(), 5000);
            SendAllTcp(m_cliTcpSock, encData.data(), encData.size(), m_cliStopEvent.Handle(), 10000);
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

    void UpdateViewerTitle() {
        if (!m_clientRunning || !IsWindow(m_hwndViewer)) return;
        std::wstringstream titleSs;
        titleSs << L"Radmin Ultra RD Viewer  |  "
                << m_cliFps.load() << L" FPS  |  "
                << std::fixed << std::setprecision(2) << (m_cliBitrateKbps.load() / 1000.0) << L" Mbps  |  "
                << std::setprecision(1) << (m_cliDecodeUs.load() / 1000.0) << L" ms Dec  |  "
                << (m_cliRttUs.load() / 1000.0) << L" ms RTT  |  Ctrl+Alt+F Fullscreen";
        SetWindowTextW(m_hwndViewer, titleSs.str().c_str());
    }

    void SyncTelemetryTimer() {
        if (!IsWindow(m_hwndMain)) return;
        bool activeSession = m_clientAuthorized.load() || m_clientRunning.load();
        if (activeSession && !m_telemetryTimerActive) {
            SetTimer(m_hwndMain, TIMER_TELEMETRY_1HZ, 1000, nullptr);
            m_telemetryTimerActive = true;
        } else if (!activeSession && m_telemetryTimerActive) {
            KillTimer(m_hwndMain, TIMER_TELEMETRY_1HZ);
            m_telemetryTimerActive = false;
        }
    }

    void InitCanvasWidgets() {
        m_buttons[0] = { IDC_BTN_CFG_ACCESS,   {}, L"Configure Access Settings", BTN_VAR_SECONDARY, true  };
        m_buttons[1] = { IDC_BTN_SRV_STOP,     {}, L"Disable Host Access",       BTN_VAR_SECONDARY, false };
        m_buttons[2] = { IDC_BTN_SRV_TRAY,     {}, L"Minimize to Tray",          BTN_VAR_SECONDARY, true  };
        m_buttons[3] = { IDC_BTN_SRV_SENDFILE, {}, L"Send File to Viewer...",    BTN_VAR_SECONDARY, false };
        m_buttons[4] = { IDC_BTN_CLI_SCAN,     {}, L"Scan Network Peers",        BTN_VAR_SECONDARY, true  };
        m_buttons[5] = { IDC_BTN_CLI_CONNECT,  {}, L"Connect",                   BTN_VAR_ACCENT,    true  };
        m_buttons[6] = { IDC_BTN_CLI_SENDFILE, {}, L"Send File...",              BTN_VAR_SECONDARY, false };
        RefreshButtonVisualStates();
    }
};

static RemoteDesktopApp g_app;

// ============================================================================
// STUDIO UI LAYOUT, VECTOR PRIMITIVES, AND ACCESS / CONTROL MODALS
// ============================================================================
static void DrawStudioButton(StudioCanvas& canvas, ID2D1HwndRenderTarget* rt,
                             const CanvasButton& btn, bool hovered, bool pressed) {
    D2D1_RECT_F fill = SnapFillRect(btn.rect);
    D2D1_RECT_F stroke = SnapPixelRect(btn.rect);

    D2D1_COLOR_F bgCol = StudioPalette::SurfaceControl;
    D2D1_COLOR_F borderCol = StudioPalette::BorderHairline;
    D2D1_COLOR_F textCol = StudioPalette::TextPrimary;
    bool drawTopEdge = true;

    if (!btn.enabled) {
        bgCol = StudioPalette::SurfaceDisabled;
        borderCol = StudioPalette::BorderHairline;
        textCol = StudioPalette::TextDisabled;
        drawTopEdge = false;
    } else if (btn.variant == BTN_VAR_ACCENT) {
        bgCol = pressed ? StudioPalette::AccentPress
                        : (hovered ? StudioPalette::AccentHover : StudioPalette::AccentPrimary);
        borderCol = hovered ? D2D1::ColorF(1.0f, 1.0f, 1.0f, 0.24f) : D2D1::ColorF(1.0f, 1.0f, 1.0f, 0.14f);
        textCol = HexColor(0xFFFFFF);
    } else {
        bgCol = pressed ? StudioPalette::SurfacePress
                        : (hovered ? StudioPalette::SurfaceHover : StudioPalette::SurfaceControl);
        borderCol = hovered ? StudioPalette::BorderHover : StudioPalette::BorderHairline;
    }

    rt->FillRectangle(fill, canvas.Brush(bgCol));
    if (drawTopEdge) {
        rt->DrawLine(D2D1::Point2F(fill.left + 1.0f, fill.top + 1.5f),
                     D2D1::Point2F(fill.right - 1.0f, fill.top + 1.5f),
                     canvas.Brush(StudioPalette::TopHighlight), 1.0f);
    }
    rt->DrawRectangle(stroke, canvas.Brush(borderCol), 1.0f);
    canvas.DrawTextBox(btn.text, canvas.FmtButton(), btn.rect, textCol);
}

static void DrawStudioToggle(StudioCanvas& canvas, ID2D1HwndRenderTarget* rt,
                             const CanvasToggle& tgl, bool hovered, float scale) {
    D2D1_RECT_F tr = SnapFillRect(tgl.trackRect);
    D2D1_RECT_F trStroke = SnapPixelRect(tgl.trackRect);

    D2D1_COLOR_F trackBg = tgl.checked ? StudioPalette::AccentPrimary : StudioPalette::SurfaceWell;
    D2D1_COLOR_F trackBdr = tgl.checked ? D2D1::ColorF(1.0f, 1.0f, 1.0f, 0.20f)
                                        : (hovered ? StudioPalette::BorderHover : StudioPalette::BorderHairline);
    rt->FillRectangle(tr, canvas.Brush(trackBg));
    rt->DrawRectangle(trStroke, canvas.Brush(trackBdr), 1.0f);

    float pad = std::max(2.0f, std::round(3.0f * scale));
    float knobSize = std::max(6.0f, (tr.bottom - tr.top) - pad * 2.0f);
    float knobX = tgl.checked ? (tr.right - pad - knobSize) : (tr.left + pad);
    D2D1_RECT_F knob = SnapFillRect(D2D1::RectF(knobX, tr.top + pad, knobX + knobSize, tr.bottom - pad));
    rt->FillRectangle(knob, canvas.Brush(tgl.checked ? HexColor(0xFFFFFF) : StudioPalette::TextSecondary));

    D2D1_RECT_F lblRect = D2D1::RectF(tr.right + std::round(10.0f * scale), tgl.hitRect.top,
                                      tgl.hitRect.right, tgl.hitRect.bottom);
    canvas.DrawTextBox(tgl.label, canvas.FmtLabel(), lblRect,
                       hovered ? StudioPalette::TextPrimary : StudioPalette::TextSecondary);
}

static void DrawStatusBadge(StudioCanvas& canvas, ID2D1HwndRenderTarget* rt,
                            float rightEdgeX, float centerY, const std::wstring& label,
                            bool isActiveAccent, bool isArmedNeutral, float scale) {
    float padX = std::round(10.0f * scale);
    float dotSz = std::max(5.0f, std::round(6.0f * scale));
    float charW = std::round(6.8f * scale);
    float w = std::round(padX * 2.0f + dotSz + 8.0f * scale + static_cast<float>(label.size()) * charW);
    float h = std::round(22.0f * scale);

    D2D1_RECT_F box = D2D1::RectF(rightEdgeX - w, centerY - h * 0.5f, rightEdgeX, centerY + h * 0.5f);
    rt->FillRectangle(SnapFillRect(box), canvas.Brush(StudioPalette::SurfaceWell));

    D2D1_COLOR_F bdr = isActiveAccent ? StudioPalette::AccentPrimary : StudioPalette::BorderHairline;
    rt->DrawRectangle(SnapPixelRect(box), canvas.Brush(bdr), 1.0f);

    D2D1_COLOR_F dotCol = isActiveAccent ? StudioPalette::AccentPrimary
                                         : (isArmedNeutral ? StudioPalette::TextPrimary : StudioPalette::TextMuted);
    float dx = std::floor(box.left + padX);
    float dy = std::floor(centerY - dotSz * 0.5f);
    rt->FillRectangle(D2D1::RectF(dx, dy, dx + dotSz, dy + dotSz), canvas.Brush(dotCol));

    D2D1_RECT_F txtR = D2D1::RectF(dx + dotSz + std::round(6.0f * scale), box.top, box.right - padX * 0.6f, box.bottom);
    D2D1_COLOR_F txtCol = (isActiveAccent || isArmedNeutral) ? StudioPalette::TextPrimary : StudioPalette::TextMuted;
    canvas.DrawTextBox(label, canvas.FmtBadge(), txtR, txtCol);
}

void RemoteDesktopApp::RefreshButtonVisualStates() {
    bool srvRun   = m_serverRunning.load();
    bool srvAuth  = m_clientAuthorized.load();
    bool cliRun   = m_clientRunning.load();
    bool scanning = m_scanInProgress.load();

    m_buttons[0].enabled = true;
    m_buttons[0].variant = (!srvRun && !cliRun) ? BTN_VAR_SECONDARY : BTN_VAR_SECONDARY;

    m_buttons[1].enabled = srvRun;
    m_buttons[2].enabled = true;
    m_buttons[3].enabled = srvRun && srvAuth;

    m_buttons[4].text    = scanning ? L"Scanning Peers..." : L"Scan Network Peers";
    m_buttons[4].enabled = !scanning;

    m_buttons[5].text    = cliRun ? L"Disconnect" : L"Connect";
    m_buttons[5].variant = cliRun ? BTN_VAR_SECONDARY : BTN_VAR_ACCENT;
    m_buttons[5].enabled = true;

    m_buttons[6].enabled = cliRun;

    UpdateViewerTitle();
}

void RemoteDesktopApp::UpdateFontsForDpi(UINT dpi) {
    int editH = -MulDiv(10, dpi, 72);
    int monoH = -MulDiv(9, dpi, 72);

    HFONT newEdit = CreateFontW(editH, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                                DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                                CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_SWISS, L"Segoe UI");
    HFONT newMono = CreateFontW(monoH, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                                DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                                CLEARTYPE_QUALITY, FIXED_PITCH | FF_MODERN, L"Consolas");

    for (HWND h : { m_editCliIp, m_editCliPort, m_editCliPass }) {
        if (h) SendMessageW(h, WM_SETFONT, reinterpret_cast<WPARAM>(newMono), TRUE);
    }
    if (m_listHosts) {
        SendMessageW(m_listHosts, WM_SETFONT, reinterpret_cast<WPARAM>(newMono), TRUE);
        SendMessageW(m_listHosts, LB_SETITEMHEIGHT, 0, MulDiv(26, dpi, 96));
    }

    if (m_hEditFont) DeleteObject(m_hEditFont);
    if (m_hMonoFont) DeleteObject(m_hMonoFont);
    m_hEditFont = newEdit;
    m_hMonoFont = newMono;
    m_mainCanvas.UpdateFontsForDpi(dpi);
}

void RemoteDesktopApp::RelayoutMainWindow() {
    if (!IsWindow(m_hwndMain) || !m_editCliIp) return;
    RECT rc = {};
    GetClientRect(m_hwndMain, &rc);
    int cw = rc.right - rc.left;
    int ch = rc.bottom - rc.top;
    if (cw <= 64 || ch <= 64) return;

    UINT dpi = GetDpiForWindow(m_hwndMain);
    auto S  = [&](int v) { return static_cast<float>(MulDiv(v, dpi, 96)); };
    auto Si = [&](int v) { return MulDiv(v, dpi, 96); };

    // Strict 4px / 8px engineering grid
    float headerH = S(48);
    m_headerRect = D2D1::RectF(0.0f, 0.0f, static_cast<float>(cw), headerH);

    float margin = S(16);
    float colGap = S(16);
    float colW   = std::floor((static_cast<float>(cw) - margin * 2.0f - colGap) * 0.5f);
    float topY   = headerH + S(16);
    float cardH  = static_cast<float>(ch) - topY - margin;
    float leftX  = margin;
    float rightX = leftX + colW + colGap;
    float pad    = S(16);
    float innerW = colW - pad * 2.0f;

    m_srvCardRect = D2D1::RectF(leftX, topY, leftX + colW, topY + cardH);
    m_cliCardRect = D2D1::RectF(rightX, topY, rightX + colW, topY + cardH);

    float btnH    = S(32);
    float rowH    = S(32);
    float rowStep = S(40);
    float gap8    = S(8);
    float telemH  = S(92);

    // --- LEFT PANEL: HOST ACCESS & TELEMETRY ---
    float sx = leftX + pad;
    float sy = topY + S(52);
    float srvBottom = topY + cardH - pad;

    m_srvStatusWellRect = D2D1::RectF(sx, srvBottom - telemH, sx + innerW, srvBottom);

    float actionsHeight = btnH * 3.0f + gap8 * 2.0f;
    float actionsTop = m_srvStatusWellRect.top - S(12) - actionsHeight;
    float cfgBottom = std::max(sy + S(80), actionsTop - S(12));
    m_srvConfigWellRect = D2D1::RectF(sx, sy, sx + innerW, cfgBottom);

    float ay = cfgBottom + S(12);
    m_buttons[0].rect = D2D1::RectF(sx, ay, sx + innerW, ay + btnH);
    ay += btnH + gap8;

    float halfW = std::floor((innerW - gap8) * 0.5f);
    m_buttons[1].rect = D2D1::RectF(sx, ay, sx + halfW, ay + btnH);
    m_buttons[2].rect = D2D1::RectF(sx + halfW + gap8, ay, sx + innerW, ay + btnH);
    ay += btnH + gap8;

    m_buttons[3].rect = D2D1::RectF(sx, ay, sx + innerW, ay + btnH);

    // --- RIGHT PANEL: VIEWER CONNECTION & TELEMETRY ---
    float cx = rightX + pad;
    float cy = topY + S(52);
    float cliBottom = topY + cardH - pad;

    m_cliStatusWellRect = D2D1::RectF(cx, cliBottom - telemH, cx + innerW, cliBottom);

    m_buttons[4].rect = D2D1::RectF(cx, cy, cx + innerW, cy + btnH);
    cy += btnH + gap8;

    float controlsBelowList = rowStep * 2.0f + btnH + S(12);
    float listBottom = std::max(cy + S(64), m_cliStatusWellRect.top - S(12) - controlsBelowList);
    m_listFrameRect = D2D1::RectF(cx, cy, cx + innerW, listBottom);

    HDWP hdwp = BeginDeferWindowPos(4);
    int listInset = Si(3);
    if (m_listHosts) {
        hdwp = DeferWindowPos(hdwp, m_listHosts, nullptr,
            static_cast<int>(m_listFrameRect.left) + listInset,
            static_cast<int>(m_listFrameRect.top) + listInset,
            std::max(16, static_cast<int>(m_listFrameRect.right - m_listFrameRect.left) - listInset * 2),
            std::max(16, static_cast<int>(m_listFrameRect.bottom - m_listFrameRect.top) - listInset * 2),
            SWP_NOZORDER | SWP_NOACTIVATE);
    }

    cy = listBottom + S(12);
    int editInX = Si(8);
    int editInY = Si(6);
    float lblW = std::min(S(116), std::floor(innerW * 0.32f));
    float portW = S(76);
    float ipW = innerW - lblW - gap8 - portW - gap8;

    m_cliInputs[0] = { m_editCliIp,
                       D2D1::RectF(cx + lblW + gap8, cy, cx + lblW + gap8 + ipW, cy + rowH),
                       L"Endpoint IP",
                       D2D1::RectF(cx, cy, cx + lblW, cy + rowH) };
    float portX = m_cliInputs[0].rect.right + gap8;
    m_cliInputs[1] = { m_editCliPort,
                       D2D1::RectF(portX, cy, portX + portW, cy + rowH),
                       L"", {} };

    cy += rowStep;
    m_cliInputs[2] = { m_editCliPass,
                       D2D1::RectF(cx + lblW + gap8, cy, cx + innerW, cy + rowH),
                       L"Password",
                       D2D1::RectF(cx, cy, cx + lblW, cy + rowH) };

    for (const auto& inp : m_cliInputs) {
        if (inp.hwnd) {
            hdwp = DeferWindowPos(hdwp, inp.hwnd, nullptr,
                static_cast<int>(inp.rect.left) + editInX,
                static_cast<int>(inp.rect.top) + editInY,
                std::max(12, static_cast<int>(inp.rect.right - inp.rect.left) - editInX * 2),
                std::max(12, static_cast<int>(inp.rect.bottom - inp.rect.top) - editInY * 2),
                SWP_NOZORDER | SWP_NOACTIVATE);
        }
    }

    cy += rowStep;
    m_buttons[5].rect = D2D1::RectF(cx, cy, cx + halfW, cy + btnH);
    m_buttons[6].rect = D2D1::RectF(cx + halfW + gap8, cy, cx + innerW, cy + btnH);

    EndDeferWindowPos(hdwp);
    InvalidateRect(m_hwndMain, nullptr, FALSE);
}

int RemoteDesktopApp::HitTestMainButton(POINT pt) const {
    for (const auto& b : m_buttons) {
        if (b.enabled &&
            pt.x >= b.rect.left && pt.x <= b.rect.right &&
            pt.y >= b.rect.top  && pt.y <= b.rect.bottom) {
            return b.id;
        }
    }
    return -1;
}

void RemoteDesktopApp::OnMainCanvasButtonClick(int id) {
    switch (id) {
    case IDC_BTN_CFG_ACCESS:
        RunAccessSettingsModal();
        break;
    case IDC_BTN_SRV_STOP:
        RequestAuthenticatedDisableHost();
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
        if (!m_clientRunning.load()) ConnectToServer();
        else                         DisconnectClient();
        break;
    case IDC_BTN_CLI_SENDFILE:
        PromptAndSendFile(false);
        break;
    }
}

void RemoteDesktopApp::PaintMainWindow(HWND hwnd) {
    PAINTSTRUCT ps = {};
    BeginPaint(hwnd, &ps);

    RECT rc = {};
    GetClientRect(hwnd, &rc);
    uint32_t w = static_cast<uint32_t>(std::max<LONG>(1, rc.right - rc.left));
    uint32_t h = static_cast<uint32_t>(std::max<LONG>(1, rc.bottom - rc.top));

    ID2D1HwndRenderTarget* rt = nullptr;
    if (!m_mainCanvas.BeginFrame(hwnd, w, h, &rt)) {
        EndPaint(hwnd, &ps);
        return;
    }

    UINT dpi = GetDpiForWindow(hwnd);
    float scale = static_cast<float>(dpi) / 96.0f;
    auto S = [&](float v) { return std::round(v * scale); };

    // 1. Deep obsidian base (#0A0A0D) and top bar (#111317)
    rt->Clear(StudioPalette::BgObsidian);
    rt->FillRectangle(SnapFillRect(m_headerRect), m_mainCanvas.Brush(StudioPalette::SurfacePanel));
    m_mainCanvas.DrawHairlineH(0.0f, static_cast<float>(w), m_headerRect.bottom - 1.0f);

    // Crisp geometric vector mark (1px nested precision frame, zero gradients/blobs)
    float markSz = S(24.0f);
    float markX  = S(16.0f);
    float markY  = std::floor((m_headerRect.bottom - markSz) * 0.5f);
    D2D1_RECT_F outerMark = D2D1::RectF(markX, markY, markX + markSz, markY + markSz);
    rt->FillRectangle(SnapFillRect(outerMark), m_mainCanvas.Brush(StudioPalette::SurfaceWell));
    rt->DrawRectangle(SnapPixelRect(outerMark), m_mainCanvas.Brush(StudioPalette::BorderHover), 1.0f);

    float inPad = S(6.0f);
    D2D1_RECT_F innerMark = D2D1::RectF(markX + inPad, markY + inPad, markX + markSz - inPad, markY + markSz - inPad);
    rt->DrawRectangle(SnapPixelRect(innerMark), m_mainCanvas.Brush(StudioPalette::TextPrimary), 1.0f);

    float titleX = markX + markSz + S(12.0f);
    m_mainCanvas.DrawTextBox(L"RADMIN ULTRA RD", m_mainCanvas.FmtTitle(),
                             D2D1::RectF(titleX, S(5.0f), static_cast<float>(w) * 0.52f, S(26.0f)),
                             StudioPalette::TextPrimary);
    m_mainCanvas.DrawTextBox(L"ZERO-COPY D3D11 / NV12 WORKSTATION CONSOLE", m_mainCanvas.FmtSubTitle(),
                             D2D1::RectF(titleX, S(25.0f), static_cast<float>(w) * 0.56f, S(43.0f)),
                             StudioPalette::TextMuted);

    std::string localIp;
    std::string peerIp;
    {
        std::lock_guard<std::mutex> lock(m_srvInfoMutex);
        if (m_radminIp.empty()) m_radminIp = DetectRadminVpnIP();
        localIp = m_radminIp;
        peerIp  = m_connectedClientIp;
    }

    bool srvRun  = m_serverRunning.load();
    bool srvAuth = m_clientAuthorized.load();
    bool cliRun  = m_clientRunning.load();

    // Right-aligned tabular endpoint readout in header
    float epW = S(308.0f);
    float epH = S(28.0f);
    float epX = static_cast<float>(w) - S(16.0f) - epW;
    float epY = std::floor((m_headerRect.bottom - epH) * 0.5f);
    if (epX > static_cast<float>(w) * 0.48f) {
        D2D1_RECT_F epBox = D2D1::RectF(epX, epY, epX + epW, epY + epH);
        m_mainCanvas.DrawRecessedWell(epBox, false, false);
        std::wstringstream epSs;
        epSs << L"LOCAL  " << std::left << std::setw(15) << Utf8ToWide(localIp)
             << L"  PORT  " << std::right << std::setw(5) << m_serverPort;
        m_mainCanvas.DrawTextBox(epSs.str(), m_mainCanvas.FmtMonoLine(),
                                 D2D1::RectF(epBox.left + S(10.0f), epBox.top, epBox.right - S(8.0f), epBox.bottom),
                                 StudioPalette::TextSecondary);
    }

    // 2. Host & Viewer 1px Surface Panels
    m_mainCanvas.DrawSurfacePanel(m_srvCardRect);
    m_mainCanvas.DrawSurfacePanel(m_cliCardRect);

    float srvHdrLineY = m_srvCardRect.top + S(40.0f);
    m_mainCanvas.DrawHairlineH(m_srvCardRect.left + S(16.0f), m_srvCardRect.right - S(16.0f), srvHdrLineY);
    m_mainCanvas.DrawTextBox(L"HOST ACCESS CONTROL", m_mainCanvas.FmtSection(),
                             D2D1::RectF(m_srvCardRect.left + S(16.0f), m_srvCardRect.top + S(6.0f),
                                         m_srvCardRect.right - S(150.0f), srvHdrLineY),
                             StudioPalette::TextPrimary);

    if (!srvRun) {
        DrawStatusBadge(m_mainCanvas, rt, m_srvCardRect.right - S(16.0f), m_srvCardRect.top + S(20.0f),
                        L"VIEWER-ONLY", false, false, scale);
    } else if (!srvAuth) {
        DrawStatusBadge(m_mainCanvas, rt, m_srvCardRect.right - S(16.0f), m_srvCardRect.top + S(20.0f),
                        L"LISTENING", false, true, scale);
    } else {
        DrawStatusBadge(m_mainCanvas, rt, m_srvCardRect.right - S(16.0f), m_srvCardRect.top + S(20.0f),
                        L"STREAMING", true, false, scale);
    }

    float cliHdrLineY = m_cliCardRect.top + S(40.0f);
    m_mainCanvas.DrawHairlineH(m_cliCardRect.left + S(16.0f), m_cliCardRect.right - S(16.0f), cliHdrLineY);
    m_mainCanvas.DrawTextBox(L"REMOTE VIEWER SESSION", m_mainCanvas.FmtSection(),
                             D2D1::RectF(m_cliCardRect.left + S(16.0f), m_cliCardRect.top + S(6.0f),
                                         m_cliCardRect.right - S(140.0f), cliHdrLineY),
                             StudioPalette::TextPrimary);

    DrawStatusBadge(m_mainCanvas, rt, m_cliCardRect.right - S(16.0f), m_cliCardRect.top + S(20.0f),
                    cliRun ? L"CONNECTED" : L"STANDBY", cliRun, false, scale);

    // 3. Host Configuration Posture Summary Well
    m_mainCanvas.DrawRecessedWell(m_srvConfigWellRect, false, false);
    {
        std::wstring hostNameW = L"WORKSTATION";
        bool startupEnabled = false;
        bool preferHevc = false;
        {
            std::lock_guard<std::mutex> lock(m_configMutex);
            if (m_config.serverName[0]) hostNameW = m_config.serverName;
            startupEnabled = (m_config.launchOnStartup != 0);
            preferHevc = (m_config.preferHevc != 0);
        }

        std::wstringstream cfgSs;
        cfgSs << L"HOST IDENTIFIER : " << hostNameW << L"\n"
              << L"SECURITY MODE   : " << (srvRun ? L"Opt-In Host Enabled (DPAPI)" : L"Viewer-Only (Inbound Closed)") << L"\n"
              << L"LISTEN SOCKET   : ";
        if (srvRun) cfgSs << Utf8ToWide(localIp) << L":" << m_serverPort << L" (WSAEventSelect)\n";
        else        cfgSs << L"Unbound (0 Open Ports)\n";

        cfgSs << L"WINDOWS STARTUP : " << (startupEnabled ? L"Enabled (--minimized Tray)\n" : L"Manual Launch\n")
              << L"VIDEO PIPELINE  : ";
        if (!srvAuth) {
            cfgSs << L"Unloaded (0 MB VRAM)";
        } else {
            cfgSs << (m_gpuZeroCopyActive.load() ? L"GPU Zero-Copy " : L"Software ")
                  << (m_streamIsHevc.load() ? L"HEVC" : L"H.264");
        }
        if (preferHevc && !srvAuth) cfgSs << L" [HEVC Preferred]";

        D2D1_RECT_F padCfg = D2D1::RectF(m_srvConfigWellRect.left + S(12.0f), m_srvConfigWellRect.top + S(10.0f),
                                         m_srvConfigWellRect.right - S(12.0f), m_srvConfigWellRect.bottom - S(8.0f));
        m_mainCanvas.DrawTextBox(cfgSs.str(), m_mainCanvas.FmtMonoBlock(), padCfg, StudioPalette::TextSecondary);
    }

    // 4. Viewer Peer List & Input Wells
    HWND focusedHwnd = GetFocus();
    m_mainCanvas.DrawRecessedWell(m_listFrameRect, (m_listHosts && focusedHwnd == m_listHosts), false);
    for (const auto& inp : m_cliInputs) {
        if (!inp.label.empty()) {
            m_mainCanvas.DrawTextBox(inp.label, m_mainCanvas.FmtLabel(), inp.labelRect, StudioPalette::TextSecondary);
        }
        m_mainCanvas.DrawRecessedWell(inp.rect, (inp.hwnd && focusedHwnd == inp.hwnd), false);
    }

    // 5. Crisp Buttons (no modal hover bleed when modal active)
    bool modalOpen = m_modal.active || m_accessModal.active;
    for (const auto& btn : m_buttons) {
        bool isHov = !modalOpen && (m_hoveredBtnId == btn.id);
        bool isPrs = !modalOpen && (m_pressedBtnId == btn.id && m_hoveredBtnId == btn.id);
        DrawStudioButton(m_mainCanvas, rt, btn, isHov, isPrs);
    }

    // 6. Aligned Tabular Monospace Telemetry Wells (FPS, Mbps, Encode/Decode ms, RTT ms)
    std::wstring srvFileStr, cliFileStr;
    float srvPct = 0.0f, cliPct = 0.0f;
    {
        std::lock_guard<std::mutex> lock(m_fileStatusMutex);
        srvFileStr = m_srvFileStatus;
        cliFileStr = m_cliFileStatus;
        srvPct = m_srvFilePct;
        cliPct = m_cliFilePct;
    }

    {
        m_mainCanvas.DrawRecessedWell(m_srvStatusWellRect, false, false);
        std::wstring peerCol = srvAuth ? Utf8ToWide(peerIp) : L"NONE";
        const wchar_t* stateCol = !srvRun ? L"DISABLED" : (srvAuth ? L"ACTIVE" : L"WAITING");

        std::wstringstream ts;
        ts << L"PEER    " << std::left << std::setw(16) << peerCol
           << L"STATE    " << stateCol << L"\n"
           << L"FPS     " << std::right << std::setw(6) << m_srvFps.load() << L" fps      "
           << L"BITRATE  " << std::fixed << std::setprecision(2) << std::setw(6) << (m_srvBitrateKbps.load() / 1000.0) << L" Mbps\n"
           << L"ENCODE  " << std::setprecision(2) << std::setw(6) << (m_srvEncodeUs.load() / 1000.0) << L" ms       "
           << L"RTT      " << std::setw(6) << (m_srvRttUs.load() / 1000.0) << L" ms\n"
           << L"FILE    " << srvFileStr;

        D2D1_RECT_F tr = D2D1::RectF(m_srvStatusWellRect.left + S(12.0f), m_srvStatusWellRect.top + S(8.0f),
                                     m_srvStatusWellRect.right - S(12.0f), m_srvStatusWellRect.bottom - S(6.0f));
        m_mainCanvas.DrawTextBox(ts.str(), m_mainCanvas.FmtMonoBlock(), tr, StudioPalette::TextSecondary);

        if (m_srvSendingFile.load() && srvPct > 0.0f && srvPct < 1.0f) {
            float barW = (m_srvStatusWellRect.right - m_srvStatusWellRect.left - 2.0f) * srvPct;
            D2D1_RECT_F bar = D2D1::RectF(m_srvStatusWellRect.left + 1.0f, m_srvStatusWellRect.bottom - 3.0f,
                                          m_srvStatusWellRect.left + 1.0f + barW, m_srvStatusWellRect.bottom - 1.0f);
            rt->FillRectangle(SnapFillRect(bar), m_mainCanvas.Brush(StudioPalette::AccentPrimary));
        }
    }

    {
        m_mainCanvas.DrawRecessedWell(m_cliStatusWellRect, false, false);
        std::wstringstream cs;
        cs << L"DECODER " << std::left << std::setw(16) << (cliRun ? L"D3D11 Zero-Copy" : L"Unloaded")
           << L"FULLSCR  Ctrl+Alt+F\n"
           << L"FPS     " << std::right << std::setw(6) << m_cliFps.load() << L" fps      "
           << L"BITRATE  " << std::fixed << std::setprecision(2) << std::setw(6) << (m_cliBitrateKbps.load() / 1000.0) << L" Mbps\n"
           << L"DECODE  " << std::setprecision(2) << std::setw(6) << (m_cliDecodeUs.load() / 1000.0) << L" ms       "
           << L"RTT      " << std::setw(6) << (m_cliRttUs.load() / 1000.0) << L" ms\n"
           << L"FILE    " << cliFileStr;

        D2D1_RECT_F tr = D2D1::RectF(m_cliStatusWellRect.left + S(12.0f), m_cliStatusWellRect.top + S(8.0f),
                                     m_cliStatusWellRect.right - S(12.0f), m_cliStatusWellRect.bottom - S(6.0f));
        m_mainCanvas.DrawTextBox(cs.str(), m_mainCanvas.FmtMonoBlock(), tr, StudioPalette::TextSecondary);

        if (m_cliSendingFile.load() && cliPct > 0.0f && cliPct < 1.0f) {
            float barW = (m_cliStatusWellRect.right - m_cliStatusWellRect.left - 2.0f) * cliPct;
            D2D1_RECT_F bar = D2D1::RectF(m_cliStatusWellRect.left + 1.0f, m_cliStatusWellRect.bottom - 3.0f,
                                          m_cliStatusWellRect.left + 1.0f + barW, m_cliStatusWellRect.bottom - 1.0f);
            rt->FillRectangle(SnapFillRect(bar), m_mainCanvas.Brush(StudioPalette::AccentPrimary));
        }
    }

    m_mainCanvas.EndFrame();
    EndPaint(hwnd, &ps);
}

void RemoteDesktopApp::PaintModalWindow(HWND hwnd) {
    PAINTSTRUCT ps = {};
    BeginPaint(hwnd, &ps);

    RECT rc = {};
    GetClientRect(hwnd, &rc);
    uint32_t w = static_cast<uint32_t>(std::max<LONG>(1, rc.right - rc.left));
    uint32_t h = static_cast<uint32_t>(std::max<LONG>(1, rc.bottom - rc.top));

    ID2D1HwndRenderTarget* rt = nullptr;
    if (!m_modal.canvas.BeginFrame(hwnd, w, h, &rt)) {
        EndPaint(hwnd, &ps);
        return;
    }

    UINT dpi = GetDpiForWindow(hwnd);
    float scale = static_cast<float>(dpi) / 96.0f;
    auto S = [&](float v) { return std::round(v * scale); };
    float pad = S(20.0f);

    D2D1_RECT_F full = D2D1::RectF(0.0f, 0.0f, static_cast<float>(w), static_cast<float>(h));
    m_modal.canvas.DrawSurfacePanel(full);
    m_modal.canvas.DrawHairlineH(pad, static_cast<float>(w) - pad, S(44.0f));

    std::wstring title = (m_modal.mode == ModalPinMode::DisableHostAccess)
        ? L"VERIFY SESSION CONTROL PASSWORD"
        : L"CONFIRM APPLICATION EXIT";
    std::wstring desc = (m_modal.mode == ModalPinMode::DisableHostAccess)
        ? L"Enter the Session Control Password to disable Host Access and close inbound sockets:"
        : L"Host Access is currently active. Enter the Session Control Password to shut down and exit:";

    m_modal.canvas.DrawTextBox(title, m_modal.canvas.FmtSection(),
                               D2D1::RectF(pad, S(8.0f), static_cast<float>(w) - pad, S(42.0f)),
                               StudioPalette::TextPrimary);
    m_modal.canvas.DrawTextBox(desc, m_modal.canvas.FmtLabel(),
                               D2D1::RectF(pad, S(52.0f), static_cast<float>(w) - pad, S(92.0f)),
                               StudioPalette::TextSecondary);

    bool hasErr = !m_modal.errorText.empty();
    m_modal.canvas.DrawRecessedWell(m_modal.editFrameRect, (GetFocus() == m_modal.hwndEdit), hasErr);

    if (hasErr) {
        m_modal.canvas.DrawTextBox(m_modal.errorText, m_modal.canvas.FmtLabel(),
                                   D2D1::RectF(pad, m_modal.editFrameRect.bottom + S(6.0f),
                                               static_cast<float>(w) - pad, m_modal.editFrameRect.bottom + S(28.0f)),
                                   StudioPalette::ErrorLine);
    }

    for (const auto& mb : m_modal.buttons) {
        bool hov = (m_modal.hoveredBtnId == mb.id);
        bool prs = (m_modal.pressedBtnId == mb.id && hov);
        DrawStudioButton(m_modal.canvas, rt, mb, hov, prs);
    }

    m_modal.canvas.EndFrame();
    EndPaint(hwnd, &ps);
}

void RemoteDesktopApp::PaintAccessModalWindow(HWND hwnd) {
    PAINTSTRUCT ps = {};
    BeginPaint(hwnd, &ps);

    RECT rc = {};
    GetClientRect(hwnd, &rc);
    uint32_t w = static_cast<uint32_t>(std::max<LONG>(1, rc.right - rc.left));
    uint32_t h = static_cast<uint32_t>(std::max<LONG>(1, rc.bottom - rc.top));

    ID2D1HwndRenderTarget* rt = nullptr;
    if (!m_accessModal.canvas.BeginFrame(hwnd, w, h, &rt)) {
        EndPaint(hwnd, &ps);
        return;
    }

    UINT dpi = GetDpiForWindow(hwnd);
    float scale = static_cast<float>(dpi) / 96.0f;
    auto S = [&](float v) { return std::round(v * scale); };
    float pad = S(20.0f);

    D2D1_RECT_F full = D2D1::RectF(0.0f, 0.0f, static_cast<float>(w), static_cast<float>(h));
    m_accessModal.canvas.DrawSurfacePanel(full);
    m_accessModal.canvas.DrawHairlineH(pad, static_cast<float>(w) - pad, S(44.0f));

    m_accessModal.canvas.DrawTextBox(L"CONFIGURE ACCESS & STARTUP SETTINGS",
                                     m_accessModal.canvas.FmtSection(),
                                     D2D1::RectF(pad, S(8.0f), static_cast<float>(w) - pad, S(42.0f)),
                                     StudioPalette::TextPrimary);

    for (size_t i = 0; i < m_accessModal.toggles.size(); ++i) {
        DrawStudioToggle(m_accessModal.canvas, rt, m_accessModal.toggles[i],
                         (m_accessModal.hoveredToggle == static_cast<int>(i)), scale);
    }

    float divY = m_accessModal.toggles.back().hitRect.bottom + S(10.0f);
    m_accessModal.canvas.DrawHairlineH(pad, static_cast<float>(w) - pad, divY);

    HWND focused = GetFocus();
    for (const auto& f : m_accessModal.frames) {
        m_accessModal.canvas.DrawTextBox(f.label, m_accessModal.canvas.FmtLabel(),
                                         f.labelRect, StudioPalette::TextSecondary);
        m_accessModal.canvas.DrawRecessedWell(f.rect, (f.hwnd && focused == f.hwnd), false);
    }

    if (!m_accessModal.errorText.empty()) {
        float errY = m_accessModal.frames.back().rect.bottom + S(8.0f);
        m_accessModal.canvas.DrawTextBox(m_accessModal.errorText, m_accessModal.canvas.FmtLabel(),
                                         D2D1::RectF(pad, errY, static_cast<float>(w) - pad, errY + S(24.0f)),
                                         StudioPalette::ErrorLine);
    }

    for (const auto& b : m_accessModal.buttons) {
        bool hov = (m_accessModal.hoveredBtnId == b.id);
        bool prs = (m_accessModal.pressedBtnId == b.id && hov);
        DrawStudioButton(m_accessModal.canvas, rt, b, hov, prs);
    }

    m_accessModal.canvas.EndFrame();
    EndPaint(hwnd, &ps);
}

// ============================================================================
// MODAL WINDOW PROCEDURES (EVENT-DRIVEN, ZERO BUSY-WAIT)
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

    auto SubmitModal = [hwnd]() {
        wchar_t pinBuf[128] = {};
        int len = GetWindowTextW(g_app.m_modal.hwndEdit, pinBuf, _countof(pinBuf));
        bool valid = (len > 0) && g_app.VerifyRuntimeSessionPin(pinBuf, static_cast<size_t>(len));
        SecureZeroMemory(pinBuf, sizeof(pinBuf));

        if (valid) {
            g_app.m_modal.confirmed = true;
            g_app.m_modal.active = false;
            PostMessageW(hwnd, WM_NULL, 0, 0);
        } else {
            g_app.m_modal.errorText = L"Invalid Session Control Password.";
            SetWindowTextW(g_app.m_modal.hwndEdit, L"");
            SetFocus(g_app.m_modal.hwndEdit);
            InvalidateRect(hwnd, nullptr, FALSE);
        }
    };

    switch (msg) {
    case WM_CTLCOLOREDIT: {
        HDC hdc = reinterpret_cast<HDC>(wParam);
        SetTextColor(hdc, RGB(244, 244, 245));
        SetBkColor(hdc, RGB(12, 13, 16));
        return reinterpret_cast<LRESULT>(g_app.m_hDarkInputBrush);
    }
    case WM_NCHITTEST: {
        POINT pt = { GET_X_LPARAM(lParam), GET_Y_LPARAM(lParam) };
        ScreenToClient(hwnd, &pt);
        if (HitModalBtn(pt) != -1) return HTCLIENT;
        if (pt.x >= g_app.m_modal.editFrameRect.left && pt.x <= g_app.m_modal.editFrameRect.right &&
            pt.y >= g_app.m_modal.editFrameRect.top  && pt.y <= g_app.m_modal.editFrameRect.bottom) {
            return HTCLIENT;
        }
        if (pt.y < 44) return HTCAPTION;
        return HTCLIENT;
    }
    case WM_SETCURSOR:
        if (reinterpret_cast<HWND>(wParam) == hwnd && LOWORD(lParam) == HTCLIENT) {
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
        int hit = HitModalBtn(pt);
        if (hit != g_app.m_modal.hoveredBtnId) {
            g_app.m_modal.hoveredBtnId = hit;
            InvalidateRect(hwnd, nullptr, FALSE);
        }
        return 0;
    }
    case WM_MOUSELEAVE:
        g_app.m_modal.trackingMouse = false;
        if (g_app.m_modal.hoveredBtnId != -1) {
            g_app.m_modal.hoveredBtnId = -1;
            InvalidateRect(hwnd, nullptr, FALSE);
        }
        return 0;
    case WM_LBUTTONDOWN: {
        POINT pt = { GET_X_LPARAM(lParam), GET_Y_LPARAM(lParam) };
        int hit = HitModalBtn(pt);
        g_app.m_modal.hoveredBtnId = hit;
        if (hit != -1) {
            g_app.m_modal.pressedBtnId = hit;
            SetCapture(hwnd);
            InvalidateRect(hwnd, nullptr, FALSE);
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
        InvalidateRect(hwnd, nullptr, FALSE);

        if (pressed != -1 && pressed == releaseHit) {
            if (pressed == IDC_MODAL_BTN_OK) {
                SubmitModal();
            } else if (pressed == IDC_MODAL_BTN_CANCEL) {
                g_app.m_modal.confirmed = false;
                g_app.m_modal.active = false;
                PostMessageW(hwnd, WM_NULL, 0, 0);
            } else if (pressed == IDC_MODAL_BTN_EYE) {
                g_app.m_modal.showPassword = !g_app.m_modal.showPassword;
                g_app.m_modal.buttons[2].text = g_app.m_modal.showPassword ? L"Hide" : L"Show";
                SendMessageW(g_app.m_modal.hwndEdit, EM_SETPASSWORDCHAR,
                             g_app.m_modal.showPassword ? 0 : L'*', 0);
                InvalidateRect(g_app.m_modal.hwndEdit, nullptr, TRUE);
                InvalidateRect(hwnd, nullptr, FALSE);
                SetFocus(g_app.m_modal.hwndEdit);
            }
        }
        return 0;
    }
    case WM_COMMAND:
        if (LOWORD(wParam) == IDC_MODAL_EDIT_PIN) {
            if (HIWORD(wParam) == EN_CHANGE && !g_app.m_modal.errorText.empty()) {
                g_app.m_modal.errorText.clear();
                InvalidateRect(hwnd, nullptr, FALSE);
            } else if (HIWORD(wParam) == EN_SETFOCUS || HIWORD(wParam) == EN_KILLFOCUS) {
                InvalidateRect(hwnd, nullptr, FALSE);
            }
        }
        return 0;
    case WM_KEYDOWN:
        if (wParam == VK_ESCAPE) {
            g_app.m_modal.confirmed = false;
            g_app.m_modal.active = false;
            PostMessageW(hwnd, WM_NULL, 0, 0);
            return 0;
        } else if (wParam == VK_RETURN) {
            SubmitModal();
            return 0;
        }
        return 0;
    case WM_CLOSE:
        g_app.m_modal.confirmed = false;
        g_app.m_modal.active = false;
        PostMessageW(hwnd, WM_NULL, 0, 0);
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

LRESULT CALLBACK AccessModalWndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    auto HitAccBtn = [](POINT pt) -> int {
        for (const auto& b : g_app.m_accessModal.buttons) {
            if (pt.x >= b.rect.left && pt.x <= b.rect.right && pt.y >= b.rect.top && pt.y <= b.rect.bottom)
                return b.id;
        }
        return -1;
    };
    auto HitAccToggle = [](POINT pt) -> int {
        for (size_t i = 0; i < g_app.m_accessModal.toggles.size(); ++i) {
            const auto& r = g_app.m_accessModal.toggles[i].hitRect;
            if (pt.x >= r.left && pt.x <= r.right && pt.y >= r.top && pt.y <= r.bottom)
                return static_cast<int>(i);
        }
        return -1;
    };

    auto SubmitAccess = [hwnd]() {
        wchar_t hostName[64] = {}, portStr[16] = {};
        wchar_t curCtrl[128] = {}, connPw[128] = {}, newCtrl[128] = {};

        GetWindowTextW(g_app.m_accessModal.editName, hostName, _countof(hostName));
        GetWindowTextW(g_app.m_accessModal.editPort, portStr, _countof(portStr));
        int curLen  = GetWindowTextW(g_app.m_accessModal.editCurCtrlPw, curCtrl, _countof(curCtrl));
        int connLen = GetWindowTextW(g_app.m_accessModal.editConnPw, connPw, _countof(connPw));
        int ctrlLen = GetWindowTextW(g_app.m_accessModal.editNewCtrlPw, newCtrl, _countof(newCtrl));

        auto ClearSensitive = [&]() {
            SecureZeroMemory(curCtrl, sizeof(curCtrl));
            SecureZeroMemory(connPw, sizeof(connPw));
            SecureZeroMemory(newCtrl, sizeof(newCtrl));
        };

        int parsedPort = _wtoi(portStr);
        if (parsedPort <= 0 || parsedPort > 65535) {
            g_app.m_accessModal.errorText = L"Enter a valid TCP/UDP port (1 - 65535).";
            ClearSensitive();
            InvalidateRect(hwnd, nullptr, FALSE);
            return;
        }

        bool hasExistingPin = false;
        {
            std::lock_guard<std::mutex> plock(g_app.m_pinMutex);
            hasExistingPin = g_app.m_hasSessionPin;
        }
        bool hasExistingConnPw = false;
        uint16_t prevPort = DEFAULT_STREAM_PORT;
        {
            std::lock_guard<std::mutex> lock(g_app.m_configMutex);
            hasExistingConnPw = (g_app.m_config.viewerPassword[0] != '\0');
            prevPort = g_app.m_config.serverPort;
        }

        if (hasExistingPin) {
            if (curLen <= 0 || !g_app.VerifyRuntimeSessionPin(curCtrl, static_cast<size_t>(curLen))) {
                g_app.m_accessModal.errorText = L"Current Session Control Password is required and must match.";
                SetWindowTextW(g_app.m_accessModal.editCurCtrlPw, L"");
                SetFocus(g_app.m_accessModal.editCurCtrlPw);
                ClearSensitive();
                InvalidateRect(hwnd, nullptr, FALSE);
                return;
            }
        }

        bool enableHost     = g_app.m_accessModal.toggles[0].checked;
        bool launchStartup  = g_app.m_accessModal.toggles[1].checked;
        bool preferHevc     = g_app.m_accessModal.toggles[2].checked;
        bool minOnConnect   = g_app.m_accessModal.toggles[3].checked;

        if (enableHost) {
            if (connLen <= 0 && !hasExistingConnPw) {
                g_app.m_accessModal.errorText = L"Set a Connection Password before enabling Host Access.";
                SetFocus(g_app.m_accessModal.editConnPw);
                ClearSensitive();
                InvalidateRect(hwnd, nullptr, FALSE);
                return;
            }
            if (ctrlLen <= 0 && !hasExistingPin) {
                g_app.m_accessModal.errorText = L"Set a Session Control Password before enabling Host Access.";
                SetFocus(g_app.m_accessModal.editNewCtrlPw);
                ClearSensitive();
                InvalidateRect(hwnd, nullptr, FALSE);
                return;
            }
        }

        uint16_t finalPort = static_cast<uint16_t>(parsedPort);
        if (!g_app.SaveAccessConfiguration(
                hostName[0] ? hostName : L"WORKSTATION",
                finalPort, enableHost, launchStartup, preferHevc, minOnConnect,
                (connLen > 0) ? connPw : nullptr,
                (ctrlLen > 0) ? newCtrl : nullptr,
                (ctrlLen > 0) ? static_cast<size_t>(ctrlLen) : 0)) {
            g_app.m_accessModal.errorText = L"Failed to encrypt configuration via Windows DPAPI.";
            ClearSensitive();
            InvalidateRect(hwnd, nullptr, FALSE);
            return;
        }

        ClearSensitive();

        if (enableHost) {
            if (g_app.m_serverRunning.load() && prevPort != finalPort) {
                g_app.StopHostListener();
            }
            if (!g_app.m_serverRunning.load() && !g_app.StartHostListener()) {
                g_app.m_accessModal.errorText = L"Failed to bind listener port (already in use).";
                InvalidateRect(hwnd, nullptr, FALSE);
                return;
            }
        } else {
            g_app.StopHostListener();
        }

        g_app.RefreshButtonVisualStates();
        g_app.m_accessModal.confirmed = true;
        g_app.m_accessModal.active = false;
        PostMessageW(hwnd, WM_NULL, 0, 0);
    };

    switch (msg) {
    case WM_CTLCOLOREDIT: {
        HDC hdc = reinterpret_cast<HDC>(wParam);
        SetTextColor(hdc, RGB(244, 244, 245));
        SetBkColor(hdc, RGB(12, 13, 16));
        return reinterpret_cast<LRESULT>(g_app.m_hDarkInputBrush);
    }
    case WM_NCHITTEST: {
        POINT pt = { GET_X_LPARAM(lParam), GET_Y_LPARAM(lParam) };
        ScreenToClient(hwnd, &pt);
        if (HitAccBtn(pt) != -1 || HitAccToggle(pt) != -1) return HTCLIENT;
        if (pt.y < 44) return HTCAPTION;
        return HTCLIENT;
    }
    case WM_SETCURSOR:
        if (reinterpret_cast<HWND>(wParam) == hwnd && LOWORD(lParam) == HTCLIENT) {
            POINT pt = {};
            GetCursorPos(&pt);
            ScreenToClient(hwnd, &pt);
            if (HitAccBtn(pt) != -1 || HitAccToggle(pt) != -1) {
                SetCursor(LoadCursorW(nullptr, IDC_HAND));
                return TRUE;
            }
        }
        break;
    case WM_PAINT:
        g_app.PaintAccessModalWindow(hwnd);
        return 0;
    case WM_ERASEBKGND:
        return 1;
    case WM_MOUSEMOVE: {
        if (!g_app.m_accessModal.trackingMouse) {
            TRACKMOUSEEVENT tme = { sizeof(tme), TME_LEAVE, hwnd, 0 };
            TrackMouseEvent(&tme);
            g_app.m_accessModal.trackingMouse = true;
        }
        POINT pt = { GET_X_LPARAM(lParam), GET_Y_LPARAM(lParam) };
        int hitBtn = HitAccBtn(pt);
        int hitTgl = (hitBtn == -1) ? HitAccToggle(pt) : -1;
        if (hitBtn != g_app.m_accessModal.hoveredBtnId || hitTgl != g_app.m_accessModal.hoveredToggle) {
            g_app.m_accessModal.hoveredBtnId = hitBtn;
            g_app.m_accessModal.hoveredToggle = hitTgl;
            InvalidateRect(hwnd, nullptr, FALSE);
        }
        return 0;
    }
    case WM_MOUSELEAVE:
        g_app.m_accessModal.trackingMouse = false;
        if (g_app.m_accessModal.hoveredBtnId != -1 || g_app.m_accessModal.hoveredToggle != -1) {
            g_app.m_accessModal.hoveredBtnId = -1;
            g_app.m_accessModal.hoveredToggle = -1;
            InvalidateRect(hwnd, nullptr, FALSE);
        }
        return 0;
    case WM_LBUTTONDOWN: {
        POINT pt = { GET_X_LPARAM(lParam), GET_Y_LPARAM(lParam) };
        int hitBtn = HitAccBtn(pt);
        int hitTgl = (hitBtn == -1) ? HitAccToggle(pt) : -1;
        g_app.m_accessModal.hoveredBtnId = hitBtn;
        g_app.m_accessModal.hoveredToggle = hitTgl;
        if (hitBtn != -1) {
            g_app.m_accessModal.pressedBtnId = hitBtn;
            SetCapture(hwnd);
            InvalidateRect(hwnd, nullptr, FALSE);
        } else if (hitTgl != -1) {
            g_app.m_accessModal.pressedToggle = hitTgl;
            SetCapture(hwnd);
            InvalidateRect(hwnd, nullptr, FALSE);
        }
        return 0;
    }
    case WM_LBUTTONUP: {
        POINT pt = { GET_X_LPARAM(lParam), GET_Y_LPARAM(lParam) };
        int relBtn = HitAccBtn(pt);
        int relTgl = (relBtn == -1) ? HitAccToggle(pt) : -1;
        int prsBtn = g_app.m_accessModal.pressedBtnId;
        int prsTgl = g_app.m_accessModal.pressedToggle;
        g_app.m_accessModal.pressedBtnId = -1;
        g_app.m_accessModal.pressedToggle = -1;
        g_app.m_accessModal.hoveredBtnId = relBtn;
        g_app.m_accessModal.hoveredToggle = relTgl;
        if (GetCapture() == hwnd) ReleaseCapture();

        if (prsBtn != -1 && prsBtn == relBtn) {
            if (prsBtn == IDC_ACC_BTN_SAVE) {
                SubmitAccess();
            } else if (prsBtn == IDC_ACC_BTN_CANCEL) {
                g_app.m_accessModal.confirmed = false;
                g_app.m_accessModal.active = false;
                PostMessageW(hwnd, WM_NULL, 0, 0);
            } else if (prsBtn == IDC_ACC_BTN_EYE) {
                g_app.m_accessModal.showPasswords = !g_app.m_accessModal.showPasswords;
                g_app.m_accessModal.buttons[2].text = g_app.m_accessModal.showPasswords ? L"Hide Passwords" : L"Show Passwords";
                WPARAM ch = g_app.m_accessModal.showPasswords ? 0 : L'*';
                for (HWND he : { g_app.m_accessModal.editCurCtrlPw, g_app.m_accessModal.editConnPw, g_app.m_accessModal.editNewCtrlPw }) {
                    SendMessageW(he, EM_SETPASSWORDCHAR, ch, 0);
                    InvalidateRect(he, nullptr, TRUE);
                }
            }
        } else if (prsTgl != -1 && prsTgl == relTgl) {
            g_app.m_accessModal.toggles[prsTgl].checked = !g_app.m_accessModal.toggles[prsTgl].checked;
            g_app.m_accessModal.errorText.clear();
        }
        InvalidateRect(hwnd, nullptr, FALSE);
        return 0;
    }
    case WM_COMMAND:
        if (HIWORD(wParam) == EN_CHANGE && !g_app.m_accessModal.errorText.empty()) {
            g_app.m_accessModal.errorText.clear();
            InvalidateRect(hwnd, nullptr, FALSE);
        } else if (HIWORD(wParam) == EN_SETFOCUS || HIWORD(wParam) == EN_KILLFOCUS) {
            InvalidateRect(hwnd, nullptr, FALSE);
        }
        return 0;
    case WM_KEYDOWN:
        if (wParam == VK_RETURN) { SubmitAccess(); return 0; }
        if (wParam == VK_ESCAPE) {
            g_app.m_accessModal.confirmed = false;
            g_app.m_accessModal.active = false;
            PostMessageW(hwnd, WM_NULL, 0, 0);
            return 0;
        }
        return 0;
    case WM_CLOSE:
        g_app.m_accessModal.confirmed = false;
        g_app.m_accessModal.active = false;
        PostMessageW(hwnd, WM_NULL, 0, 0);
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

bool RemoteDesktopApp::RunAccessSettingsModal() {
    if (m_accessModal.active || m_modal.active) return false;
    if (!IsWindowVisible(m_hwndMain) || IsIconic(m_hwndMain)) {
        RestoreFromTray();
    }

    LoadPersistentConfigIntoState();

    UINT dpi = GetDpiForWindow(m_hwndMain);
    auto S  = [&](int v) { return static_cast<float>(MulDiv(v, dpi, 96)); };
    auto Si = [&](int v) { return MulDiv(v, dpi, 96); };

    int dlgW = Si(548);
    int dlgH = Si(464);

    RECT ownerRc = {};
    GetWindowRect(m_hwndMain, &ownerRc);
    int posX = ownerRc.left + ((ownerRc.right - ownerRc.left) - dlgW) / 2;
    int posY = ownerRc.top  + ((ownerRc.bottom - ownerRc.top) - dlgH) / 2;

    m_accessModal.errorText.clear();
    m_accessModal.showPasswords = false;
    m_accessModal.confirmed = false;
    m_accessModal.hoveredBtnId = -1;
    m_accessModal.pressedBtnId = -1;
    m_accessModal.hoveredToggle = -1;
    m_accessModal.pressedToggle = -1;
    m_accessModal.trackingMouse = false;

    HINSTANCE hInst = GetModuleHandleW(nullptr);
    HWND hDlg = CreateWindowExW(
        0, L"RadminUltraRD_AccessModal", L"Configure Access Settings",
        WS_POPUP | WS_CLIPCHILDREN, posX, posY, dlgW, dlgH, m_hwndMain, nullptr, hInst, nullptr);
    if (!hDlg) return false;

    ApplyWindowDarkChrome(hDlg, true);
    m_accessModal.hwnd = hDlg;

    float pad = S(20);
    float innerW = static_cast<float>(dlgW) - pad * 2.0f;
    float tglH = S(24);
    float trW  = S(36), trH = S(18);
    float y    = S(54);

    bool hostEnabled = false, launchStartup = false, preferHevc = false, minConnect = false;
    bool hasSavedPin = false, hasSavedConn = false;
    std::wstring curName = L"WORKSTATION";
    uint16_t curPort = DEFAULT_STREAM_PORT;
    {
        std::lock_guard<std::mutex> lock(m_configMutex);
        hostEnabled   = (m_config.hostAccessEnabled != 0) || m_serverRunning.load();
        launchStartup = (m_config.launchOnStartup != 0) || WindowsStartupRegistry::IsEnabled();
        preferHevc    = (m_config.preferHevc != 0);
        minConnect    = (m_config.minimizeOnConnect != 0);
        hasSavedConn  = (m_config.viewerPassword[0] != '\0');
        if (m_config.serverName[0]) curName = m_config.serverName;
        curPort       = m_config.serverPort ? m_config.serverPort : DEFAULT_STREAM_PORT;
    }
    {
        std::lock_guard<std::mutex> plock(m_pinMutex);
        hasSavedPin = m_hasSessionPin;
    }

    const wchar_t* toggleLabels[4] = {
        L"Enable Host Access on This PC",
        L"Launch automatically when Windows starts (--minimized)",
        L"Prefer HEVC (H.265) hardware video encoder",
        L"Minimize console window when a viewer connects"
    };
    bool toggleInit[4] = { hostEnabled, launchStartup, preferHevc, minConnect };

    for (int i = 0; i < 4; ++i) {
        m_accessModal.toggles[i].label = toggleLabels[i];
        m_accessModal.toggles[i].checked = toggleInit[i];
        m_accessModal.toggles[i].hitRect = D2D1::RectF(pad, y, pad + innerW, y + tglH);
        m_accessModal.toggles[i].trackRect = D2D1::RectF(pad, y + (tglH - trH) * 0.5f, pad + trW, y + (tglH + trH) * 0.5f);
        y += tglH + S(6);
    }

    y += S(14);
    float rowH = S(32);
    float rowStep = S(38);
    float lblW = S(228);
    int inX = Si(8), inY = Si(6);

    auto MakeModalEdit = [&](size_t idx, const wchar_t* lbl, const wchar_t* initVal, DWORD style, int id) -> HWND {
        m_accessModal.frames[idx].label = lbl;
        m_accessModal.frames[idx].labelRect = D2D1::RectF(pad, y, pad + lblW, y + rowH);
        m_accessModal.frames[idx].rect = D2D1::RectF(pad + lblW + S(8), y, pad + innerW, y + rowH);
        const auto& r = m_accessModal.frames[idx].rect;
        HWND he = CreateWindowExW(0, L"EDIT", initVal, WS_CHILD | WS_VISIBLE | style,
            static_cast<int>(r.left) + inX, static_cast<int>(r.top) + inY,
            std::max(16, static_cast<int>(r.right - r.left) - inX * 2),
            std::max(14, static_cast<int>(r.bottom - r.top) - inY * 2),
            hDlg, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), hInst, nullptr);
        SendMessageW(he, WM_SETFONT, reinterpret_cast<WPARAM>(m_hMonoFont), TRUE);
        SendMessageW(he, EM_LIMITTEXT, 64, 0);
        m_accessModal.frames[idx].hwnd = he;
        y += rowStep;
        return he;
    };

    m_accessModal.editName = MakeModalEdit(0, L"Host Identifier", curName.c_str(), ES_AUTOHSCROLL, IDC_ACC_EDIT_NAME);
    m_accessModal.editPort = MakeModalEdit(1, L"Listen Port (TCP + UDP)", std::to_wstring(curPort).c_str(), ES_NUMBER, IDC_ACC_EDIT_PORT);
    m_accessModal.editCurCtrlPw = MakeModalEdit(
        2, hasSavedPin ? L"Current Control Password (Required)" : L"Current Control Password (Unset)",
        L"", ES_PASSWORD | ES_AUTOHSCROLL | (hasSavedPin ? 0 : ES_READONLY), IDC_ACC_EDIT_CUR_PW);
    m_accessModal.editConnPw = MakeModalEdit(
        3, hasSavedConn ? L"Connection Password (Blank = Keep)" : L"Connection Password",
        L"", ES_PASSWORD | ES_AUTOHSCROLL, IDC_ACC_EDIT_CONN_PW);
    m_accessModal.editNewCtrlPw = MakeModalEdit(
        4, hasSavedPin ? L"New Control Password (Blank = Keep)" : L"Session Control Password",
        L"", ES_PASSWORD | ES_AUTOHSCROLL, IDC_ACC_EDIT_CTRL_PW);

    for (HWND he : { m_accessModal.editCurCtrlPw, m_accessModal.editConnPw, m_accessModal.editNewCtrlPw }) {
        SendMessageW(he, EM_SETPASSWORDCHAR, L'*', 0);
    }

    float btnY = static_cast<float>(dlgH) - S(48);
    float btnH = S(32);
    float saveW = S(136);
    float cancelW = S(96);

    m_accessModal.buttons[0] = {
        IDC_ACC_BTN_SAVE,
        D2D1::RectF(static_cast<float>(dlgW) - pad - saveW, btnY, static_cast<float>(dlgW) - pad, btnY + btnH),
        L"Save & Apply", BTN_VAR_ACCENT, true
    };
    m_accessModal.buttons[1] = {
        IDC_ACC_BTN_CANCEL,
        D2D1::RectF(static_cast<float>(dlgW) - pad - saveW - S(8) - cancelW, btnY,
                    static_cast<float>(dlgW) - pad - saveW - S(8), btnY + btnH),
        L"Cancel", BTN_VAR_SECONDARY, true
    };
    m_accessModal.buttons[2] = {
        IDC_ACC_BTN_EYE,
        D2D1::RectF(pad, btnY, pad + S(136), btnY + btnH),
        L"Show Passwords", BTN_VAR_SECONDARY, true
    };

    m_accessModal.canvas.UpdateFontsForDpi(dpi);
    m_accessModal.active = true;

    EnableWindow(m_hwndMain, FALSE);
    ShowWindow(hDlg, SW_SHOW);
    SetForegroundWindow(hDlg);
    SetFocus(hasSavedPin ? m_accessModal.editCurCtrlPw : m_accessModal.editConnPw);

    HWND tabOrder[] = {
        m_accessModal.editName, m_accessModal.editPort,
        m_accessModal.editCurCtrlPw, m_accessModal.editConnPw, m_accessModal.editNewCtrlPw
    };

    // Blocking GetMessageW loop (~0% CPU while modal is idle)
    MSG msg = {};
    while (m_accessModal.active && GetMessageW(&msg, nullptr, 0, 0) > 0) {
        if (!m_accessModal.active) break;
        if (msg.message == WM_KEYDOWN && msg.wParam == VK_TAB) {
            HWND cur = GetFocus();
            for (int i = 0; i < static_cast<int>(_countof(tabOrder)); ++i) {
                if (cur == tabOrder[i]) {
                    int step = (GetKeyState(VK_SHIFT) & 0x8000) ? -1 : 1;
                    SetFocus(tabOrder[(i + step + _countof(tabOrder)) % _countof(tabOrder)]);
                    cur = nullptr;
                    break;
                }
            }
            if (cur == nullptr) continue;
        }
        if ((msg.message == WM_KEYDOWN || msg.message == WM_SYSKEYDOWN) &&
            (msg.wParam == VK_ESCAPE || msg.wParam == VK_RETURN)) {
            SendMessageW(hDlg, msg.message, msg.wParam, msg.lParam);
            continue;
        }
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    if (msg.message == WM_QUIT) PostQuitMessage(static_cast<int>(msg.wParam));

    for (HWND he : { m_accessModal.editCurCtrlPw, m_accessModal.editConnPw, m_accessModal.editNewCtrlPw }) {
        if (IsWindow(he)) {
            SetWindowTextW(he, L"");
            SendMessageW(he, EM_EMPTYUNDOBUFFER, 0, 0);
        }
    }

    EnableWindow(m_hwndMain, TRUE);
    DestroyWindow(hDlg);
    m_accessModal.canvas.Destroy();
    m_accessModal.hwnd = nullptr;
    SetForegroundWindow(m_hwndMain);
    InvalidateRect(m_hwndMain, nullptr, FALSE);
    return m_accessModal.confirmed;
}

bool RemoteDesktopApp::RunPinModalDialog(ModalPinMode mode) {
    if (m_modal.active || m_accessModal.active) return false;
    if (!IsWindowVisible(m_hwndMain) || IsIconic(m_hwndMain)) {
        RestoreFromTray();
    }

    UINT dpi = GetDpiForWindow(m_hwndMain);
    auto S  = [&](int v) { return static_cast<float>(MulDiv(v, dpi, 96)); };
    auto Si = [&](int v) { return MulDiv(v, dpi, 96); };

    int dlgW = Si(456);
    int dlgH = Si(224);

    RECT ownerRc = {};
    GetWindowRect(m_hwndMain, &ownerRc);
    int posX = ownerRc.left + ((ownerRc.right - ownerRc.left) - dlgW) / 2;
    int posY = ownerRc.top  + ((ownerRc.bottom - ownerRc.top) - dlgH) / 2;

    m_modal.mode = mode;
    m_modal.errorText.clear();
    m_modal.showPassword = false;
    m_modal.confirmed = false;
    m_modal.hoveredBtnId = -1;
    m_modal.pressedBtnId = -1;
    m_modal.trackingMouse = false;

    HINSTANCE hInst = GetModuleHandleW(nullptr);
    HWND hDlg = CreateWindowExW(
        0, L"RadminUltraRD_PinModal", L"Verify Session Control Password",
        WS_POPUP | WS_CLIPCHILDREN, posX, posY, dlgW, dlgH, m_hwndMain, nullptr, hInst, nullptr);
    if (!hDlg) return false;

    ApplyWindowDarkChrome(hDlg, true);
    m_modal.hwnd = hDlg;

    float pad = S(20);
    float eyeW = S(76);
    float editTop = S(100);
    float editH = S(34);
    float editW = static_cast<float>(dlgW) - pad * 2.0f - eyeW - S(8);
    m_modal.editFrameRect = D2D1::RectF(pad, editTop, pad + editW, editTop + editH);

    int insetX = Si(8), insetY = Si(7);
    m_modal.hwndEdit = CreateWindowExW(
        0, L"EDIT", L"",
        WS_CHILD | WS_VISIBLE | ES_PASSWORD | ES_AUTOHSCROLL,
        static_cast<int>(pad) + insetX, static_cast<int>(editTop) + insetY,
        std::max(20, static_cast<int>(editW) - insetX * 2), std::max(16, static_cast<int>(editH) - insetY * 2),
        hDlg, reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_MODAL_EDIT_PIN)), hInst, nullptr);
    SendMessageW(m_modal.hwndEdit, WM_SETFONT, reinterpret_cast<WPARAM>(m_hMonoFont), TRUE);
    SendMessageW(m_modal.hwndEdit, EM_LIMITTEXT, 64, 0);
    SendMessageW(m_modal.hwndEdit, EM_SETPASSWORDCHAR, L'*', 0);

    float btnY = static_cast<float>(dlgH) - S(48);
    float btnH = S(32);
    float okW = S(148);
    float cancelW = S(96);

    m_modal.buttons[0] = {
        IDC_MODAL_BTN_OK,
        D2D1::RectF(static_cast<float>(dlgW) - pad - okW, btnY, static_cast<float>(dlgW) - pad, btnY + btnH),
        (mode == ModalPinMode::DisableHostAccess) ? L"Disable Host" : L"Stop & Exit",
        BTN_VAR_ACCENT, true
    };
    m_modal.buttons[1] = {
        IDC_MODAL_BTN_CANCEL,
        D2D1::RectF(static_cast<float>(dlgW) - pad - okW - S(8) - cancelW, btnY,
                    static_cast<float>(dlgW) - pad - okW - S(8), btnY + btnH),
        L"Cancel", BTN_VAR_SECONDARY, true
    };
    m_modal.buttons[2] = {
        IDC_MODAL_BTN_EYE,
        D2D1::RectF(pad + editW + S(8), editTop, static_cast<float>(dlgW) - pad, editTop + editH),
        L"Show", BTN_VAR_SECONDARY, true
    };

    m_modal.canvas.UpdateFontsForDpi(dpi);
    m_modal.active = true;

    EnableWindow(m_hwndMain, FALSE);
    ShowWindow(hDlg, SW_SHOW);
    SetForegroundWindow(hDlg);
    SetFocus(m_modal.hwndEdit);

    MSG msg = {};
    while (m_modal.active && GetMessageW(&msg, nullptr, 0, 0) > 0) {
        if (!m_modal.active) break;
        if ((msg.message == WM_KEYDOWN || msg.message == WM_SYSKEYDOWN) &&
            (msg.wParam == VK_ESCAPE || msg.wParam == VK_RETURN)) {
            SendMessageW(hDlg, msg.message, msg.wParam, msg.lParam);
            continue;
        }
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    if (msg.message == WM_QUIT) PostQuitMessage(static_cast<int>(msg.wParam));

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
    InvalidateRect(m_hwndMain, nullptr, FALSE);
    return m_modal.confirmed;
}

void RemoteDesktopApp::HandleCloseRequest() {
    if (m_modal.active || m_accessModal.active) return;

    if (m_serverRunning.load()) {
        LoadPersistentConfigIntoState();
        bool needPin = false;
        {
            std::lock_guard<std::mutex> plock(m_pinMutex);
            needPin = m_hasSessionPin;
        }
        if (needPin && !RunPinModalDialog(ModalPinMode::ConfirmExitActiveHost)) {
            return;
        }
        StopHostListener();
    }
    DestroyWindow(m_hwndMain);
}

// ============================================================================
// KEYBOARD HOOK & VIEWER WINDOW PROCEDURE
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

// ============================================================================
// MAIN WINDOW PROCEDURE & EVENT-DRIVEN APPLICATION ENTRY POINT
// ============================================================================
LRESULT CALLBACK MainWndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
    case WM_CREATE: {
        g_app.m_hwndMain = hwnd;
        ApplyWindowDarkChrome(hwnd, false);

        g_app.m_hDarkInputBrush = CreateSolidBrush(RGB(12, 13, 16));
        g_app.m_hDarkListBrush  = CreateSolidBrush(RGB(12, 13, 16));

        HINSTANCE hInst = GetModuleHandleW(nullptr);
        auto MakeCtrl = [&](LPCWSTR cls, LPCWSTR txt, DWORD style, int id) {
            return CreateWindowExW(0, cls, txt, WS_CHILD | WS_VISIBLE | style,
                                   0, 0, 10, 10, hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), hInst, nullptr);
        };

        g_app.m_listHosts = MakeCtrl(
            L"LISTBOX", L"",
            WS_VSCROLL | LBS_NOTIFY | LBS_OWNERDRAWFIXED | LBS_HASSTRINGS | LBS_NOINTEGRALHEIGHT,
            IDC_LIST_HOSTS);
        ApplyDarkScrollbarTheme(g_app.m_listHosts);

        g_app.m_editCliIp   = MakeCtrl(L"EDIT", L"",      ES_AUTOHSCROLL,               IDC_EDIT_CLI_IP);
        g_app.m_editCliPort = MakeCtrl(L"EDIT", L"27000", ES_NUMBER,                    IDC_EDIT_CLI_PORT);
        g_app.m_editCliPass = MakeCtrl(L"EDIT", L"",      ES_PASSWORD | ES_AUTOHSCROLL, IDC_EDIT_CLI_PASS);
        SendMessageW(g_app.m_editCliPass, EM_SETPASSWORDCHAR, L'*', 0);

        g_app.InitCanvasWidgets();
        g_app.LoadPersistentConfigIntoState();
        g_app.UpdateFontsForDpi(GetDpiForWindow(hwnd));
        g_app.RelayoutMainWindow();

        AddClipboardFormatListener(hwnd);
        return 0;
    }

    case WM_GETMINMAXINFO: {
        auto* mmi = reinterpret_cast<MINMAXINFO*>(lParam);
        UINT dpi = GetDpiForWindow(hwnd);
        mmi->ptMinTrackSize.x = MulDiv(880, dpi, 96);
        mmi->ptMinTrackSize.y = MulDiv(520, dpi, 96);
        return 0;
    }

    case WM_CTLCOLOREDIT:
    case WM_CTLCOLORSTATIC: {
        HDC hdc = reinterpret_cast<HDC>(wParam);
        SetTextColor(hdc, RGB(244, 244, 245));
        SetBkColor(hdc, RGB(12, 13, 16));
        return reinterpret_cast<LRESULT>(g_app.m_hDarkInputBrush);
    }

    case WM_CTLCOLORLISTBOX: {
        HDC hdc = reinterpret_cast<HDC>(wParam);
        SetTextColor(hdc, RGB(228, 228, 231));
        SetBkColor(hdc, RGB(12, 13, 16));
        return reinterpret_cast<LRESULT>(g_app.m_hDarkListBrush);
    }

    case WM_MEASUREITEM: {
        auto* mis = reinterpret_cast<MEASUREITEMSTRUCT*>(lParam);
        if (mis->CtlID == IDC_LIST_HOSTS) {
            mis->itemHeight = MulDiv(26, GetDpiForWindow(hwnd), 96);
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

            HBRUSH bgBrush = CreateSolidBrush(selected ? RGB(24, 28, 36) : RGB(12, 13, 16));
            FillRect(hdc, &r, bgBrush);
            DeleteObject(bgBrush);

            if (dis->itemID != static_cast<UINT>(-1)) {
                LRESULT len = SendMessageW(g_app.m_listHosts, LB_GETTEXTLEN, dis->itemID, 0);
                if (len > 0 && len < 512) {
                    std::wstring itemText(static_cast<size_t>(len), L'\0');
                    SendMessageW(g_app.m_listHosts, LB_GETTEXT, dis->itemID, reinterpret_cast<LPARAM>(itemText.data()));

                    if (selected) {
                        HBRUSH barBrush = CreateSolidBrush(RGB(37, 99, 235));
                        RECT bar = { r.left, r.top + 2, r.left + 2, r.bottom - 2 };
                        FillRect(hdc, &bar, barBrush);
                        DeleteObject(barBrush);
                    }

                    SetBkMode(hdc, TRANSPARENT);
                    SetTextColor(hdc, selected ? RGB(244, 244, 245) : RGB(161, 161, 170));
                    HGDIOBJ oldFont = SelectObject(hdc, g_app.m_hMonoFont);
                    RECT txtRc = { r.left + 10, r.top, r.right - 8, r.bottom };
                    DrawTextW(hdc, itemText.c_str(), static_cast<int>(itemText.size()), &txtRc,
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
        if (reinterpret_cast<HWND>(wParam) == hwnd && LOWORD(lParam) == HTCLIENT) {
            POINT pt = {};
            GetCursorPos(&pt);
            ScreenToClient(hwnd, &pt);
            if (g_app.HitTestMainButton(pt) != -1) {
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
        int hit = g_app.HitTestMainButton(pt);
        if (hit != g_app.m_hoveredBtnId) {
            g_app.m_hoveredBtnId = hit;
            InvalidateRect(hwnd, nullptr, FALSE);
        }
        return 0;
    }

    case WM_MOUSELEAVE:
        g_app.m_trackingMouse = false;
        if (g_app.m_hoveredBtnId != -1) {
            g_app.m_hoveredBtnId = -1;
            InvalidateRect(hwnd, nullptr, FALSE);
        }
        return 0;

    case WM_LBUTTONDOWN: {
        POINT pt = { GET_X_LPARAM(lParam), GET_Y_LPARAM(lParam) };
        int hit = g_app.HitTestMainButton(pt);
        g_app.m_hoveredBtnId = hit;
        if (hit != -1) {
            g_app.m_pressedBtnId = hit;
            SetCapture(hwnd);
            InvalidateRect(hwnd, nullptr, FALSE);
            return 0;
        }
        SetFocus(hwnd);
        InvalidateRect(hwnd, nullptr, FALSE);
        return 0;
    }

    case WM_LBUTTONUP: {
        POINT pt = { GET_X_LPARAM(lParam), GET_Y_LPARAM(lParam) };
        int releaseHit = g_app.HitTestMainButton(pt);
        int pressed = g_app.m_pressedBtnId;
        g_app.m_pressedBtnId = -1;
        g_app.m_hoveredBtnId = releaseHit;
        if (GetCapture() == hwnd) ReleaseCapture();
        InvalidateRect(hwnd, nullptr, FALSE);

        if (pressed != -1 && pressed == releaseHit) {
            g_app.OnMainCanvasButtonClick(pressed);
        }
        return 0;
    }

    case WM_CAPTURECHANGED:
        if (g_app.m_pressedBtnId != -1) {
            g_app.m_pressedBtnId = -1;
            InvalidateRect(hwnd, nullptr, FALSE);
        }
        return 0;

    case WM_SIZE:
        if (wParam == SIZE_MINIMIZED) {
            g_app.m_mainCanvas.ReleaseRenderTarget();
        } else {
            g_app.RelayoutMainWindow();
        }
        return 0;

    case WM_DPICHANGED: {
        g_app.UpdateFontsForDpi(HIWORD(wParam));
        const RECT* suggested = reinterpret_cast<const RECT*>(lParam);
        SetWindowPos(hwnd, nullptr, suggested->left, suggested->top,
                     suggested->right - suggested->left, suggested->bottom - suggested->top,
                     SWP_NOZORDER | SWP_NOACTIVATE);
        g_app.RelayoutMainWindow();
        return 0;
    }

    case WM_TIMER:
        if (wParam == TIMER_TELEMETRY_1HZ) {
            g_app.UpdateViewerTitle();
            if (IsWindowVisible(hwnd) && !IsIconic(hwnd)) {
                InvalidateRect(hwnd, nullptr, FALSE);
            }
        }
        return 0;

    case WM_APP_SESSION_STATE:
        g_app.SyncTelemetryTimer();
        g_app.RefreshButtonVisualStates();
        if (IsWindowVisible(hwnd) && !IsIconic(hwnd)) {
            InvalidateRect(hwnd, nullptr, FALSE);
        }
        return 0;

    case WM_APP_TRAY_ICON: {
        if (lParam == WM_LBUTTONDBLCLK || lParam == WM_LBUTTONUP) {
            g_app.RestoreFromTray();
        } else if (lParam == WM_RBUTTONUP) {
            POINT pt = {};
            GetCursorPos(&pt);
            HMENU hMenu = CreatePopupMenu();
            AppendMenuW(hMenu, MF_STRING, IDM_TRAY_RESTORE, L"Open Console");
            AppendMenuW(hMenu, MF_STRING, IDM_TRAY_CFG_ACCESS, L"Configure Access Settings...");
            if (g_app.m_serverRunning.load()) {
                AppendMenuW(hMenu, MF_STRING, IDM_TRAY_STOP_SRV, L"Disable Host Access...");
            }
            AppendMenuW(hMenu, MF_SEPARATOR, 0, nullptr);
            AppendMenuW(hMenu, MF_STRING, IDM_TRAY_EXIT, L"Exit");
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
        } else if (id == IDM_TRAY_CFG_ACCESS) {
            g_app.RestoreFromTray();
            g_app.RunAccessSettingsModal();
        } else if (id == IDM_TRAY_STOP_SRV) {
            g_app.RestoreFromTray();
            g_app.RequestAuthenticatedDisableHost();
        } else if (id == IDM_TRAY_EXIT) {
            g_app.HandleCloseRequest();
        } else if (id == IDC_LIST_HOSTS && code == LBN_SELCHANGE) {
            int sel = static_cast<int>(SendMessageW(g_app.m_listHosts, LB_GETCURSEL, 0, 0));
            std::lock_guard<std::mutex> lock(g_app.m_hostsMutex);
            if (sel >= 0 && sel < static_cast<int>(g_app.m_discoveredHosts.size())) {
                SetWindowTextW(g_app.m_editCliIp, Utf8ToWide(g_app.m_discoveredHosts[sel].ip).c_str());
                SetWindowTextW(g_app.m_editCliPort, std::to_wstring(g_app.m_discoveredHosts[sel].port).c_str());
            }
            InvalidateRect(hwnd, nullptr, FALSE);
        } else if (id == IDC_LIST_HOSTS && code == LBN_DBLCLK) {
            if (!g_app.m_clientRunning.load()) g_app.ConnectToServer();
        } else if (code == EN_SETFOCUS || code == EN_KILLFOCUS || code == LBN_SETFOCUS || code == LBN_KILLFOCUS) {
            InvalidateRect(hwnd, nullptr, FALSE);
        }
        return 0;
    }

    case WM_CLIPBOARDUPDATE:
        g_app.BroadcastLocalClipboardChange();
        return 0;

    case WM_APP_UPDATE_UI:
        g_app.RefreshButtonVisualStates();
        if (IsWindowVisible(hwnd) && !IsIconic(hwnd)) {
            InvalidateRect(hwnd, nullptr, FALSE);
        }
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
            oss << std::left << std::setw(18) << h.name.substr(0, 17)
                << " " << std::setw(16) << h.ip << ":" << std::setw(5) << h.port
                << "  " << h.width << "x" << h.height;
            std::wstring ws = Utf8ToWide(oss.str());
            SendMessageW(g_app.m_listHosts, LB_ADDSTRING, 0, reinterpret_cast<LPARAM>(ws.c_str()));
        }
        if (!g_app.m_discoveredHosts.empty()) {
            SendMessageW(g_app.m_listHosts, LB_SETCURSEL, 0, 0);
            SetWindowTextW(g_app.m_editCliIp, Utf8ToWide(g_app.m_discoveredHosts[0].ip).c_str());
            SetWindowTextW(g_app.m_editCliPort, std::to_wstring(g_app.m_discoveredHosts[0].port).c_str());
        }
        InvalidateRect(hwnd, nullptr, FALSE);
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
        if (g_app.m_telemetryTimerActive) {
            KillTimer(hwnd, TIMER_TELEMETRY_1HZ);
            g_app.m_telemetryTimerActive = false;
        }
        RemoveClipboardFormatListener(hwnd);
        g_app.RemoveTrayIcon();
        g_app.DisconnectClient();
        g_app.StopHostListener();
        g_app.m_mainCanvas.Destroy();
        if (g_app.m_hEditFont) DeleteObject(g_app.m_hEditFont);
        if (g_app.m_hMonoFont) DeleteObject(g_app.m_hMonoFont);
        if (g_app.m_hDarkInputBrush) DeleteObject(g_app.m_hDarkInputBrush);
        if (g_app.m_hDarkListBrush)  DeleteObject(g_app.m_hDarkListBrush);
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE, LPWSTR lpCmdLine, int nCmdShow) {
    std::wstring cmdArgs = lpCmdLine ? lpCmdLine : L"";
    bool startMinimized = (cmdArgs.find(L"--minimized") != std::wstring::npos);

    SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);

    WSADATA wsa = {};
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return 1;
    CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);

#if RADMIN_HAS_SDL3
    SDL_Init(SDL_INIT_VIDEO | SDL_INIT_EVENTS);
#endif

    auto RegisterStudioWindowClass = [&](LPCWSTR className, WNDPROC wndProc, HBRUSH bgBrush) {
        WNDCLASSEXW wc = { sizeof(WNDCLASSEXW) };
        wc.style = CS_HREDRAW | CS_VREDRAW; // Strict anti-slop: zero CS_DROPSHADOW
        wc.lpfnWndProc = wndProc;
        wc.hInstance = hInstance;
        wc.hIcon = LoadIconW(nullptr, IDI_APPLICATION);
        wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
        wc.hbrBackground = bgBrush;
        wc.lpszClassName = className;
        RegisterClassExW(&wc);
    };

    RegisterStudioWindowClass(L"RadminUltraRD_Main",        MainWndProc,        nullptr);
    RegisterStudioWindowClass(L"RadminUltraRD_PinModal",    ModalPinWndProc,    nullptr);
    RegisterStudioWindowClass(L"RadminUltraRD_AccessModal", AccessModalWndProc, nullptr);
    RegisterStudioWindowClass(L"RadminUltraRD_Viewer",      ViewerWndProc,      static_cast<HBRUSH>(GetStockObject(BLACK_BRUSH)));

    RECT workArea = {};
    SystemParametersInfoW(SPI_GETWORKAREA, 0, &workArea, 0);
    int screenW = workArea.right - workArea.left;
    int screenH = workArea.bottom - workArea.top;

    UINT dpi = GetDpiForSystem();
    int initW = std::min(screenW - 40, MulDiv(980, dpi, 96));
    int initH = std::min(screenH - 40, MulDiv(560, dpi, 96));
    int initX = workArea.left + (screenW - initW) / 2;
    int initY = workArea.top + (screenH - initH) / 2;

    g_app.m_hwndViewer = CreateWindowExW(
        WS_EX_ACCEPTFILES, L"RadminUltraRD_Viewer", L"Radmin Ultra RD Viewer",
        WS_OVERLAPPEDWINDOW, CW_USEDEFAULT, CW_USEDEFAULT, 1280, 720,
        nullptr, nullptr, hInstance, nullptr);
    DragAcceptFiles(g_app.m_hwndViewer, TRUE);
    ApplyWindowDarkChrome(g_app.m_hwndViewer, false);

    HWND hwndMain = CreateWindowExW(
        0, L"RadminUltraRD_Main",
        L"Radmin Ultra RD",
        WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN,
        initX, initY, initW, initH,
        nullptr, nullptr, hInstance, nullptr);

    g_app.m_hKeyboardHook = SetWindowsHookExW(WH_KEYBOARD_LL, LowLevelKeyboardProc, hInstance, 0);

    // Load DPAPI config if present: start protected listener ONLY when Host Access was explicitly enabled
    g_app.LoadPersistentConfigIntoState();
    bool startHost = false;
    {
        std::lock_guard<std::mutex> lock(g_app.m_configMutex);
        startHost = g_app.m_configLoaded && (g_app.m_config.hostAccessEnabled != 0);
    }
    if (startHost) {
        g_app.StartHostListener();
    }

    if (startMinimized) {
        g_app.ShowInTray(true);
    } else {
        g_app.ShowInTray(false);
        ShowWindow(hwndMain, nCmdShow);
        UpdateWindow(hwndMain);
        EmptyWorkingSet(GetCurrentProcess());
    }

    HWND tabControls[] = {
        g_app.m_listHosts, g_app.m_editCliIp, g_app.m_editCliPort, g_app.m_editCliPass
    };

    auto DispatchWin32Msg = [&](MSG& msg) -> bool {
        if (msg.message == WM_QUIT) return false;
        if (msg.message == WM_KEYDOWN && msg.wParam == VK_TAB) {
            HWND cur = GetFocus();
            for (int i = 0; i < static_cast<int>(_countof(tabControls)); ++i) {
                if (cur == tabControls[i]) {
                    int step = (GetKeyState(VK_SHIFT) & 0x8000) ? -1 : 1;
                    int next = (i + step + static_cast<int>(_countof(tabControls))) % static_cast<int>(_countof(tabControls));
                    SetFocus(tabControls[next]);
                    return true;
                }
            }
        }
        if (msg.message == WM_KEYDOWN && msg.wParam == VK_RETURN) {
            HWND cur = GetFocus();
            if (cur == g_app.m_editCliIp || cur == g_app.m_editCliPort || cur == g_app.m_editCliPass) {
                if (!g_app.m_clientRunning.load()) g_app.ConnectToServer();
                return true;
            }
        }
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
        return true;
    };

    // Strictly blocking event-driven UI loop (~0% CPU when idle, zero polling timers)
    int exitCode = 0;
#if RADMIN_HAS_SDL3
    SDL_Event sdlEv = {};
    MSG msg = {};
    bool running = true;
    while (running && SDL_WaitEvent(&sdlEv)) {
        if (sdlEv.type == SDL_EVENT_QUIT) break;
        while (PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE)) {
            if (!DispatchWin32Msg(msg)) {
                exitCode = static_cast<int>(msg.wParam);
                running = false;
                break;
            }
        }
    }
#else
    MSG msg = {};
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        if (!DispatchWin32Msg(msg)) break;
    }
    exitCode = static_cast<int>(msg.wParam);
#endif

    if (g_app.m_hKeyboardHook) UnhookWindowsHookEx(g_app.m_hKeyboardHook);
#if RADMIN_HAS_SDL3
    SDL_Quit();
#endif
    CoUninitialize();
    WSACleanup();
    return exitCode;
}
