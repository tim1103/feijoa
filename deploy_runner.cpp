#define UNICODE
#define _UNICODE
#define _WIN32_WINNT 0x0600

#include <windows.h>
#include <shlwapi.h>
#include <shlobj.h>
#include <objbase.h>
#include <shobjidl.h>
#include <sddl.h>
#include <aclapi.h>
#include <cstdarg>
#include <cstdint>
#include <cwchar>
#include <cstring>
#include <string>
#include <vector>

// ---------------------------------------------------------------------------
// 自包含 MD5 实现（用于 UserChoice Hash，算法参考 Firefox gecko / PS-SFTA）
// ---------------------------------------------------------------------------
struct Md5Ctx {
    uint32_t state[4];
    uint64_t count;
    unsigned char buf[64];
};

static const uint32_t MD5_K[64] = {
    0xd76aa478u,0xe8c7b756u,0x242070dbu,0xc1bdceeeu,0xf57c0fafu,0x4787c62au,0xa8304613u,0xfd469501u,
    0x698098d8u,0x8b44f7afu,0xffff5bb1u,0x895cd7beu,0x6b901122u,0xfd987193u,0xa679438eu,0x49b40821u,
    0xf61e2562u,0xc040b340u,0x265e5a51u,0xe9b6c7aau,0xd62f105du,0x02441453u,0xd8a1e681u,0xe7d3fbc8u,
    0x21e1cde6u,0xc33707d6u,0xf4d50d87u,0x455a14edu,0xa9e3e905u,0xfcefa3f8u,0x676f02d9u,0x8d2a4c8au,
    0xfffa3942u,0x8771f681u,0x6d9d6122u,0xfde5380cu,0xa4beea44u,0x4bdecfa9u,0xf6bb4b60u,0xbebfbc70u,
    0x289b7ec6u,0xeaa127fau,0xd4ef3085u,0x04881d05u,0xd9d4d039u,0xe6db99e5u,0x1fa27cf8u,0xc4ac5665u,
    0xf4292244u,0x432aff97u,0xab9423a7u,0xfc93a039u,0x655b59c3u,0x8f0ccc92u,0xffeff47du,0x85845dd1u,
    0x6fa87e4fu,0xfe2ce6e0u,0xa3014314u,0x4e0811a1u,0xf7537e82u,0xbd3af235u,0x2ad7d2bbu,0xeb86d391u};
static const int MD5_S[64] = {
    7,12,17,22,7,12,17,22,7,12,17,22,7,12,17,22,
    5,9,14,20,5,9,14,20,5,9,14,20,5,9,14,20,
    4,11,16,23,4,11,16,23,4,11,16,23,4,11,16,23,
    6,10,15,21,6,10,15,21,6,10,15,21,6,10,15,21};

static inline uint32_t MD5_ROTL(uint32_t x, int c) { return (x << c) | (x >> (32 - c)); }

static void Md5Transform(uint32_t state[4], const unsigned char block[64])
{
    uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
    uint32_t m[16];
    for (int i = 0; i < 16; ++i)
        m[i] = (uint32_t)block[i*4] | ((uint32_t)block[i*4+1] << 8) |
               ((uint32_t)block[i*4+2] << 16) | ((uint32_t)block[i*4+3] << 24);
    for (int i = 0; i < 64; ++i)
    {
        uint32_t f; int g;
        if (i < 16)      { f = (b & c) | (~b & d);      g = i; }
        else if (i < 32) { f = (d & b) | (~d & c);      g = (5*i + 1) % 16; }
        else if (i < 48) { f = b ^ c ^ d;               g = (3*i + 5) % 16; }
        else             { f = c ^ (b | ~d);            g = (7*i) % 16; }
        uint32_t tmp = d;
        d = c; c = b;
        b = b + MD5_ROTL(a + f + MD5_K[i] + m[g], MD5_S[i]);
        a = tmp;
    }
    state[0] += a; state[1] += b; state[2] += c; state[3] += d;
}

static void Md5Init(Md5Ctx* ctx)
{
    ctx->state[0] = 0x67452301u; ctx->state[1] = 0xefcdab89u;
    ctx->state[2] = 0x98badcfeu; ctx->state[3] = 0x10325476u;
    ctx->count = 0;
}

static void Md5Update(Md5Ctx* ctx, const unsigned char* data, size_t len)
{
    size_t i = 0;
    ctx->count += len;
    while (i < len)
    {
        size_t n = 64 - ((size_t)(ctx->count - len) + i) % 64;
        if (n > len - i) n = len - i;
        memcpy(ctx->buf + ((size_t)(ctx->count - len) + i) % 64, data + i, n);
        i += n;
        if (((size_t)(ctx->count - len) + i) % 64 == 0)
            Md5Transform(ctx->state, ctx->buf);
    }
}

static void Md5Final(Md5Ctx* ctx, unsigned char out[16])
{
    uint64_t bitLen = ctx->count * 8;
    size_t idx = (size_t)(ctx->count % 64);
    ctx->buf[idx++] = 0x80;
    if (idx > 56)
    {
        while (idx < 64) ctx->buf[idx++] = 0;
        Md5Transform(ctx->state, ctx->buf);
        idx = 0;
    }
    while (idx < 56) ctx->buf[idx++] = 0;
    for (int i = 0; i < 8; ++i) ctx->buf[56+i] = (unsigned char)(bitLen >> (8*i));
    Md5Transform(ctx->state, ctx->buf);
    for (int i = 0; i < 4; ++i)
        for (int j = 0; j < 4; ++j)
            out[i*4+j] = (unsigned char)(ctx->state[i] >> (8*j));
}

static void Md5Digest(const unsigned char* data, size_t len, unsigned char out[16])
{
    Md5Ctx ctx; Md5Init(&ctx); Md5Update(&ctx, data, len); Md5Final(&ctx, out);
}

// ---------------------------------------------------------------------------
// Base64 编码（自包含）
// ---------------------------------------------------------------------------
static std::wstring Base64Encode(const unsigned char* data, size_t len)
{
    static const char tbl[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::wstring out;
    for (size_t i = 0; i < len; i += 3)
    {
        unsigned char b0 = data[i];
        unsigned char b1 = (i+1 < len) ? data[i+1] : 0;
        unsigned char b2 = (i+2 < len) ? data[i+2] : 0;
        unsigned char e0 = b0 >> 2;
        unsigned char e1 = ((b0 & 0x03) << 4) | (b1 >> 4);
        unsigned char e2 = ((b1 & 0x0f) << 2) | (b2 >> 6);
        unsigned char e3 = b2 & 0x3f;
        out += (wchar_t)tbl[e0];
        out += (wchar_t)tbl[e1];
        out += (i+1 < len) ? (wchar_t)tbl[e2] : L'=';
        out += (i+2 < len) ? (wchar_t)tbl[e3] : L'=';
    }
    return out;
}

// ---------------------------------------------------------------------------
// UserChoice Hash（逐行对应 Firefox gecko 的 HashString，已用 PS-SFTA 验证）
// ---------------------------------------------------------------------------
static inline uint32_t WordSwap32(uint32_t v) { return (v >> 16) | (v << 16); }

static std::wstring UserChoiceHash(const wchar_t* inputString)
{
    const unsigned char* inputBytes = reinterpret_cast<const unsigned char*>(inputString);
    int inputByteCount = (int)((wcslen(inputString) + 1) * sizeof(wchar_t));
    int blockCount = inputByteCount / 8;
    if (blockCount <= 0) return L"";

    unsigned char md5[16];
    Md5Digest(inputBytes, (size_t)inputByteCount, md5);
    uint32_t md5d[4];
    memcpy(md5d, md5, 16);

    const uint32_t C0s[2][5] = {
        {md5d[0]|1u, 0xCF98B111u, 0x87085B9Fu, 0x12CEB96Du, 0x257E1D83u},
        {md5d[1]|1u, 0xA27416F5u, 0xD38396FFu, 0x7C932B89u, 0xBFA49F69u}};
    const uint32_t C1s[2][5] = {
        {md5d[0]|1u, 0xEF0569FBu, 0x689B6B9Fu, 0x79F8A395u, 0xC3EFEA97u},
        {md5d[1]|1u, 0xC31713DBu, 0xDDCD1F0Fu, 0x59C3AF2Du, 0x35BD1EC9u}};

    uint32_t h0 = 0, h1 = 0, h0Acc = 0, h1Acc = 0;
    for (int i = 0; i < blockCount; ++i)
    {
        for (int j = 0; j < 2; ++j)
        {
            uint32_t input;
            memcpy(&input, &inputBytes[(i*2 + j) * 4], 4);
            const uint32_t* C0 = C0s[j];
            const uint32_t* C1 = C1s[j];

            h0 += input;
            h0 *= C0[0];
            h0 = WordSwap32(h0) * C0[1];
            h0 = WordSwap32(h0) * C0[2];
            h0 = WordSwap32(h0) * C0[3];
            h0 = WordSwap32(h0) * C0[4];
            h0Acc += h0;

            h1 += input;
            h1 = WordSwap32(h1) * C1[1] + h1 * C1[0];
            h1 = (h1 >> 16) * C1[2] + h1 * C1[3];
            h1 = WordSwap32(h1) * C1[4] + h1;
            h1Acc += h1;
        }
    }
    uint32_t hash[2] = {h0 ^ h1, h0Acc ^ h1Acc};
    return Base64Encode(reinterpret_cast<const unsigned char*>(hash), 8);
}

// ---------------------------------------------------------------------------
// 主窗口句柄（提前声明，供工作线程在部署完成时通知主线程退出）
// ---------------------------------------------------------------------------
static HWND g_hwnd = NULL;

// ---------------------------------------------------------------------------
// 全局日志句柄：同目录 run-log.txt (UTF-16LE with BOM)
// ---------------------------------------------------------------------------
static HANDLE g_log = INVALID_HANDLE_VALUE;
static CRITICAL_SECTION g_logCs;
static bool g_logCsReady = false;

static std::wstring GetExeDir()
{
    wchar_t path[MAX_PATH] = {0};
    GetModuleFileNameW(NULL, path, MAX_PATH);
    std::wstring s(path);
    size_t p = s.find_last_of(L"\\/");
    return (p == std::wstring::npos) ? s : s.substr(0, p);
}

static bool InitLog(const std::wstring& dir)
{
    std::wstring file = dir + L"\\run-log.txt";
    g_log = CreateFileW(file.c_str(), GENERIC_WRITE,
                        FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                        OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (g_log == INVALID_HANDLE_VALUE)
        return false;

    LARGE_INTEGER sz;
    sz.QuadPart = 0;
    GetFileSizeEx(g_log, &sz);
    if (sz.QuadPart == 0)
    {
        const BYTE bom[2] = {0xFF, 0xFE}; // UTF-16LE BOM
        DWORD w = 0;
        WriteFile(g_log, bom, 2, &w, NULL);
    }
    SetFilePointer(g_log, 0, NULL, FILE_END);
    InitializeCriticalSection(&g_logCs);   // 工作线程/UI 线程共用日志
    g_logCsReady = true;
    return true;
}

static void Log(const wchar_t* level, const wchar_t* fmt, ...)
{
    if (g_log == INVALID_HANDLE_VALUE)
        return;

    SYSTEMTIME st;
    GetLocalTime(&st);
    wchar_t head[128];
    swprintf(head, 128, L"[%04d-%02d-%02d %02d:%02d:%02d][%ls] ",
             st.wYear, st.wMonth, st.wDay,
             st.wHour, st.wMinute, st.wSecond, level);

    wchar_t body[4096];
    va_list ap;
    va_start(ap, fmt);
    vswprintf(body, 4096, fmt, ap);
    va_end(ap);

    std::wstring line(head);
    line += body;
    line += L"\r\n";

    if (g_logCsReady) EnterCriticalSection(&g_logCs);
    DWORD w = 0;
    SetFilePointer(g_log, 0, NULL, FILE_END);
    WriteFile(g_log, line.c_str(), (DWORD)(line.size() * sizeof(wchar_t)), &w, NULL);
    if (g_logCsReady) LeaveCriticalSection(&g_logCs);
}

static void CloseLog()
{
    if (g_log != INVALID_HANDLE_VALUE)
    {
        CloseHandle(g_log);
        g_log = INVALID_HANDLE_VALUE;
    }
    if (g_logCsReady)
    {
        DeleteCriticalSection(&g_logCs);
        g_logCsReady = false;
    }
}

// ---------------------------------------------------------------------------
// 辅助函数
// ---------------------------------------------------------------------------
static bool IsAdmin()
{
    SID_IDENTIFIER_AUTHORITY nt = SECURITY_NT_AUTHORITY;
    PSID sid = NULL;
    if (!AllocateAndInitializeSid(&nt, 2, SECURITY_BUILTIN_DOMAIN_RID,
                                  DOMAIN_ALIAS_RID_ADMINS,
                                  0, 0, 0, 0, 0, 0, &sid))
        return false;
    BOOL member = FALSE;
    CheckTokenMembership(NULL, sid, &member);
    FreeSid(sid);
    return member == TRUE;
}

static std::wstring GetFolder(int csidl)
{
    wchar_t p[MAX_PATH] = {0};
    if (SUCCEEDED(SHGetFolderPathW(NULL, csidl, NULL, SHGFP_TYPE_CURRENT, p)))
        return std::wstring(p);
    return L"";
}

// 后台启动进程，不等待，隐藏窗口
static bool RunHidden(const std::wstring& cmdline)
{
    STARTUPINFOW si;
    ZeroMemory(&si, sizeof(si));
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;

    PROCESS_INFORMATION pi;
    ZeroMemory(&pi, sizeof(pi));

    std::vector<wchar_t> buf(cmdline.begin(), cmdline.end());
    buf.push_back(L'\0');

    BOOL ok = CreateProcessW(NULL, buf.data(), NULL, NULL, FALSE,
                             CREATE_NO_WINDOW, NULL, NULL, &si, &pi);
    if (!ok)
        return false;
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    return true;
}

// 启动进程并等待其执行完毕，隐藏窗口；返回退出码
static bool RunWaitHidden(const std::wstring& cmdline, DWORD& exitCodeOut, DWORD& errOut)
{
    STARTUPINFOW si;
    ZeroMemory(&si, sizeof(si));
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;

    PROCESS_INFORMATION pi;
    ZeroMemory(&pi, sizeof(pi));

    std::vector<wchar_t> buf(cmdline.begin(), cmdline.end());
    buf.push_back(L'\0');

    BOOL ok = CreateProcessW(NULL, buf.data(), NULL, NULL, FALSE,
                             CREATE_NO_WINDOW, NULL, NULL, &si, &pi);
    if (!ok)
    {
        errOut = GetLastError();
        return false;
    }
    WaitForSingleObject(pi.hProcess, INFINITE);
    GetExitCodeProcess(pi.hProcess, &exitCodeOut);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return true;
}

// 用 COM IShellLink 创建 .lnk（无窗口）
static bool CreateEdgeShortcut(const std::wstring& desktop,
                               const std::wstring& edgePath,
                               std::wstring& lnkPathOut)
{
    lnkPathOut = desktop + L"\\Microsoft Edge.lnk";
    CoInitialize(NULL);

    IShellLinkW* link = NULL;
    HRESULT hr = CoCreateInstance(CLSID_ShellLink, NULL, CLSCTX_INPROC_SERVER,
                                  IID_IShellLinkW, (void**)&link);
    if (FAILED(hr))
    {
        CoUninitialize();
        return false;
    }
    link->SetPath(edgePath.c_str());
    link->SetDescription(L"Microsoft Edge");

    IPersistFile* pf = NULL;
    hr = link->QueryInterface(IID_IPersistFile, (void**)&pf);
    if (SUCCEEDED(hr))
    {
        hr = pf->Save(lnkPathOut.c_str(), FALSE);
        pf->Release();
    }
    link->Release();
    CoUninitialize();
    return SUCCEEDED(hr);
}

// ---------------------------------------------------------------------------
// 设置 UserChoice 文件关联（.html / .htm -> MSEdgeHTM），完全静默
// ---------------------------------------------------------------------------
static bool GetCurrentUserSid(std::wstring& sidOut)
{
    HANDLE tok = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok))
        return false;
    DWORD size = 0;
    GetTokenInformation(tok, TokenUser, NULL, 0, &size);
    std::vector<BYTE> buf(size);
    if (!GetTokenInformation(tok, TokenUser, buf.data(), size, &size))
    {
        CloseHandle(tok);
        return false;
    }
    CloseHandle(tok);
    PTOKEN_USER tu = reinterpret_cast<PTOKEN_USER>(buf.data());
    wchar_t* sidStr = NULL;
    if (!ConvertSidToStringSidW(tu->User.Sid, &sidStr))
        return false;
    sidOut = sidStr;
    LocalFree(sidStr);
    return true;
}

// 启用管理员令牌中默认禁用的特权（夺取所有权/恢复所需）
static bool EnablePrivilege(const wchar_t* privName)
{
    HANDLE tok = NULL;
    if (!OpenProcessToken(GetCurrentProcess(),
                          TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok))
        return false;
    TOKEN_PRIVILEGES tp = {0};
    tp.PrivilegeCount = 1;
    if (!LookupPrivilegeValueW(NULL, privName, &tp.Privileges[0].Luid))
    {
        CloseHandle(tok);
        return false;
    }
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    BOOL ok = AdjustTokenPrivileges(tok, FALSE, &tp, sizeof(tp), NULL, NULL);
    DWORD err = GetLastError();
    CloseHandle(tok);
    return ok && err == ERROR_SUCCESS;
}

// 检测 UCPD.sys（User Choice Protection Driver）是否存在，便于诊断
static bool IsUcpdPresent()
{
    return PathFileExistsW(L"C:\\Windows\\System32\\drivers\\UCPD.sys") ||
           PathFileExistsW(L"C:\\Windows\\System32\\DriverStore\\FileRepository\\ucpd.sys");
}

// 把指定键的 DACL 重置为：当前用户 + SYSTEM + Administrators 完全控制，
// 并清掉所有 Deny ACE。SetEntriesInAcl 从 NULL 建新 ACL，天然丢弃旧的 Deny 规则。
static bool ResetDaclToFullControl(HKEY hKey, const std::wstring& userSid,
                                   std::wstring& detail)
{
    PSID pUser = NULL, pSystem = NULL, pAdmins = NULL;
    bool conv = ConvertStringSidToSidW(userSid.c_str(), &pUser) &&
                ConvertStringSidToSidW(L"S-1-5-18", &pSystem) &&
                ConvertStringSidToSidW(L"S-1-5-32-544", &pAdmins);
    if (!conv)
    {
        detail = L"SID 转换失败";
        if (pUser) LocalFree(pUser);
        if (pSystem) LocalFree(pSystem);
        if (pAdmins) LocalFree(pAdmins);
        return false;
    }

    EXPLICIT_ACCESS ea[3];
    ZeroMemory(ea, sizeof(ea));
    ea[0].grfAccessPermissions = KEY_ALL_ACCESS;
    ea[0].grfAccessMode = SET_ACCESS;
    ea[0].grfInheritance = NO_INHERITANCE;
    ea[0].Trustee.TrusteeForm = TRUSTEE_IS_SID;
    ea[0].Trustee.TrusteeType = TRUSTEE_IS_USER;
    ea[0].Trustee.ptstrName = reinterpret_cast<LPWSTR>(pUser);

    ea[1].grfAccessPermissions = KEY_ALL_ACCESS;
    ea[1].grfAccessMode = SET_ACCESS;
    ea[1].grfInheritance = NO_INHERITANCE;
    ea[1].Trustee.TrusteeForm = TRUSTEE_IS_SID;
    ea[1].Trustee.TrusteeType = TRUSTEE_IS_WELL_KNOWN_GROUP;
    ea[1].Trustee.ptstrName = reinterpret_cast<LPWSTR>(pSystem);

    ea[2].grfAccessPermissions = KEY_ALL_ACCESS;
    ea[2].grfAccessMode = SET_ACCESS;
    ea[2].grfInheritance = NO_INHERITANCE;
    ea[2].Trustee.TrusteeForm = TRUSTEE_IS_SID;
    ea[2].Trustee.TrusteeType = TRUSTEE_IS_GROUP;
    ea[2].Trustee.ptstrName = reinterpret_cast<LPWSTR>(pAdmins);

    PACL pNewAcl = NULL;
    DWORD r = SetEntriesInAcl(3, ea, NULL, &pNewAcl);
    if (r != ERROR_SUCCESS)
    {
        detail = L"SetEntriesInAcl 失败(err=" + std::to_wstring(r) + L")";
        LocalFree(pUser); LocalFree(pSystem); LocalFree(pAdmins);
        return false;
    }

    SECURITY_DESCRIPTOR sd;
    InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION);
    SetSecurityDescriptorDacl(&sd, TRUE, pNewAcl, FALSE);
    r = RegSetKeySecurity(hKey, DACL_SECURITY_INFORMATION, &sd);

    LocalFree(pNewAcl);
    LocalFree(pUser); LocalFree(pSystem); LocalFree(pAdmins);
    if (r != ERROR_SUCCESS)
        detail = L"RegSetKeySecurity(DACL) 失败(err=" + std::to_wstring(r) + L")";
    return r == ERROR_SUCCESS;
}

// 夺取键的所有权并赋予完全控制。当所有者是 SYSTEM/TrustedInstaller 时，
// 普通管理员连删除都会被拒(err=5)；必须先启用夺取所有权特权再改所有者与 DACL。
static bool TakeOwnershipAndGrantFull(const std::wstring& subKey,
                                      const std::wstring& userSid,
                                      std::wstring& detail)
{
    bool takeOk = EnablePrivilege(SE_TAKE_OWNERSHIP_NAME);
    bool restoreOk = EnablePrivilege(SE_RESTORE_NAME);
    detail = L"特权: 夺取所有权=";
    detail += takeOk ? L"开" : L"关";
    detail += L", 恢复=";
    detail += restoreOk ? L"开" : L"关";

    PSID pUser = NULL;
    if (!ConvertStringSidToSidW(userSid.c_str(), &pUser))
    {
        detail += L"; SID 转换失败";
        return false;
    }

    // 1) 用 WRITE_OWNER 打开（已有键）或创建（不存在的键）
    HKEY hKey = NULL;
    LONG r = RegOpenKeyExW(HKEY_CURRENT_USER, subKey.c_str(), 0, WRITE_OWNER, &hKey);
    if (r != ERROR_SUCCESS)
    {
        r = RegCreateKeyExW(HKEY_CURRENT_USER, subKey.c_str(), 0, NULL,
                            REG_OPTION_NON_VOLATILE, WRITE_OWNER, NULL, &hKey, NULL);
    }
    if (r != ERROR_SUCCESS)
    {
        detail += L"; WRITE_OWNER 打开/创建失败(err=" + std::to_wstring(r) + L")";
        LocalFree(pUser);
        return false;
    }

    // 2) 把所有者改为当前用户
    SECURITY_DESCRIPTOR ownerSd;
    InitializeSecurityDescriptor(&ownerSd, SECURITY_DESCRIPTOR_REVISION);
    SetSecurityDescriptorOwner(&ownerSd, pUser, FALSE);
    r = RegSetKeySecurity(hKey, OWNER_SECURITY_INFORMATION, &ownerSd);
    RegCloseKey(hKey);
    if (r != ERROR_SUCCESS)
    {
        detail += L"; 修改所有者失败(err=" + std::to_wstring(r) + L")";
        LocalFree(pUser);
        return false;
    }
    detail += L"; 所有者已改为当前用户";

    // 3) 以 WRITE_DAC 重开并重设 DACL（拿到所有权后即具备此权限）
    r = RegOpenKeyExW(HKEY_CURRENT_USER, subKey.c_str(), 0,
                      READ_CONTROL | WRITE_DAC, &hKey);
    if (r != ERROR_SUCCESS)
    {
        detail += L"; WRITE_DAC 重开失败(err=" + std::to_wstring(r) + L")";
        LocalFree(pUser);
        return false;
    }
    std::wstring daclDetail;
    bool daclOk = ResetDaclToFullControl(hKey, userSid, daclDetail);
    RegCloseKey(hKey);
    LocalFree(pUser);

    detail += L"; 重设DACL=";
    detail += daclOk ? L"成功" : (L"失败(" + daclDetail + L")");
    return daclOk;
}

// 清除指定注册表键上"针对当前用户 SID"的 Deny ACE。
// Windows 会在 UserChoice 键上放置 Deny 规则阻止程序修改关联，
// 即使以管理员运行，只要 ACE 匹配当前用户 SID，创建/写值就会被拒绝。
// 参考 PS-SFTA 的 Clear-CurrentUserDenyRules 实现。
static bool ClearCurrentUserDenyAce(HKEY hKey, const std::wstring& sidText,
                                    int& removedCount)
{
    removedCount = 0;
    PSID pSid = NULL;
    if (!ConvertStringSidToSidW(sidText.c_str(), &pSid))
        return false;

    DWORD len = 0;
    LONG r = RegGetKeySecurity(hKey, DACL_SECURITY_INFORMATION, NULL, &len);
    if (r != ERROR_INSUFFICIENT_BUFFER)
    {
        LocalFree(pSid);
        return false;
    }

    std::vector<BYTE> buf(len);
    PSECURITY_DESCRIPTOR psd = reinterpret_cast<PSECURITY_DESCRIPTOR>(buf.data());
    r = RegGetKeySecurity(hKey, DACL_SECURITY_INFORMATION, psd, &len);
    if (r != ERROR_SUCCESS)
    {
        LocalFree(pSid);
        return false;
    }

    PACL pAcl = NULL;
    BOOL aclPresent = FALSE, aclDefaulted = FALSE;
    if (!GetSecurityDescriptorDacl(psd, &aclPresent, &pAcl, &aclDefaulted) ||
        !aclPresent || !pAcl)
    {
        LocalFree(pSid);
        return false;
    }

    // 从后往前删除，避免索引变化影响遍历
    for (WORD i = pAcl->AceCount; i > 0; --i)
    {
        PACE_HEADER pAce = NULL;
        if (!GetAce(pAcl, i - 1, reinterpret_cast<LPVOID*>(&pAce)))
            continue;

        PSID aceSid = NULL;
        if (pAce->AceType == ACCESS_DENIED_ACE_TYPE)
            aceSid = reinterpret_cast<PSID>(&reinterpret_cast<PACCESS_DENIED_ACE>(pAce)->SidStart);
        else if (pAce->AceType == ACCESS_DENIED_OBJECT_ACE_TYPE)
            aceSid = reinterpret_cast<PSID>(&reinterpret_cast<PACCESS_DENIED_OBJECT_ACE>(pAce)->SidStart);

        if (aceSid && EqualSid(aceSid, pSid))
        {
            if (DeleteAce(pAcl, i - 1) == ERROR_SUCCESS)
                ++removedCount;
        }
    }
    LocalFree(pSid);

    if (removedCount > 0)
        r = RegSetKeySecurity(hKey, DACL_SECURITY_INFORMATION, psd);
    else
        r = ERROR_SUCCESS;

    return r == ERROR_SUCCESS;
}

// 由注册表键的最后写入时间（精确到分钟）生成 regdate 字符串
static bool RegKeyRegDate(HKEY hKey, std::wstring& regdateOut)
{
    FILETIME ft = {0};
    if (RegQueryInfoKeyW(hKey, NULL, NULL, NULL, NULL, NULL, NULL,
                         NULL, NULL, NULL, NULL, &ft) != ERROR_SUCCESS)
        return false;
    SYSTEMTIME st = {0};
    if (!FileTimeToSystemTime(&ft, &st))
        return false;
    st.wSecond = 0;
    st.wMilliseconds = 0;
    FILETIME ft2 = {0};
    if (!SystemTimeToFileTime(&st, &ft2))
        return false;
    wchar_t buf[32];
    swprintf(buf, 32, L"%08lx%08lx",
             (unsigned long)ft2.dwHighDateTime,
             (unsigned long)ft2.dwLowDateTime);
    regdateOut = buf;
    return true;
}

// 为一项写入 UserChoice（删除重建键 -> 清除 Deny ACE -> 夺所有权 -> 取时间 -> 算 hash -> 写值）
// item: 文件扩展名(.html/.htm) 或 协议名(http/https)；isUrl=true 时走 UrlAssociations 路径。
// 经 PS-SFTA / setfta.cs 验证：URL 协议与文件扩展名的 Hash 算法完全相同，仅路径与首段不同。
static bool SetOneUserChoice(const wchar_t* item, const wchar_t* progId,
                             bool isUrl, std::wstring& hashOut)
{
    const wchar_t* experience =
        L"User Choice set via Windows User Experience "
        L"{D18B6DD5-6124-4341-9318-804003BAFA0B}";

    std::wstring ucPath;
    if (isUrl)
        ucPath = std::wstring(L"Software\\Microsoft\\Windows\\Shell\\Associations\\UrlAssociations\\")
                 + item + L"\\UserChoice";
    else
        ucPath = std::wstring(L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\FileExts\\")
                 + item + L"\\UserChoice";

    std::wstring sid;
    if (!GetCurrentUserSid(sid))
    {
        hashOut = L"无法获取用户 SID";
        return false;
    }

    // 诊断：UCPD.sys 是否存在（内核层保护会拦截所有写入，需另行处理）
    Log(L"INFO", L"%ls UCPD.sys: %ls", item,
        IsUcpdPresent() ? L"存在（可能内核层拦截关联写入）" : L"不存在");

    // 删除原有 UserChoice（含子键/值），再重建——确保时间戳为当前。
    LONG delR = SHDeleteKeyW(HKEY_CURRENT_USER, ucPath.c_str());
    Log(L"INFO", L"%ls 删除原 UserChoice 键: err=%ld", item, delR);

    // 先用包含 WRITE_DAC 的权限创建，以便清除 Deny ACE
    HKEY hKey = NULL;
    const DWORD fullMask = WRITE_DAC | READ_CONTROL | KEY_READ | KEY_WRITE;
    LONG r = RegCreateKeyExW(HKEY_CURRENT_USER, ucPath.c_str(), 0, NULL,
                             REG_OPTION_NON_VOLATILE, fullMask, NULL, &hKey, NULL);

    // 回退：若创建/打开被拒(err=5，所有者为 SYSTEM/TrustedInstaller)，
    // 夺取所有权并重设 DACL 后重试。
    if (r == ERROR_ACCESS_DENIED)
    {
        Log(L"WARN", L"%ls 访问被拒，尝试夺取所有权并重设 DACL", item);
        std::wstring ownDetail;
        bool ownOk = TakeOwnershipAndGrantFull(ucPath, sid, ownDetail);
        Log(L"INFO", L"%ls 所有权处理: %ls", item, ownDetail.c_str());
        if (ownOk)
        {
            // 重新删除（此时应可删），再创建
            RegCloseKey(hKey); hKey = NULL;
            SHDeleteKeyW(HKEY_CURRENT_USER, ucPath.c_str());
            r = RegCreateKeyExW(HKEY_CURRENT_USER, ucPath.c_str(), 0, NULL,
                                REG_OPTION_NON_VOLATILE, fullMask, NULL, &hKey, NULL);
            Log(L"INFO", L"%ls 夺取所有权后重建键: err=%ld", item, r);
        }
    }

    if (r == ERROR_SUCCESS)
    {
        int removed = 0;
        bool aclOk = ClearCurrentUserDenyAce(hKey, sid, removed);
        Log(L"INFO", L"%ls 清除 Deny ACE: %d 项, 结果=%ls",
            item, removed, aclOk ? L"成功" : L"失败");
    }
    else
    {
        wchar_t errbuf[160];
        swprintf(errbuf, 160, L"无法创建/打开 UserChoice 键(err=%ld)；若为5且UCPD存在则为内核拦截", r);
        hashOut = errbuf;
        return false;
    }

    std::wstring regdate;
    if (!RegKeyRegDate(hKey, regdate))
    {
        RegCloseKey(hKey);
        hashOut = L"无法读取注册表键时间";
        return false;
    }

    std::wstring base = std::wstring(item) + sid + progId + regdate + experience;
    for (size_t i = 0; i < base.size(); ++i)
        base[i] = towlower(base[i]);

    std::wstring hash = UserChoiceHash(base.c_str());
    if (hash.empty())
    {
        RegCloseKey(hKey);
        hashOut = L"Hash 计算失败";
        return false;
    }

    r = RegSetValueExW(hKey, L"ProgId", 0, REG_SZ,
                       reinterpret_cast<const BYTE*>(progId),
                       (DWORD)((wcslen(progId) + 1) * sizeof(wchar_t)));
    if (r == ERROR_SUCCESS)
        r = RegSetValueExW(hKey, L"Hash", 0, REG_SZ,
                           reinterpret_cast<const BYTE*>(hash.c_str()),
                           (DWORD)((hash.size() + 1) * sizeof(wchar_t)));
    RegCloseKey(hKey);

    if (r != ERROR_SUCCESS)
    {
        wchar_t errbuf[128];
        swprintf(errbuf, 128, L"写入 ProgId/Hash 失败(err=%ld)", r);
        hashOut = errbuf;
        return false;
    }
    hashOut = hash;
    return true;
}

// ---------------------------------------------------------------------------
// 部署任务（在工作线程中执行）
// 顺序：删双核快捷方式 -> Edge 更新 -> 文件关联 -> 默认浏览器 -> Edge 快捷方式 -> 静默安装(等待) -> 静默卸载(等待)
// ---------------------------------------------------------------------------
static void DoDeploy()
{
    std::wstring dir = GetExeDir();
    Log(L"INFO", L"===== 部署开始 =====");
    Log(L"INFO", L"工作目录: %ls", dir.c_str());
    Log(L"INFO", L"管理员权限: %ls", IsAdmin() ? L"是" : L"否（警告：请以管理员运行）");

    // [1/7] 删除桌面“双核浏览器”快捷方式
    Log(L"STEP", L"[1/7] 删除桌面‘双核浏览器/双核’快捷方式");
    int deleted = 0;
    const int csidls[2] = {CSIDL_DESKTOP, CSIDL_COMMON_DESKTOPDIRECTORY};
    for (int i = 0; i < 2; ++i)
    {
        std::wstring desk = GetFolder(csidls[i]);
        if (desk.empty())
            continue;
        std::wstring pattern = desk + L"\\*.lnk";
        WIN32_FIND_DATAW fd;
        HANDLE h = FindFirstFileW(pattern.c_str(), &fd);
        if (h == INVALID_HANDLE_VALUE)
            continue;
        do
        {
            if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY))
            {
                std::wstring name(fd.cFileName);
                if (name.find(L"双核") != std::wstring::npos)
                {
                    std::wstring full = desk + L"\\" + name;
                    if (DeleteFileW(full.c_str()))
                    {
                        Log(L"INFO", L"已删除: %ls", full.c_str());
                        ++deleted;
                    }
                    else
                    {
                        Log(L"WARN", L"删除失败: %ls, err=%u", full.c_str(), (unsigned)GetLastError());
                    }
                }
            }
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    Log(L"INFO", L"共删除 %d 个双核浏览器快捷方式", deleted);

    // [2/7] 后台拉起 Edge 自动更新（不等待）
    Log(L"STEP", L"[2/7] 后台拉起 Edge 自动更新（不等待）");
    const wchar_t* updater = L"C:\\Program Files (x86)\\Microsoft\\EdgeUpdate\\MicrosoftEdgeUpdate.exe";
    if (PathFileExistsW(updater))
    {
        std::wstring cl = std::wstring(L"\"") + updater +
            L"\" /silent /install appguid={56EB18F8-B008-4CBD-B6D2-8C97FE7E9062}&appname=Microsoft%20Edge&needsadmin=True";
        if (RunHidden(cl))
            Log(L"INFO", L"Edge 更新进程已在后台启动");
        else
            Log(L"ERROR", L"Edge 更新启动失败, err=%u", (unsigned)GetLastError());
    }
    else
    {
        Log(L"WARN", L"未找到 EdgeUpdate.exe，跳过更新: %ls", updater);
    }

    // [3/7] 将 .html / .htm 文件关联到 Edge（全自动，夺取所有权 + 写 UserChoice）
    Log(L"STEP", L"[3/7] 将 .html / .htm 文件关联到 Microsoft Edge（全自动）");
    {
        const wchar_t* exts[2] = {L".html", L".htm"};
        int okCount = 0;
        for (int i = 0; i < 2; ++i)
        {
            std::wstring hash;
            bool ok = SetOneUserChoice(exts[i], L"MSEdgeHTM", false, hash);
            if (ok)
            {
                Log(L"INFO", L"%ls 已关联到 MSEdgeHTM，Hash=%ls", exts[i], hash.c_str());
                ++okCount;
            }
            else
                Log(L"ERROR", L"%ls 关联失败：%ls", exts[i], hash.c_str());
        }
        if (okCount == 2)
            Log(L"INFO", L"文件关联完成（.html 与 .htm 均已指向 MSEdgeHTM）");
        else
            Log(L"WARN", L"文件关联未全部完成（成功 %d/2）", okCount);
    }

    // [4/7] 设置 Edge 为默认浏览器（http/https 协议关联到 MSEdgeHTM，全自动）
    Log(L"STEP", L"[4/7] 设置 Microsoft Edge 为默认浏览器（http / https 协议关联）");
    {
        const wchar_t* schemes[2] = {L"http", L"https"};
        int okCount = 0;
        for (int i = 0; i < 2; ++i)
        {
            std::wstring hash;
            bool ok = SetOneUserChoice(schemes[i], L"MSEdgeHTM", true, hash);
            if (ok)
            {
                Log(L"INFO", L"%ls 已关联到 MSEdgeHTM，Hash=%ls", schemes[i], hash.c_str());
                ++okCount;
            }
            else
                Log(L"ERROR", L"%ls 协议关联失败：%ls", schemes[i], hash.c_str());
        }
        if (okCount == 2)
            Log(L"INFO", L"默认浏览器设置完成（http 与 https 均已指向 MSEdgeHTM）");
        else
            Log(L"WARN", L"默认浏览器设置未全部完成（成功 %d/2）", okCount);
    }

    // [5/7] 创建 Edge 桌面快捷方式
    Log(L"STEP", L"[5/7] 创建 Edge 桌面快捷方式");
    std::wstring desk = GetFolder(CSIDL_DESKTOP);
    const wchar_t* edge1 = L"C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe";
    const wchar_t* edge2 = L"C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe";
    std::wstring edgePath;
    if (PathFileExistsW(edge1))
        edgePath = edge1;
    else if (PathFileExistsW(edge2))
        edgePath = edge2;

    if (edgePath.empty())
    {
        Log(L"WARN", L"未找到 msedge.exe，跳过快捷方式创建");
    }
    else if (desk.empty())
    {
        Log(L"ERROR", L"无法解析桌面路径");
    }
    else
    {
        std::wstring lnk;
        if (CreateEdgeShortcut(desk, edgePath, lnk))
            Log(L"INFO", L"已创建快捷方式: %ls (目标: %ls)", lnk.c_str(), edgePath.c_str());
        else
            Log(L"ERROR", L"创建快捷方式失败");
    }

    // [6/7] 静默安装 SeewoIwbAssistant —— 等待安装完成
    Log(L"STEP", L"[6/7] 静默安装 SeewoIwbAssistant（等待安装执行完毕）");
    const wchar_t* installExe = L"D:\\ChromeCoreDownloads\\SeewoIwbAssistant_0.0.3.1309.exe";
    if (PathFileExistsW(installExe))
    {
        std::wstring cl = std::wstring(L"\"") + installExe + L"\" /S";
        DWORD exitCode = 0, err = 0;
        if (RunWaitHidden(cl, exitCode, err))
            Log(L"INFO", L"安装进程已执行完毕，退出码=%u", (unsigned)exitCode);
        else
            Log(L"ERROR", L"安装进程启动失败, err=%u", (unsigned)err);
    }
    else
    {
        Log(L"WARN", L"安装包不存在，跳过安装: %ls", installExe);
    }

    // [7/7] 静默卸载 ResidentSideBar —— 等待卸载完成再退出整个程序
    Log(L"STEP", L"[7/7] 静默卸载 ResidentSideBar（等待卸载执行完毕）");
    const wchar_t* uninstallExe = L"C:\\Program Files (x86)\\Seewo\\ResidentSideBar\\Uninstall.exe";
    if (PathFileExistsW(uninstallExe))
    {
        std::wstring cl = std::wstring(L"\"") + uninstallExe + L"\" /S";
        DWORD exitCode = 0, err = 0;
        if (RunWaitHidden(cl, exitCode, err))
            Log(L"INFO", L"卸载进程已执行完毕，退出码=%u，即将退出程序", (unsigned)exitCode);
        else
            Log(L"ERROR", L"卸载进程启动失败, err=%u", (unsigned)err);
    }
    else
    {
        Log(L"WARN", L"卸载程序不存在，跳过卸载: %ls", uninstallExe);
    }

    Log(L"INFO", L"===== 部署结束 =====");
}

// ---------------------------------------------------------------------------
// Win32 GUI：400x200 居中窗口，"执行中……" + "确定"按钮
// 点击"确定"仅隐藏窗口，部署工作线程继续在后台运行
// ---------------------------------------------------------------------------
#define WM_APP_DONE       (WM_APP + 1)
#define IDC_TEXT          1001
#define IDC_BTN_OK        1002

static LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    switch (msg)
    {
    case WM_COMMAND:
        if (LOWORD(wp) == IDC_BTN_OK)
        {
            // 仅隐藏窗口，程序与后台任务继续运行
            ShowWindow(hwnd, SW_HIDE);
        }
        return 0;
    case WM_CLOSE:
        // 点右上角关闭也只隐藏，保证"确定/关闭"都不终止后台程序
        ShowWindow(hwnd, SW_HIDE);
        return 0;
    case WM_APP_DONE:
        // 部署工作线程完成，通知主线程退出消息循环
        PostQuitMessage(0);
        return 0;
    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static bool CreateUi(HINSTANCE hInst, int nCmdShow)
{
    WNDCLASSW wc;
    ZeroMemory(&wc, sizeof(wc));
    wc.lpfnWndProc = WndProc;
    wc.hInstance = hInst;
    wc.lpszClassName = L"DeployRunnerWndClass";
    wc.hCursor = LoadCursor(NULL, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
    if (!RegisterClassW(&wc))
    {
        if (GetLastError() != ERROR_CLASS_ALREADY_EXISTS)
            return false;
    }

    int x = (GetSystemMetrics(SM_CXSCREEN) - 400) / 2;
    int y = (GetSystemMetrics(SM_CYSCREEN) - 200) / 2;
    HWND hwnd = CreateWindowExW(0, L"DeployRunnerWndClass", L"部署程序",
                                WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU,
                                x, y, 400, 200, NULL, NULL, hInst, NULL);
    if (!hwnd)
        return false;
    g_hwnd = hwnd;

    HFONT hFont = CreateFontW(-16, 0, 0, 0, FW_NORMAL,
                              FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                              OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                              DEFAULT_QUALITY, DEFAULT_PITCH | FF_DONTCARE,
                              L"Microsoft YaHei");
    if (!hFont)
        hFont = (HFONT)GetStockObject(DEFAULT_GUI_FONT);

    HWND hText = CreateWindowExW(0, L"Static", L"执行中……",
                                 WS_CHILD | WS_VISIBLE | SS_CENTER,
                                 30, 48, 340, 30, hwnd, (HMENU)IDC_TEXT, hInst, NULL);
    HWND hBtn = CreateWindowExW(0, L"Button", L"确定",
                                WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                                150, 108, 100, 32, hwnd, (HMENU)IDC_BTN_OK, hInst, NULL);
    SendMessageW(hText, WM_SETFONT, (WPARAM)hFont, TRUE);
    SendMessageW(hBtn, WM_SETFONT, (WPARAM)hFont, TRUE);

    ShowWindow(hwnd, nCmdShow);
    UpdateWindow(hwnd);
    return true;
}

static DWORD WINAPI DeployWorker(LPVOID)
{
    DoDeploy();
    // 通知 UI 线程部署已完成，可以退出整个程序
    if (g_hwnd)
        PostMessageW(g_hwnd, WM_APP_DONE, 0, 0);
    return 0;
}

// ---------------------------------------------------------------------------
// 程序入口：主线程跑消息循环，工作线程执行部署任务
// ---------------------------------------------------------------------------
int WINAPI WinMain(HINSTANCE hInst, HINSTANCE, LPSTR, int nCmdShow)
{
    std::wstring dir = GetExeDir();
    if (!InitLog(dir))
        return 1; // 日志无法创建则静默退出

    if (!CreateUi(hInst, nCmdShow))
    {
        Log(L"ERROR", L"创建 GUI 窗口失败");
        CloseLog();
        return 1;
    }

    HANDLE hWorker = CreateThread(NULL, 0, DeployWorker, NULL, 0, NULL);
    if (!hWorker)
    {
        Log(L"ERROR", L"创建工作线程失败, err=%u", (unsigned)GetLastError());
        PostMessageW(g_hwnd, WM_APP_DONE, 0, 0);
    }

    MSG msg;
    BOOL ret;
    while ((ret = GetMessageW(&msg, NULL, 0, 0)) > 0)
    {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    // 部署完成（或消息循环异常）后，等待工作线程结束再退出，确保日志完整
    if (hWorker)
    {
        WaitForSingleObject(hWorker, INFINITE);
        CloseHandle(hWorker);
    }
    CloseLog();
    return 0;
}
