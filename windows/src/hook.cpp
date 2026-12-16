// logfudge_hook.dll
//
// Injected into the traced program (and every program it starts) with
// DetourCreateProcessWithDllEx. It hooks the Win32 calls that change files,
// the registry or start processes, and appends one JSON line per call to the
// event log named in %LOGFUDGE_EVENT_LOG%. It does not try to record data;
// the launcher reads the final state of every reported path once the
// program has finished.

#include <windows.h>
#include <detours.h>
#include <sddl.h>
#include <string>
#include <vector>

#include "common.h"

namespace {

HMODULE g_self = nullptr;
HANDLE g_log = INVALID_HANDLE_VALUE;
DWORD g_tls = TLS_OUT_OF_INDEXES;
std::string g_dll_path;      // ANSI path of this DLL, for child processes
std::wstring g_user_sid;     // \REGISTRY\USER\<sid> is HKCU

// ---------------------------------------------------------------- real APIs
// Pointers start at the kernelbase export when there is one. kernel32 and
// advapi32 only forward to kernelbase, and programs that import from the
// api-ms-win-* sets (reg.exe, most of Windows itself) call kernelbase
// directly, so hooking there catches both.

template <typename T>
T resolve(const char* name, T fallback) {
    for (const wchar_t* mod : {L"kernelbase.dll", L"kernel32.dll", L"advapi32.dll"}) {
        if (HMODULE h = GetModuleHandleW(mod)) {
            if (FARPROC p = GetProcAddress(h, name)) return reinterpret_cast<T>(reinterpret_cast<void*>(p));
        }
    }
    return fallback;
}

decltype(&CreateFileW) Real_CreateFileW = CreateFileW;
decltype(&CreateFileA) Real_CreateFileA = CreateFileA;
decltype(&WriteFile) Real_WriteFile = WriteFile;
decltype(&DeleteFileW) Real_DeleteFileW = DeleteFileW;
decltype(&DeleteFileA) Real_DeleteFileA = DeleteFileA;
decltype(&MoveFileExW) Real_MoveFileExW = MoveFileExW;
decltype(&MoveFileWithProgressW) Real_MoveFileWithProgressW = MoveFileWithProgressW;
decltype(&CopyFileExW) Real_CopyFileExW = CopyFileExW;
decltype(&CreateDirectoryW) Real_CreateDirectoryW = CreateDirectoryW;
decltype(&CreateDirectoryA) Real_CreateDirectoryA = CreateDirectoryA;
decltype(&RemoveDirectoryW) Real_RemoveDirectoryW = RemoveDirectoryW;
decltype(&RemoveDirectoryA) Real_RemoveDirectoryA = RemoveDirectoryA;
decltype(&CreateProcessW) Real_CreateProcessW = CreateProcessW;
decltype(&CreateProcessA) Real_CreateProcessA = CreateProcessA;
decltype(&RegSetValueExW) Real_RegSetValueExW = RegSetValueExW;
decltype(&RegSetValueExA) Real_RegSetValueExA = RegSetValueExA;
decltype(&RegSetKeyValueW) Real_RegSetKeyValueW = RegSetKeyValueW;
decltype(&RegDeleteValueW) Real_RegDeleteValueW = RegDeleteValueW;
decltype(&RegDeleteValueA) Real_RegDeleteValueA = RegDeleteValueA;
decltype(&RegCreateKeyExW) Real_RegCreateKeyExW = RegCreateKeyExW;
decltype(&RegCreateKeyExA) Real_RegCreateKeyExA = RegCreateKeyExA;
decltype(&RegDeleteKeyExW) Real_RegDeleteKeyExW = RegDeleteKeyExW;
decltype(&RegDeleteKeyW) Real_RegDeleteKeyW = RegDeleteKeyW;
decltype(&RegDeleteTreeW) Real_RegDeleteTreeW = RegDeleteTreeW;

// ------------------------------------------------------------ recursion guard
// Logging itself calls WriteFile and friends; a thread that is already
// inside a hook must go straight to the real function.

struct Guard {
    bool entered = false;
    Guard() {
        if (g_tls == TLS_OUT_OF_INDEXES || TlsGetValue(g_tls)) return;
        TlsSetValue(g_tls, reinterpret_cast<LPVOID>(1));
        entered = true;
    }
    ~Guard() {
        if (entered) TlsSetValue(g_tls, nullptr);
    }
    explicit operator bool() const { return entered; }
};

// ------------------------------------------------------------------ logging

void json_escape(std::string& out, const std::string& s) {
    static const char* hex = "0123456789abcdef";
    for (unsigned char c : s) {
        switch (c) {
        case '"': out += "\\\""; break;
        case '\\': out += "\\\\"; break;
        case '\n': out += "\\n"; break;
        case '\r': out += "\\r"; break;
        case '\t': out += "\\t"; break;
        default:
            if (c < 0x20) {
                out += "\\u00";
                out += hex[c >> 4];
                out += hex[c & 15];
            } else {
                out += static_cast<char>(c);
            }
        }
    }
}

struct Event {
    std::string line;
    explicit Event(const char* call) {
        FILETIME ft;
        GetSystemTimeAsFileTime(&ft);
        ULONGLONG t = (static_cast<ULONGLONG>(ft.dwHighDateTime) << 32) | ft.dwLowDateTime;
        line = "{\"call\":\"";
        line += call;
        line += "\",\"pid\":" + std::to_string(GetCurrentProcessId());
        line += ",\"filetime\":" + std::to_string(t);
    }
    Event& str(const char* key, const std::wstring& value) {
        line += ",\"";
        line += key;
        line += "\":\"";
        json_escape(line, to_utf8(value));
        line += "\"";
        return *this;
    }
    Event& num(const char* key, long long value) {
        line += ",\"";
        line += key;
        line += "\":" + std::to_string(value);
        return *this;
    }
    void write() {
        if (g_log == INVALID_HANDLE_VALUE) return;
        line += "}\n";
        // the log is opened with FILE_APPEND_DATA only, so every WriteFile
        // lands at the current end of file even with many processes writing
        DWORD written;
        Real_WriteFile(g_log, line.data(), static_cast<DWORD>(line.size()), &written, nullptr);
    }
};

std::wstring full_path(const std::wstring& p) {
    if (p.empty()) return p;
    DWORD n = GetFullPathNameW(p.c_str(), 0, nullptr, nullptr);
    if (!n) return p;
    std::wstring out(n, L'\0');
    n = GetFullPathNameW(p.c_str(), n, &out[0], nullptr);
    out.resize(n);
    return out;
}

// Only ordinary files on drives are interesting; pipes, consoles and devices
// (\\.\pipe\..., CONOUT$, NUL) are not.
bool is_disk_path(const std::wstring& p) {
    return p.size() >= 3 && iswalpha(p[0]) && p[1] == L':' && (p[2] == L'\\' || p[2] == L'/');
}

// Asking for attributes of \\.\pipe\x opens that pipe and can use up its
// only instance, so existence is checked for plain paths only.
bool plain_path(const wchar_t* p) {
    return p && !(p[0] == L'\\' && p[1] == L'\\');
}

bool plain_path(const char* p) {
    return p && !(p[0] == '\\' && p[1] == '\\');
}

void log_path(const char* call, const std::wstring& raw, const char* key = "path") {
    std::wstring p = full_path(raw);
    if (!is_disk_path(p)) return;
    Event(call).str(key, p).write();
}

// --------------------------------------------------------- registry key names

typedef LONG(NTAPI* NtQueryKey_t)(HANDLE, int, PVOID, ULONG, PULONG);

// \REGISTRY\MACHINE\SOFTWARE\X  -> HKLM\SOFTWARE\X
// \REGISTRY\USER\<my sid>\X     -> HKCU\X
// \REGISTRY\USER\<my sid>_Classes\X -> HKCU\Software\Classes\X
std::wstring friendly_key(const std::wstring& nt) {
    auto starts = [&](const std::wstring& prefix) {
        return nt.size() >= prefix.size() &&
               _wcsnicmp(nt.c_str(), prefix.c_str(), prefix.size()) == 0;
    };
    auto rest = [&](size_t n) { return nt.substr(n); };
    const std::wstring machine = L"\\REGISTRY\\MACHINE";
    const std::wstring user = L"\\REGISTRY\\USER\\";
    if (starts(machine)) return L"HKLM" + rest(machine.size());
    if (!g_user_sid.empty()) {
        std::wstring classes = user + g_user_sid + L"_Classes";
        std::wstring me = user + g_user_sid;
        if (starts(classes)) return L"HKCU\\Software\\Classes" + rest(classes.size());
        if (starts(me)) return L"HKCU" + rest(me.size());
    }
    if (starts(user)) return L"HKU\\" + rest(user.size());
    return nt;
}

std::wstring key_name(HKEY key) {
    if (key == HKEY_CURRENT_USER) return L"HKCU";
    if (key == HKEY_LOCAL_MACHINE) return L"HKLM";
    if (key == HKEY_CLASSES_ROOT) return L"HKCR";
    if (key == HKEY_USERS) return L"HKU";
    static auto NtQueryKey = reinterpret_cast<NtQueryKey_t>(reinterpret_cast<void*>(
        GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryKey")));
    if (!NtQueryKey) return L"";
    std::vector<BYTE> buf(1024);
    ULONG needed = 0;
    const int KeyNameInformation = 3;
    LONG st = NtQueryKey(key, KeyNameInformation, buf.data(), static_cast<ULONG>(buf.size()), &needed);
    if (st != 0 && needed > buf.size()) {
        buf.resize(needed);
        st = NtQueryKey(key, KeyNameInformation, buf.data(), static_cast<ULONG>(buf.size()), &needed);
    }
    if (st != 0) return L"";
    // KEY_NAME_INFORMATION { ULONG NameLength; WCHAR Name[1]; }
    ULONG len = *reinterpret_cast<ULONG*>(buf.data());
    const wchar_t* name = reinterpret_cast<const wchar_t*>(buf.data() + sizeof(ULONG));
    return friendly_key(std::wstring(name, len / sizeof(wchar_t)));
}

std::wstring join_key(HKEY key, const std::wstring& sub) {
    std::wstring base = key_name(key);
    if (sub.empty()) return base;
    return base + L"\\" + sub;
}

void log_value(const char* call, HKEY key, const std::wstring& sub, const std::wstring& value) {
    std::wstring k = join_key(key, sub);
    if (k.empty()) return;
    Event(call).str("key", k).str("value", value).write();
}

// ------------------------------------------------------------------- files

bool writes(DWORD access, DWORD disposition, DWORD flags) {
    const DWORD write_access = GENERIC_WRITE | GENERIC_ALL | FILE_WRITE_DATA |
                               FILE_APPEND_DATA | DELETE | WRITE_DAC | WRITE_OWNER |
                               FILE_WRITE_ATTRIBUTES;
    return (access & write_access) || disposition == CREATE_ALWAYS ||
           disposition == CREATE_NEW || disposition == TRUNCATE_EXISTING ||
           (flags & FILE_FLAG_DELETE_ON_CLOSE);
}

// "existed" lets the launcher tell a temporary file the program created and
// removed again (nothing to replay) from a file it deleted.
void log_open(const std::wstring& raw, bool existed) {
    std::wstring p = full_path(raw);
    if (!is_disk_path(p)) return;
    Event("CreateFile").str("path", p).num("existed", existed).write();
}

HANDLE WINAPI My_CreateFileW(LPCWSTR name, DWORD access, DWORD share, LPSECURITY_ATTRIBUTES sa,
                             DWORD disposition, DWORD flags, HANDLE templ) {
    bool interesting = name && writes(access, disposition, flags);
    bool existed = interesting && plain_path(name) && GetFileAttributesW(name) != INVALID_FILE_ATTRIBUTES;
    HANDLE h = Real_CreateFileW(name, access, share, sa, disposition, flags, templ);
    Guard g;
    if (g && h != INVALID_HANDLE_VALUE && interesting) log_open(name, existed);
    return h;
}

HANDLE WINAPI My_CreateFileA(LPCSTR name, DWORD access, DWORD share, LPSECURITY_ATTRIBUTES sa,
                             DWORD disposition, DWORD flags, HANDLE templ) {
    bool interesting = name && writes(access, disposition, flags);
    bool existed = interesting && plain_path(name) && GetFileAttributesA(name) != INVALID_FILE_ATTRIBUTES;
    HANDLE h = Real_CreateFileA(name, access, share, sa, disposition, flags, templ);
    Guard g;
    if (g && h != INVALID_HANDLE_VALUE && interesting) log_open(from_ansi(name), existed);
    return h;
}

BOOL WINAPI My_DeleteFileW(LPCWSTR name) {
    BOOL ok = Real_DeleteFileW(name);
    Guard g;
    if (g && ok && name) log_path("DeleteFile", name);
    return ok;
}

BOOL WINAPI My_DeleteFileA(LPCSTR name) {
    BOOL ok = Real_DeleteFileA(name);
    Guard g;
    if (g && ok && name) log_path("DeleteFile", from_ansi(name));
    return ok;
}

void log_move(LPCWSTR from, LPCWSTR to) {
    std::wstring a = full_path(from ? from : L"");
    std::wstring b = full_path(to ? to : L"");
    if (!is_disk_path(a) && !is_disk_path(b)) return;
    Event e("MoveFile");
    e.str("path", a);
    if (to) e.str("dest", b);
    e.write();
}

BOOL WINAPI My_MoveFileExW(LPCWSTR from, LPCWSTR to, DWORD flags) {
    BOOL ok = Real_MoveFileExW(from, to, flags);
    Guard g;
    if (g && ok) log_move(from, to);
    return ok;
}

BOOL WINAPI My_MoveFileWithProgressW(LPCWSTR from, LPCWSTR to, LPPROGRESS_ROUTINE cb,
                                     LPVOID data, DWORD flags) {
    BOOL ok = Real_MoveFileWithProgressW(from, to, cb, data, flags);
    Guard g;
    if (g && ok) log_move(from, to);
    return ok;
}

BOOL WINAPI My_CopyFileExW(LPCWSTR from, LPCWSTR to, LPPROGRESS_ROUTINE cb, LPVOID data,
                           LPBOOL cancel, DWORD flags) {
    bool existed = to && plain_path(to) && GetFileAttributesW(to) != INVALID_FILE_ATTRIBUTES;
    BOOL ok = Real_CopyFileExW(from, to, cb, data, cancel, flags);
    Guard g;
    if (g && ok && to) {
        std::wstring p = full_path(to);
        if (is_disk_path(p)) Event("CopyFile").str("path", p).num("existed", existed).write();
    }
    return ok;
}

BOOL WINAPI My_CreateDirectoryW(LPCWSTR name, LPSECURITY_ATTRIBUTES sa) {
    BOOL ok = Real_CreateDirectoryW(name, sa);
    Guard g;
    if (g && ok && name) log_path("CreateDirectory", name);
    return ok;
}

BOOL WINAPI My_CreateDirectoryA(LPCSTR name, LPSECURITY_ATTRIBUTES sa) {
    BOOL ok = Real_CreateDirectoryA(name, sa);
    Guard g;
    if (g && ok && name) log_path("CreateDirectory", from_ansi(name));
    return ok;
}

BOOL WINAPI My_RemoveDirectoryW(LPCWSTR name) {
    BOOL ok = Real_RemoveDirectoryW(name);
    Guard g;
    if (g && ok && name) log_path("RemoveDirectory", name);
    return ok;
}

BOOL WINAPI My_RemoveDirectoryA(LPCSTR name) {
    BOOL ok = Real_RemoveDirectoryA(name);
    Guard g;
    if (g && ok && name) log_path("RemoveDirectory", from_ansi(name));
    return ok;
}

// ---------------------------------------------------------------- processes
// Children are started through Detours as well, so the hook DLL follows the
// whole process tree.

void log_process(const PROCESS_INFORMATION* pi, const std::wstring& app, const std::wstring& cmd) {
    Event("CreateProcess")
        .num("child", pi->dwProcessId)
        .str("exe", app)
        .str("cmdline", cmd)
        .write();
}

BOOL WINAPI My_CreateProcessW(LPCWSTR app, LPWSTR cmd, LPSECURITY_ATTRIBUTES pa,
                              LPSECURITY_ATTRIBUTES ta, BOOL inherit, DWORD flags, LPVOID env,
                              LPCWSTR dir, LPSTARTUPINFOW si, LPPROCESS_INFORMATION pi) {
    Guard g;
    if (!g)
        return Real_CreateProcessW(app, cmd, pa, ta, inherit, flags, env, dir, si, pi);
    BOOL ok = DetourCreateProcessWithDllExW(app, cmd, pa, ta, inherit, flags, env, dir, si, pi,
                                            g_dll_path.c_str(), Real_CreateProcessW);
    if (ok) {
        log_process(pi, app ? app : L"", cmd ? cmd : L"");
    } else {
        // Injection fails for 32-bit children. Start them untraced rather
        // than break the program, and note it in the log.
        DWORD err = GetLastError();
        ok = Real_CreateProcessW(app, cmd, pa, ta, inherit, flags, env, dir, si, pi);
        if (ok) {
            Event("NotTraced").num("child", pi->dwProcessId).num("error", err)
                .str("cmdline", cmd ? cmd : L"").write();
        }
    }
    return ok;
}

BOOL WINAPI My_CreateProcessA(LPCSTR app, LPSTR cmd, LPSECURITY_ATTRIBUTES pa,
                              LPSECURITY_ATTRIBUTES ta, BOOL inherit, DWORD flags, LPVOID env,
                              LPCSTR dir, LPSTARTUPINFOA si, LPPROCESS_INFORMATION pi) {
    Guard g;
    if (!g)
        return Real_CreateProcessA(app, cmd, pa, ta, inherit, flags, env, dir, si, pi);
    BOOL ok = DetourCreateProcessWithDllExA(app, cmd, pa, ta, inherit, flags, env, dir, si, pi,
                                            g_dll_path.c_str(), Real_CreateProcessA);
    if (ok) {
        log_process(pi, from_ansi(app), from_ansi(cmd));
    } else {
        DWORD err = GetLastError();
        ok = Real_CreateProcessA(app, cmd, pa, ta, inherit, flags, env, dir, si, pi);
        if (ok) {
            Event("NotTraced").num("child", pi->dwProcessId).num("error", err)
                .str("cmdline", from_ansi(cmd)).write();
        }
    }
    return ok;
}

// ----------------------------------------------------------------- registry

LONG WINAPI My_RegSetValueExW(HKEY key, LPCWSTR value, DWORD reserved, DWORD type,
                              const BYTE* data, DWORD size) {
    LONG rc = Real_RegSetValueExW(key, value, reserved, type, data, size);
    Guard g;
    if (g && rc == ERROR_SUCCESS) log_value("RegSetValue", key, L"", value ? value : L"");
    return rc;
}

LONG WINAPI My_RegSetValueExA(HKEY key, LPCSTR value, DWORD reserved, DWORD type,
                              const BYTE* data, DWORD size) {
    LONG rc = Real_RegSetValueExA(key, value, reserved, type, data, size);
    Guard g;
    if (g && rc == ERROR_SUCCESS) log_value("RegSetValue", key, L"", from_ansi(value));
    return rc;
}

LONG WINAPI My_RegSetKeyValueW(HKEY key, LPCWSTR sub, LPCWSTR value, DWORD type,
                               LPCVOID data, DWORD size) {
    LONG rc = Real_RegSetKeyValueW(key, sub, value, type, data, size);
    Guard g;
    if (g && rc == ERROR_SUCCESS)
        log_value("RegSetValue", key, sub ? sub : L"", value ? value : L"");
    return rc;
}

LONG WINAPI My_RegDeleteValueW(HKEY key, LPCWSTR value) {
    LONG rc = Real_RegDeleteValueW(key, value);
    Guard g;
    if (g && rc == ERROR_SUCCESS) log_value("RegDeleteValue", key, L"", value ? value : L"");
    return rc;
}

LONG WINAPI My_RegDeleteValueA(HKEY key, LPCSTR value) {
    LONG rc = Real_RegDeleteValueA(key, value);
    Guard g;
    if (g && rc == ERROR_SUCCESS) log_value("RegDeleteValue", key, L"", from_ansi(value));
    return rc;
}

void log_created_key(PHKEY result, LPDWORD disposition) {
    DWORD d = disposition ? *disposition : REG_CREATED_NEW_KEY;
    if (d != REG_CREATED_NEW_KEY || !result) return;
    std::wstring k = key_name(*result);
    if (!k.empty()) Event("RegCreateKey").str("key", k).write();
}

LONG WINAPI My_RegCreateKeyExW(HKEY key, LPCWSTR sub, DWORD reserved, LPWSTR cls, DWORD options,
                               REGSAM sam, const LPSECURITY_ATTRIBUTES sa, PHKEY result,
                               LPDWORD disposition) {
    DWORD local = 0;
    if (!disposition) disposition = &local;
    LONG rc = Real_RegCreateKeyExW(key, sub, reserved, cls, options, sam, sa, result, disposition);
    Guard g;
    if (g && rc == ERROR_SUCCESS) log_created_key(result, disposition);
    return rc;
}

LONG WINAPI My_RegCreateKeyExA(HKEY key, LPCSTR sub, DWORD reserved, LPSTR cls, DWORD options,
                               REGSAM sam, const LPSECURITY_ATTRIBUTES sa, PHKEY result,
                               LPDWORD disposition) {
    DWORD local = 0;
    if (!disposition) disposition = &local;
    LONG rc = Real_RegCreateKeyExA(key, sub, reserved, cls, options, sam, sa, result, disposition);
    Guard g;
    if (g && rc == ERROR_SUCCESS) log_created_key(result, disposition);
    return rc;
}

LONG WINAPI My_RegDeleteKeyExW(HKEY key, LPCWSTR sub, REGSAM sam, DWORD reserved) {
    std::wstring k;
    {
        Guard g;
        if (g) k = join_key(key, sub ? sub : L"");
    }
    LONG rc = Real_RegDeleteKeyExW(key, sub, sam, reserved);
    Guard g;
    if (g && rc == ERROR_SUCCESS && !k.empty()) Event("RegDeleteKey").str("key", k).write();
    return rc;
}

LONG WINAPI My_RegDeleteKeyW(HKEY key, LPCWSTR sub) {
    std::wstring k;
    {
        Guard g;
        if (g) k = join_key(key, sub ? sub : L"");
    }
    LONG rc = Real_RegDeleteKeyW(key, sub);
    Guard g;
    if (g && rc == ERROR_SUCCESS && !k.empty()) Event("RegDeleteKey").str("key", k).write();
    return rc;
}

LONG WINAPI My_RegDeleteTreeW(HKEY key, LPCWSTR sub) {
    std::wstring k;
    {
        Guard g;
        if (g) k = join_key(key, sub ? sub : L"");
    }
    LONG rc = Real_RegDeleteTreeW(key, sub);
    Guard g;
    if (g && rc == ERROR_SUCCESS && !k.empty()) Event("RegDeleteKey").str("key", k).write();
    return rc;
}

// -------------------------------------------------------------------- setup

std::wstring current_user_sid() {
    HANDLE token;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return L"";
    std::vector<BYTE> buf(256);
    DWORD n = 0;
    std::wstring out;
    if (GetTokenInformation(token, TokenUser, buf.data(), static_cast<DWORD>(buf.size()), &n)) {
        LPWSTR s = nullptr;
        if (ConvertSidToStringSidW(reinterpret_cast<TOKEN_USER*>(buf.data())->User.Sid, &s)) {
            out = s;
            LocalFree(s);
        }
    }
    CloseHandle(token);
    return out;
}

#define HOOKS(X)                                                                    \
    X(CreateFileW) X(CreateFileA) X(DeleteFileW) X(DeleteFileA) X(MoveFileExW)      \
    X(MoveFileWithProgressW) X(CopyFileExW) X(CreateDirectoryW) X(CreateDirectoryA) \
    X(RemoveDirectoryW) X(RemoveDirectoryA) X(CreateProcessW) X(CreateProcessA)     \
    X(RegSetValueExW) X(RegSetValueExA) X(RegSetKeyValueW) X(RegDeleteValueW)       \
    X(RegDeleteValueA) X(RegCreateKeyExW) X(RegCreateKeyExA) X(RegDeleteKeyExW)     \
    X(RegDeleteKeyW) X(RegDeleteTreeW)

void attach() {
    Real_WriteFile = resolve("WriteFile", Real_WriteFile);
#define RESOLVE(name) Real_##name = resolve(#name, Real_##name);
    HOOKS(RESOLVE)
#undef RESOLVE

    wchar_t path[MAX_PATH * 2];
    DWORD n = GetEnvironmentVariableW(LOGFUDGE_ENV, path, MAX_PATH * 2);
    if (n > 0 && n < MAX_PATH * 2) {
        g_log = Real_CreateFileW(path, FILE_APPEND_DATA,
                                 FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                 nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    }
    char dll[MAX_PATH * 2];
    GetModuleFileNameA(g_self, dll, sizeof(dll));
    g_dll_path = dll;
    g_user_sid = current_user_sid();

    wchar_t exe[MAX_PATH * 2];
    GetModuleFileNameW(nullptr, exe, MAX_PATH * 2);
    Event("ProcessStart").str("exe", exe).str("cmdline", GetCommandLineW()).write();

    DetourTransactionBegin();
    DetourUpdateThread(GetCurrentThread());
#define ATTACH(name) DetourAttach(&(PVOID&)Real_##name, (PVOID)My_##name);
    HOOKS(ATTACH)
#undef ATTACH
    LONG err = DetourTransactionCommit();
    if (err != NO_ERROR) Event("HookError").num("error", err).write();
}

void detach() {
    DetourTransactionBegin();
    DetourUpdateThread(GetCurrentThread());
#define DETACH(name) DetourDetach(&(PVOID&)Real_##name, (PVOID)My_##name);
    HOOKS(DETACH)
#undef DETACH
    DetourTransactionCommit();
    Event("ProcessExit").write();
    if (g_log != INVALID_HANDLE_VALUE) CloseHandle(g_log);
}

}  // namespace

// Detours wants ordinal 1 exported from every DLL it injects (see hook.def).
extern "C" __declspec(dllexport) void CALLBACK LogfudgeHookVersion(HWND, HINSTANCE, LPSTR, int) {}

BOOL WINAPI DllMain(HINSTANCE instance, DWORD reason, LPVOID) {
    if (DetourIsHelperProcess()) return TRUE;
    switch (reason) {
    case DLL_PROCESS_ATTACH:
        g_self = instance;
        g_tls = TlsAlloc();
        DetourRestoreAfterWith();
        attach();
        break;
    case DLL_PROCESS_DETACH:
        detach();
        if (g_tls != TLS_OUT_OF_INDEXES) TlsFree(g_tls);
        break;
    }
    return TRUE;
}
