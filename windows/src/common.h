// Small helpers shared by the hook DLL and the command line tool.
#pragma once

#include <windows.h>
#include <string>

inline std::string to_utf8(const wchar_t* s, int len = -1) {
    if (!s) return {};
    if (len < 0) len = static_cast<int>(wcslen(s));
    if (len == 0) return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, s, len, nullptr, 0, nullptr, nullptr);
    std::string out(n, '\0');
    WideCharToMultiByte(CP_UTF8, 0, s, len, &out[0], n, nullptr, nullptr);
    return out;
}

inline std::string to_utf8(const std::wstring& s) {
    return to_utf8(s.c_str(), static_cast<int>(s.size()));
}

inline std::wstring from_utf8(const std::string& s) {
    if (s.empty()) return {};
    int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    std::wstring out(n, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), &out[0], n);
    return out;
}

inline std::wstring from_ansi(const char* s) {
    if (!s) return {};
    int n = MultiByteToWideChar(CP_ACP, 0, s, -1, nullptr, 0);
    if (n <= 1) return {};
    std::wstring out(n - 1, L'\0');
    MultiByteToWideChar(CP_ACP, 0, s, -1, &out[0], n);
    return out;
}

// Environment variable the launcher uses to tell injected processes where
// to append their events.
#define LOGFUDGE_ENV L"LOGFUDGE_EVENT_LOG"
