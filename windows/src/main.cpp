// logfudge.exe: start a program with logfudge_hook.dll injected, collect what
// it (and every program it started) changed in the file system.
//
//   logfudge capture -o trace.json [--timeout SEC] -- program [args...]
//   logfudge show    trace.json

#include <windows.h>
#include <detours.h>

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "base64.h"
#include "common.h"

using json = nlohmann::json;

namespace {

const ULONGLONG MAX_CONTENT = 16ull * 1024 * 1024;

int usage() {
    std::fputs(
        "usage:\n"
        "  logfudge capture -o TRACE [--timeout SEC] -- program [args...]\n"
        "  logfudge show TRACE\n",
        stderr);
    return 2;
}

std::wstring lower(std::wstring s) {
    std::transform(s.begin(), s.end(), s.begin(), ::towlower);
    return s;
}

ULONGLONG filetime64(const FILETIME& ft) {
    return (static_cast<ULONGLONG>(ft.dwHighDateTime) << 32) | ft.dwLowDateTime;
}

ULONGLONG now_filetime() {
    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    return filetime64(ft);
}

std::string iso_time(ULONGLONG ft) {
    // FILETIME counts 100 ns steps since 1601
    time_t t = static_cast<time_t>(ft / 10000000ull - 11644473600ull);
    char buf[32];
    std::strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%SZ", std::gmtime(&t));
    return buf;
}

// Inverse of CommandLineToArgvW, so arguments with spaces and quotes survive.
std::wstring quote_arg(const std::wstring& arg) {
    if (!arg.empty() && arg.find_first_of(L" \t\n\v\"") == std::wstring::npos) return arg;
    std::wstring out = L"\"";
    for (size_t i = 0;; ++i) {
        size_t slashes = 0;
        while (i < arg.size() && arg[i] == L'\\') {
            ++i;
            ++slashes;
        }
        if (i == arg.size()) {
            out.append(slashes * 2, L'\\');
            break;
        }
        if (arg[i] == L'"') {
            out.append(slashes * 2 + 1, L'\\');
        } else {
            out.append(slashes, L'\\');
        }
        out += arg[i];
    }
    return out + L"\"";
}

std::wstring exe_dir() {
    wchar_t buf[MAX_PATH * 2];
    DWORD n = GetModuleFileNameW(nullptr, buf, MAX_PATH * 2);
    std::wstring p(buf, n);
    return p.substr(0, p.find_last_of(L"\\/"));
}

std::wstring full_path(const std::wstring& p) {
    DWORD n = GetFullPathNameW(p.c_str(), 0, nullptr, nullptr);
    if (!n) return p;
    std::wstring out(n, L'\0');
    n = GetFullPathNameW(p.c_str(), n, &out[0], nullptr);
    out.resize(n);
    return out;
}

// ----------------------------------------------------------------- capture

struct Touched {
    std::vector<std::wstring> order;          // first time seen
    std::map<std::wstring, std::wstring> by_lower;
    std::set<std::wstring> removed;           // lower case paths that were deleted/moved away
    std::set<std::wstring> made_dirs;
    std::set<std::wstring> new_here;          // did not exist before the program touched it
    bool add(const std::wstring& p) {
        std::wstring k = lower(p);
        bool first = by_lower.emplace(k, p).second;
        if (first) order.push_back(p);
        return first;
    }
};

void walk_dir(const std::wstring& dir, Touched& files) {
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW((dir + L"\\*").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        std::wstring name = fd.cFileName;
        if (name == L"." || name == L"..") continue;
        std::wstring p = dir + L"\\" + name;
        files.add(p);
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            files.made_dirs.insert(lower(p));
            walk_dir(p, files);
        }
    } while (FindNextFileW(h, &fd));
    FindClose(h);
}

json file_change(const std::wstring& path, const Touched& files, ULONGLONG started) {
    WIN32_FILE_ATTRIBUTE_DATA a;
    std::wstring k = lower(path);
    std::string p8 = to_utf8(path);
    if (!GetFileAttributesExW(path.c_str(), GetFileExInfoStandard, &a)) {
        // gone now: replay a delete unless the program made the file itself
        // (a temporary file that came and went)
        if (files.removed.count(k) && !files.new_here.count(k)) return {{"op", "delete"}, {"path", p8}};
        return nullptr;
    }
    if (a.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
        if (files.made_dirs.count(k)) return {{"op", "mkdir"}, {"path", p8}};
        return nullptr;
    }
    // opened for writing but never changed (many programs do this)
    if (filetime64(a.ftLastWriteTime) + 20000000ull < started &&
        filetime64(a.ftCreationTime) + 20000000ull < started)
        return nullptr;

    ULONGLONG size = (static_cast<ULONGLONG>(a.nFileSizeHigh) << 32) | a.nFileSizeLow;
    json op = {{"op", "write"}, {"path", p8}, {"size", size},
               {"attributes", a.dwFileAttributes &
                   (FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM)}};
    if (size > MAX_CONTENT) {
        op["data"] = nullptr;
        op["skipped"] = "too large";
        return op;
    }
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        op["data"] = nullptr;
        op["skipped"] = "unreadable";
        return op;
    }
    std::vector<unsigned char> buf(static_cast<size_t>(size));
    DWORD got = 0;
    BOOL ok = size == 0 || ReadFile(h, buf.data(), static_cast<DWORD>(size), &got, nullptr);
    CloseHandle(h);
    if (!ok) {
        op["data"] = nullptr;
        op["skipped"] = "unreadable";
        return op;
    }
    buf.resize(got);
    op["data"] = base64_encode(buf.data(), buf.size());
    return op;
}

int capture(const std::wstring& output, const std::vector<std::wstring>& command, DWORD timeout_ms) {
    std::wstring dll = exe_dir() + L"\\logfudge_hook.dll";
    if (GetFileAttributesW(dll.c_str()) == INVALID_FILE_ATTRIBUTES) {
        std::wcerr << L"cannot find " << dll << L"\n";
        return 1;
    }
    wchar_t tmp[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    std::wstring log = std::wstring(tmp) + L"logfudge-" + std::to_wstring(GetCurrentProcessId()) + L".jsonl";
    DeleteFileW(log.c_str());
    SetEnvironmentVariableW(LOGFUDGE_ENV, log.c_str());

    std::wstring cmdline;
    for (auto& a : command) cmdline += (cmdline.empty() ? L"" : L" ") + quote_arg(a);

    // The job holds the program and everything it starts, so we can wait
    // for grandchildren too and not only for the first process.
    HANDLE job = CreateJobObjectW(nullptr, nullptr);

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi = {};
    std::string dll_a = to_utf8(dll);  // Detours takes a narrow path
    ULONGLONG started = now_filetime();
    if (!DetourCreateProcessWithDllExW(nullptr, &cmdline[0], nullptr, nullptr, FALSE,
                                       CREATE_SUSPENDED | CREATE_DEFAULT_ERROR_MODE, nullptr,
                                       nullptr, &si, &pi, dll_a.c_str(), nullptr)) {
        std::wcerr << L"could not start " << cmdline << L" (error " << GetLastError() << L")\n";
        return 1;
    }
    if (job) AssignProcessToJobObject(job, pi.hProcess);
    ResumeThread(pi.hThread);

    DWORD root_pid = pi.dwProcessId;
    bool timed_out = WaitForSingleObject(pi.hProcess, timeout_ms) == WAIT_TIMEOUT;
    if (timed_out && job) TerminateJobObject(job, 1);
    // Give children that outlive the program up to 30 s to finish. Anything
    // still running after that (a service it started, say) is left alone.
    DWORD left_running = 0;
    ULONGLONG deadline = GetTickCount64() + 30000;
    while (job && !timed_out) {
        JOBOBJECT_BASIC_ACCOUNTING_INFORMATION info = {};
        if (!QueryInformationJobObject(job, JobObjectBasicAccountingInformation, &info,
                                       sizeof(info), nullptr) ||
            info.ActiveProcesses == 0)
            break;
        if (GetTickCount64() > deadline) {
            left_running = info.ActiveProcesses;
            break;
        }
        Sleep(50);
    }
    DWORD code = 0;
    GetExitCodeProcess(pi.hProcess, &code);
    ULONGLONG finished = now_filetime();
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    if (job) CloseHandle(job);

    // ---- read the events the injected processes wrote
    std::wstring out_full = lower(full_path(output));
    std::wstring log_l = lower(log);
    Touched files;
    json events = json::array(), processes = json::array();
    std::map<long long, long long> parent;

    std::ifstream in(std::filesystem::path(log), std::ios::binary);
    std::string line;
    while (std::getline(in, line)) {
        json e = json::parse(line, nullptr, false);
        if (e.is_discarded() || !e.contains("call")) continue;  // half written line
        std::string call = e["call"];
        double t = (static_cast<double>(e.value("filetime", 0ull)) - started) / 1e7;
        e.erase("filetime");
        e["t"] = std::round(t * 1000) / 1000;

        std::wstring path = from_utf8(e.value("path", ""));
        std::wstring dest = from_utf8(e.value("dest", ""));
        if (!path.empty() && (lower(path) == out_full || lower(path) == log_l)) continue;

        if (call == "ProcessStart") {
            processes.push_back({{"pid", e["pid"]}, {"exe", e["exe"]},
                                 {"cmdline", e["cmdline"]}, {"started", e["t"]}});
        } else if (call == "CreateProcess") {
            parent[e["child"].get<long long>()] = e["pid"].get<long long>();
        } else if (call == "CreateFile" || call == "CopyFile") {
            if (files.add(path) && e.value("existed", 1) == 0)
                files.new_here.insert(lower(path));
        } else if (call == "DeleteFile" || call == "RemoveDirectory") {
            files.add(path);
            files.removed.insert(lower(path));
        } else if (call == "CreateDirectory") {
            if (files.add(path)) files.new_here.insert(lower(path));
            files.made_dirs.insert(lower(path));
        } else if (call == "MoveFile") {
            files.add(path);
            files.removed.insert(lower(path));
            if (!dest.empty()) {
                files.add(dest);
                // a moved directory brings its contents along
                DWORD attr = GetFileAttributesW(dest.c_str());
                if (attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY)) {
                    files.made_dirs.insert(lower(dest));
                    walk_dir(dest, files);
                }
            }
        }
        events.push_back(e);
    }
    in.close();
    DeleteFileW(log.c_str());

    // A child often logs its start before the parent gets to log that it
    // created it, so parents are filled in once everything is read.
    for (auto& p : processes) {
        long long pid = p["pid"];
        if (pid == static_cast<long long>(root_pid))
            p["ppid"] = GetCurrentProcessId();
        else
            p["ppid"] = parent.count(pid) ? json(parent[pid]) : json(nullptr);
    }

    // ---- net result
    json changes = json::array();
    for (auto& p : files.order) {
        json c = file_change(p, files, started);
        if (!c.is_null()) changes.push_back(c);
    }

    wchar_t host[256] = L"", user[256] = L"";
    DWORD hn = 256, un = 256;
    GetComputerNameW(host, &hn);
    GetUserNameW(user, &un);
    json args = json::array();
    for (auto& a : command) args.push_back(to_utf8(a));

    json trace = {
        {"format_version", 2},
        {"platform", "windows"},
        {"command", args},
        {"host", to_utf8(host)},
        {"user", to_utf8(user)},
        {"started", iso_time(started)},
        {"duration", std::round((finished - started) / 1e4) / 1000},
        {"returncode", code},
        {"timed_out", timed_out},
        {"left_running", left_running},
        {"processes", processes},
        {"events", events},
        {"changes", changes},
    };
    std::ofstream out(std::filesystem::path(output), std::ios::binary);
    out << trace.dump(1) << "\n";
    if (!out) {
        std::wcerr << L"could not write " << output << L"\n";
        return 1;
    }
    std::fprintf(stderr, "%zu events, %zu changes, %zu processes -> %s\n", events.size(),
                 changes.size(), processes.size(), to_utf8(output).c_str());
    return code == 0 ? 0 : 1;
}

// -------------------------------------------------------------------- show

int show(const std::wstring& path) {
    std::ifstream in(std::filesystem::path(path), std::ios::binary);
    json t = json::parse(in, nullptr, false);
    if (t.is_discarded() || t.value("format_version", 0) != 2) {
        std::wcerr << L"not a logfudge trace: " << path << L"\n";
        return 1;
    }
    std::string cmd;
    for (auto& a : t["command"]) cmd += (cmd.empty() ? "" : " ") + a.get<std::string>();
    std::printf("command:  %s\n", cmd.c_str());
    std::printf("host:     %s as %s, %s\n", t.value("host", "").c_str(),
                t.value("user", "").c_str(), t.value("started", "").c_str());
    std::printf("exit:     %lld after %.3f s\n", t.value("returncode", 0ll), t.value("duration", 0.0));
    std::printf("\nprocesses:\n");
    for (auto& p : t["processes"])
        std::printf("  %7.3fs  %7lld  %s\n", p.value("started", 0.0), p.value("pid", 0ll),
                    p.value("cmdline", "").c_str());
    std::printf("\nchanges:\n");
    for (auto& c : t["changes"]) {
        std::string op = c["op"];
        std::string what = c["path"];
        std::string detail;
        if (op == "write")
            detail = c["data"].is_null() ? "  (" + c.value("skipped", "") + ")"
                                         : "  " + std::to_string(c.value("size", 0ull)) + " bytes";
        std::printf("  %-16s %s%s\n", op.c_str(), what.c_str(), detail.c_str());
    }
    return 0;
}

}  // namespace

int wmain(int argc, wchar_t** argv) {
    SetConsoleOutputCP(CP_UTF8);
    if (argc < 3) return usage();
    std::wstring mode = argv[1];
    std::vector<std::wstring> rest(argv + 2, argv + argc);

    if (mode == L"capture") {
        std::wstring output;
        DWORD timeout = INFINITE;
        size_t i = 0;
        for (; i < rest.size(); ++i) {
            if (rest[i] == L"--") {
                ++i;
                break;
            }
            if ((rest[i] == L"-o" || rest[i] == L"--output") && i + 1 < rest.size()) {
                output = rest[++i];
            } else if (rest[i] == L"--timeout" && i + 1 < rest.size()) {
                timeout = static_cast<DWORD>(_wtof(rest[++i].c_str()) * 1000);
            } else {
                break;  // first argument of the program
            }
        }
        std::vector<std::wstring> command(rest.begin() + i, rest.end());
        if (output.empty() || command.empty()) return usage();
        return capture(output, command, timeout);
    }
    if (mode == L"show") return show(rest[0]);
    return usage();
}
