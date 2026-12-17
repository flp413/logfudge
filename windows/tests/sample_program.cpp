// Test program for the Windows capture/replay test. It changes files and
// the registry in a few different ways and starts a child process, so the
// test can check that each kind of change ends up in the trace.
//
//   sample_program.exe <work dir>

#include <windows.h>
#include <cstdio>
#include <string>

static void write(const std::wstring& path, const void* data, DWORD size) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    DWORD n;
    WriteFile(h, data, size, &n, nullptr);
    CloseHandle(h);
}

int wmain(int argc, wchar_t** argv) {
    if (argc < 2) return 2;
    std::wstring dir = argv[1];

    CreateDirectoryW((dir + L"\\app").c_str(), nullptr);
    CreateDirectoryW((dir + L"\\app\\config").c_str(), nullptr);

    const char text[] = "<html>hello</html>\n";
    write(dir + L"\\app\\index.html", text, sizeof(text) - 1);

    unsigned char binary[256];
    for (int i = 0; i < 256; ++i) binary[i] = static_cast<unsigned char>(i);
    write(dir + L"\\app\\blob.bin", binary, sizeof(binary));

    // written next to the target and moved into place, like installers do
    const char ini[] = "[app]\r\nport=8080\r\n";
    write(dir + L"\\staging.ini", ini, sizeof(ini) - 1);
    MoveFileExW((dir + L"\\staging.ini").c_str(), (dir + L"\\app\\config\\app.ini").c_str(),
                MOVEFILE_REPLACE_EXISTING);

    DeleteFileW((dir + L"\\old.txt").c_str());  // created by the test beforehand

    HKEY key;
    RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\LogfudgeTest\\App", 0, nullptr, 0,
                    KEY_ALL_ACCESS, nullptr, &key, nullptr);
    const wchar_t name[] = L"sample";
    RegSetValueExW(key, L"Name", 0, REG_SZ, reinterpret_cast<const BYTE*>(name), sizeof(name));
    DWORD port = 8080;
    RegSetValueExW(key, L"Port", 0, REG_DWORD, reinterpret_cast<const BYTE*>(&port), sizeof(port));
    RegSetValueExW(key, L"Temp", 0, REG_DWORD, reinterpret_cast<const BYTE*>(&port), sizeof(port));
    RegDeleteValueW(key, L"Temp");
    RegCloseKey(key);
    RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\LogfudgeTest\\Old");  // also prepared by the test

    // the child writes a file on its own; it has to be followed too
    std::wstring cmd = L"cmd.exe /c echo from child> \"" + dir + L"\\app\\child.txt\"";
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi = {};
    if (CreateProcessW(nullptr, &cmd[0], nullptr, nullptr, FALSE, 0, nullptr, nullptr, &si, &pi)) {
        WaitForSingleObject(pi.hProcess, INFINITE);
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
    }
    std::puts("sample program done");
    return 0;
}
