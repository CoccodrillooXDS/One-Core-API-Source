/* Update these checks only for a tested x86 release. Read TimeDateStamp,
   SizeOfImage and CheckSum from the final PE headers for the provider,
   NTDLL, WIN32K and each supported kernel. Review the cohort together.
   Keep the loaded module checks and reject unknown combinations. A new
   driver or INF also requires updated byte counts and SHA-256 digests
   in pairsetup.h. Test rollback and recovery with the previous release
   before shipping. These compatibility checks do not authenticate files. */
static int headerIs(const WCHAR *name, DWORD stamp, DWORD size, DWORD sum)
{
    WCHAR path[MAX_PATH];
    HANDLE f;
    IMAGE_DOS_HEADER dos;
    IMAGE_NT_HEADERS32 nt;
    DWORD got;
    int ok;
    if (!join(path, windows, name))
        return 0;
    f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE)
        return 0;
    ok = ReadFile(f, &dos, sizeof(dos), &got, NULL) && got == sizeof(dos) &&
         dos.e_magic == IMAGE_DOS_SIGNATURE && dos.e_lfanew >= 64 && dos.e_lfanew < 65536 &&
         SetFilePointer(f, dos.e_lfanew, NULL, FILE_BEGIN) == (DWORD)dos.e_lfanew &&
         ReadFile(f, &nt, sizeof(nt), &got, NULL) && got == sizeof(nt) &&
         nt.Signature == IMAGE_NT_SIGNATURE && nt.FileHeader.Machine == IMAGE_FILE_MACHINE_I386 &&
         nt.OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC && nt.FileHeader.TimeDateStamp == stamp &&
         nt.OptionalHeader.SizeOfImage == size && nt.OptionalHeader.CheckSum == sum;
    CloseHandle(f);
    return ok;
}
static int provider(void)
{
    return headerIs(L"\\System32\\drivers\\dxgkrnl.sys", 0x5010acbb, 0x130000, 0x13a823) &&
           headerIs(L"\\System32\\drivers\\dxgmms1.sys", 0x5010ac59, 0x43000, 0x4516c) &&
           headerIs(L"\\System32\\cdd.dll", 0x5010b9ee, 0x2c000, 0x2fff8);
}
/* Refuse to retire a file referenced by another driver service. */
static int exclusiveFile(void)
{
    SC_HANDLE m = OpenSCManagerW(NULL, NULL, SC_MANAGER_ENUMERATE_SERVICE | SC_MANAGER_CONNECT), s;
    DWORD bytes = 0, count = 0, i, n;
    ENUM_SERVICE_STATUSW *list;
    int ok = 0;
    BYTE data[8192];
    QUERY_SERVICE_CONFIGW *q = (QUERY_SERVICE_CONFIGW *)data;
    if (!m)
        return 0;
    EnumServicesStatusW(m, SERVICE_DRIVER, SERVICE_STATE_ALL, NULL, 0, &bytes, &count, NULL);
    if (!bytes || bytes > 256 * 1024)
    {
        CloseServiceHandle(m);
        return 0;
    }
    list = (ENUM_SERVICE_STATUSW *)malloc(bytes);
    if (list && EnumServicesStatusW(m, SERVICE_DRIVER, SERVICE_STATE_ALL, list, bytes, &n, &count, NULL) &&
        count)
    {
        for (i = 0; i < count; i++)
        {
            WCHAR *p;
            if (!_wcsicmp(list[i].lpServiceName, service))
                continue;
            s = OpenServiceW(m, list[i].lpServiceName, SERVICE_QUERY_CONFIG);
            if (!s)
                break;
            ok = QueryServiceConfigW(s, q, sizeof(data), &n);
            CloseServiceHandle(s);
            if (!ok || !q->lpBinaryPathName)
                break;
            p = wcsrchr(q->lpBinaryPathName, L'\\');
            p = p ? p + 1 : q->lpBinaryPathName;
            if (!_wcsnicmp(p, target->driver + 1, wcslen(target->driver + 1)))
                break;
        }
        ok = (i == count);
    }
    free(list);
    CloseServiceHandle(m);
    return ok;
}

/* Loaded modules distinguish the running profile from files queued for replacement. */
typedef struct
{
    PVOID section, mapped, base;
    ULONG size, flags;
    USHORT order, init, refs, offset;
    char path[256];
} MODULE_ENTRY;
typedef struct
{
    ULONG count;
    MODULE_ENTRY entry[1];
} MODULE_LIST;
typedef LONG(WINAPI *QUERY_MODULES)(ULONG, PVOID, ULONG, PULONG);

static int loadedImage(HMODULE h, DWORD stamp, DWORD size, DWORD sum)
{
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)h;
    const IMAGE_NT_HEADERS32 *nt;
    if (!h || dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew < 64 || dos->e_lfanew > 4096)
        return 0;
    nt = (const IMAGE_NT_HEADERS32 *)((const BYTE *)h + dos->e_lfanew);
    return nt->Signature == IMAGE_NT_SIGNATURE && nt->FileHeader.TimeDateStamp == stamp &&
           nt->OptionalHeader.SizeOfImage == size && nt->OptionalHeader.CheckSum == sum;
}
static int activeProfile(void)
{
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    QUERY_MODULES query = (QUERY_MODULES)GetProcAddress(nt, "NtQuerySystemInformation");
    MODULE_LIST *list;
    ULONG n = 0, i;
    int kernel = 0, graphics = 0;
    WCHAR name[MAX_PATH], file[MAX_PATH];
    if (!query || !provider() || !loadedImage(nt, 0x6B2C37B0, 0xc5000, 0xbeccd) ||
        !headerIs(L"\\System32\\win32k.sys", 0x6B2C3851, 0x1db000, 0x1d2c65))
        return 0;
    list = (MODULE_LIST *)malloc(1048576);
    if (!list)
        return 0;
    if (query(11, list, 1048576, &n) >= 0 && n >= 4 && n <= 1048576 &&
        list->count <= (n - 4) / sizeof(MODULE_ENTRY))
    {
        for (i = 0; i < list->count; i++)
        {
            MODULE_ENTRY *m = &list->entry[i];
            if (m->offset >= 256 || !memchr(m->path + m->offset, 0, 256 - m->offset) ||
                !MultiByteToWideChar(CP_ACP, 0, m->path + m->offset, -1, name, MAX_PATH))
                continue;
            if (!_wcsicmp(name, L"win32k.sys") && m->size == 0x1db000)
                graphics = 1;
            if (i || wcspbrk(name, L"\\/:") || !join(file, L"\\System32\\", name))
                continue;
            kernel = (m->size == 0x254000 && headerIs(file, 0x6B2C37B3, m->size, 0x2343e6)) ||
                     (m->size == 0x25c000 && headerIs(file, 0x6B2C37B8, m->size, 0x23ac02)) ||
                     (m->size == 0x267000 && headerIs(file, 0x6B2C37BC, m->size, 0x2413f9)) ||
                     (m->size == 0x271000 && headerIs(file, 0x6B2C37C0, m->size, 0x23eecc));
        }
    }
    free(list);
    return kernel && graphics;
}
