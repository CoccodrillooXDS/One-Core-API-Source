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

/* Check loaded images before retiring any driver file. */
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
