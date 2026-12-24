#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <setupapi.h>
#include <cfgmgr32.h>
#include <winsvc.h>
#include <wincrypt.h>
#include <stdio.h>
#include <wchar.h>
#include <stdlib.h>
#include <string.h>

static const GUID SystemClass = {
    0x4d36e97d, 0xe325, 0x11ce, {0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18}};

#include <sddl.h>
static const BYTE inf0[32] = {0x26, 0x86, 0x2a, 0xf8, 0xcb, 0x6b, 0x1b, 0x6a, 0x78, 0x16, 0xe3,
                              0x0f, 0x33, 0x6f, 0xff, 0x5a, 0xf1, 0xfe, 0x7d, 0x0a, 0xe9, 0x2d,
                              0xb1, 0xf4, 0xc5, 0xb7, 0x14, 0x3b, 0xc1, 0x1d, 0xf4, 0x55};
#define size_inf0 3256u
static const BYTE file0[32] = {0x21, 0x3d, 0x1f, 0x91, 0x15, 0xd9, 0x29, 0xe2, 0x10, 0x3d, 0x19,
                               0x3b, 0xef, 0x72, 0xbd, 0x14, 0xba, 0x08, 0x28, 0xa3, 0x62, 0x9f,
                               0x99, 0x94, 0x0f, 0x42, 0xb0, 0x79, 0x89, 0xdc, 0xac, 0x49};
#define size_file0 24576u
static const BYTE inf1[32] = {0xae, 0x5f, 0x8f, 0xb5, 0xc0, 0xc8, 0x32, 0x87, 0xf4, 0x76, 0xa8,
                              0x79, 0x02, 0x96, 0x2e, 0xac, 0x54, 0x3a, 0xeb, 0x47, 0x56, 0x77,
                              0xa8, 0xd3, 0x80, 0x67, 0xc2, 0xb1, 0xa5, 0x28, 0x95, 0xba};
#define size_inf1 4274u
static const BYTE file1[32] = {0x8a, 0xfa, 0x1f, 0x97, 0x09, 0x49, 0x4d, 0xf7, 0xd5, 0x41, 0x86,
                               0x8b, 0x3a, 0x9c, 0x90, 0x41, 0xe8, 0x3b, 0xa7, 0xf0, 0x26, 0x05,
                               0xd8, 0x6a, 0x1d, 0xe8, 0x4f, 0x3b, 0xe7, 0x90, 0x5c, 0x7d};
#define size_file1 42496u

typedef struct
{
    const WCHAR *id, *hw, *hwMulti, *name, *section, *inf, *driver, *svcKey;
    const BYTE *infBytes, *sysBytes;
    DWORD cbInf, cbSys, cbHardware;
} TARGET;
#define ROW(n, lower, sectionName, i)                                                                        \
    {L"ROOT\\" n L"\\0000",                                                                                  \
     L"ROOT\\" n,                                                                                            \
     L"ROOT\\" n L"\0",                                                                                      \
     n,                                                                                                      \
     sectionName,                                                                                            \
     L"\\" lower L".inf",                                                                                    \
     L"\\" n L".sys",                                                                                        \
     L"SYSTEM\\CurrentControlSet\\Services\\" n,                                                             \
     inf##i,                                                                                                 \
     file##i,                                                                                                \
     size_inf##i,                                                                                            \
     size_file##i,                                                                                           \
     sizeof(L"ROOT\\" n L"\0")}
static const TARGET pair[] = {ROW(L"BasicRender", L"basicrender", L"BasicRender", 0),
                              ROW(L"BasicDisplay", L"basicdisplay", L"MSBDD_Fallback", 1)};
static const TARGET *target;
#define instance (target->id)
#define hardware (target->hw)
#define hardwareMulti (target->hwMulti)
#define service (target->name)
#define sysRef (target->sysBytes)
#define infRef (target->infBytes)
static WCHAR dir[MAX_PATH], sourceInf[MAX_PATH], sourceSys[MAX_PATH], oem[MAX_PATH], sys[MAX_PATH],
    windows[MAX_PATH];
static int copystr(WCHAR *out, const WCHAR *in)
{
    size_t n = in ? wcslen(in) : 0;
    if (n >= MAX_PATH)
        return 0;
    if (n)
        memcpy(out, in, n * sizeof(WCHAR));
    out[n] = 0;
    return 1;
}
static int join(WCHAR *out, const WCHAR *a, const WCHAR *b)
{
    if (wcslen(a) + wcslen(b) + 1 >= MAX_PATH)
        return 0;
    wcscpy(out, a);
    wcscat(out, b);
    return 1;
}

static int paths(int i)
{
    WCHAR base[MAX_PATH];
    target = &pair[i];
    return join(sourceInf, dir, target->inf) && join(sourceSys, dir, target->driver) &&
           join(base, windows, L"\\System32\\drivers") && join(sys, base, target->driver);
}
static int digest(const WCHAR *path, BYTE *value, DWORD size)
{
    BYTE buf[8192];
    DWORD n, high = 0, len = 32;
    int ok = 0;
    HCRYPTPROV providerHandle = 0;
    HCRYPTHASH hash = 0;
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE)
        return 0;
    if ((!size || (GetFileSize(h, &high) == size && !high)) &&
        CryptAcquireContextW(&providerHandle, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT) &&
        CryptCreateHash(providerHandle, CALG_SHA_256, 0, 0, &hash))
    {
        while (ReadFile(h, buf, sizeof(buf), &n, NULL))
        {
            if (!n)
            {
                ok = CryptGetHashParam(hash, HP_HASHVAL, value, &len, 0) && len == 32;
                break;
            }
            if (!CryptHashData(hash, buf, n, 0))
                break;
        }
    }
    if (hash)
        CryptDestroyHash(hash);
    if (providerHandle)
        CryptReleaseContext(providerHandle, 0);
    CloseHandle(h);
    return ok;
}
static int matches(const WCHAR *path, const BYTE *data, DWORD size)
{
    BYTE value[32];
    return digest(path, value, size) && !memcmp(value, data, 32);
}
static int hardwarecheck(HDEVINFO h, SP_DEVINFO_DATA *d, int exact)
{
    WCHAR buf[2048];
    DWORD type = 0, n = 0, i, j = 0;
    if (!SetupDiGetDeviceRegistryPropertyW(h, d, SPDRP_HARDWAREID, &type, (PBYTE)buf, sizeof(buf), &n))
    {
        DWORD e = GetLastError();
        return (e == ERROR_INVALID_DATA || e == ERROR_INVALID_REG_PROPERTY) ? 0 : -1;
    }
    if (type != REG_MULTI_SZ || n < 2 * sizeof(WCHAR) || n > sizeof(buf) || n % sizeof(WCHAR))
        return -1;
    i = n / sizeof(WCHAR);
    if (buf[i - 1] || buf[i - 2])
        return -1;
    if (exact)
        return n == target->cbHardware && !memcmp(buf, hardwareMulti, n);
    while (j < i && buf[j])
    {
        size_t len = wcslen(buf + j);
        if (len >= i - j)
            return -1;
        if (!_wcsicmp(buf + j, hardware))
            return 1;
        j += (DWORD)len + 1;
    }
    return 0;
}
static int hwmatch(HDEVINFO h, SP_DEVINFO_DATA *d)
{
    return hardwarecheck(h, d, 1) == 1;
}
static int propservice(HDEVINFO h, SP_DEVINFO_DATA *d, WCHAR *out)
{
    DWORD type = 0, n = 0;
    memset(out, 0, MAX_PATH * sizeof(WCHAR));
    if (!SetupDiGetDeviceRegistryPropertyW(h, d, SPDRP_SERVICE, &type, (PBYTE)out, MAX_PATH * sizeof(WCHAR),
                                           &n))
    {
        if (GetLastError() == ERROR_INVALID_DATA || GetLastError() == ERROR_INVALID_REG_PROPERTY)
            return 1;
        return 0;
    }
    return type == REG_SZ && n >= sizeof(WCHAR) && n <= MAX_PATH * sizeof(WCHAR) && !(n % sizeof(WCHAR)) &&
           out[n / sizeof(WCHAR) - 1] == 0;
}
static int exactid(HDEVINFO h, SP_DEVINFO_DATA *d)
{
    WCHAR id[MAX_DEVICE_ID_LEN];
    return SetupDiGetDeviceInstanceIdW(h, d, id, MAX_DEVICE_ID_LEN, NULL) && !_wcsicmp(id, instance);
}
/* Enumerate present and phantom devices. A match anywhere else blocks installation. */
static int inventory(int allowExact, int requireService, int *found)
{
    HDEVINFO h;
    SP_DEVINFO_DATA d;
    DWORD i;
    WCHAR id[MAX_DEVICE_ID_LEN], svc[MAX_PATH];
    int ok = 0;
    *found = 0;
    h = SetupDiGetClassDevsW(NULL, NULL, NULL, DIGCF_ALLCLASSES);
    if (h == INVALID_HANDLE_VALUE)
        return 0;
    for (i = 0;; i++)
    {
        int idmatch, hw = 0, sm;
        memset(&d, 0, sizeof(d));
        d.cbSize = sizeof(d);
        if (!SetupDiEnumDeviceInfo(h, i, &d))
        {
            if (GetLastError() == ERROR_NO_MORE_ITEMS)
                ok = 1;
            break;
        }
        if (!SetupDiGetDeviceInstanceIdW(h, &d, id, MAX_DEVICE_ID_LEN, NULL) || !propservice(h, &d, svc))
            break;
        idmatch = !_wcsicmp(id, instance);
        sm = !_wcsicmp(svc, service);
        /* Match the hardware ID even when no service has been associated yet. */
        hw = hardwarecheck(h, &d, 0);
        if (hw < 0)
            break;
        if (idmatch || sm || hw)
        {
            wprintf(L"Device %ls service=%ls exact-hardware=%d\n", id, svc, hw);
            if (!allowExact || !idmatch || !IsEqualGUID(&d.ClassGuid, &SystemClass) || !hw ||
                !hwmatch(h, &d) || (requireService ? !sm : (svc[0] && !sm)) || *found)
                break;
            *found = 1;
        }
    }
    SetupDiDestroyDeviceInfoList(h);
    return ok;
}
static int apierror(const WCHAR *operation, DWORD code)
{
    wprintf(L"FAIL API %ls error=%lu (0x%08lx)\n", operation, code, code);
    fflush(stdout);
    return 0;
}
static int mismatch(const WCHAR *what)
{
    wprintf(L"FAIL validation %ls\n", what);
    fflush(stdout);
    return 0;
}
static void checkpoint(const WCHAR *name)
{
    wprintf(L"%ls\n", name);
    fflush(stdout);
}
static int selectdriver(HDEVINFO h, SP_DEVINFO_DATA *d)
{
    SP_DEVINSTALL_PARAMS_W p;
    SP_DRVINFO_DATA_W drv, chosen;
    SP_DRVINFO_DETAIL_DATA_W *detail = NULL;
    DWORD i, need;
    int count = 0;
    memset(&p, 0, sizeof(p));
    p.cbSize = sizeof(p);
    if (!SetupDiGetDeviceInstallParamsW(h, d, &p))
        goto done;
    p.Flags |= DI_ENUMSINGLEINF | DI_NOFILECOPY | DI_QUIETINSTALL;
    p.FlagsEx |= DI_FLAGSEX_ALLOWEXCLUDEDDRVS;
    if (!copystr(p.DriverPath, oem) || !SetupDiSetDeviceInstallParamsW(h, d, &p) ||
        !SetupDiBuildDriverInfoList(h, d, SPDIT_COMPATDRIVER))
        goto done;
    for (i = 0;; i++)
    {
        memset(&drv, 0, sizeof(drv));
        drv.cbSize = sizeof(drv);
        if (!SetupDiEnumDriverInfoW(h, d, SPDIT_COMPATDRIVER, i, &drv))
        {
            if (GetLastError() != ERROR_NO_MORE_ITEMS)
                goto done;
            break;
        }
        need = 0;
        SetupDiGetDriverInfoDetailW(h, d, &drv, NULL, 0, &need);
        if (need < sizeof(*detail) || need > 65536)
            goto done;
        detail = (SP_DRVINFO_DETAIL_DATA_W *)malloc(need);
        if (!detail)
            goto done;
        memset(detail, 0, need);
        detail->cbSize = sizeof(*detail);
        if (!SetupDiGetDriverInfoDetailW(h, d, &drv, detail, need, NULL) ||
            _wcsicmp(detail->InfFileName, oem) || _wcsicmp(detail->SectionName, target->section) ||
            _wcsicmp(detail->HardwareID, hardware) || drv.DriverVersion != 0x0006000223f04000ui64)
        {
            free(detail);
            detail = NULL;
            goto done;
        }
        wprintf(L"Compatible INF=%ls section=%ls\n", detail->InfFileName, detail->SectionName);
        free(detail);
        detail = NULL;
        chosen = drv;
        count++;
    }
    if (count != 1)
    {
        fwprintf(stderr, L"Expected one compatible driver, found %d.\n", count);
        goto done;
    }
    checkpoint(L"CALL SetupDiSetSelectedDriverW");
    if (!SetupDiSetSelectedDriverW(h, d, &chosen))
        return apierror(L"SetupDiSetSelectedDriverW", GetLastError());
    checkpoint(L"PASS SetupDiSetSelectedDriverW");
    return 1;
done:
    free(detail);
    return mismatch(L"compatible driver selection incomplete");
}
static int installselected(HDEVINFO h, SP_DEVINFO_DATA *d)
{
    SP_DEVINSTALL_PARAMS_W params;
    memset(&params, 0, sizeof(params));
    params.cbSize = sizeof(params);
    if (!SetupDiGetDeviceInstallParamsW(h, d, &params))
        return apierror(L"SetupDiGetDeviceInstallParamsW after selection", GetLastError());
    wprintf(L"Selected Flags=%08lx FlagsEx=%08lx\n", params.Flags, params.FlagsEx);

    if (!(params.Flags & DI_NOFILECOPY))
        return mismatch(L"DI_NOFILECOPY missing");
    checkpoint(L"CALL DIF_INSTALLDEVICE");
    if (!SetupDiCallClassInstaller(DIF_INSTALLDEVICE, h, d))
        return apierror(L"DIF_INSTALLDEVICE", GetLastError());
    if (!SetupDiGetDeviceInstallParamsW(h, d, &params))
        return 0;
    if (params.Flags & (DI_NEEDRESTART | DI_NEEDREBOOT))
        checkpoint(L"PnP deferred activation.");
    checkpoint(L"PASS DIF_INSTALLDEVICE");
    return 1;
}
static int absent(const WCHAR *key)
{
    HKEY h;
    LONG r = RegOpenKeyExW(HKEY_LOCAL_MACHINE, key, 0, KEY_READ, &h);
    if (!r)
        RegCloseKey(h);
    return r == ERROR_FILE_NOT_FOUND || r == ERROR_PATH_NOT_FOUND;
}
static int getstr(HKEY h, const WCHAR *key, WCHAR *buf)
{
    DWORD t, n = MAX_PATH * sizeof(WCHAR);
    return RegQueryValueExW(h, key, NULL, &t, (BYTE *)buf, &n) == ERROR_SUCCESS && t == REG_SZ && n >= 4 &&
           n <= MAX_PATH * sizeof(WCHAR) && !(n % 2) && !buf[n / 2 - 1] && buf[0];
}
static int ownermark(HDEVINFO h, SP_DEVINFO_DATA *d, const BYTE *owner, int create)
{
    HKEY key;
    BYTE value[16];
    DWORD type = 0, n = sizeof(value);
    LONG e;
    int ok = 0;
    key = create ? SetupDiCreateDevRegKeyW(h, d, DICS_FLAG_GLOBAL, 0, DIREG_DEV, NULL, NULL)
                 : SetupDiOpenDevRegKey(h, d, DICS_FLAG_GLOBAL, 0, DIREG_DEV, KEY_QUERY_VALUE);
    if (key == INVALID_HANDLE_VALUE)
        return 0;
    e = RegQueryValueExW(key, L"OcaBasicPairOwner", NULL, &type, value, &n);
    if (create && e == ERROR_FILE_NOT_FOUND)
    {
        e = RegSetValueExW(key, L"OcaBasicPairOwner", 0, REG_BINARY, owner, 16);
        if (e == ERROR_SUCCESS)
            e = RegFlushKey(key);
    }
    else if (e == ERROR_SUCCESS && type == REG_BINARY && n == 16 && !memcmp(value, owner, 16))
        ok = 1;
    RegCloseKey(key);
    if (create && e == ERROR_SUCCESS && !ok)
        return ownermark(h, d, owner, 0);
    return ok;
}
