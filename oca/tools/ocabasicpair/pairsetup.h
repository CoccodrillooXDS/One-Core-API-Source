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
typedef struct
{
    const WCHAR *id, *hw, *hwMulti, *name, *inf, *driver, *svcKey;
    DWORD cbHardware;
} TARGET;
#define ROW(n, lower)                                                                                        \
    {L"ROOT\\" n L"\\0000",                                                                                  \
     L"ROOT\\" n,                                                                                            \
     L"ROOT\\" n L"\0",                                                                                      \
     n,                                                                                                      \
     L"\\" lower L".inf",                                                                                    \
     L"\\" n L".sys",                                                                                        \
     L"SYSTEM\\CurrentControlSet\\Services\\" n,                                                             \
     sizeof(L"ROOT\\" n L"\0")}
static const TARGET pair[] = {ROW(L"BasicRender", L"basicrender"), ROW(L"BasicDisplay", L"basicdisplay")};
static const TARGET *target;
#define instance (target->id)
#define hardware (target->hw)
#define hardwareMulti (target->hwMulti)
#define service (target->name)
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
static int digest(const WCHAR *path, BYTE *value)
{
    BYTE buf[8192];
    DWORD n, len = 32;
    int ok = 0;
    HCRYPTPROV providerHandle = 0;
    HCRYPTHASH hash = 0;
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE)
        return 0;
    if (CryptAcquireContextW(&providerHandle, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT) &&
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
static int matches(const WCHAR *path, const BYTE *data)
{
    BYTE value[32];
    return digest(path, value) && !memcmp(value, data, 32);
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
/* The installer selects a compatible pair. Validate the package contract
   before registration and retain its exact contents for later comparisons.
   These digests establish continuity, not publisher trust. */
typedef struct
{
    BYTE driverHash[32], infHash[32];
    WCHAR section[MAX_PATH], actual[MAX_PATH];
    DWORD hasEvent;
} PACKAGE_ID;

static int nativeDriver(HANDLE file)
{
    IMAGE_DOS_HEADER dos;
    IMAGE_NT_HEADERS32 nt;
    LARGE_INTEGER length;
    DWORD got, i;
    IMAGE_SECTION_HEADER section;
    if (!GetFileSizeEx(file, &length) || !ReadFile(file, &dos, sizeof(dos), &got, NULL) ||
        got != sizeof(dos) || dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew < (LONG)sizeof(dos) ||
        length.QuadPart < (LONGLONG)dos.e_lfanew + sizeof(nt) ||
        SetFilePointer(file, dos.e_lfanew, NULL, FILE_BEGIN) != (DWORD)dos.e_lfanew ||
        !ReadFile(file, &nt, sizeof(nt), &got, NULL) || got != sizeof(nt))
        return 0;
    if (!(nt.Signature == IMAGE_NT_SIGNATURE && nt.FileHeader.Machine == IMAGE_FILE_MACHINE_I386 &&
          (nt.FileHeader.Characteristics & IMAGE_FILE_EXECUTABLE_IMAGE) &&
          nt.FileHeader.SizeOfOptionalHeader >= sizeof(nt.OptionalHeader) && nt.FileHeader.NumberOfSections &&
          nt.OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC &&
          nt.OptionalHeader.Subsystem == IMAGE_SUBSYSTEM_NATIVE && nt.OptionalHeader.AddressOfEntryPoint &&
          nt.OptionalHeader.AddressOfEntryPoint < nt.OptionalHeader.SizeOfImage &&
          nt.OptionalHeader.SizeOfHeaders <= length.QuadPart &&
          nt.OptionalHeader.SizeOfHeaders >=
              (ULONGLONG)dos.e_lfanew + sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER) +
                  nt.FileHeader.SizeOfOptionalHeader +
                  nt.FileHeader.NumberOfSections * sizeof(IMAGE_SECTION_HEADER)))
        return 0;
    if (SetFilePointer(file, nt.FileHeader.SizeOfOptionalHeader - sizeof(nt.OptionalHeader), NULL,
                       FILE_CURRENT) == INVALID_SET_FILE_POINTER)
        return 0;
    for (i = 0; i < nt.FileHeader.NumberOfSections; i++)
    {
        if (!ReadFile(file, &section, sizeof(section), &got, NULL) || got != sizeof(section))
            return 0;
        if ((section.Characteristics & IMAGE_SCN_MEM_EXECUTE) &&
            nt.OptionalHeader.AddressOfEntryPoint >= section.VirtualAddress &&
            nt.OptionalHeader.AddressOfEntryPoint - section.VirtualAddress < section.SizeOfRawData &&
            section.PointerToRawData >= nt.OptionalHeader.SizeOfHeaders &&
            (LONGLONG)section.PointerToRawData + section.SizeOfRawData <= length.QuadPart)
            return 1;
    }
    return 0;
}

static int infField(INFCONTEXT *line, DWORD index, WCHAR *value)
{
    return SetupGetStringFieldW(line, index, value, MAX_PATH, NULL) && value[0];
}
static int infNumber(HINF inf, const WCHAR *section, const WCHAR *key, int expected)
{
    INFCONTEXT line;
    INT value;
    return SetupFindFirstLineW(inf, section, key, &line) && SetupGetIntField(&line, 1, &value) &&
           value == expected;
}
static int serviceSection(HINF inf, PACKAGE_ID *id)
{
    INFCONTEXT line;
    WCHAR name[MAX_PATH], spec[MAX_PATH], path[MAX_PATH], relative[MAX_PATH];
    INT flags;
    if (!join(name, id->actual, L".Services") || SetupGetLineCountW(inf, name) != 1 ||
        !SetupFindFirstLineW(inf, name, L"AddService", &line) || !infField(&line, 1, spec) ||
        _wcsicmp(spec, service) || !SetupGetIntField(&line, 2, &flags) || !(flags & SPSVCINST_ASSOCSERVICE) ||
        !infField(&line, 3, spec))
        return 0;
    if (SetupGetFieldCount(&line) >= 4)
    {
        if (!SetupGetStringFieldW(&line, 4, name, MAX_PATH, NULL))
            return 0;
        if (name[0])
        {
            if (SetupGetLineCountW(inf, name) <= 0)
                return 0;
            id->hasEvent = 1;
        }
    }
    if (!infNumber(inf, spec, L"ServiceType", SERVICE_KERNEL_DRIVER) ||
        !infNumber(inf, spec, L"StartType", SERVICE_SYSTEM_START) ||
        !infNumber(inf, spec, L"ErrorControl", SERVICE_ERROR_IGNORE) ||
        !SetupFindFirstLineW(inf, spec, L"LoadOrderGroup", &line) || !infField(&line, 1, name) ||
        _wcsicmp(name, L"Video") || !SetupFindFirstLineW(inf, spec, L"ServiceBinary", &line) ||
        !infField(&line, 1, path) || !join(relative, L"%12%", target->driver))
        return 0;
    return !_wcsicmp(path, sys) || !_wcsicmp(path, relative);
}

/* Resolve the x86 model and its DDInstall section from the supplied INF.
   SetupAPI still selects exactly one compatible driver from the OEM copy. */
static int packageModel(HINF inf, PACKAGE_ID *id)
{
    INFCONTEXT line;
    WCHAR base[MAX_PATH], models[MAX_PATH], value[MAX_PATH];
    DWORD fields, i;
    if (SetupGetLineCountW(inf, L"Manufacturer") != 1 ||
        !SetupFindFirstLineW(inf, L"Manufacturer", NULL, &line) || !infField(&line, 1, base))
        return 0;
    fields = SetupGetFieldCount(&line);
    if (fields == 1)
    {
        if (!copystr(models, base))
            return 0;
    }
    else
    {
        for (i = 2; i <= fields; i++)
        {
            if (!infField(&line, i, value))
                return 0;
            if (!_wcsicmp(value, L"NTx86"))
                break;
        }
        if (i > fields || !join(models, base, L".NTx86"))
            return 0;
    }
    return SetupGetLineCountW(inf, models) == 1 && SetupFindFirstLineW(inf, models, NULL, &line) &&
           infField(&line, 1, id->section) && infField(&line, 2, value) && !_wcsicmp(value, hardware) &&
           SetupDiGetActualSectionToInstallW(inf, id->section, id->actual, MAX_PATH, NULL, NULL) &&
           serviceSection(inf, id);
}
static int packageIdentity(PACKAGE_ID *id)
{
    GUID guid;
    WCHAR cls[MAX_PATH];
    HINF inf;
    HANDLE image, metadata;
    int ok = 0;
    memset(id, 0, sizeof(*id));
    image = CreateFileW(sourceSys, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING,
                        FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (image == INVALID_HANDLE_VALUE)
        return 0;
    metadata = CreateFileW(sourceInf, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING,
                           FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (metadata != INVALID_HANDLE_VALUE)
    {
        BY_HANDLE_FILE_INFORMATION a, b;
        if (GetFileInformationByHandle(image, &a) && GetFileInformationByHandle(metadata, &b) &&
            !((a.dwFileAttributes | b.dwFileAttributes) &
              (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) &&
            nativeDriver(image) && SetupDiGetINFClassW(sourceInf, &guid, cls, MAX_PATH, NULL) &&
            IsEqualGUID(&guid, &SystemClass) && !_wcsicmp(cls, L"System"))
        {
            inf = SetupOpenInfFileW(sourceInf, L"System", INF_STYLE_WIN4, NULL);
            if (inf != INVALID_HANDLE_VALUE)
            {
                ok = packageModel(inf, id) && digest(sourceSys, id->driverHash) &&
                     digest(sourceInf, id->infHash);
                SetupCloseInfFile(inf);
            }
        }
        CloseHandle(metadata);
    }
    CloseHandle(image);
    return ok;
}
static int sectionMatches(const PACKAGE_ID *id, const WCHAR *section)
{
    return !_wcsicmp(section, id->section) || !_wcsicmp(section, id->actual);
}

static int selectdriver(HDEVINFO h, SP_DEVINFO_DATA *d, const PACKAGE_ID *package)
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
            _wcsicmp(detail->InfFileName, oem) || !sectionMatches(package, detail->SectionName) ||
            _wcsicmp(detail->HardwareID, hardware))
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
