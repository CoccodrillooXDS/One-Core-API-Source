#include "pairsetup.h"
#include "profile.h"

#define KEYNAME L"SOFTWARE\\OCAPI\\BasicPair"
#define EVENT                                                                                                \
    (indexNow ? L"SYSTEM\\CurrentControlSet\\Services\\EventLog\\System\\BasicDisplay"                       \
              : L"SYSTEM\\CurrentControlSet\\Services\\EventLog\\System\\BasicRender")
#define MARK L"OcaBasicPairOwner"
#define RUN L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run"
#define RESTART 3010
#define FAIL 5
static int observing, residual;
static HKEY journal;
static void progress(const WCHAR *text)
{
    DWORD e = GetLastError();
    wprintf(L"%ls: %ls\n", target ? service : L"Pair", text);
    if (journal && !observing)
    {
        RegSetValueExW(journal, L"LastStep", 0, REG_SZ, (BYTE *)text, (DWORD)(wcslen(text) + 1) * 2);
        if (target)
            RegSetValueExW(journal, L"LastDevice", 0, REG_SZ, (BYTE *)service,
                           (DWORD)(wcslen(service) + 1) * 2);
    }
    SetLastError(e);
}
static void failure(DWORD line, DWORD error)
{
    static int first;
    if (!first++ && journal && !observing)
    {
        RegSetValueExW(journal, L"LastCheck", 0, REG_DWORD, (BYTE *)&line, 4);
        RegSetValueExW(journal, L"LastErrorHint", 0, REG_DWORD, (BYTE *)&error, 4);
    }
    wprintf(L"Check %lu failed (last error hint %lu).\n", line, error);
}
#define YES(x)                                                                                               \
    do                                                                                                       \
    {                                                                                                        \
        if (!(x))                                                                                            \
        {                                                                                                    \
            failure(__LINE__, GetLastError());                                                               \
            return 0;                                                                                        \
        }                                                                                                    \
    } while (0)

enum
{
    INF = 1,
    FILECOPY = 2,
    NODE = 4,
    SVC = 8,
    LOGSOURCE = 16
};
typedef struct
{
    DWORD volume, hi, lo;
    FILETIME created;
} ID;
typedef struct
{
    DWORD flags;
    WCHAR inf[32];
    ID infId, sysId;
} ITEM;
/* PREPARE owns no PnP resources. MANAGED interlocks direct rollback.
   QUIESCING precedes any SCM change. ROLLBACK and ABORTED only collect
   stopped resources. PARKED preserves external registrations for upgrade. */
enum
{
    PREPARE,
    MANAGED,
    QUIESCING,
    ROLLBACK,
    PARKED,
    ABORTED
};
typedef struct
{
    DWORD version, removing, uncertain;
    BYTE token[16];
    ITEM item[2];
    DWORD pending, borrowed, phase;
    BYTE workerHash[32];
    PACKAGE_ID package[2];
} JOURNAL;
static JOURNAL state;
static ITEM *rec;
static int indexNow;
static int choose(int i)
{
    indexNow = i;
    rec = &state.item[i];
    return paths(i);
}
#define sysRef (state.package[indexNow].driverHash)
#define infRef (state.package[indexNow].infHash)
static int validPackage(const PACKAGE_ID *p)
{
    static const BYTE empty[32] = {0};
    return p->hasEvent <= 1 && p->section[0] && !p->section[MAX_PATH - 1] && p->actual[0] &&
           !p->actual[MAX_PATH - 1] && memcmp(p->driverHash, empty, 32) && memcmp(p->infHash, empty, 32);
}
/* A replacement package never changes the identity of an owned file.
   Only a fresh transaction or a parked legacy lease may acquire hashes. */
static int readPackage(void)
{
    PACKAGE_ID supplied[2];
    int i;
    for (i = 0; i < 2; i++)
    {
        YES(choose(i) && packageIdentity(&supplied[i]) && validPackage(&supplied[i]));
    }
    if (journal && state.version == 3)
        return !memcmp(state.package, supplied, sizeof(supplied));
    if (journal && !(state.version == 2 && state.borrowed && state.removing && state.phase == PARKED))
        return 0;
    memcpy(state.package, supplied, sizeof(supplied));
    return 1;
}
static int save(void)
{
    return !RegSetValueExW(journal, L"Receipt", 0, REG_BINARY, (BYTE *)&state, sizeof(state)) &&
           !RegFlushKey(journal);
}
static int validName(const WCHAR *s)
{
    int i = 3;
    if (_wcsnicmp(s, L"oem", 3))
        return 0;
    while (s[i] >= L'0' && s[i] <= L'9')
        i++;
    return i > 3 && i <= 26 && !_wcsicmp(s + i, L".inf");
}
static int validFlags(int i, const ITEM *r)
{
    DWORD f = r->flags;
    if (!f)
        return 1;
    if (f & ~(INF | FILECOPY | NODE | SVC | LOGSOURCE))
        return 0;
    if ((f & LOGSOURCE) && !state.package[i].hasEvent)
        return 0;
    if ((f & NODE) && !(f & FILECOPY))
        return 0;
    return !r->inf[31] && validName(r->inf);
}
static int load(int write)
{
    DWORD type, n = sizeof(state);
    LONG e = RegOpenKeyExW(HKEY_LOCAL_MACHINE, KEYNAME, 0, write ? KEY_READ | KEY_WRITE : KEY_READ, &journal);
    if (e == ERROR_FILE_NOT_FOUND || e == ERROR_PATH_NOT_FOUND)
        return 1;
    YES(!e);
    YES(!RegQueryValueExW(journal, L"Receipt", NULL, &type, (BYTE *)&state, &n) && type == REG_BINARY &&
        ((n == sizeof(state) && state.version == 3 && validPackage(&state.package[0]) &&
          validPackage(&state.package[1])) ||
         (n == FIELD_OFFSET(JOURNAL, package) && state.version == 2 && state.borrowed && state.removing &&
          !state.uncertain && state.phase == PARKED)));
    YES(validFlags(0, &state.item[0]) && validFlags(1, &state.item[1]));
    if (state.borrowed &&
        (state.item[0].flags || state.item[1].flags || state.item[0].inf[31] || state.item[1].inf[31]))
        return 0;
    if (state.uncertain > NODE || state.removing > 1 || state.pending > 1 || state.borrowed > 1 ||
        state.phase > ABORTED)
        return 0;
    return 1;
}
static int begin(void)
{
    SECURITY_ATTRIBUTES sa;
    PSECURITY_DESCRIPTOR sd = NULL;
    DWORD disp;
    LONG e;
    HCRYPTPROV prov;
    YES(CryptAcquireContextW(&prov, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT));
    e = CryptGenRandom(prov, sizeof(state.token), state.token);
    CryptReleaseContext(prov, 0);
    YES(e);
    YES(ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:P(A;;KA;;;SY)(A;;KA;;;BA)", SDDL_REVISION_1,
                                                             &sd, NULL));
    sa.nLength = sizeof(sa);
    sa.lpSecurityDescriptor = sd;
    sa.bInheritHandle = FALSE;
    e = RegCreateKeyExW(HKEY_LOCAL_MACHINE, KEYNAME, 0, NULL, 0, KEY_READ | KEY_WRITE, &sa, &journal, &disp);
    LocalFree(sd);
    YES(!e && disp == REG_CREATED_NEW_KEY);
    state.version = 3;
    return save();
}
/* An interrupted API call must never cause a later invocation to adopt an unknown object. */
static int changing(DWORD bit)
{
    state.pending = indexNow;
    state.uncertain = bit;
    return save();
}
static int changed(DWORD bit, int create)
{
    if (create)
        rec->flags |= bit;
    else
        rec->flags &= ~bit;
    state.uncertain = 0;
    return save();
}
static int identity(const WCHAR *path, ID *id, int create)
{
    BY_HANDLE_FILE_INFORMATION b;
    ID now;
    BOOL ok;
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING,
                           FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (h == INVALID_HANDLE_VALUE)
        return 0;
    ok = GetFileInformationByHandle(h, &b);
    CloseHandle(h);
    if (!ok || b.nNumberOfLinks != 1 ||
        b.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY))
        return 0;
    now.volume = b.dwVolumeSerialNumber;
    now.hi = b.nFileIndexHigh;
    now.lo = b.nFileIndexLow;
    now.created = b.ftCreationTime;
    if (create)
        *id = now;
    return !memcmp(&now, id, sizeof(now));
}
static int oemPath(const WCHAR *name)
{
    WCHAR base[MAX_PATH];
    return validName(name) && join(base, windows, L"\\inf\\") && join(oem, base, name);
}
static int ownKey(const WCHAR *name, int create)
{
    HKEY k;
    BYTE token[16];
    DWORD n = sizeof(token), type;
    LONG e;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, name, 0, KEY_QUERY_VALUE | (create ? KEY_SET_VALUE : 0), &k))
        return 0;
    e = RegQueryValueExW(k, MARK, NULL, &type, token, &n);
    if (create && e == ERROR_FILE_NOT_FOUND)
        e = RegSetValueExW(k, MARK, 0, REG_BINARY, state.token, 16);
    else if (create || e || type != REG_BINARY || n != 16 || memcmp(token, state.token, 16))
        e = ERROR_INVALID_DATA;
    RegCloseKey(k);
    return !e;
}
static int eventOK(int removing)
{
    HKEY k;
    DWORD t, n, v, sub, count;
    WCHAR buf[MAX_PATH];
    int ok;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, EVENT, 0, KEY_READ, &k))
        return 0;
    n = sizeof(v);
    ok = !RegQueryValueExW(k, L"TypesSupported", NULL, &t, (BYTE *)&v, &n) && t == REG_DWORD && n == 4 &&
         v == 7;
    n = sizeof(buf);
    ok = ok && !RegQueryValueExW(k, L"EventMessageFile", NULL, &t, (BYTE *)buf, &n) && t == REG_EXPAND_SZ &&
         n == sizeof(L"%SystemRoot%\\System32\\IoLogMsg.dll") && !buf[n / 2 - 1] &&
         !_wcsicmp(buf, L"%SystemRoot%\\System32\\IoLogMsg.dll");
    if (removing)
        ok = ok && !RegQueryInfoKeyW(k, NULL, NULL, NULL, &sub, NULL, NULL, &count, NULL, NULL, NULL, NULL) &&
             !sub && count == 3;
    RegCloseKey(k);
    return ok;
}
static int inspectService(SC_HANDLE s, DWORD *start, DWORD *running)
{
    BYTE buf[8192];
    QUERY_SERVICE_CONFIGW *q = (QUERY_SERVICE_CONFIGW *)buf;
    WCHAR rel[MAX_PATH], root[MAX_PATH];
    SERVICE_STATUS st;
    DWORD n;
    YES(QueryServiceConfigW(s, q, sizeof(buf), &n) && QueryServiceStatus(s, &st));
    YES(join(rel, L"System32\\drivers", target->driver) && join(root, L"\\SystemRoot\\", rel));
    YES(q->dwServiceType == SERVICE_KERNEL_DRIVER && q->dwErrorControl == SERVICE_ERROR_IGNORE &&
        q->lpLoadOrderGroup && !_wcsicmp(q->lpLoadOrderGroup, L"Video") && q->lpBinaryPathName &&
        (!_wcsicmp(q->lpBinaryPathName, sys) || !_wcsicmp(q->lpBinaryPathName, rel) ||
         !_wcsicmp(q->lpBinaryPathName, root)));
    *start = q->dwStartType;
    *running = st.dwCurrentState;
    return (*start == SERVICE_SYSTEM_START ||
            ((state.removing || observing) && *start == SERVICE_DISABLED)) &&
           (*running == SERVICE_RUNNING || *running == SERVICE_STOPPED);
}
enum
{
    READCFG,
    DISABLE,
    DELETEOWN,
    ENABLE
};
static int scm(int op, DWORD *start, DWORD *running)
{
    SC_HANDLE m, s;
    int ok = 0;
    DWORD mask = SERVICE_QUERY_CONFIG | SERVICE_QUERY_STATUS;
    if (op == DISABLE || op == ENABLE)
        mask |= SERVICE_CHANGE_CONFIG;
    if (op == DELETEOWN)
        mask |= DELETE;
    m = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    if (!m)
        return 0;
    s = OpenServiceW(m, service, mask);
    if (s)
    {
        ok = inspectService(s, start, running);
        if (op != READCFG && !state.borrowed)
            ok = ok && (rec->flags & SVC) && ownKey(target->svcKey, 0);
        if (op == DELETEOWN && state.borrowed)
            ok = 0;
        if (ok && op == DISABLE && *start != SERVICE_DISABLED)
            ok = ChangeServiceConfigW(s, SERVICE_NO_CHANGE, SERVICE_DISABLED, SERVICE_NO_CHANGE, NULL, NULL,
                                      NULL, NULL, NULL, NULL, NULL);
        if (ok && op == ENABLE && *start == SERVICE_DISABLED)
            ok = ChangeServiceConfigW(s, SERVICE_NO_CHANGE, SERVICE_SYSTEM_START, SERVICE_NO_CHANGE, NULL,
                                      NULL, NULL, NULL, NULL, NULL, NULL);
        if (ok && op == DELETEOWN)
            ok = *start == SERVICE_DISABLED && *running == SERVICE_STOPPED &&
                 (DeleteService(s) || GetLastError() == ERROR_SERVICE_MARKED_FOR_DELETE);
        CloseServiceHandle(s);
    }
    CloseServiceHandle(m);
    return ok;
}

static int binding(HDEVINFO h, SP_DEVINFO_DATA *d, int owned)
{
    WCHAR name[MAX_PATH], section[MAX_PATH];
    int ok;
    HKEY k = SetupDiOpenDevRegKey(h, d, DICS_FLAG_GLOBAL, 0, DIREG_DRV, KEY_QUERY_VALUE);
    if (k == INVALID_HANDLE_VALUE)
        return 0;
    ok = getstr(k, L"InfPath", name) && getstr(k, L"InfSection", section);
    RegCloseKey(k);
    return ok && sectionMatches(&state.package[indexNow], section) && oemPath(name) && matches(oem, infRef) &&
           (!owned || (!_wcsicmp(name, rec->inf) && identity(oem, &rec->infId, 0)));
}
static int inspectNode(int owned, int *started)
{
    HDEVINFO h;
    SP_DEVINFO_DATA d;
    DWORD flags = 0, problem = 0;
    int ok;
    WCHAR svc[MAX_PATH];
    h = SetupDiCreateDeviceInfoList(&SystemClass, NULL);
    if (h == INVALID_HANDLE_VALUE)
        return 0;
    memset(&d, 0, sizeof(d));
    d.cbSize = sizeof(d);
    ok = SetupDiOpenDeviceInfoW(h, instance, NULL, 0, &d) && exactid(h, &d) && hwmatch(h, &d) &&
         IsEqualGUID(&d.ClassGuid, &SystemClass) && propservice(h, &d, svc) && !_wcsicmp(svc, service) &&
         (!owned || ownermark(h, &d, state.token, 0)) && binding(h, &d, owned) &&
         CM_Get_DevNode_Status(&flags, &problem, d.DevInst, 0) == CR_SUCCESS;
    if (ok)
    {
        *started = !!(flags & DN_STARTED);
        wprintf(L"%ls: %ls, started=%d problem=%lu\n", instance, oem, *started, problem);
        if ((flags & DN_HAS_PROBLEM) && !state.removing && problem != CM_PROB_NEED_RESTART &&
            !(observing && (problem == CM_PROB_DISABLED_SERVICE || problem == CM_PROB_DISABLED)))
            ok = 0;
    }
    SetupDiDestroyDeviceInfoList(h);
    return ok;
}
static int ready[2], present[2];
static DWORD running[2], starts[2];
static int missingFile(const WCHAR *path)
{
    return GetFileAttributesW(path) == INVALID_FILE_ATTRIBUTES && GetLastError() == ERROR_FILE_NOT_FOUND;
}
static int inspect(int i)
{
    int found, started = 0, owned;
    YES(choose(i));
    owned = rec->flags != 0;
    YES(inventory(1, 1, &found));
    if (observing && !journal && (found || !absent(target->svcKey)) && !validPackage(&state.package[i]))
    {
        YES(readPackage() && choose(i));
    }
    present[i] = found;
    ready[i] = 0;
    running[i] = SERVICE_STOPPED;
    /* Read-only inspection has no authority to adopt a different
       installer's resources. A disabled service can outlive its node. */
    if (observing && !journal && !found && !absent(target->svcKey))
    {
        YES(scm(READCFG, &starts[i], &running[i]) && starts[i] == SERVICE_DISABLED);
        YES(matches(sys, sysRef));
        residual = 1;
        wprintf(L"%ls disabled; root removed, service still registered.\n", service);
        return 1;
    }
    if (journal && !state.borrowed && !owned && found)
        return mismatch(L"device outside ownership journal");
    if (owned)
    {
        YES(found == !!(rec->flags & NODE));
        YES(oemPath(rec->inf) && identity(oem, &rec->infId, 0) && matches(oem, infRef));
        if (rec->flags & FILECOPY)
            YES(identity(sys, &rec->sysId, 0));
        if (rec->flags & SVC)
            YES(ownKey(target->svcKey, 0));
        if (rec->flags & LOGSOURCE)
            YES(ownKey(EVENT, 0) && eventOK(1));
    }
    if (found || (rec->flags & FILECOPY))
        YES(matches(sys, sysRef));
    else
        YES(missingFile(sys));
    if (found || (rec->flags & SVC))
        YES(scm(READCFG, &starts[i], &running[i]));
    else
        YES(absent(target->svcKey));
    if (state.package[i].hasEvent && !(rec->flags & LOGSOURCE))
    {
        if (found)
            YES(eventOK(0));
        else
            YES(absent(EVENT));
    }
    if (found)
    {
        YES(inspectNode(owned, &started));
        if (observing)
            wprintf(L"%ls Start=%lu SCM=%lu\n", service, starts[i], running[i]);
        ready[i] = started && running[i] == SERVICE_RUNNING && starts[i] == SERVICE_SYSTEM_START;
    }
    else
        wprintf(L"%ls absent\n", instance);
    return 1;
}
static int publishInf(void)
{
    WCHAR dest[MAX_PATH], *name;
    int fresh;
    dest[0] = 0;
    YES(changing(INF));
    YES(matches(sourceInf, infRef));
    fresh = SetupCopyOEMInfW(sourceInf, dir, SPOST_PATH, SP_COPY_NOOVERWRITE, dest, MAX_PATH, NULL, NULL);
    if (!fresh && GetLastError() != ERROR_FILE_EXISTS)
        return apierror(L"SetupCopyOEMInfW", GetLastError());
    name = wcsrchr(dest, L'\\');
    YES(name && oemPath(name + 1) && !_wcsicmp(dest, oem) && matches(dest, infRef));
    YES(identity(dest, &rec->infId, 1));
    wcscpy(rec->inf, name + 1);
    return changed(INF, fresh);
}
static int registerNode(HDEVINFO h, SP_DEVINFO_DATA *d)
{
    int found;
    YES(inventory(0, 0, &found) && absent(target->svcKey) &&
        (!state.package[indexNow].hasEvent || absent(EVENT)));
    YES(SetupDiCreateDeviceInfoW(h, instance, &SystemClass, NULL, NULL, 0, d) && exactid(h, d));
    YES(SetupDiSetDeviceRegistryPropertyW(h, d, SPDRP_HARDWAREID, (const BYTE *)hardwareMulti,
                                          target->cbHardware));
    YES(changing(NODE));
    YES(SetupDiCallClassInstaller(DIF_REGISTERDEVICE, h, d) && exactid(h, d) && hwmatch(h, d));
    YES(ownermark(h, d, state.token, 1));
    YES(changed(NODE, 1));
    YES(matches(oem, infRef) && selectdriver(h, d, &state.package[indexNow]) && changing(NODE) &&
        installselected(h, d));
    YES(ownermark(h, d, state.token, 0) && binding(h, d, 1));
    YES(ownKey(target->svcKey, 1));
    if (state.package[indexNow].hasEvent)
    {
        YES(eventOK(0) && ownKey(EVENT, 1));
        rec->flags |= LOGSOURCE;
    }
    rec->flags |= SVC;
    return changed(NODE, 1);
}
static int stage(int i)
{
    HDEVINFO h;
    SP_DEVINFO_DATA d;
    int ok;
    YES(choose(i) && !rec->flags && !present[i]);
    YES(publishInf());
    YES(matches(sourceSys, sysRef) && changing(FILECOPY));
    YES(CopyFileW(sourceSys, sys, TRUE) && matches(sys, sysRef) && identity(sys, &rec->sysId, 1));
    YES(changed(FILECOPY, 1));
    memset(&d, 0, sizeof(d));
    d.cbSize = sizeof(d);
    h = SetupDiCreateDeviceInfoList(&SystemClass, NULL);
    YES(h != INVALID_HANDLE_VALUE);
    ok = registerNode(h, &d);
    SetupDiDestroyDeviceInfoList(h);
    return ok && inspect(i) && present[i];
}
/* Never detach the provider of an attached desktop. A stopped service
   needs no console, adapter or profile test after the boot boundary. */
static int independentDesktop(void)
{
    DWORD session, i;
    DISPLAY_DEVICEW d;
    int primary = 0;
    if (GetSystemMetrics(SM_REMOTESESSION) || !ProcessIdToSessionId(GetCurrentProcessId(), &session) ||
        session != WTSGetActiveConsoleSessionId())
        return 0;
    for (i = 0; i < 64; i++)
    {
        memset(&d, 0, sizeof(d));
        d.cb = sizeof(d);
        if (!EnumDisplayDevicesW(NULL, i, &d, 0))
            return primary == 1;
        if (!(d.StateFlags & DISPLAY_DEVICE_ATTACHED_TO_DESKTOP))
            continue;
        if (!d.DeviceID[0] || !wcschr(d.DeviceID, L'\\') || !_wcsnicmp(d.DeviceID, L"ROOT\\", 5) ||
            (d.StateFlags & DISPLAY_DEVICE_MIRRORING_DRIVER))
            return 0;
        if (d.StateFlags & DISPLAY_DEVICE_PRIMARY_DEVICE)
            primary++;
    }
    return 0;
}

/* A successful DIF_REMOVE can unregister a node while deferring
    its kernel teardown. Distinguish that case from a rejected request. */
#define ACCEPTED_PENDING 3011
static int unplug(HDEVINFO h, SP_DEVINFO_DATA *d, int live)
{
    SP_REMOVEDEVICE_PARAMS p;
    SP_DEVINSTALL_PARAMS_W params;
    DWORD flags = 0, problem = 0;
    WCHAR svc[MAX_PATH];
    CONFIGRET cr;
    YES(SetupDiOpenDeviceInfoW(h, instance, NULL, 0, d) && exactid(h, d) && hwmatch(h, d) &&
        IsEqualGUID(&d->ClassGuid, &SystemClass) && propservice(h, d, svc) &&
        (!svc[0] || !_wcsicmp(svc, service)));
    YES(ownermark(h, d, state.token, 0) && (!(rec->flags & SVC) || binding(h, d, 1)));
    cr = CM_Get_DevNode_Status(&flags, &problem, d->DevInst, 0);
    wprintf(L"%ls CM=%lu flags=%08lx problem=%lu\n", instance, (DWORD)cr, flags, problem);
    YES(cr == CR_SUCCESS || cr == CR_NO_SUCH_DEVNODE);
    if (live && (flags & DN_ROOT_ENUMERATED) && !(flags & DN_DISABLEABLE))
    {
        progress(L"Non-disableable root deferred to restart");
        return RESTART;
    }
    if ((flags & DN_STARTED) && !live)
        return RESTART;
    if (live && !independentDesktop())
        return RESTART;
    memset(&params, 0, sizeof(params));
    params.cbSize = sizeof(params);
    YES(SetupDiGetDeviceInstallParamsW(h, d, &params));
    params.Flags |= DI_QUIETINSTALL;
    params.FlagsEx |= DI_FLAGSEX_NOUIONQUERYREMOVE;
    YES(SetupDiSetDeviceInstallParamsW(h, d, &params));
    memset(&p, 0, sizeof(p));
    p.ClassInstallHeader.cbSize = sizeof(p.ClassInstallHeader);
    p.ClassInstallHeader.InstallFunction = DIF_REMOVE;
    p.Scope = DI_REMOVEDEVICE_GLOBAL;
    YES(SetupDiSetClassInstallParamsW(h, d, &p.ClassInstallHeader, sizeof(p)));
    progress(L"DIF_REMOVE");
    if (!SetupDiCallClassInstaller(DIF_REMOVE, h, d))
    {
        DWORD err = GetLastError();
        if (err == ERROR_NOT_DISABLEABLE || err == ERROR_CANT_REMOVE_DEVINST ||
            err == ERROR_PLUGPLAY_QUERY_VETOED || err == ERROR_PNP_REBOOT_REQUIRED ||
            err == ERROR_SUCCESS_REBOOT_REQUIRED || err == ERROR_SUCCESS_RESTART_REQUIRED)
        {
            RegSetValueExW(journal, indexNow ? L"DisplayPnP" : L"RenderPnP", 0, REG_DWORD, (BYTE *)&err, 4);
            progress(L"PnP deferred removal");
            return RESTART;
        }
        apierror(L"DIF_REMOVE", err);
        failure(__LINE__, err);
        return 0;
    }
    /* NT5 can accept global removal and report a query-remove veto
       through these flags. Do not treat TRUE as permission to delete. */
    YES(SetupDiGetDeviceInstallParamsW(h, d, &params));
    if (params.Flags & (DI_NEEDREBOOT | DI_NEEDRESTART))
    {
        progress(L"PnP restart requested");
        return ACCEPTED_PENDING;
    }
    return 1;
}
/* State local to one recovery invocation. Never resubmit a vetoed or
   accepted PnP request while observing the other device's rundown. */
static int polling, pendingChange, requested[2], deleting[2];
static DWORD retries;

static int waitForChange(void)
{
    pendingChange = 1;
    return RESTART;
}

static int removeNode(int i, int live)
{
    HDEVINFO h;
    SP_DEVINFO_DATA d;
    int result, found;
    YES(choose(i) && inventory(1, 0, &found));
    if (!found)
        return changed(NODE, 0);
    if (polling && requested[i])
        return requested[i] == RESTART ? RESTART : waitForChange();
    memset(&d, 0, sizeof(d));
    d.cbSize = sizeof(d);
    h = SetupDiCreateDeviceInfoList(&SystemClass, NULL);
    YES(h != INVALID_HANDLE_VALUE);
    result = unplug(h, &d, live);
    if (polling)
        requested[i] = result;
    SetupDiDestroyDeviceInfoList(h);
    if (result != 1 && result != ACCEPTED_PENDING)
        return result;
    YES(inventory(1, 0, &found));
    if (found)
    {
        progress(L"Node still registered");
        return waitForChange();
    }
    YES(changed(NODE, 0));
    return result;
}

static int serviceGone(void);
static int retire(int i)
{
    int found;
    DWORD start, run;
    YES(choose(i) && !state.borrowed);
    if (!rec->flags)
        return 1;
    YES(!(rec->flags & NODE));
    YES(inventory(0, 0, &found));
    if (rec->flags & SVC)
    {
        progress(L"Retire stopped service");
        if (!absent(target->svcKey) && !deleting[i])
        {
            YES(scm(DELETEOWN, &start, &run));
            if (polling)
                deleting[i] = 1;
        }
        if (!serviceGone())
        {
            progress(L"Waiting for SCM deletion");
            return waitForChange();
        }
        YES(changed(SVC, 0));
    }
    if (rec->flags & LOGSOURCE)
    {
        progress(L"Retire event source");
        if (!absent(EVENT))
            YES(ownKey(EVENT, 0) && eventOK(1) && !RegDeleteKeyW(HKEY_LOCAL_MACHINE, EVENT));
        YES(changed(LOGSOURCE, 0));
    }
    if (rec->flags & FILECOPY)
    {
        progress(L"Retire unshared image");
        if (!missingFile(sys))
        {
            DWORD err;
            SetLastError(ERROR_SUCCESS);
            if (!identity(sys, &rec->sysId, 0) || !matches(sys, sysRef))
            {
                err = GetLastError();
                if (err == ERROR_SHARING_VIOLATION || err == ERROR_LOCK_VIOLATION)
                    return waitForChange();
                return apierror(L"Verify owned driver", err);
            }
            YES(exclusiveFile());
            if (!DeleteFileW(sys))
            {
                err = GetLastError();
                if (err == ERROR_SHARING_VIOLATION || err == ERROR_LOCK_VIOLATION)
                    return waitForChange();
                return apierror(L"Retire owned driver", err);
            }
        }
        YES(changed(FILECOPY, 0));
    }
    if (rec->flags & INF)
    {
        progress(L"Retire unused OEM INF");
        YES(oemPath(rec->inf));
        if (!missingFile(oem))
            YES(identity(oem, &rec->infId, 0) && matches(oem, infRef) &&
                SetupUninstallOEMInfW(rec->inf, 0, NULL));
        YES(changed(INF, 0));
    }
    return 1;
}

#define ARP L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\OCAB"
#define REMOVE L"UninstallString"
#define GUARD L"RemovalRequired"
#define RUNNAME L"OCABasicPairRecovery"
#define AFTER L"SOFTWARE\\OCAPI\\BasicPair\\SameBoot"
static WCHAR self[MAX_PATH], worker[MAX_PATH], spun[MAX_PATH], payload[MAX_PATH];
static int workerName(void)
{
    WCHAR suffix[64];
    DWORD i;
    wcscpy(suffix, L"\\System32\\OcaBP-");
    for (i = 0; i < 16; i++)
        _snwprintf(suffix + wcslen(suffix), 3, L"%02X", (unsigned)state.token[i]);
    wcscat(suffix, L".exe");
    return join(worker, windows, suffix);
}
static int setText(HKEY k, const WCHAR *key, const WCHAR *value)
{
    return !RegSetValueExW(k, key, 0, REG_SZ, (const BYTE *)value,
                           (DWORD)((wcslen(value) + 1) * sizeof(WCHAR))) &&
           !RegFlushKey(k);
}
static int command(WCHAR *s, const WCHAR *file, const WCHAR *verb)
{
    if (wcslen(file) + wcslen(verb) + 4 >= MAX_PATH)
        return 0;
    wcscpy(s, L"\"");
    wcscat(s, file);
    wcscat(s, L"\" ");
    wcscat(s, verb);
    return 1;
}
static int guard(int on)
{
    DWORD one = 1;
    LONG e;
    if (on)
        e = RegSetValueExW(journal, GUARD, 0, REG_DWORD, (BYTE *)&one, sizeof(one));
    else
        e = RegDeleteValueW(journal, GUARD);
    return (!e || (!on && e == ERROR_FILE_NOT_FOUND)) && !RegFlushKey(journal);
}
/* Only administrators can read the receipt. Run persists across vetoes and logoffs. */
static int schedule(int on)
{
    HKEY k;
    WCHAR cmd[MAX_PATH], old[MAX_PATH];
    DWORD n = sizeof(old), t;
    LONG e;
    int ok;
    YES(command(cmd, worker, L"recover"));
    YES(!RegCreateKeyExW(HKEY_LOCAL_MACHINE, RUN, 0, NULL, 0, KEY_READ | KEY_SET_VALUE, NULL, &k, NULL));
    e = RegQueryValueExW(k, RUNNAME, NULL, &t, (BYTE *)old, &n);
    if (e == ERROR_FILE_NOT_FOUND)
        ok = !on || setText(k, RUNNAME, cmd);
    else
        ok = !e && t == REG_SZ && n == (wcslen(cmd) + 1) * sizeof(WCHAR) && !memcmp(old, cmd, n) &&
             (on || (!RegDeleteValueW(k, RUNNAME) && !RegFlushKey(k)));
    RegCloseKey(k);
    return ok;
}
/* Only interpose on the canonical local OCAB command. Never execute registry text. */
static int route(int redirect)
{
    HKEY k;
    WCHAR cmd[MAX_PATH], old[MAX_PATH], expanded[MAX_PATH], quoted[MAX_PATH];
    DWORD t, n = sizeof(old);
    int ok = 0;
    YES(command(cmd, worker, L"uninstall") && command(quoted, spun, L""));
    quoted[wcslen(quoted) - 1] = 0;
    YES(!RegOpenKeyExW(HKEY_LOCAL_MACHINE, ARP, 0, KEY_READ | KEY_SET_VALUE, &k));
    if (!RegQueryValueExW(k, REMOVE, NULL, &t, (BYTE *)old, &n) && (t == REG_SZ || t == REG_EXPAND_SZ) &&
        n >= 4 && n <= sizeof(old) && !(n % 2) && !old[n / 2 - 1] && wcslen(old) + 1 == n / 2)
    {
        DWORD count = ExpandEnvironmentStringsW(old, expanded, MAX_PATH);
        if (count && count <= MAX_PATH)
        {
            if (!_wcsicmp(expanded, cmd))
                ok = redirect || setText(k, REMOVE, quoted);
            else if (!_wcsicmp(expanded, quoted) || !_wcsicmp(expanded, spun))
                ok = !redirect || setText(k, REMOVE, cmd);
        }
    }
    RegCloseKey(k);
    return ok;
}
/* The installer owns stack compatibility. Its opt-in is removed on
   rollback. Recovery of disabled resources never requires the payload. */
static int installerReady(void)
{
    HKEY key;
    DWORD type, value, n = sizeof(value);
    int ok;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, ARP, 0, KEY_QUERY_VALUE, &key))
        return 0;
    ok = !RegQueryValueExW(key, L"BasicPairEnabled", NULL, &type, (BYTE *)&value, &n) && type == REG_DWORD &&
         n == sizeof(value) && value == 1;
    RegCloseKey(key);
    return ok;
}
static int guardedPackage(void)
{
    WCHAR file[MAX_PATH], line[512];
    DWORD i, n;
    if (GetFileAttributesW(spun) == INVALID_FILE_ATTRIBUTES ||
        !join(file, windows, L"\\$NtUninstallOCAB$\\spuninst\\spuninst.inf"))
        return 0;
    n = GetPrivateProfileSectionW(L"PreRequisite", line, 512, file);
    if (!n || n >= 510)
        return 0;
    for (i = 0; i < n; i += (DWORD)wcslen(line + i) + 1)
        if (wcsstr(line + i, L"BasicPairSafe.Section"))
            break;
    if (i >= n)
        return 0;
    n = GetPrivateProfileStringW(L"BasicPairSafe.Section", L"NotPresentOp", L"", line, 512, file);
    return n && n < 511 && wcsstr(line, KEYNAME) && wcsstr(line, GUARD);
}
static int arm(void)
{
    YES(workerName());
    if (state.phase == PARKED)
    {
        HCRYPTPROV prov;
        BOOL ok;
        YES(CryptAcquireContextW(&prov, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT));
        ok = CryptGenRandom(prov, sizeof(state.token), state.token);
        CryptReleaseContext(prov, 0);
        YES(ok && workerName());
        state.phase = PREPARE;
    }
    if (state.phase == PREPARE)
    {
        YES(digest(self, state.workerHash) && save());
        if (!CopyFileW(self, worker, TRUE))
            YES(GetLastError() == ERROR_FILE_EXISTS);
    }
    YES(matches(worker, state.workerHash) && schedule(1) && route(1));
    YES(guard(1));
    state.phase = MANAGED;
    return save();
}
/* Separate the synchronous request from the post-boot retry. */
static int markBoot(void)
{
    HKEY k;
    YES(!RegCreateKeyExW(HKEY_LOCAL_MACHINE, AFTER, 0, NULL, REG_OPTION_VOLATILE, KEY_READ | KEY_SET_VALUE,
                         NULL, &k, NULL));
    RegDeleteValueW(k, L"Done");
    RegDeleteValueW(k, L"Started");
    RegCloseKey(k);
    return 1;
}
static int forget(void)
{
    if (!absent(ARP))
        YES(route(0));
    progress(L"Retire worker");
    YES(guard(0) && schedule(0));
    if (!missingFile(worker))
    {
        YES(matches(worker, state.workerHash));
        if (!DeleteFileW(worker) && !MoveFileExW(worker, NULL, MOVEFILE_DELAY_UNTIL_REBOOT))
        {
            schedule(1);
            return 0;
        }
    }
    if (state.borrowed)
    {
        state.phase = PARKED;
        return save();
    }
    return !RegDeleteKeyW(HKEY_LOCAL_MACHINE, KEYNAME);
}
/* Registration and the class installer are separate transactions. Only
   recover a service tied to the marked exact devnode and the pinned image. */
static int reconcile(void)
{
    HDEVINFO h;
    SP_DEVINFO_DATA d;
    WCHAR svc[MAX_PATH];
    int ok, found;
    if (!state.uncertain)
        return 1;
    YES(choose(state.pending));
    if (state.uncertain == NODE)
    {
        YES(inventory(1, 0, &found));
        if (found && !(rec->flags & NODE) && absent(target->svcKey))
        {
            /* The register call can be interrupted before its ownership marker.
               Leave any unmarked node untouched; it cannot start a missing service. */
            HDEVINFO nodes = SetupDiCreateDeviceInfoList(&SystemClass, NULL);
            YES(nodes != INVALID_HANDLE_VALUE);
            memset(&d, 0, sizeof(d));
            d.cbSize = sizeof(d);
            ok = SetupDiOpenDeviceInfoW(nodes, instance, NULL, 0, &d) && ownermark(nodes, &d, state.token, 0);
            SetupDiDestroyDeviceInfoList(nodes);
            if (!ok)
            {
                state.uncertain = 0;
                return save();
            }
        }
        if (found)
        {
            memset(&d, 0, sizeof(d));
            d.cbSize = sizeof(d);
            h = SetupDiCreateDeviceInfoList(&SystemClass, NULL);
            YES(h != INVALID_HANDLE_VALUE);
            ok = SetupDiOpenDeviceInfoW(h, instance, NULL, 0, &d) && exactid(h, &d) && hwmatch(h, &d) &&
                 ownermark(h, &d, state.token, 0) && propservice(h, &d, svc);
            if (ok && !absent(target->svcKey))
            {
                ok = !_wcsicmp(svc, service) && binding(h, &d, 1) && identity(sys, &rec->sysId, 0) &&
                     matches(sys, sysRef) && (ownKey(target->svcKey, 0) || ownKey(target->svcKey, 1));
                if (ok)
                    rec->flags |= SVC;
            }
            SetupDiDestroyDeviceInfoList(h);
            YES(ok);
            rec->flags |= NODE;
            if (state.package[indexNow].hasEvent && !absent(EVENT))
            {
                YES(eventOK(0) && (ownKey(EVENT, 0) || ownKey(EVENT, 1)));
                rec->flags |= LOGSOURCE;
            }
        }
        else
            YES(absent(target->svcKey));
    }
    /* An interrupted file publication without an identity is never adopted. */
    state.uncertain = 0;
    return save();
}
static int lease(int i, int remember)
{
    int found, started;
    ID id;
    WCHAR *name;
    YES(choose(i) && inventory(1, 1, &found) && found && inspectNode(0, &started) && matches(sys, sysRef) &&
        identity(sys, &rec->sysId, remember));
    name = wcsrchr(oem, L'\\');
    YES(name && validName(name + 1));
    if (remember)
        wcscpy(rec->inf, name + 1);
    YES(!_wcsicmp(rec->inf, name + 1) && identity(oem, &id, 1));
    if (remember)
        rec->infId = id;
    return !memcmp(&rec->infId, &id, sizeof(id));
}
static int changeStart(int i, int enable)
{
    DWORD start, run;
    HKEY k;
    int ok;
    YES(choose(i));
    if (state.borrowed)
        YES(lease(i, 0));
    else if (!(rec->flags & SVC) || absent(target->svcKey))
        return absent(target->svcKey);
    YES(identity(sys, &rec->sysId, 0) && matches(sys, sysRef));
    YES(scm(enable ? ENABLE : DISABLE, &start, &run));
    YES(!RegOpenKeyExW(HKEY_LOCAL_MACHINE, target->svcKey, 0, KEY_READ, &k));
    ok = !RegFlushKey(k);
    RegCloseKey(k);
    return ok && scm(READCFG, &start, &run) &&
           start == (DWORD)(enable ? SERVICE_SYSTEM_START : SERVICE_DISABLED);
}

static int phase(DWORD value)
{
    state.phase = value;
    return save();
}
static int suspendPair(void)
{
    int display, render;
    YES(schedule(1) && markBoot());
    YES(reconcile());
    state.removing = 1;
    YES(phase(QUIESCING));
    display = changeStart(1, 0);
    render = changeStart(0, 0);
    YES(display && render && guard(0));
    return 1;
}
static int resumePair(void)
{
    YES(installerReady() && guardedPackage() && guard(1));
    YES(changeStart(0, 1) && changeStart(1, 1));
    state.removing = 0;
    return phase(MANAGED) && schedule(0);
}
/* A hardware restart request does not prove a live driver still owns the
   image. After a boot with Start disabled, require positive evidence of
   quiescence before retiring service metadata and files. */
static int imageAbsent(void)
{
    QUERY_MODULES query =
        (QUERY_MODULES)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQuerySystemInformation");
    MODULE_LIST *list;
    WCHAR name[MAX_PATH];
    ULONG n = 0, i;
    int clear = 0;
    if (!query)
        return 0;
    list = (MODULE_LIST *)malloc(1048576);
    if (!list)
        return 0;
    if (query(11, list, 1048576, &n) >= 0 && n >= 4 && n <= 1048576 && list->count &&
        list->count <= (n - 4) / sizeof(MODULE_ENTRY))
    {
        for (i = 0; i < list->count; i++)
        {
            MODULE_ENTRY *m = &list->entry[i];
            if (m->offset >= sizeof(m->path) ||
                !memchr(m->path + m->offset, 0, sizeof(m->path) - m->offset) ||
                !MultiByteToWideChar(CP_ACP, 0, m->path + m->offset, -1, name, MAX_PATH) || !name[0] ||
                !_wcsicmp(name, target->driver + 1))
                break;
        }
        clear = i == list->count;
    }
    free(list);
    return clear;
}

/* DeleteService marks a service. Closing the last handle can lag behind
   its return. Never delete its registry key or hold it open while waiting. */
static int serviceGone(void)
{
    DWORD i, err;
    SC_HANDLE m = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT), s;
    if (!m)
        return 0;
    for (i = 0; i < 31; i++)
    {
        s = OpenServiceW(m, service, SERVICE_QUERY_STATUS);
        if (s)
        {
            CloseServiceHandle(s);
            break;
        }
        err = GetLastError();
        if (err == ERROR_SERVICE_DOES_NOT_EXIST && absent(target->svcKey))
        {
            CloseServiceHandle(m);
            return 1;
        }
        if (err != ERROR_SERVICE_MARKED_FOR_DELETE && err != ERROR_SERVICE_DOES_NOT_EXIST)
            break;
        if (polling)
            break;
        if (i < 30)
            Sleep(100);
    }
    CloseServiceHandle(m);
    return 0;
}
static void outcome(int i, int result)
{
    DWORD value = (DWORD)result;
    wprintf(L"%ls retirement result %lu, remaining flags %lx\n", pair[i].name, value, state.item[i].flags);
    RegSetValueExW(journal, i ? L"DisplayResult" : L"RenderResult", 0, REG_DWORD, (BYTE *)&value, 4);
}
/* Both start settings must be safe before any PnP request. An accepted
   removal is not a license to remove the companion's resources. */
/* A service already submitted for deletion can reject OpenService.
   Recheck its disabled setting without holding a key across a wait.
   Only serviceGone authorizes release of the remaining resources. */
static int stillDisabled(void)
{
    HKEY key;
    DWORD start, type, n = sizeof(start);
    int ok;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, target->svcKey, 0, KEY_QUERY_VALUE, &key))
        return absent(target->svcKey);
    ok = !RegQueryValueExW(key, L"Start", NULL, &type, (BYTE *)&start, &n) && type == REG_DWORD &&
         n == sizeof(start) && start == SERVICE_DISABLED;
    RegCloseKey(key);
    return ok || absent(target->svcKey);
}
static int safeStart(int i, DWORD *run)
{
    DWORD start;
    YES(choose(i));
    *run = SERVICE_STOPPED;
    if (absent(target->svcKey))
        return 1;
    YES(rec->flags & SVC);
    if (deleting[i])
        return (ownKey(target->svcKey, 0) && stillDisabled()) || absent(target->svcKey);
    YES(ownKey(target->svcKey, 0));
    YES(scm(READCFG, &start, run) && start == SERVICE_DISABLED);
    return 1;
}
static int oneDevice(int i, int live, DWORD initial, int priorRestart)
{
    int result = 1;
    DWORD current;
    YES(choose(i));
    if (!rec->flags)
        return 1;
    if (!live && initial != SERVICE_STOPPED)
        return waitForChange();
    if (rec->flags & NODE)
    {
        progress(L"Validate owned node");
        result = removeNode(i, live);
        if (result != 1 && result != ACCEPTED_PENDING)
            return result;
    }
    if (priorRestart || (live && result == ACCEPTED_PENDING))
        return RESTART;
    YES(safeStart(i, &current));
    if (current != SERVICE_STOPPED || !imageAbsent())
    {
        progress(L"Waiting for driver rundown");
        return waitForChange();
    }
    if (result == ACCEPTED_PENDING)
    {
        /* DIF_REMOVE accepted global unregister on an already stopped
           device. Record the OS restart indication; do not clear it. */
        DWORD one = 1;
        RegSetValueExW(journal, i ? L"DisplayRestart" : L"RenderRestart", 0, REG_DWORD, (BYTE *)&one, 4);
        progress(L"Accepted unregister after disabled boot; restart indicated");
    }
    return retire(i);
}
static int collect(int beforeBoot, int priorRestart)
{
    int i, valid[2], result[2];
    DWORD initial[2];
    YES(state.removing && !state.uncertain);
    if (state.borrowed)
        return beforeBoot ? RESTART : 1;
    for (i = 1; i >= 0; i--)
        valid[i] = safeStart(i, &initial[i]);
    YES(valid[0] && valid[1]);
    for (i = 1; i >= 0; i--)
    {
        result[i] = oneDevice(i, beforeBoot, initial[i], priorRestart);
        outcome(i, result[i]);
    }
    /* A refusal is deferrable only while surviving registrations remain
       safely disabled. A mismatched service is always a hard failure. */
    for (i = 1; i >= 0; i--)
        valid[i] = safeStart(i, &initial[i]);
    YES(valid[0] && valid[1] && result[0] && result[1]);
    if (priorRestart && !beforeBoot)
        YES(markBoot());
    return (result[0] == 1 && result[1] == 1) ? 1 : RESTART;
}

static int sweep(void)
{
    static const DWORD delays[] = {250, 500, 1000, 2000, 4000, 6000, 8000, 8000};
    DWORD began = GetTickCount();
    int result;
    YES(state.removing && absent(AFTER));
    polling = !_wcsicmp(self, worker);
    retries = 0;
    memset(requested, 0, sizeof(requested));
    memset(deleting, 0, sizeof(deleting));
    progress(L"After restart cleanup");
    for (;;)
    {
        pendingChange = 0;
        result = collect(0, 0);
        if (result != RESTART || !polling || !pendingChange ||
            retries >= sizeof(delays) / sizeof(delays[0]) ||
            GetTickCount() - began >= 30000 - delays[retries])
            break;
        Sleep(delays[retries++]);
        if (GetTickCount() - began >= 30000)
            break;
        YES(absent(AFTER) && matches(worker, state.workerHash));
    }
    polling = 0;
    if (result != 1)
        return result;
    return forget();
}

static int beganRollback(void)
{
    HKEY k;
    DWORD n = 4, t, v;
    int result;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, AFTER, 0, KEY_READ, &k))
        return 0;
    result = !RegQueryValueExW(k, L"Started", NULL, &t, (BYTE *)&v, &n) && n == 4 && t == REG_DWORD && v == 1;
    RegCloseKey(k);
    return result;
}
/* spuninst runs this synchronous notification after user confirmation.
   Only the ARP worker under the normal pair mutex mutates the receipt.
   Never hold up OS rollback on an optional notification failure. */
static int notifyRollback(void)
{
    HKEY k;
    DWORD one = 1, done, n, type, i;
    if (!journal || !state.removing || state.phase != QUIESCING)
        return 1;
    YES(!_wcsicmp(dir, payload) && matches(self, state.workerHash));
    YES(!RegOpenKeyExW(HKEY_LOCAL_MACHINE, AFTER, 0, KEY_SET_VALUE | KEY_QUERY_VALUE, &k));
    if (!RegSetValueExW(k, L"Started", 0, REG_DWORD, (BYTE *)&one, sizeof(one)))
    {
        for (i = 0; i < 200; i++)
        {
            n = sizeof(done);
            if (!RegQueryValueExW(k, L"Done", NULL, &type, (BYTE *)&done, &n) && type == REG_DWORD &&
                n == 4 && done)
                break;
            Sleep(100);
        }
    }
    RegCloseKey(k);
    return 1;
}
static void acknowledge(void)
{
    HKEY k;
    DWORD one = 1;
    if (!RegOpenKeyExW(HKEY_LOCAL_MACHINE, AFTER, 0, KEY_SET_VALUE, &k))
    {
        RegSetValueExW(k, L"Done", 0, REG_DWORD, (BYTE *)&one, sizeof(one));
        RegCloseKey(k);
    }
}
static int startUninstaller(void)
{
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    WCHAR cmd[MAX_PATH], cwd[MAX_PATH];
    DWORD code = ERROR_GEN_FAILURE, wait;
    int launched = 0, confirmed = 0, result = RESTART;
    YES(command(cmd, spun, L"") && join(cwd, windows, L"\\$NtUninstallOCAB$\\spuninst"));
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    if (CreateProcessW(spun, cmd, NULL, NULL, FALSE, 0, NULL, cwd, &si, &pi))
    {
        launched = 1;
        CloseHandle(pi.hThread);
        while ((wait = WaitForSingleObject(pi.hProcess, 200)) == WAIT_TIMEOUT)
        {
            if (!confirmed && beganRollback())
            {
                confirmed = 1;
                if (phase(ROLLBACK))
                    result = collect(1, 0);
                acknowledge();
            }
        }
        if (wait == WAIT_OBJECT_0)
            GetExitCodeProcess(pi.hProcess, &code);
        CloseHandle(pi.hProcess);
    }
    if (!confirmed && !beganRollback() && !absent(ARP))
    {
        if ((!launched || code == ERROR_CANCELLED || code == 1602) && guardedPackage() && installerReady())
            YES(resumePair());
        return 0;
    }
    YES(phase(ROLLBACK));
    if (result == 1)
    {
        YES(!RegDeleteKeyW(HKEY_LOCAL_MACHINE, AFTER));
        YES(forget());
    }
    return !code || code == RESTART;
}

/* Borrowed roots keep their files and identities. Only the exact validated
   pair is parked during kernel rollback and re-enabled on a compatible upgrade. */
static int deploy(void)
{
    int i;
    YES(inspect(0) && inspect(1));
    if (!journal)
    {
        YES(present[0] == present[1]);
        YES(begin());
        if (present[0])
        {
            state.borrowed = 1;
            YES(lease(0, 1) && lease(1, 1) && save());
        }
    }
    YES(arm());
    if (state.borrowed)
        return lease(0, 0) && lease(1, 0);
    for (i = 0; i < 2; i++)
        if (!present[i])
            YES(!state.item[i].flags && stage(i));
    return 1;
}
static int install(void)
{
    YES(installerReady() && guardedPackage());
    if (!journal || !state.removing || state.borrowed)
        YES(readPackage());
    if (journal && state.removing)
    {
        YES(absent(AFTER));
        if (state.borrowed)
        {
            YES(lease(0, 0) && lease(1, 0));
            state.version = 3;
            YES(arm() && resumePair());
            return 1;
        }
        YES(sweep() == 1);
        RegCloseKey(journal);
        journal = NULL;
        memset(&state, 0, sizeof(state));
        YES(readPackage());
    }
    if (!reconcile())
        return 0;
    if (deploy())
        return schedule(0);
    if (journal && state.phase == PREPARE && !state.item[0].flags && !state.item[1].flags)
    {
        if (route(0) && guard(0))
            schedule(0);
        return 0;
    }
    if (journal && state.phase == MANAGED && !state.borrowed &&
        (!state.item[0].flags || !state.item[1].flags || state.uncertain || !(state.item[1].flags & SVC)))
    {
        if (suspendPair() && route(0))
            phase(ABORTED);
    }
    return 0;
}
static int recover(void)
{
    if (!journal)
        return 1;
    YES(!_wcsicmp(self, worker) && matches(worker, state.workerHash));
    if (state.removing)
    {
        if (!absent(AFTER))
            return RESTART;
        if (state.phase == QUIESCING && !absent(ARP))
        {
            if (installerReady() && guardedPackage())
                return resumePair();
            return 0;
        }
        if (!absent(ARP) && installerReady() && guardedPackage() && state.phase == ROLLBACK)
        {
            WCHAR launcher[MAX_PATH], cmd[MAX_PATH];
            STARTUPINFOW si;
            PROCESS_INFORMATION pi;
            YES(join(launcher, payload, L"\\OcaBasicPair.exe") && command(cmd, launcher, L"install"));
            YES(sweep() == 1);
            memset(&si, 0, sizeof(si));
            si.cb = sizeof(si);
            YES(CreateProcessW(launcher, cmd, NULL, NULL, FALSE, 0, NULL, payload, &si, &pi));
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
            return 1;
        }
        return sweep();
    }
    if (absent(ARP))
        return 0;
    YES(copystr(dir, payload));
    return install();
}
static int run(const WCHAR *verb)
{
    WCHAR *p;
    DWORD n;
    OSVERSIONINFOW os;
    SYSTEM_INFO si;
    int status = !_wcsicmp(verb, L"status");
    GetNativeSystemInfo(&si);
    YES(si.wProcessorArchitecture == PROCESSOR_ARCHITECTURE_INTEL);
    memset(&os, 0, sizeof(os));
    os.dwOSVersionInfoSize = sizeof(os);
    YES(GetVersionExW(&os) && os.dwMajorVersion == 5 && os.dwMinorVersion == 2);
    n = GetModuleFileNameW(NULL, self, MAX_PATH);
    YES(n && n < MAX_PATH && copystr(dir, self));
    p = wcsrchr(dir, L'\\');
    YES(p);
    *p = 0;
    n = GetSystemWindowsDirectoryW(windows, MAX_PATH);
    YES(n && n < MAX_PATH);
    YES(join(spun, windows, L"\\$NtUninstallOCAB$\\spuninst\\spuninst.exe") &&
        join(payload, windows, L"\\Servicing\\BasicPair"));
    observing = status;
    YES(load(!status) && workerName());
    if (status)
    {
        if (journal && state.removing)
        {
            DWORD r[2], t0, n0 = 4;
            if (!RegQueryValueExW(journal, L"RenderResult", NULL, &t0, (BYTE *)&r[0], &n0) && n0 == 4 &&
                t0 == REG_DWORD &&
                !RegQueryValueExW(journal, L"DisplayResult", NULL, &t0, (BYTE *)&r[1], &n0) && n0 == 4 &&
                t0 == REG_DWORD)
                wprintf(L"Last pass: Render=%lu Display=%lu (1 retired, 3010 pending, 0 failed)\n", r[0],
                        r[1]);
        }
        if (journal && state.removing)
        {
            WCHAR step[MAX_PATH], device[MAX_PATH];
            DWORD line = 0, t, n = 4;
            wprintf(L"Pending phase=%lu Render=%lx Display=%lx same-boot=%d\n", state.phase,
                    state.item[0].flags, state.item[1].flags, !absent(AFTER));
            if (getstr(journal, L"LastStep", step) && getstr(journal, L"LastDevice", device))
                wprintf(L"Last cleanup step: %ls %ls\n", device, step);
            if (!RegQueryValueExW(journal, L"LastCheck", NULL, &t, (BYTE *)&line, &n) && t == REG_DWORD)
                wprintf(L"Last failed check: %lu\n", line);
            return RESTART;
        }
        YES(inspect(0) && inspect(1));
        if (!present[0] && !present[1])
            return (journal || residual) ? RESTART : 3;
        return ready[0] && ready[1] ? 1 : RESTART;
    }
    if (!_wcsicmp(verb, L"install"))
    {
        YES(!_wcsicmp(dir, payload));
        return install();
    }
    if (!_wcsicmp(verb, L"recover"))
        return recover();
    if (!_wcsicmp(verb, L"notify"))
        return notifyRollback();
    if (!_wcsicmp(verb, L"uninstall"))
    {
        YES(journal && !_wcsicmp(self, worker) && matches(worker, state.workerHash));
        if (!suspendPair())
        {
            if (state.removing && state.phase == QUIESCING && installerReady() && guardedPackage())
                resumePair();
            return 0;
        }
        return startUninstaller();
    }
    return 0;
}
int wmain(int argc, WCHAR **argv)
{
    int result;
    HANDLE lock;
    DWORD wait;
    if (argc != 2)
        return ERROR_INVALID_PARAMETER;
    if (!_wcsicmp(argv[1], L"notify"))
        return run(argv[1]) == 1 ? 0 : FAIL;
    if (!_wcsicmp(argv[1], L"status") && AttachConsole(ATTACH_PARENT_PROCESS))
        freopen("CONOUT$", "w", stdout);
    lock = CreateMutexW(NULL, FALSE, L"Global\\OCAPIBasicPairInstall");
    if (!lock)
        return FAIL;
    wait = WaitForSingleObject(lock, 60000);
    if (wait != WAIT_OBJECT_0 && wait != WAIT_ABANDONED)
    {
        CloseHandle(lock);
        return ERROR_BUSY;
    }
    result = run(argv[1]);
    if (journal)
        RegCloseKey(journal);
    ReleaseMutex(lock);
    CloseHandle(lock);
    if (result == 1)
        return 0;
    if (result == RESTART)
        checkpoint(L"Deferred PnP work.");
    return result ? result : FAIL;
}
