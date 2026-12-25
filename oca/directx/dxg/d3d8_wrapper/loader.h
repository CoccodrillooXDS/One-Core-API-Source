#pragma once

// Keep the runtime available even if a caller releases its factory first.
// Never run this path under DllMain or resolve the base by a search name.
static HMODULE loadBase()
{
    WCHAR path[MAX_PATH], actual[MAX_PATH];
    const WCHAR suffix[] = L"\\d3d8base.dll";
    UINT length = GetSystemDirectoryW(path, MAX_PATH);
    if (!length || length > MAX_PATH - sizeof(suffix) / sizeof(WCHAR))
        return NULL;
    CopyMemory(path + length, suffix, sizeof(suffix));

    const DWORD lookup = GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                         GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT;
    HMODULE self = NULL;
    if (!GetModuleHandleExW(lookup, (LPCWSTR)&loadBase, &self))
        return NULL;
    DWORD size = GetModuleFileNameW(self, actual, MAX_PATH);
    if (!size || size >= MAX_PATH || !lstrcmpiW(path, actual))
        return NULL;

    HMODULE module = LoadLibraryW(path);
    if (!module)
        return NULL;
    size = GetModuleFileNameW(module, actual, MAX_PATH);
    bool valid = size && size < MAX_PATH && !lstrcmpiW(path, actual) &&
                 self != module;

    // Reject forwarded entries, including a forward back to this front end.
    static const char *const names[] = {
        "ValidatePixelShader", "ValidateVertexShader", "DebugSetMute", "Direct3DCreate8"
    };
    for (unsigned i = 0; valid && i < sizeof(names) / sizeof(names[0]); ++i)
    {
        FARPROC entry = GetProcAddress(module, names[i]);
        HMODULE owner = NULL;
        valid = entry && GetModuleHandleExW(lookup, (LPCWSTR)entry, &owner) && owner == module;
    }

    HMODULE pinned = NULL;
    if (valid)
        GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                           GET_MODULE_HANDLE_EX_FLAG_PIN, (LPCWSTR)module, &pinned);
    FreeLibrary(module);
    return pinned == module ? pinned : NULL;
}

static FARPROC resolve(const char *name)
{
    static PVOID volatile cached;
    HMODULE module = (HMODULE)InterlockedCompareExchangePointer(&cached, NULL, NULL);
    if (!module)
    {
        module = loadBase();
        if (!module)
            return NULL;
        InterlockedCompareExchangePointer(&cached, module, NULL);
    }
    return GetProcAddress(module, name);
}
