#pragma once

// Public x86 D3DKMT open and close records. These exports are optional
// on legacy desktops. A module name alone cannot identify the display model.
struct AdapterOpen
{
    HDC dc;
    ULONG handle;
    LUID luid;
    UINT source;
};
struct AdapterClose { ULONG handle; };
C_ASSERT(sizeof(AdapterOpen) == 20 && sizeof(AdapterClose) == 4);

static bool localDisplay(IDirect3D8 *api, UINT index)
{
    if (GetSystemMetrics(SM_REMOTESESSION))
        return false;
    HMONITOR monitor = api->GetAdapterMonitor(index);
    MONITORINFOEXW info;
    ZeroMemory(&info, sizeof(info));
    info.cbSize = sizeof(info);
    if (!monitor || !GetMonitorInfoW(monitor, reinterpret_cast<MONITORINFO *>(&info)))
        return false;

    HMODULE gdi = GetModuleHandleW(L"gdi32.dll");
    if (!gdi)
        return false;
    typedef LONG (WINAPI *Open)(AdapterOpen *);
    typedef LONG (WINAPI *Close)(const AdapterClose *);
    Open open = (Open)GetProcAddress(gdi, "D3DKMTOpenAdapterFromHdc");
    Close close = (Close)GetProcAddress(gdi, "D3DKMTCloseAdapter");
    if (!open || !close)
        return false;

    AdapterOpen request = {};
    request.dc = CreateDCW(L"DISPLAY", info.szDevice, NULL, NULL);
    if (!request.dc)
        return false;
    LONG status = open(&request);
    bool valid = false;
    if (status >= 0 && request.handle)
    {
        AdapterClose release = {request.handle};
        valid = close(&release) == 0 && status == 0;
    }
    return DeleteDC(request.dc) && valid;
}
