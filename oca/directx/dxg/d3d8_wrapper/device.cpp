#include "interfaces.h"
#include "resources.h"
#include "convert.h"
#include "display.h"
#include <limits.h>

static const D3DFORMAT outputFormat = D3DFMT_X8R8G8B8;
static const D3DFORMAT logicalFormat = D3DFMT_R5G6B5;

static HRESULT checkColor(IDirect3D8 *api, UINT adapter)
{
    HRESULT hr = api->CheckDeviceType(adapter, D3DDEVTYPE_HAL, outputFormat, outputFormat, FALSE);
    if (FAILED(hr)) return hr;
    return api->CheckDeviceFormat(adapter, D3DDEVTYPE_HAL, outputFormat,
                                  D3DUSAGE_RENDERTARGET, D3DRTYPE_SURFACE, logicalFormat);
}

// Surface support and compatibility with the actual render target are
// separate capabilities. The physical scanout format is not the target.
static HRESULT checkDepth(IDirect3D8 *api, UINT adapter, D3DFORMAT depth)
{
    HRESULT hr = api->CheckDeviceFormat(adapter, D3DDEVTYPE_HAL, outputFormat,
                                        D3DUSAGE_DEPTHSTENCIL, D3DRTYPE_SURFACE, depth);
    if (FAILED(hr)) return hr;
    return api->CheckDepthStencilMatch(adapter, D3DDEVTYPE_HAL, outputFormat, logicalFormat, depth);
}

// Append modes only. The runtime keeps all of its native indices. A fresh
// snapshot also keeps Reset independent of earlier enumeration and hotplug.
static UINT logicalModes(IDirect3D8 *api, UINT adapter, UINT count,
                         const D3DPRESENT_PARAMETERS *request,
                         UINT wanted, D3DDISPLAYMODE *out, bool *hasNative = NULL)
{
    if (!count || count > UINT_MAX / sizeof(D3DDISPLAYMODE) ||
        !localDisplay(api, adapter) || (!request && FAILED(checkColor(api, adapter))))
        return 0;

    D3DDISPLAYMODE *list = (D3DDISPLAYMODE *)HeapAlloc(
        GetProcessHeap(), 0, count * sizeof(*list));
    if (!list)
        return 0;

    for (UINT i = 0; i < count; ++i)
    {
        if (FAILED(api->EnumAdapterModes(adapter, i, &list[i])))
        {
            HeapFree(GetProcessHeap(), 0, list);
            return 0;
        }
    }

    if (hasNative)
    {
        *hasNative = false;
        for (UINT i = 0; i < count; ++i)
            if (list[i].Format == logicalFormat)
                *hasNative = true;
    }

    UINT added = 0;
    for (UINT i = 0; i < count; ++i)
    {
        const D3DDISPLAYMODE &mode = list[i];
        if (mode.Format != outputFormat || !mode.Width || !mode.Height)
            continue;
        if (request && (request->BackBufferWidth != mode.Width ||
                        request->BackBufferHeight != mode.Height ||
                        (request->FullScreen_RefreshRateInHz &&
                         request->FullScreen_RefreshRateInHz != mode.RefreshRate)))
            continue;

        // A default-rate request must not displace any native rate.
        bool duplicate = false;
        for (UINT j = 0; j < count; ++j)
        {
            const D3DDISPLAYMODE &other = list[j];
            if (mode.Width != other.Width || mode.Height != other.Height)
                continue;
            bool sameRate = mode.RefreshRate == other.RefreshRate;
            if ((other.Format == logicalFormat &&
                 (sameRate || !other.RefreshRate || !mode.RefreshRate ||
                  (request && !request->FullScreen_RefreshRateInHz))) ||
                (j < i && sameRate && other.Format == outputFormat))
            {
                duplicate = true;
                break;
            }
        }
        if (duplicate)
            continue;
        if (out && added == wanted)
        {
            *out = mode;
            out->Format = logicalFormat;
        }
        ++added;
        if (request || (out && added > wanted))
            break;
    }
    HeapFree(GetProcessHeap(), 0, list);
    return added;
}

static bool eligible(IDirect3D8 *api, UINT adapter, bool *hasNative = NULL)
{
    return logicalModes(api, adapter, api->GetAdapterModeCount(adapter), NULL, 0, NULL, hasNative) != 0;
}

UINT WINAPI Factory::GetAdapterModeCount(UINT index)
{
    UINT count = native->GetAdapterModeCount(index);
    return count + logicalModes(native, index, count, NULL, 0, NULL);
}

HRESULT WINAPI Factory::EnumAdapterModes(UINT index, UINT ordinal, D3DDISPLAYMODE *out)
{
    UINT count = native->GetAdapterModeCount(index);
    if (!out || ordinal < count)
        return native->EnumAdapterModes(index, ordinal, out);
    UINT extra = ordinal - count;
    if (extra < count && logicalModes(native, index, count, NULL, extra, out) > extra)
        return D3D_OK;
    return D3DERR_INVALIDCALL;
}


// A real mode (or inconclusive enumeration) belongs to the runtime.
// Once a mode is known to be synthetic, a failed capability check must
// not send the original 565 request to native Reset and tear down output.
static HRESULT selectMode(IDirect3D8 *api, UINT adapter,
                          const D3DPRESENT_PARAMETERS &p, bool &logical)
{
    logical = false;
    if (p.Windowed || p.BackBufferFormat != logicalFormat)
        return D3D_OK;

    // Only a complete local mode list can rule out native 565. Do not
    // change the display for a nonexistent synthetic size or rate.
    bool nativePossible = true;
    if (!logicalModes(api, adapter, api->GetAdapterModeCount(adapter), &p, 0, NULL,
                      &nativePossible))
        return nativePossible ? D3D_OK : D3DERR_NOTAVAILABLE;

    if (p.BackBufferCount > 1 ||
        (p.SwapEffect != D3DSWAPEFFECT_DISCARD && p.SwapEffect != D3DSWAPEFFECT_FLIP) ||
        (p.Flags & ~D3DPRESENTFLAG_LOCKABLE_BACKBUFFER))
        return D3DERR_INVALIDCALL;

    // Both color surfaces must be lockable for conversion.
    if (p.MultiSampleType != D3DMULTISAMPLE_NONE)
        return D3DERR_NOTAVAILABLE;

    HRESULT hr = checkColor(api, adapter);
    if (FAILED(hr)) return hr;
    if (p.EnableAutoDepthStencil)
    {
        hr = checkDepth(api, adapter, p.AutoDepthStencilFormat);
        if (FAILED(hr)) return hr;
    }

    DWORD interval = p.FullScreen_PresentationInterval;
    if (interval != D3DPRESENT_INTERVAL_DEFAULT)
    {
        if (interval & (interval - 1)) return D3DERR_INVALIDCALL;
        D3DCAPS8 caps;
        hr = api->GetDeviceCaps(adapter, D3DDEVTYPE_HAL, &caps);
        if (FAILED(hr)) return hr;
        if (!(caps.PresentationIntervals & interval)) return D3DERR_NOTAVAILABLE;
    }
    logical = true;
    return D3D_OK;
}

static D3DPRESENT_PARAMETERS physicalParams(const D3DPRESENT_PARAMETERS &request)
{
    D3DPRESENT_PARAMETERS p = request;
    p.BackBufferFormat = outputFormat;
    p.Flags |= D3DPRESENTFLAG_LOCKABLE_BACKBUFFER;
    p.EnableAutoDepthStencil = FALSE;
    p.AutoDepthStencilFormat = D3DFMT_UNKNOWN;
    return p;
}

IDirect3D8 *wrapFactory(IDirect3D8 *api)
{
    // Do not interpose on XPDM or on a runtime with no missing modes.
    UINT count = api->GetAdapterCount();
    for (UINT i = 0; i < count; ++i)
    {
        if (eligible(api, i))
        {
            Factory *factory = new Factory(api);
            if (factory)
                return factory;
            break;
        }
    }
    return api;
}

Factory::Factory(IDirect3D8 *api) : refs(1), active(NULL), native(api)
{
    InitializeCriticalSection(&lock);
}

Factory::~Factory()
{
    DeleteCriticalSection(&lock);
    native->Release();
}

HRESULT WINAPI Factory::QueryInterface(REFIID id, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (id != IID_IUnknown && id != IID_IDirect3D8) return E_NOINTERFACE;
    *out = static_cast<IDirect3D8 *>(this);
    AddRef();
    return S_OK;
}

ULONG WINAPI Factory::AddRef() { return InterlockedIncrement(&refs); }
ULONG WINAPI Factory::Release()
{
    ULONG n = InterlockedDecrement(&refs);
    if (!n) delete this;
    return n;
}

void Factory::publish(Device *device, bool visible)
{
    Guard guard(&lock);
    Device **p = &active;
    while (*p && *p != device)
        p = &(*p)->next;
    if (*p) *p = device->next;
    if (visible)
    {
        device->next = active;
        active = device;
    }
}

HRESULT WINAPI Factory::GetAdapterDisplayMode(UINT index, D3DDISPLAYMODE *out)
{
    HRESULT hr = native->GetAdapterDisplayMode(index, out);
    if (SUCCEEDED(hr) && out)
    {
        Guard guard(&lock);
        for (Device *d = active; d; d = d->next)
            if (d->adapter == index && out->Format == outputFormat &&
                out->Width == d->mode.Width && out->Height == d->mode.Height)
            {
                out->Format = logicalFormat;
                break;
            }
    }
    return hr;
}

HRESULT WINAPI Factory::CheckDeviceType(UINT index, D3DDEVTYPE type, D3DFORMAT display,
                                        D3DFORMAT back, BOOL windowed)
{
    HRESULT hr = native->CheckDeviceType(index, type, display, back, windowed);
    if (hr == D3DERR_NOTAVAILABLE && type == D3DDEVTYPE_HAL && !windowed &&
        display == logicalFormat && back == logicalFormat && eligible(native, index))
        return S_OK;
    return hr;
}

HRESULT WINAPI Factory::CheckDeviceFormat(UINT index, D3DDEVTYPE type, D3DFORMAT display,
                                          DWORD usage, D3DRESOURCETYPE kind, D3DFORMAT format)
{
    HRESULT hr = native->CheckDeviceFormat(index, type, display, usage, kind, format);
    if (display != logicalFormat || type != D3DDEVTYPE_HAL || kind != D3DRTYPE_SURFACE ||
        (FAILED(hr) && hr != D3DERR_NOTAVAILABLE))
        return hr;

    bool depth = usage == D3DUSAGE_DEPTHSTENCIL;
    bool nativeMode = false;
    if ((depth || (format == logicalFormat && usage == D3DUSAGE_RENDERTARGET)) &&
        eligible(native, index, &nativeMode) && !(nativeMode && SUCCEEDED(hr)))
        return depth ? checkDepth(native, index, format) : checkColor(native, index);
    return hr;
}

HRESULT WINAPI Factory::CheckDeviceMultiSampleType(UINT index, D3DDEVTYPE type,
                                                   D3DFORMAT format, BOOL windowed,
                                                   D3DMULTISAMPLE_TYPE samples)
{
    HRESULT hr = native->CheckDeviceMultiSampleType(index, type, format, windowed, samples);
    if (type != D3DDEVTYPE_HAL || format != logicalFormat || windowed ||
        (FAILED(hr) && hr != D3DERR_NOTAVAILABLE))
        return hr;

    // This query has no resolution. Do not mask real adapter modes on
    // mixed lists. A purely logical chain must remain CPU lockable.
    bool hasNative = false;
    if (eligible(native, index, &hasNative) && !hasNative)
        return samples == D3DMULTISAMPLE_NONE ? D3D_OK : D3DERR_NOTAVAILABLE;
    return hr;
}

HRESULT WINAPI Factory::CheckDepthStencilMatch(UINT index, D3DDEVTYPE type, D3DFORMAT display,
                                              D3DFORMAT target, D3DFORMAT stencil)
{
    HRESULT hr = native->CheckDepthStencilMatch(index, type, display, target, stencil);
    bool nativeMode = false;
    if (type == D3DDEVTYPE_HAL && display == logicalFormat && target == logicalFormat &&
        (SUCCEEDED(hr) || hr == D3DERR_NOTAVAILABLE) && eligible(native, index, &nativeMode) &&
        !(nativeMode && SUCCEEDED(hr)))
        return checkDepth(native, index, stencil);
    return hr;
}

HRESULT WINAPI Factory::CreateDevice(UINT index, D3DDEVTYPE type, HWND focus, DWORD flags,
                                    D3DPRESENT_PARAMETERS *params, IDirect3DDevice8 **out)
{
    // Tracking a flip needs state queries. Concurrent device calls require
    // serialization across both maps and the underlying Present operation.
    if (!out || !params)
        return native->CreateDevice(index, type, focus, flags, params, out);

    *out = NULL;
    bool allow = type == D3DDEVTYPE_HAL &&
                 !(flags & (D3DCREATE_PUREDEVICE | D3DCREATE_MULTITHREADED));
    bool logical = false;
    if (allow)
    {
        HRESULT selection = selectMode(native, index, *params, logical);
        if (FAILED(selection)) return selection;
    }
    D3DPRESENT_PARAMETERS requested, physical;
    if (logical)
    {
        // Fullscreen entry can reenter application code. Bind only the
        // parameters we validated, even if the caller reuses its buffer.
        requested = *params;
        physical = physicalParams(requested);
    }
    IDirect3DDevice8 *real = NULL;
    HRESULT hr = native->CreateDevice(index, type, focus, flags, logical ? &physical : params, &real);
    if (FAILED(hr)) return hr;
    // Keep GetDirect3D and resource identities consistent even for native
    // devices belonging to this factory. A later Reset may change formats.
    Device *device = new Device(this, index, real, allow);
    if (!device)
    {
        real->Release();
        return E_OUTOFMEMORY;
    }
    if (logical)
    {
        hr = device->attach(requested);
        if (FAILED(hr))
        {
            device->Release();
            return hr;
        }
        params->BackBufferCount = physical.BackBufferCount;
    }
    *out = device;
    return hr;
}

Device::Device(Factory *parent, UINT index, IDirect3DDevice8 *device, bool allow)
    : refs(1), children(NULL), factory(parent), next(NULL), adapter(index),
      color(NULL), previous(NULL), depth(NULL), allowLogical(allow), lockable(false), needsReset(false),
      scene(false), transitioning(0), native(device)
{
    InitializeCriticalSection(&lock);
    factory->AddRef();
}

Device::~Device()
{
    retire();
    native->Release();
    factory->Release();
    DeleteCriticalSection(&lock);
}

HRESULT WINAPI Device::QueryInterface(REFIID id, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (id != IID_IUnknown && id != IID_IDirect3DDevice8) return E_NOINTERFACE;
    *out = static_cast<IDirect3DDevice8 *>(this);
    AddRef();
    return S_OK;
}

ULONG WINAPI Device::AddRef() { return InterlockedIncrement(&refs); }
ULONG WINAPI Device::Release()
{
    ULONG n = InterlockedDecrement(&refs);
    if (!n) delete this;
    return n;
}

HRESULT WINAPI Device::GetDirect3D(IDirect3D8 **out)
{
    if (!out) return D3DERR_INVALIDCALL;
    factory->AddRef();
    *out = factory;
    return S_OK;
}

HRESULT WINAPI Device::GetDisplayMode(D3DDISPLAYMODE *out)
{
    if (needsReset) return D3DERR_DEVICELOST;
    HRESULT hr = native->GetDisplayMode(out);
    if (SUCCEEDED(hr) && out && color && out->Width == mode.Width &&
        out->Height == mode.Height && out->Format == outputFormat)
        out->Format = logicalFormat;
    return hr;
}

bool Device::canLock(IDirect3DSurface8 *surface) const
{
    return lockable || (surface != color && surface != previous);
}

HRESULT WINAPI Device::GetBackBuffer(UINT index, D3DBACKBUFFER_TYPE type, IDirect3DSurface8 **out)
{
    if (needsReset) return D3DERR_DEVICELOST;
    if (!color) return adopt(native->GetBackBuffer(index, type, out), out);
    if (!out || index || type != D3DBACKBUFFER_TYPE_MONO) return D3DERR_INVALIDCALL;
    color->AddRef();
    *out = color;
    return adopt(S_OK, out);
}

HRESULT WINAPI Device::CreateAdditionalSwapChain(D3DPRESENT_PARAMETERS *params, IDirect3DSwapChain8 **out)
{
    if (needsReset) return D3DERR_DEVICELOST;
    // Additional D3D8 chains are windowed. Keep their buffers native.
    if (color)
    {
        if (out) *out = NULL;
        return D3DERR_INVALIDCALL;
    }
    return adopt(native->CreateAdditionalSwapChain(params, out), out);
}

static HRESULT checkSurface(IDirect3DSurface8 *surface, const D3DDISPLAYMODE &mode,
                            D3DFORMAT expected)
{
    D3DSURFACE_DESC info;
    HRESULT hr = surface->GetDesc(&info);
    if (FAILED(hr)) return hr;
    if (info.Width != mode.Width || info.Height != mode.Height ||
        info.Format != expected || info.MultiSampleType != D3DMULTISAMPLE_NONE)
        return D3DERR_NOTAVAILABLE;
    return S_OK;
}

static HRESULT checkMapping(IDirect3DSurface8 *surface, const D3DDISPLAYMODE &mode,
                            D3DFORMAT format)
{
    HRESULT hr = checkSurface(surface, mode, format);
    if (FAILED(hr)) return hr;
    D3DLOCKED_RECT bits;
    hr = surface->LockRect(&bits, NULL, format == logicalFormat ? D3DLOCK_READONLY : 0);
    if (FAILED(hr)) return hr;
    bool valid = validRows(bits.pBits, bits.Pitch, mode.Width, mode.Height,
                           format == logicalFormat ? 2 : 4);
    hr = surface->UnlockRect();
    return FAILED(hr) || valid ? hr : D3DERR_NOTAVAILABLE;
}

HRESULT Device::attach(const D3DPRESENT_PARAMETERS &p)
{
    HRESULT hr = native->GetDisplayMode(&mode);
    if (FAILED(hr)) return hr;
    if (mode.Width != p.BackBufferWidth || mode.Height != p.BackBufferHeight ||
        mode.Format != outputFormat)
        return D3DERR_NOTAVAILABLE;

    IDirect3DSurface8 *physical = NULL;
    hr = native->GetBackBuffer(0, D3DBACKBUFFER_TYPE_MONO, &physical);
    if (FAILED(hr)) return hr;
    hr = checkMapping(physical, mode, outputFormat);
    physical->Release();
    if (FAILED(hr)) return hr;

    lockable = (p.Flags & D3DPRESENTFLAG_LOCKABLE_BACKBUFFER) != 0;
    for (int i = 0; i < (p.SwapEffect == D3DSWAPEFFECT_FLIP ? 2 : 1); ++i)
    {
        IDirect3DSurface8 **slot = i ? &previous : &color;
        hr = native->CreateRenderTarget(mode.Width, mode.Height, logicalFormat,
                                        D3DMULTISAMPLE_NONE, TRUE, slot);
        if (FAILED(hr)) return hr;
        hr = checkMapping(*slot, mode, logicalFormat);
        if (FAILED(hr)) return hr;
    }
    if (p.EnableAutoDepthStencil)
    {
        hr = native->CreateDepthStencilSurface(mode.Width, mode.Height, p.AutoDepthStencilFormat,
                                               D3DMULTISAMPLE_NONE, &depth);
        if (FAILED(hr)) return hr;
        hr = checkSurface(depth, mode, p.AutoDepthStencilFormat);
        if (FAILED(hr)) return hr;
    }
    hr = native->SetRenderTarget(color, depth);
    if (SUCCEEDED(hr)) factory->publish(this, true);
    return hr;
}

void Device::retire()
{
    factory->publish(this, false);
    if (depth) depth->Release();
    if (previous) previous->Release();
    if (color) color->Release();
    depth = previous = color = NULL;
}

HRESULT Device::copyFrame(IDirect3DSurface8 *target)
{
    HRESULT hr = checkSurface(target, mode, outputFormat);
    if (FAILED(hr)) return hr;
    D3DLOCKED_RECT src, dst;
    hr = color->LockRect(&src, NULL, D3DLOCK_READONLY);
    if (FAILED(hr)) return hr;
    hr = target->LockRect(&dst, NULL, 0);
    if (SUCCEEDED(hr))
    {
        bool ok = expand565(src.pBits, src.Pitch, dst.pBits, dst.Pitch, mode.Width, mode.Height);
        hr = target->UnlockRect();
        if (SUCCEEDED(hr) && !ok) hr = D3DERR_INVALIDCALL;
    }
    HRESULT unlock = color->UnlockRect();
    return FAILED(hr) ? hr : unlock;
}

// Fullscreen transitions can dispatch window messages back into the device.
class Transition
{
    LONG *slot;
public:
    explicit Transition(LONG *p) : slot(InterlockedCompareExchange(p, 1, 0) ? NULL : p) {}
    ~Transition() { if (slot) InterlockedExchange(slot, 0); }
    bool acquired() const { return slot != NULL; }
};

HRESULT WINAPI Device::TestCooperativeLevel()
{
    HRESULT hr = native->TestCooperativeLevel();
    if (color && FAILED(hr))
    {
        needsReset = true;
        factory->publish(this, false);
    }
    return needsReset && SUCCEEDED(hr) ? D3DERR_DEVICENOTRESET : hr;
}

HRESULT WINAPI Device::Reset(D3DPRESENT_PARAMETERS *p)
{
    if (!allowLogical) return native->Reset(p);
    Transition transaction(&transitioning);
    if (!transaction.acquired() || !p || scene || referenced()) return D3DERR_INVALIDCALL;
    bool logical;
    HRESULT selection = selectMode(factory->native, adapter, *p, logical);
    if (FAILED(selection)) return selection;
    D3DPRESENT_PARAMETERS requested, physical;
    if (logical)
    {
        requested = *p;
        physical = physicalParams(requested);
    }

    // Give up the binding before dropping the implicit resources. After
    // device loss the native Reset owns binding teardown.
    if (color && !needsReset && SUCCEEDED(native->TestCooperativeLevel()))
    {
        IDirect3DSurface8 *output = NULL;
        HRESULT unbind = native->GetBackBuffer(0, D3DBACKBUFFER_TYPE_MONO, &output);
        if (FAILED(unbind)) return unbind;
        unbind = native->SetRenderTarget(output, NULL);
        output->Release();
        if (FAILED(unbind)) return unbind;
    }
    needsReset = true;
    retire();
    HRESULT hr = native->Reset(logical ? &physical : p);
    if (FAILED(hr)) return hr;
    if (logical)
    {
        hr = attach(requested);
        if (FAILED(hr))
        {
            retire();
            return hr;
        }
        p->BackBufferCount = physical.BackBufferCount;
    }
    needsReset = false;
    return hr;
}

HRESULT WINAPI Device::BeginScene()
{
    if (!allowLogical) return native->BeginScene();
    if (needsReset) return D3DERR_DEVICELOST;
    HRESULT hr = native->BeginScene();
    if (SUCCEEDED(hr)) scene = true;
    return hr;
}

HRESULT WINAPI Device::EndScene()
{
    if (!allowLogical) return native->EndScene();
    HRESULT hr = native->EndScene();
    if (SUCCEEDED(hr)) scene = false;
    return hr;
}

// Rotate only the implicit target. Preserve an application-selected
// offscreen target, custom depth attachment and viewport.
static HRESULT rotateTarget(IDirect3DDevice8 *device, IDirect3DSurface8 *from,
                            IDirect3DSurface8 *to)
{
    IDirect3DSurface8 *bound = NULL;
    HRESULT hr = device->GetRenderTarget(&bound);
    if (FAILED(hr)) return hr;
    bool replace = bound == from;
    bound->Release();
    if (!replace) return S_OK;

    D3DVIEWPORT8 viewport;
    hr = device->GetViewport(&viewport);
    if (FAILED(hr)) return hr;
    IDirect3DSurface8 *z = NULL;
    hr = device->GetDepthStencilSurface(&z);
    if (FAILED(hr) && hr != D3DERR_NOTFOUND) return hr;
    hr = device->SetRenderTarget(to, z);
    if (z) z->Release();
    if (FAILED(hr)) return hr;
    return device->SetViewport(&viewport);
}

HRESULT WINAPI Device::Present(const RECT *src, const RECT *dst, HWND window,
                                const RGNDATA *dirty)
{
    if (!allowLogical) return native->Present(src, dst, window, dirty);
    Transition transaction(&transitioning);
    if (!transaction.acquired()) return D3DERR_INVALIDCALL;
    if (needsReset) return D3DERR_DEVICELOST;
    if (!color) return native->Present(src, dst, window, dirty);
    if (scene || src || dst || window || dirty) return D3DERR_INVALIDCALL;

    HRESULT hr = TestCooperativeLevel();
    if (FAILED(hr)) return hr;
    IDirect3DSurface8 *physical = NULL;
    hr = native->GetBackBuffer(0, D3DBACKBUFFER_TYPE_MONO, &physical);
    if (SUCCEEDED(hr))
    {
        hr = copyFrame(physical);
        physical->Release();
    }
    if (SUCCEEDED(hr))
        hr = native->Present(NULL, NULL, NULL, NULL);
    if (hr == D3DERR_DEVICELOST)
    {
        needsReset = true;
        factory->publish(this, false);
    }
    if (SUCCEEDED(hr) && previous)
    {
        hr = rotateTarget(native, color, previous);
        if (FAILED(hr))
        {
            needsReset = true;
            factory->publish(this, false);
            return hr;
        }
        IDirect3DSurface8 *front = color;
        color = previous;
        previous = front;
    }
    return hr;
}
