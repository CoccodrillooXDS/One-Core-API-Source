#pragma once

// Ordinary COM delegation. Keep every object returned by a wrapped device
// in the same identity domain, including texture levels and swap chains.
#include <windows.h>
#include <d3d8.h>

class Object
{
public:
    void *operator new(size_t size) throw() { return HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, size); }
    void operator delete(void *p) { HeapFree(GetProcessHeap(), 0, p); }
};

IDirect3D8 *wrapFactory(IDirect3D8 *api);

class Device;
class Child;
class Guard
{
    CRITICAL_SECTION *cs;
public:
    explicit Guard(CRITICAL_SECTION *lock) : cs(lock) { EnterCriticalSection(cs); }
    ~Guard() { LeaveCriticalSection(cs); }
};

class Factory : public IDirect3D8, public Object
{
    LONG refs;
    CRITICAL_SECTION lock;
    Device *active;
public:
    IDirect3D8 *native;
    explicit Factory(IDirect3D8 *api);
    ~Factory();
    void publish(Device *device, bool visible);
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppvObject);
    ULONG STDMETHODCALLTYPE AddRef();
    ULONG STDMETHODCALLTYPE Release();
    HRESULT STDMETHODCALLTYPE RegisterSoftwareDevice(void * pInitializeFunction)
    { return native->RegisterSoftwareDevice(pInitializeFunction); }
    UINT STDMETHODCALLTYPE GetAdapterCount()
    { return native->GetAdapterCount(); }
    HRESULT STDMETHODCALLTYPE GetAdapterIdentifier(UINT Adapter, DWORD Flags, D3DADAPTER_IDENTIFIER8 * pIdentifier)
    { return native->GetAdapterIdentifier(Adapter, Flags, pIdentifier); }
    UINT STDMETHODCALLTYPE GetAdapterModeCount(UINT Adapter);
    HRESULT STDMETHODCALLTYPE EnumAdapterModes(UINT Adapter, UINT Mode, D3DDISPLAYMODE * pMode);
    HRESULT STDMETHODCALLTYPE GetAdapterDisplayMode(UINT Adapter, D3DDISPLAYMODE * pMode);
    HRESULT STDMETHODCALLTYPE CheckDeviceType(UINT Adapter, D3DDEVTYPE CheckType, D3DFORMAT DisplayFormat, D3DFORMAT BackBufferFormat, BOOL Windowed);
    HRESULT STDMETHODCALLTYPE CheckDeviceFormat(UINT Adapter, D3DDEVTYPE DeviceType, D3DFORMAT AdapterFormat, DWORD Usage, D3DRESOURCETYPE RType, D3DFORMAT CheckFormat);
    HRESULT STDMETHODCALLTYPE CheckDeviceMultiSampleType(UINT Adapter, D3DDEVTYPE DeviceType, D3DFORMAT SurfaceFormat, BOOL Windowed, D3DMULTISAMPLE_TYPE MultiSampleType);
    HRESULT STDMETHODCALLTYPE CheckDepthStencilMatch(UINT Adapter, D3DDEVTYPE DeviceType, D3DFORMAT AdapterFormat, D3DFORMAT RenderTargetFormat, D3DFORMAT DepthStencilFormat);
    HRESULT STDMETHODCALLTYPE GetDeviceCaps(UINT Adapter, D3DDEVTYPE DeviceType, D3DCAPS8 * pCaps)
    { return native->GetDeviceCaps(Adapter, DeviceType, pCaps); }
    HMONITOR STDMETHODCALLTYPE GetAdapterMonitor(UINT Adapter)
    { return native->GetAdapterMonitor(Adapter); }
    HRESULT STDMETHODCALLTYPE CreateDevice(UINT Adapter, D3DDEVTYPE DeviceType, HWND hFocusWindow, DWORD BehaviorFlags, D3DPRESENT_PARAMETERS * pPresentationParameters, IDirect3DDevice8 ** ppReturnedDeviceInterface);
};

class Device : public IDirect3DDevice8, public Object
{
    friend class Factory;
    friend class Child;
    LONG refs;
    CRITICAL_SECTION lock;
    Child *children;
    Factory *factory;
    Device *next;
    UINT adapter;
    D3DDISPLAYMODE mode;
    IDirect3DSurface8 *color, *previous, *depth;
    bool allowLogical, lockable, needsReset, scene;
    LONG transitioning;

    void retire();
    HRESULT attach(const D3DPRESENT_PARAMETERS &params);
    HRESULT copyFrame(IDirect3DSurface8 *target);
    bool referenced();
    IUnknown *original(IUnknown *resource);
    template<class T> T *unwrap(T *resource) { return static_cast<T *>(original(resource)); }

public:
    IDirect3DDevice8 *native;
    Device(Factory *parent, UINT index, IDirect3DDevice8 *device, bool allow);
    ~Device();
    template<class T> HRESULT adopt(HRESULT hr, T **out);
    HRESULT adopt(HRESULT hr, IDirect3DBaseTexture8 **out);
    HRESULT container(IUnknown *object, REFIID iid, void **out);
    bool implicit(IDirect3DSurface8 *surface) const
    { return surface == color || surface == previous || surface == depth; }
    bool canLock(IDirect3DSurface8 *surface) const;
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppvObject);
    ULONG STDMETHODCALLTYPE AddRef();
    ULONG STDMETHODCALLTYPE Release();
    HRESULT STDMETHODCALLTYPE TestCooperativeLevel();
    UINT STDMETHODCALLTYPE GetAvailableTextureMem()
    { return native->GetAvailableTextureMem(); }
    HRESULT STDMETHODCALLTYPE ResourceManagerDiscardBytes(DWORD Bytes)
    { return native->ResourceManagerDiscardBytes(Bytes); }
    HRESULT STDMETHODCALLTYPE GetDirect3D(IDirect3D8 ** ppD3D8);
    HRESULT STDMETHODCALLTYPE GetDeviceCaps(D3DCAPS8 * pCaps)
    { return native->GetDeviceCaps(pCaps); }
    HRESULT STDMETHODCALLTYPE GetDisplayMode(D3DDISPLAYMODE * pMode);
    HRESULT STDMETHODCALLTYPE GetCreationParameters(D3DDEVICE_CREATION_PARAMETERS * pParameters)
    { return native->GetCreationParameters(pParameters); }
    HRESULT STDMETHODCALLTYPE SetCursorProperties(UINT XHotSpot, UINT YHotSpot, IDirect3DSurface8 * pCursorBitmap)
    { return native->SetCursorProperties(XHotSpot, YHotSpot, unwrap(pCursorBitmap)); }
    void STDMETHODCALLTYPE SetCursorPosition(UINT XScreenSpace, UINT YScreenSpace, DWORD Flags)
    { native->SetCursorPosition(XScreenSpace, YScreenSpace, Flags); }
    BOOL STDMETHODCALLTYPE ShowCursor(BOOL bShow)
    { return native->ShowCursor(bShow); }
    HRESULT STDMETHODCALLTYPE CreateAdditionalSwapChain(D3DPRESENT_PARAMETERS * pPresentationParameters, IDirect3DSwapChain8 ** pSwapChain);
    HRESULT STDMETHODCALLTYPE Reset(D3DPRESENT_PARAMETERS * pPresentationParameters);
    HRESULT STDMETHODCALLTYPE Present(const RECT *src_rect, const RECT *dst_rect, HWND dst_window_override, const RGNDATA *dirty_region);
    HRESULT STDMETHODCALLTYPE GetBackBuffer(UINT BackBuffer, D3DBACKBUFFER_TYPE Type, IDirect3DSurface8 ** ppBackBuffer);
    HRESULT STDMETHODCALLTYPE GetRasterStatus(D3DRASTER_STATUS * pRasterStatus)
    { return native->GetRasterStatus(pRasterStatus); }
    void STDMETHODCALLTYPE SetGammaRamp(DWORD flags, const D3DGAMMARAMP *ramp)
    { native->SetGammaRamp(flags, ramp); }
    void STDMETHODCALLTYPE GetGammaRamp(D3DGAMMARAMP * pRamp)
    { native->GetGammaRamp(pRamp); }
    HRESULT STDMETHODCALLTYPE CreateTexture(UINT Width, UINT Height, UINT Levels, DWORD Usage, D3DFORMAT Format, D3DPOOL Pool, IDirect3DTexture8 ** ppTexture)
    { return adopt(native->CreateTexture(Width, Height, Levels, Usage, Format, Pool, ppTexture), ppTexture); }
    HRESULT STDMETHODCALLTYPE CreateVolumeTexture(UINT Width, UINT Height, UINT Depth, UINT Levels, DWORD Usage, D3DFORMAT Format, D3DPOOL Pool, IDirect3DVolumeTexture8 ** ppVolumeTexture)
    { return adopt(native->CreateVolumeTexture(Width, Height, Depth, Levels, Usage, Format, Pool, ppVolumeTexture), ppVolumeTexture); }
    HRESULT STDMETHODCALLTYPE CreateCubeTexture(UINT EdgeLength, UINT Levels, DWORD Usage, D3DFORMAT Format, D3DPOOL Pool, IDirect3DCubeTexture8 ** ppCubeTexture)
    { return adopt(native->CreateCubeTexture(EdgeLength, Levels, Usage, Format, Pool, ppCubeTexture), ppCubeTexture); }
    HRESULT STDMETHODCALLTYPE CreateVertexBuffer(UINT Length, DWORD Usage, DWORD FVF, D3DPOOL Pool, IDirect3DVertexBuffer8 ** ppVertexBuffer)
    { return adopt(native->CreateVertexBuffer(Length, Usage, FVF, Pool, ppVertexBuffer), ppVertexBuffer); }
    HRESULT STDMETHODCALLTYPE CreateIndexBuffer(UINT Length, DWORD Usage, D3DFORMAT Format, D3DPOOL Pool, IDirect3DIndexBuffer8 ** ppIndexBuffer)
    { return adopt(native->CreateIndexBuffer(Length, Usage, Format, Pool, ppIndexBuffer), ppIndexBuffer); }
    HRESULT STDMETHODCALLTYPE CreateRenderTarget(UINT Width, UINT Height, D3DFORMAT Format, D3DMULTISAMPLE_TYPE MultiSample, BOOL Lockable, IDirect3DSurface8 ** ppSurface)
    { return adopt(native->CreateRenderTarget(Width, Height, Format, MultiSample, Lockable, ppSurface), ppSurface); }
    HRESULT STDMETHODCALLTYPE CreateDepthStencilSurface(UINT Width, UINT Height, D3DFORMAT Format, D3DMULTISAMPLE_TYPE MultiSample, IDirect3DSurface8 ** ppSurface)
    { return adopt(native->CreateDepthStencilSurface(Width, Height, Format, MultiSample, ppSurface), ppSurface); }
    HRESULT STDMETHODCALLTYPE CreateImageSurface(UINT Width, UINT Height, D3DFORMAT Format, IDirect3DSurface8 ** ppSurface)
    { return adopt(native->CreateImageSurface(Width, Height, Format, ppSurface), ppSurface); }
    HRESULT STDMETHODCALLTYPE CopyRects(IDirect3DSurface8 *src_surface, const RECT *src_rects, UINT rect_count, IDirect3DSurface8 *dst_surface, const POINT *dst_points)
    { return native->CopyRects(unwrap(src_surface), src_rects, rect_count, unwrap(dst_surface), dst_points); }
    HRESULT STDMETHODCALLTYPE UpdateTexture(IDirect3DBaseTexture8 * pSourceTexture, IDirect3DBaseTexture8 * pDestinationTexture)
    { return native->UpdateTexture(unwrap(pSourceTexture), unwrap(pDestinationTexture)); }
    HRESULT STDMETHODCALLTYPE GetFrontBuffer(IDirect3DSurface8 * pDestSurface)
    {
        if (needsReset) return D3DERR_DEVICELOST;
        return native->GetFrontBuffer(unwrap(pDestSurface));
    }
    HRESULT STDMETHODCALLTYPE SetRenderTarget(IDirect3DSurface8 * pRenderTarget, IDirect3DSurface8 * pNewZStencil)
    {
        if (needsReset) return D3DERR_DEVICELOST;
        return native->SetRenderTarget(unwrap(pRenderTarget), unwrap(pNewZStencil));
    }
    HRESULT STDMETHODCALLTYPE GetRenderTarget(IDirect3DSurface8 ** ppRenderTarget)
    {
        if (needsReset) return D3DERR_DEVICELOST;
        return adopt(native->GetRenderTarget(ppRenderTarget), ppRenderTarget);
    }
    HRESULT STDMETHODCALLTYPE GetDepthStencilSurface(IDirect3DSurface8 ** ppZStencilSurface)
    {
        if (needsReset) return D3DERR_DEVICELOST;
        return adopt(native->GetDepthStencilSurface(ppZStencilSurface), ppZStencilSurface);
    }
    HRESULT STDMETHODCALLTYPE BeginScene();
    HRESULT STDMETHODCALLTYPE EndScene();
    HRESULT STDMETHODCALLTYPE Clear(DWORD rect_count, const D3DRECT *rects, DWORD flags, D3DCOLOR color, float z, DWORD stencil)
    { return native->Clear(rect_count, rects, flags, color, z, stencil); }
    HRESULT STDMETHODCALLTYPE SetTransform(D3DTRANSFORMSTATETYPE state, const D3DMATRIX *matrix)
    { return native->SetTransform(state, matrix); }
    HRESULT STDMETHODCALLTYPE GetTransform(D3DTRANSFORMSTATETYPE State, D3DMATRIX * pMatrix)
    { return native->GetTransform(State, pMatrix); }
    HRESULT STDMETHODCALLTYPE MultiplyTransform(D3DTRANSFORMSTATETYPE state, const D3DMATRIX *matrix)
    { return native->MultiplyTransform(state, matrix); }
    HRESULT STDMETHODCALLTYPE SetViewport(const D3DVIEWPORT8 *viewport)
    { return native->SetViewport(viewport); }
    HRESULT STDMETHODCALLTYPE GetViewport(D3DVIEWPORT8 * pViewport)
    { return native->GetViewport(pViewport); }
    HRESULT STDMETHODCALLTYPE SetMaterial(const D3DMATERIAL8 *material)
    { return native->SetMaterial(material); }
    HRESULT STDMETHODCALLTYPE GetMaterial(D3DMATERIAL8 *pMaterial)
    { return native->GetMaterial(pMaterial); }
    HRESULT STDMETHODCALLTYPE SetLight(DWORD index, const D3DLIGHT8 *light)
    { return native->SetLight(index, light); }
    HRESULT STDMETHODCALLTYPE GetLight(DWORD Index, D3DLIGHT8 * pLight)
    { return native->GetLight(Index, pLight); }
    HRESULT STDMETHODCALLTYPE LightEnable(DWORD Index, BOOL Enable)
    { return native->LightEnable(Index, Enable); }
    HRESULT STDMETHODCALLTYPE GetLightEnable(DWORD Index, BOOL * pEnable)
    { return native->GetLightEnable(Index, pEnable); }
    HRESULT STDMETHODCALLTYPE SetClipPlane(DWORD index, const float *plane)
    { return native->SetClipPlane(index, plane); }
    HRESULT STDMETHODCALLTYPE GetClipPlane(DWORD Index, float * pPlane)
    { return native->GetClipPlane(Index, pPlane); }
    HRESULT STDMETHODCALLTYPE SetRenderState(D3DRENDERSTATETYPE State, DWORD Value)
    { return native->SetRenderState(State, Value); }
    HRESULT STDMETHODCALLTYPE GetRenderState(D3DRENDERSTATETYPE State, DWORD * pValue)
    { return native->GetRenderState(State, pValue); }
    HRESULT STDMETHODCALLTYPE BeginStateBlock()
    { return native->BeginStateBlock(); }
    HRESULT STDMETHODCALLTYPE EndStateBlock(DWORD * pToken)
    { return native->EndStateBlock(pToken); }
    HRESULT STDMETHODCALLTYPE ApplyStateBlock(DWORD Token)
    { return native->ApplyStateBlock(Token); }
    HRESULT STDMETHODCALLTYPE CaptureStateBlock(DWORD Token)
    { return native->CaptureStateBlock(Token); }
    HRESULT STDMETHODCALLTYPE DeleteStateBlock(DWORD Token)
    { return native->DeleteStateBlock(Token); }
    HRESULT STDMETHODCALLTYPE CreateStateBlock(D3DSTATEBLOCKTYPE Type, DWORD * pToken)
    { return native->CreateStateBlock(Type, pToken); }
    HRESULT STDMETHODCALLTYPE SetClipStatus(const D3DCLIPSTATUS8 *clip_status)
    { return native->SetClipStatus(clip_status); }
    HRESULT STDMETHODCALLTYPE GetClipStatus(D3DCLIPSTATUS8 * pClipStatus)
    { return native->GetClipStatus(pClipStatus); }
    HRESULT STDMETHODCALLTYPE GetTexture(DWORD Stage, IDirect3DBaseTexture8 ** ppTexture)
    { return adopt(native->GetTexture(Stage, ppTexture), ppTexture); }
    HRESULT STDMETHODCALLTYPE SetTexture(DWORD Stage, IDirect3DBaseTexture8 * pTexture)
    { return native->SetTexture(Stage, unwrap(pTexture)); }
    HRESULT STDMETHODCALLTYPE GetTextureStageState(DWORD Stage, D3DTEXTURESTAGESTATETYPE Type, DWORD * pValue)
    { return native->GetTextureStageState(Stage, Type, pValue); }
    HRESULT STDMETHODCALLTYPE SetTextureStageState(DWORD Stage, D3DTEXTURESTAGESTATETYPE Type, DWORD Value)
    { return native->SetTextureStageState(Stage, Type, Value); }
    HRESULT STDMETHODCALLTYPE ValidateDevice(DWORD * pNumPasses)
    { return native->ValidateDevice(pNumPasses); }
    HRESULT STDMETHODCALLTYPE GetInfo(DWORD DevInfoID, void * pDevInfoStruct, DWORD DevInfoStructSize)
    { return native->GetInfo(DevInfoID, pDevInfoStruct, DevInfoStructSize); }
    HRESULT STDMETHODCALLTYPE SetPaletteEntries(UINT palette_idx, const PALETTEENTRY *entries)
    { return native->SetPaletteEntries(palette_idx, entries); }
    HRESULT STDMETHODCALLTYPE GetPaletteEntries(UINT PaletteNumber, PALETTEENTRY * pEntries)
    { return native->GetPaletteEntries(PaletteNumber, pEntries); }
    HRESULT STDMETHODCALLTYPE SetCurrentTexturePalette(UINT PaletteNumber)
    { return native->SetCurrentTexturePalette(PaletteNumber); }
    HRESULT STDMETHODCALLTYPE GetCurrentTexturePalette(UINT * PaletteNumber)
    { return native->GetCurrentTexturePalette(PaletteNumber); }
    HRESULT STDMETHODCALLTYPE DrawPrimitive(D3DPRIMITIVETYPE PrimitiveType, UINT StartVertex, UINT PrimitiveCount)
    { return native->DrawPrimitive(PrimitiveType, StartVertex, PrimitiveCount); }
    HRESULT STDMETHODCALLTYPE DrawIndexedPrimitive(D3DPRIMITIVETYPE PrimitiveType, UINT minIndex, UINT NumVertices, UINT startIndex, UINT primCount)
    { return native->DrawIndexedPrimitive(PrimitiveType, minIndex, NumVertices, startIndex, primCount); }
    HRESULT STDMETHODCALLTYPE DrawPrimitiveUP(D3DPRIMITIVETYPE primitive_type, UINT primitive_count, const void *data, UINT stride)
    { return native->DrawPrimitiveUP(primitive_type, primitive_count, data, stride); }
    HRESULT STDMETHODCALLTYPE DrawIndexedPrimitiveUP(D3DPRIMITIVETYPE primitive_type, UINT min_vertex_idx, UINT vertex_count, UINT primitive_count, const void *index_data, D3DFORMAT index_format, const void *data, UINT stride)
    { return native->DrawIndexedPrimitiveUP(primitive_type, min_vertex_idx, vertex_count, primitive_count, index_data, index_format, data, stride); }
    HRESULT STDMETHODCALLTYPE ProcessVertices(UINT SrcStartIndex, UINT DestIndex, UINT VertexCount, IDirect3DVertexBuffer8 * pDestBuffer, DWORD Flags)
    { return native->ProcessVertices(SrcStartIndex, DestIndex, VertexCount, unwrap(pDestBuffer), Flags); }
    HRESULT STDMETHODCALLTYPE CreateVertexShader(const DWORD *declaration, const DWORD *byte_code, DWORD *shader, DWORD usage)
    { return native->CreateVertexShader(declaration, byte_code, shader, usage); }
    HRESULT STDMETHODCALLTYPE SetVertexShader(DWORD Handle)
    { return native->SetVertexShader(Handle); }
    HRESULT STDMETHODCALLTYPE GetVertexShader(DWORD * pHandle)
    { return native->GetVertexShader(pHandle); }
    HRESULT STDMETHODCALLTYPE DeleteVertexShader(DWORD Handle)
    { return native->DeleteVertexShader(Handle); }
    HRESULT STDMETHODCALLTYPE SetVertexShaderConstant(DWORD reg_idx, const void *data, DWORD count)
    { return native->SetVertexShaderConstant(reg_idx, data, count); }
    HRESULT STDMETHODCALLTYPE GetVertexShaderConstant(DWORD Register, void * pConstantData, DWORD ConstantCount)
    { return native->GetVertexShaderConstant(Register, pConstantData, ConstantCount); }
    HRESULT STDMETHODCALLTYPE GetVertexShaderDeclaration(DWORD Handle, void * pData, DWORD * pSizeOfData)
    { return native->GetVertexShaderDeclaration(Handle, pData, pSizeOfData); }
    HRESULT STDMETHODCALLTYPE GetVertexShaderFunction(DWORD Handle, void * pData, DWORD * pSizeOfData)
    { return native->GetVertexShaderFunction(Handle, pData, pSizeOfData); }
    HRESULT STDMETHODCALLTYPE SetStreamSource(UINT StreamNumber, IDirect3DVertexBuffer8 * pStreamData, UINT Stride)
    { return native->SetStreamSource(StreamNumber, unwrap(pStreamData), Stride); }
    HRESULT STDMETHODCALLTYPE GetStreamSource(UINT StreamNumber, IDirect3DVertexBuffer8 ** ppStreamData, UINT * pStride)
    { return adopt(native->GetStreamSource(StreamNumber, ppStreamData, pStride), ppStreamData); }
    HRESULT STDMETHODCALLTYPE SetIndices(IDirect3DIndexBuffer8 * pIndexData, UINT BaseVertexIndex)
    { return native->SetIndices(unwrap(pIndexData), BaseVertexIndex); }
    HRESULT STDMETHODCALLTYPE GetIndices(IDirect3DIndexBuffer8 ** ppIndexData, UINT * pBaseVertexIndex)
    { return adopt(native->GetIndices(ppIndexData, pBaseVertexIndex), ppIndexData); }
    HRESULT STDMETHODCALLTYPE CreatePixelShader(const DWORD *byte_code, DWORD *shader)
    { return native->CreatePixelShader(byte_code, shader); }
    HRESULT STDMETHODCALLTYPE SetPixelShader(DWORD Handle)
    { return native->SetPixelShader(Handle); }
    HRESULT STDMETHODCALLTYPE GetPixelShader(DWORD * pHandle)
    { return native->GetPixelShader(pHandle); }
    HRESULT STDMETHODCALLTYPE DeletePixelShader(DWORD Handle)
    { return native->DeletePixelShader(Handle); }
    HRESULT STDMETHODCALLTYPE SetPixelShaderConstant(DWORD reg_idx, const void *data, DWORD count)
    { return native->SetPixelShaderConstant(reg_idx, data, count); }
    HRESULT STDMETHODCALLTYPE GetPixelShaderConstant(DWORD Register, void * pConstantData, DWORD ConstantCount)
    { return native->GetPixelShaderConstant(Register, pConstantData, ConstantCount); }
    HRESULT STDMETHODCALLTYPE GetPixelShaderFunction(DWORD Handle, void * pData, DWORD * pSizeOfData)
    { return native->GetPixelShaderFunction(Handle, pData, pSizeOfData); }
    HRESULT STDMETHODCALLTYPE DrawRectPatch(UINT handle, const float *segment_count, const D3DRECTPATCH_INFO *patch_info)
    { return native->DrawRectPatch(handle, segment_count, patch_info); }
    HRESULT STDMETHODCALLTYPE DrawTriPatch(UINT handle, const float *segment_count, const D3DTRIPATCH_INFO *patch_info)
    { return native->DrawTriPatch(handle, segment_count, patch_info); }
    HRESULT STDMETHODCALLTYPE DeletePatch(UINT Handle)
    { return native->DeletePatch(Handle); }
};

class Child : public Object
{
    friend class Device;
    Child *next;
    LONG refs;
    IUnknown *identity;
    IUnknown *inner;
protected:
    Device *owner;
    Child(Device *device, IUnknown *wrapper, IUnknown *resource);
    virtual ~Child() {}
    ULONG retain();
    ULONG drop();
};

class Direct3DVolume8View : public IDirect3DVolume8, public Child
{
    IDirect3DVolume8 *native;
public:
    Direct3DVolume8View(Device *device, IDirect3DVolume8 *object)
        : Child(device, static_cast<IDirect3DVolume8 *>(this), object), native(object) {}
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppvObject)
    {
        if (!ppvObject) return E_POINTER;
        *ppvObject = NULL;
        if (riid != IID_IUnknown && riid != IID_IDirect3DVolume8)
            return E_NOINTERFACE;
        *ppvObject = static_cast<IDirect3DVolume8 *>(this);
        AddRef();
        return S_OK;
    }
    ULONG STDMETHODCALLTYPE AddRef()
    { return retain(); }
    ULONG STDMETHODCALLTYPE Release()
    { return drop(); }
    HRESULT STDMETHODCALLTYPE GetDevice(IDirect3DDevice8 ** ppDevice)
    {
        if (!ppDevice) return D3DERR_INVALIDCALL;
        owner->AddRef();
        *ppDevice = owner;
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE SetPrivateData(REFGUID refguid, const void *data, DWORD data_size, DWORD flags)
    { return native->SetPrivateData(refguid, data, data_size, flags); }
    HRESULT STDMETHODCALLTYPE GetPrivateData(REFGUID refguid, void * pData, DWORD * pSizeOfData)
    { return native->GetPrivateData(refguid, pData, pSizeOfData); }
    HRESULT STDMETHODCALLTYPE FreePrivateData(REFGUID refguid)
    { return native->FreePrivateData(refguid); }
    HRESULT STDMETHODCALLTYPE GetContainer(REFIID riid, void ** ppContainer)
    {
        if (!ppContainer) return E_POINTER;
        *ppContainer = NULL;
        IUnknown *parent = NULL;
        HRESULT hr = native->GetContainer(IID_IUnknown, (void **)&parent);
        if (FAILED(hr)) return hr;
        hr = owner->container(parent, riid, ppContainer);
        parent->Release();
        return hr;
    }
    HRESULT STDMETHODCALLTYPE GetDesc(D3DVOLUME_DESC * pDesc)
    { return native->GetDesc(pDesc); }
    HRESULT STDMETHODCALLTYPE LockBox(D3DLOCKED_BOX *locked_box, const D3DBOX *box, DWORD flags)
    { return native->LockBox(locked_box, box, flags); }
    HRESULT STDMETHODCALLTYPE UnlockBox()
    { return native->UnlockBox(); }
};

class Direct3DSwapChain8View : public IDirect3DSwapChain8, public Child
{
    IDirect3DSwapChain8 *native;
public:
    Direct3DSwapChain8View(Device *device, IDirect3DSwapChain8 *object)
        : Child(device, static_cast<IDirect3DSwapChain8 *>(this), object), native(object) {}
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppvObject)
    {
        if (!ppvObject) return E_POINTER;
        *ppvObject = NULL;
        if (riid != IID_IUnknown && riid != IID_IDirect3DSwapChain8)
            return E_NOINTERFACE;
        *ppvObject = static_cast<IDirect3DSwapChain8 *>(this);
        AddRef();
        return S_OK;
    }
    ULONG STDMETHODCALLTYPE AddRef()
    { return retain(); }
    ULONG STDMETHODCALLTYPE Release()
    { return drop(); }
    HRESULT STDMETHODCALLTYPE Present(const RECT *src_rect, const RECT *dst_rect, HWND dst_window_override, const RGNDATA *dirty_region)
    { return native->Present(src_rect, dst_rect, dst_window_override, dirty_region); }
    HRESULT STDMETHODCALLTYPE GetBackBuffer(UINT BackBuffer, D3DBACKBUFFER_TYPE Type, IDirect3DSurface8 ** ppBackBuffer)
    { return owner->adopt(native->GetBackBuffer(BackBuffer, Type, ppBackBuffer), ppBackBuffer); }
};

class Direct3DSurface8View : public IDirect3DSurface8, public Child
{
    IDirect3DSurface8 *native;
public:
    Direct3DSurface8View(Device *device, IDirect3DSurface8 *object)
        : Child(device, static_cast<IDirect3DSurface8 *>(this), object), native(object) {}
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppvObject)
    {
        if (!ppvObject) return E_POINTER;
        *ppvObject = NULL;
        if (riid != IID_IUnknown && riid != IID_IDirect3DSurface8)
            return E_NOINTERFACE;
        *ppvObject = static_cast<IDirect3DSurface8 *>(this);
        AddRef();
        return S_OK;
    }
    ULONG STDMETHODCALLTYPE AddRef()
    { return retain(); }
    ULONG STDMETHODCALLTYPE Release()
    { return drop(); }
    HRESULT STDMETHODCALLTYPE GetDevice(IDirect3DDevice8 ** ppDevice)
    {
        if (!ppDevice) return D3DERR_INVALIDCALL;
        owner->AddRef();
        *ppDevice = owner;
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE SetPrivateData(REFGUID refguid, const void *data, DWORD data_size, DWORD flags)
    { return native->SetPrivateData(refguid, data, data_size, flags); }
    HRESULT STDMETHODCALLTYPE GetPrivateData(REFGUID refguid, void * pData, DWORD * pSizeOfData)
    { return native->GetPrivateData(refguid, pData, pSizeOfData); }
    HRESULT STDMETHODCALLTYPE FreePrivateData(REFGUID refguid)
    { return native->FreePrivateData(refguid); }
    HRESULT STDMETHODCALLTYPE GetContainer(REFIID riid, void ** ppContainer)
    {
        if (!ppContainer) return E_POINTER;
        *ppContainer = NULL;
        if (owner->implicit(native))
            return owner->QueryInterface(riid, ppContainer);
        IUnknown *parent = NULL;
        HRESULT hr = native->GetContainer(IID_IUnknown, (void **)&parent);
        if (FAILED(hr)) return hr;
        hr = owner->container(parent, riid, ppContainer);
        parent->Release();
        return hr;
    }
    HRESULT STDMETHODCALLTYPE GetDesc(D3DSURFACE_DESC * pDesc)
    { return native->GetDesc(pDesc); }
    HRESULT STDMETHODCALLTYPE LockRect(D3DLOCKED_RECT *locked_rect, const RECT *rect, DWORD flags)
    { return owner->canLock(native) ? native->LockRect(locked_rect, rect, flags) : D3DERR_INVALIDCALL; }
    HRESULT STDMETHODCALLTYPE UnlockRect()
    { return native->UnlockRect(); }
};

class Direct3DVertexBuffer8View : public IDirect3DVertexBuffer8, public Child
{
    IDirect3DVertexBuffer8 *native;
public:
    Direct3DVertexBuffer8View(Device *device, IDirect3DVertexBuffer8 *object)
        : Child(device, static_cast<IDirect3DVertexBuffer8 *>(this), object), native(object) {}
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppvObject)
    {
        if (!ppvObject) return E_POINTER;
        *ppvObject = NULL;
        if (riid != IID_IUnknown && riid != IID_IDirect3DVertexBuffer8 && riid != IID_IDirect3DResource8)
            return E_NOINTERFACE;
        *ppvObject = static_cast<IDirect3DVertexBuffer8 *>(this);
        AddRef();
        return S_OK;
    }
    ULONG STDMETHODCALLTYPE AddRef()
    { return retain(); }
    ULONG STDMETHODCALLTYPE Release()
    { return drop(); }
    HRESULT STDMETHODCALLTYPE GetDevice(IDirect3DDevice8 ** ppDevice)
    {
        if (!ppDevice) return D3DERR_INVALIDCALL;
        owner->AddRef();
        *ppDevice = owner;
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE SetPrivateData(REFGUID refguid, const void *data, DWORD data_size, DWORD flags)
    { return native->SetPrivateData(refguid, data, data_size, flags); }
    HRESULT STDMETHODCALLTYPE GetPrivateData(REFGUID refguid, void * pData, DWORD * pSizeOfData)
    { return native->GetPrivateData(refguid, pData, pSizeOfData); }
    HRESULT STDMETHODCALLTYPE FreePrivateData(REFGUID refguid)
    { return native->FreePrivateData(refguid); }
    DWORD STDMETHODCALLTYPE SetPriority(DWORD PriorityNew)
    { return native->SetPriority(PriorityNew); }
    DWORD STDMETHODCALLTYPE GetPriority()
    { return native->GetPriority(); }
    void STDMETHODCALLTYPE PreLoad()
    { native->PreLoad(); }
    D3DRESOURCETYPE STDMETHODCALLTYPE GetType()
    { return native->GetType(); }
    HRESULT STDMETHODCALLTYPE Lock(UINT OffsetToLock, UINT SizeToLock, BYTE ** ppbData, DWORD Flags)
    { return native->Lock(OffsetToLock, SizeToLock, ppbData, Flags); }
    HRESULT STDMETHODCALLTYPE Unlock()
    { return native->Unlock(); }
    HRESULT STDMETHODCALLTYPE GetDesc(D3DVERTEXBUFFER_DESC * pDesc)
    { return native->GetDesc(pDesc); }
};

class Direct3DIndexBuffer8View : public IDirect3DIndexBuffer8, public Child
{
    IDirect3DIndexBuffer8 *native;
public:
    Direct3DIndexBuffer8View(Device *device, IDirect3DIndexBuffer8 *object)
        : Child(device, static_cast<IDirect3DIndexBuffer8 *>(this), object), native(object) {}
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppvObject)
    {
        if (!ppvObject) return E_POINTER;
        *ppvObject = NULL;
        if (riid != IID_IUnknown && riid != IID_IDirect3DIndexBuffer8 && riid != IID_IDirect3DResource8)
            return E_NOINTERFACE;
        *ppvObject = static_cast<IDirect3DIndexBuffer8 *>(this);
        AddRef();
        return S_OK;
    }
    ULONG STDMETHODCALLTYPE AddRef()
    { return retain(); }
    ULONG STDMETHODCALLTYPE Release()
    { return drop(); }
    HRESULT STDMETHODCALLTYPE GetDevice(IDirect3DDevice8 ** ppDevice)
    {
        if (!ppDevice) return D3DERR_INVALIDCALL;
        owner->AddRef();
        *ppDevice = owner;
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE SetPrivateData(REFGUID refguid, const void *data, DWORD data_size, DWORD flags)
    { return native->SetPrivateData(refguid, data, data_size, flags); }
    HRESULT STDMETHODCALLTYPE GetPrivateData(REFGUID refguid, void * pData, DWORD * pSizeOfData)
    { return native->GetPrivateData(refguid, pData, pSizeOfData); }
    HRESULT STDMETHODCALLTYPE FreePrivateData(REFGUID refguid)
    { return native->FreePrivateData(refguid); }
    DWORD STDMETHODCALLTYPE SetPriority(DWORD PriorityNew)
    { return native->SetPriority(PriorityNew); }
    DWORD STDMETHODCALLTYPE GetPriority()
    { return native->GetPriority(); }
    void STDMETHODCALLTYPE PreLoad()
    { native->PreLoad(); }
    D3DRESOURCETYPE STDMETHODCALLTYPE GetType()
    { return native->GetType(); }
    HRESULT STDMETHODCALLTYPE Lock(UINT OffsetToLock, UINT SizeToLock, BYTE ** ppbData, DWORD Flags)
    { return native->Lock(OffsetToLock, SizeToLock, ppbData, Flags); }
    HRESULT STDMETHODCALLTYPE Unlock()
    { return native->Unlock(); }
    HRESULT STDMETHODCALLTYPE GetDesc(D3DINDEXBUFFER_DESC * pDesc)
    { return native->GetDesc(pDesc); }
};

class Direct3DCubeTexture8View : public IDirect3DCubeTexture8, public Child
{
    IDirect3DCubeTexture8 *native;
public:
    Direct3DCubeTexture8View(Device *device, IDirect3DCubeTexture8 *object)
        : Child(device, static_cast<IDirect3DCubeTexture8 *>(this), object), native(object) {}
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppvObject)
    {
        if (!ppvObject) return E_POINTER;
        *ppvObject = NULL;
        if (riid != IID_IUnknown && riid != IID_IDirect3DCubeTexture8 && riid != IID_IDirect3DBaseTexture8 && riid != IID_IDirect3DResource8)
            return E_NOINTERFACE;
        *ppvObject = static_cast<IDirect3DCubeTexture8 *>(this);
        AddRef();
        return S_OK;
    }
    ULONG STDMETHODCALLTYPE AddRef()
    { return retain(); }
    ULONG STDMETHODCALLTYPE Release()
    { return drop(); }
    HRESULT STDMETHODCALLTYPE GetDevice(IDirect3DDevice8 ** ppDevice)
    {
        if (!ppDevice) return D3DERR_INVALIDCALL;
        owner->AddRef();
        *ppDevice = owner;
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE SetPrivateData(REFGUID refguid, const void *data, DWORD data_size, DWORD flags)
    { return native->SetPrivateData(refguid, data, data_size, flags); }
    HRESULT STDMETHODCALLTYPE GetPrivateData(REFGUID refguid, void * pData, DWORD * pSizeOfData)
    { return native->GetPrivateData(refguid, pData, pSizeOfData); }
    HRESULT STDMETHODCALLTYPE FreePrivateData(REFGUID refguid)
    { return native->FreePrivateData(refguid); }
    DWORD STDMETHODCALLTYPE SetPriority(DWORD PriorityNew)
    { return native->SetPriority(PriorityNew); }
    DWORD STDMETHODCALLTYPE GetPriority()
    { return native->GetPriority(); }
    void STDMETHODCALLTYPE PreLoad()
    { native->PreLoad(); }
    D3DRESOURCETYPE STDMETHODCALLTYPE GetType()
    { return native->GetType(); }
    DWORD STDMETHODCALLTYPE SetLOD(DWORD LODNew)
    { return native->SetLOD(LODNew); }
    DWORD STDMETHODCALLTYPE GetLOD()
    { return native->GetLOD(); }
    DWORD STDMETHODCALLTYPE GetLevelCount()
    { return native->GetLevelCount(); }
    HRESULT STDMETHODCALLTYPE GetLevelDesc(UINT Level, D3DSURFACE_DESC * pDesc)
    { return native->GetLevelDesc(Level, pDesc); }
    HRESULT STDMETHODCALLTYPE GetCubeMapSurface(D3DCUBEMAP_FACES FaceType, UINT Level, IDirect3DSurface8 ** ppCubeMapSurface)
    { return owner->adopt(native->GetCubeMapSurface(FaceType, Level, ppCubeMapSurface), ppCubeMapSurface); }
    HRESULT STDMETHODCALLTYPE LockRect(D3DCUBEMAP_FACES face, UINT level, D3DLOCKED_RECT *locked_rect, const RECT *rect, DWORD flags)
    { return native->LockRect(face, level, locked_rect, rect, flags); }
    HRESULT STDMETHODCALLTYPE UnlockRect(D3DCUBEMAP_FACES FaceType, UINT Level)
    { return native->UnlockRect(FaceType, Level); }
    HRESULT STDMETHODCALLTYPE AddDirtyRect(D3DCUBEMAP_FACES face, const RECT *dirty_rect)
    { return native->AddDirtyRect(face, dirty_rect); }
};

class Direct3DTexture8View : public IDirect3DTexture8, public Child
{
    IDirect3DTexture8 *native;
public:
    Direct3DTexture8View(Device *device, IDirect3DTexture8 *object)
        : Child(device, static_cast<IDirect3DTexture8 *>(this), object), native(object) {}
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppvObject)
    {
        if (!ppvObject) return E_POINTER;
        *ppvObject = NULL;
        if (riid != IID_IUnknown && riid != IID_IDirect3DTexture8 && riid != IID_IDirect3DBaseTexture8 && riid != IID_IDirect3DResource8)
            return E_NOINTERFACE;
        *ppvObject = static_cast<IDirect3DTexture8 *>(this);
        AddRef();
        return S_OK;
    }
    ULONG STDMETHODCALLTYPE AddRef()
    { return retain(); }
    ULONG STDMETHODCALLTYPE Release()
    { return drop(); }
    HRESULT STDMETHODCALLTYPE GetDevice(IDirect3DDevice8 ** ppDevice)
    {
        if (!ppDevice) return D3DERR_INVALIDCALL;
        owner->AddRef();
        *ppDevice = owner;
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE SetPrivateData(REFGUID refguid, const void *data, DWORD data_size, DWORD flags)
    { return native->SetPrivateData(refguid, data, data_size, flags); }
    HRESULT STDMETHODCALLTYPE GetPrivateData(REFGUID refguid, void * pData, DWORD * pSizeOfData)
    { return native->GetPrivateData(refguid, pData, pSizeOfData); }
    HRESULT STDMETHODCALLTYPE FreePrivateData(REFGUID refguid)
    { return native->FreePrivateData(refguid); }
    DWORD STDMETHODCALLTYPE SetPriority(DWORD PriorityNew)
    { return native->SetPriority(PriorityNew); }
    DWORD STDMETHODCALLTYPE GetPriority()
    { return native->GetPriority(); }
    void STDMETHODCALLTYPE PreLoad()
    { native->PreLoad(); }
    D3DRESOURCETYPE STDMETHODCALLTYPE GetType()
    { return native->GetType(); }
    DWORD STDMETHODCALLTYPE SetLOD(DWORD LODNew)
    { return native->SetLOD(LODNew); }
    DWORD STDMETHODCALLTYPE GetLOD()
    { return native->GetLOD(); }
    DWORD STDMETHODCALLTYPE GetLevelCount()
    { return native->GetLevelCount(); }
    HRESULT STDMETHODCALLTYPE GetLevelDesc(UINT Level, D3DSURFACE_DESC * pDesc)
    { return native->GetLevelDesc(Level, pDesc); }
    HRESULT STDMETHODCALLTYPE GetSurfaceLevel(UINT Level, IDirect3DSurface8 ** ppSurfaceLevel)
    { return owner->adopt(native->GetSurfaceLevel(Level, ppSurfaceLevel), ppSurfaceLevel); }
    HRESULT STDMETHODCALLTYPE LockRect(UINT level, D3DLOCKED_RECT *locked_rect, const RECT *rect, DWORD flags)
    { return native->LockRect(level, locked_rect, rect, flags); }
    HRESULT STDMETHODCALLTYPE UnlockRect(UINT Level)
    { return native->UnlockRect(Level); }
    HRESULT STDMETHODCALLTYPE AddDirtyRect(const RECT *dirty_rect)
    { return native->AddDirtyRect(dirty_rect); }
};

class Direct3DVolumeTexture8View : public IDirect3DVolumeTexture8, public Child
{
    IDirect3DVolumeTexture8 *native;
public:
    Direct3DVolumeTexture8View(Device *device, IDirect3DVolumeTexture8 *object)
        : Child(device, static_cast<IDirect3DVolumeTexture8 *>(this), object), native(object) {}
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppvObject)
    {
        if (!ppvObject) return E_POINTER;
        *ppvObject = NULL;
        if (riid != IID_IUnknown && riid != IID_IDirect3DVolumeTexture8 && riid != IID_IDirect3DBaseTexture8 && riid != IID_IDirect3DResource8)
            return E_NOINTERFACE;
        *ppvObject = static_cast<IDirect3DVolumeTexture8 *>(this);
        AddRef();
        return S_OK;
    }
    ULONG STDMETHODCALLTYPE AddRef()
    { return retain(); }
    ULONG STDMETHODCALLTYPE Release()
    { return drop(); }
    HRESULT STDMETHODCALLTYPE GetDevice(IDirect3DDevice8 ** ppDevice)
    {
        if (!ppDevice) return D3DERR_INVALIDCALL;
        owner->AddRef();
        *ppDevice = owner;
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE SetPrivateData(REFGUID refguid, const void *data, DWORD data_size, DWORD flags)
    { return native->SetPrivateData(refguid, data, data_size, flags); }
    HRESULT STDMETHODCALLTYPE GetPrivateData(REFGUID refguid, void * pData, DWORD * pSizeOfData)
    { return native->GetPrivateData(refguid, pData, pSizeOfData); }
    HRESULT STDMETHODCALLTYPE FreePrivateData(REFGUID refguid)
    { return native->FreePrivateData(refguid); }
    DWORD STDMETHODCALLTYPE SetPriority(DWORD PriorityNew)
    { return native->SetPriority(PriorityNew); }
    DWORD STDMETHODCALLTYPE GetPriority()
    { return native->GetPriority(); }
    void STDMETHODCALLTYPE PreLoad()
    { native->PreLoad(); }
    D3DRESOURCETYPE STDMETHODCALLTYPE GetType()
    { return native->GetType(); }
    DWORD STDMETHODCALLTYPE SetLOD(DWORD LODNew)
    { return native->SetLOD(LODNew); }
    DWORD STDMETHODCALLTYPE GetLOD()
    { return native->GetLOD(); }
    DWORD STDMETHODCALLTYPE GetLevelCount()
    { return native->GetLevelCount(); }
    HRESULT STDMETHODCALLTYPE GetLevelDesc(UINT Level, D3DVOLUME_DESC * pDesc)
    { return native->GetLevelDesc(Level, pDesc); }
    HRESULT STDMETHODCALLTYPE GetVolumeLevel(UINT Level, IDirect3DVolume8 ** ppVolumeLevel)
    { return owner->adopt(native->GetVolumeLevel(Level, ppVolumeLevel), ppVolumeLevel); }
    HRESULT STDMETHODCALLTYPE LockBox(UINT level, D3DLOCKED_BOX *locked_box, const D3DBOX *box, DWORD flags)
    { return native->LockBox(level, locked_box, box, flags); }
    HRESULT STDMETHODCALLTYPE UnlockBox(UINT Level)
    { return native->UnlockBox(Level); }
    HRESULT STDMETHODCALLTYPE AddDirtyBox(const D3DBOX *dirty_box)
    { return native->AddDirtyBox(dirty_box); }
};
