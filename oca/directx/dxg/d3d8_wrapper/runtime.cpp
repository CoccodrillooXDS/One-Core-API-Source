#include <windows.h>
#include <initguid.h>
#include "interfaces.h"

#include "loader.h"

extern "C" IDirect3D8 *WINAPI Direct3DCreate8(UINT version)
{
    typedef IDirect3D8 *(WINAPI *Create)(UINT);
    Create create = (Create)resolve("Direct3DCreate8");
    IDirect3D8 *api = create ? create(version) : NULL;
    if (!api)
        return NULL;
    return wrapFactory(api);
}

extern "C" HRESULT WINAPI ValidateVertexShader(const DWORD *code, const DWORD *decl,
                                              const D3DCAPS8 *caps, BOOL errors, char **text)
{
    typedef HRESULT (WINAPI *Validate)(const DWORD *, const DWORD *, const D3DCAPS8 *, BOOL, char **);
    Validate validate = (Validate)resolve("ValidateVertexShader");
    return validate ? validate(code, decl, caps, errors, text) : E_NOTIMPL;
}

extern "C" HRESULT WINAPI ValidatePixelShader(const DWORD *code, const D3DCAPS8 *caps,
                                             BOOL errors, char **text)
{
    typedef HRESULT (WINAPI *Validate)(const DWORD *, const D3DCAPS8 *, BOOL, char **);
    Validate validate = (Validate)resolve("ValidatePixelShader");
    return validate ? validate(code, caps, errors, text) : E_NOTIMPL;
}

extern "C" void WINAPI DebugSetMute()
{
    typedef void (WINAPI *Mute)();
    Mute mute = (Mute)resolve("DebugSetMute");
    if (mute)
        mute();
}
