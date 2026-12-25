#pragma once

// A live child owns one native reference and one device reference. The
// device index is weak: the last Release unlinks before releasing either.
Child::Child(Device *device, IUnknown *wrapper, IUnknown *resource)
    : refs(1), identity(wrapper), inner(resource), owner(device)
{
    owner->AddRef();
    next = owner->children;
    owner->children = this;
}

ULONG Child::retain()
{
    Guard guard(&owner->lock);
    return ++refs;
}

ULONG Child::drop()
{
    {
        Guard guard(&owner->lock);
        if (--refs)
            return refs;
        Child **slot = &owner->children;
        while (*slot != this)
            slot = &(*slot)->next;
        *slot = next;
    }
    inner->Release();
    owner->Release();
    delete this;
    return 0;
}

IUnknown *Device::original(IUnknown *resource)
{
    if (!resource)
        return NULL;
    Guard guard(&lock);
    for (Child *p = children; p; p = p->next)
        if (p->identity == resource)
            return p->inner;
    return resource;
}

bool Device::referenced()
{
    Guard guard(&lock);
    for (Child *p = children; p; p = p->next)
        if (p->inner == color || p->inner == previous || p->inner == depth)
            return true;
    return false;
}

template<class T> struct View;
template<> struct View<IDirect3DSurface8> { typedef Direct3DSurface8View Type; };
template<> struct View<IDirect3DVolume8> { typedef Direct3DVolume8View Type; };
template<> struct View<IDirect3DSwapChain8> { typedef Direct3DSwapChain8View Type; };
template<> struct View<IDirect3DVertexBuffer8> { typedef Direct3DVertexBuffer8View Type; };
template<> struct View<IDirect3DIndexBuffer8> { typedef Direct3DIndexBuffer8View Type; };
template<> struct View<IDirect3DTexture8> { typedef Direct3DTexture8View Type; };
template<> struct View<IDirect3DCubeTexture8> { typedef Direct3DCubeTexture8View Type; };
template<> struct View<IDirect3DVolumeTexture8> { typedef Direct3DVolumeTexture8View Type; };

template<class T> HRESULT Device::adopt(HRESULT hr, T **out)
{
    if (FAILED(hr) || !out || !*out)
        return hr;
    T *object = *out;
    {
        Guard guard(&lock);
        for (Child *p = children; p; p = p->next)
        {
            if (p->inner == object)
            {
                ++p->refs;
                *out = static_cast<T *>(p->identity);
                break;
            }
        }
        if (*out == object)
        {
            typedef typename View<T>::Type Wrapper;
            *out = new Wrapper(this, object);
            if (*out)
                return hr;
        }
    }
    object->Release();
    return *out ? hr : E_OUTOFMEMORY;
}

HRESULT Device::adopt(HRESULT hr, IDirect3DBaseTexture8 **out)
{
    if (FAILED(hr) || !out || !*out)
        return hr;
    switch ((*out)->GetType())
    {
        case D3DRTYPE_TEXTURE:
            return adopt(hr, reinterpret_cast<IDirect3DTexture8 **>(out));
        case D3DRTYPE_CUBETEXTURE:
            return adopt(hr, reinterpret_cast<IDirect3DCubeTexture8 **>(out));
        case D3DRTYPE_VOLUMETEXTURE:
            return adopt(hr, reinterpret_cast<IDirect3DVolumeTexture8 **>(out));
        default:
            (*out)->Release();
            *out = NULL;
            return E_NOINTERFACE;
    }
}

HRESULT Device::container(IUnknown *object, REFIID iid, void **out)
{
    if (!out)
        return E_POINTER;
    *out = NULL;
    if (object == native)
        return QueryInterface(iid, out);

    IDirect3DBaseTexture8 *texture = NULL;
    HRESULT hr = object->QueryInterface(IID_IDirect3DBaseTexture8, (void **)&texture);
    if (SUCCEEDED(hr))
    {
        hr = adopt(hr, &texture);
        if (FAILED(hr))
            return hr;
        hr = texture->QueryInterface(iid, out);
        texture->Release();
        return hr;
    }
    IDirect3DSwapChain8 *chain = NULL;
    hr = object->QueryInterface(IID_IDirect3DSwapChain8, (void **)&chain);
    if (FAILED(hr))
        return hr;
    hr = adopt(hr, &chain);
    if (FAILED(hr))
        return hr;
    hr = chain->QueryInterface(iid, out);
    chain->Release();
    return hr;
}
