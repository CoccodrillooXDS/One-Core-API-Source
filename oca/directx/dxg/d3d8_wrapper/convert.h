#pragma once

// Check the full mapped span before changing a single destination pixel.
inline bool validRows(const void *bits, int pitch, unsigned width,
                      unsigned height, unsigned bytes)
{
    if (!bits || !width || !height || pitch <= 0 || width > unsigned(pitch) / bytes)
        return false;
    const UINT_PTR last = ~UINT_PTR(0) - UINT_PTR(bits);
    const UINT_PTR row = width * bytes - 1;
    return row <= last && height - 1 <= (last - row) / unsigned(pitch);
}

inline bool expand565(const void *source, int srcPitch, void *target, int dstPitch,
                      unsigned width, unsigned height)
{
    if (!validRows(source, srcPitch, width, height, 2) ||
        !validRows(target, dstPitch, width, height, 4))
        return false;

    for (unsigned y = 0; y < height; ++y)
    {
        const BYTE *in = static_cast<const BYTE *>(source) + y * srcPitch;
        BYTE *out = static_cast<BYTE *>(target) + y * dstPitch;
        for (unsigned x = 0; x < width; ++x, in += 2, out += 4)
        {
            unsigned pixel = in[0] | (unsigned(in[1]) << 8);
            unsigned blue = pixel & 31, green = (pixel >> 5) & 63, red = pixel >> 11;
            out[0] = BYTE((blue << 3) | (blue >> 2));
            out[1] = BYTE((green << 2) | (green >> 4));
            out[2] = BYTE((red << 3) | (red >> 2));
            out[3] = 255;
        }
    }
    return true;
}
