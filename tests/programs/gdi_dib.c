// SPDX-License-Identifier: GPL-3.0-or-later
// bathyal-cflags: -lgdi32
// bathyal-pending: gdi32 is not implemented yet (M5)
// bathyal-pending-32: gdi32 is not implemented yet (M5)
//
// M5: GDI drawing into a memory DC, with no window and no screen. A 16x8 32-bit
// top-down DIB section is selected into a memory DC; FillRect, SetPixel and
// GetPixel draw and read it, and the test prints every pixel from the DIB's bits,
// so the output records exactly which pixels each call touched.

#include <windows.h>
#include <stdio.h>

#define W 16
#define H 8

static void dump(const DWORD *bits)
{
    for (int y = 0; y < H; y++) {
        printf(" ");
        for (int x = 0; x < W; x++) {
            printf(" %06lx", (unsigned long)(bits[y * W + x] & 0xFFFFFF));
        }
        printf("\n");
    }
}

int main(void)
{
    HDC dc = CreateCompatibleDC(NULL);
    printf("CreateCompatibleDC: %s\n", dc != NULL ? "ok" : "failed");

    BITMAPINFO bi = {0};
    bi.bmiHeader.biSize = sizeof(bi.bmiHeader);
    bi.bmiHeader.biWidth = W;
    bi.bmiHeader.biHeight = -H; // top-down
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    bi.bmiHeader.biCompression = BI_RGB;
    DWORD *bits = NULL;
    HBITMAP bmp = CreateDIBSection(dc, &bi, DIB_RGB_COLORS, (void **)&bits, NULL, 0);
    printf("CreateDIBSection: %s bits %s\n", bmp != NULL ? "ok" : "failed", bits != NULL ? "set" : "null");
    if (bmp == NULL || bits == NULL) {
        return 1;
    }
    printf("initial bits zero: %d\n", bits[0] == 0 && bits[W * H - 1] == 0);

    HGDIOBJ old = SelectObject(dc, bmp);
    printf("SelectObject returned previous: %d\n", old != NULL);

    HBRUSH red = CreateSolidBrush(RGB(255, 0, 0));
    RECT r = {2, 1, 6, 4};
    printf("FillRect: %d\n", FillRect(dc, &r, red));

    printf("SetPixel: %06lx\n", (unsigned long)SetPixel(dc, 10, 5, RGB(0, 0, 255)));
    printf("SetPixel outside: %08lx\n", (unsigned long)SetPixel(dc, W, 0, RGB(0, 255, 0)));

    printf("GetPixel 2,1: %06lx\n", (unsigned long)GetPixel(dc, 2, 1));
    printf("GetPixel 6,4: %06lx\n", (unsigned long)GetPixel(dc, 6, 4));
    printf("GetPixel 10,5: %06lx\n", (unsigned long)GetPixel(dc, 10, 5));
    printf("GetPixel outside: %08lx\n", (unsigned long)GetPixel(dc, -1, 0));

    GdiFlush();
    printf("bits (0x00RRGGBB):\n");
    dump(bits);

    SelectObject(dc, old);
    printf("DeleteObject brush: %d\n", DeleteObject(red));
    printf("DeleteObject bitmap: %d\n", DeleteObject(bmp));
    printf("DeleteDC: %d\n", DeleteDC(dc));
    fflush(stdout);
    return 0;
}
