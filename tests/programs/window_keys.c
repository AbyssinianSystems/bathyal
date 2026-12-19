// SPDX-License-Identifier: GPL-3.0-or-later
// bathyal-pending: TranslateMessage does not produce WM_CHAR yet (M5)
// bathyal-pending-32: TranslateMessage does not produce WM_CHAR yet (M5)
//
// M5: keyboard messages through TranslateMessage. The test posts WM_KEYDOWN,
// WM_KEYUP and WM_SYSKEYDOWN to a hidden window and pumps them with
// TranslateMessage and DispatchMessageW; the window procedure logs the key and
// character messages that arrive. Posted messages do not change the keyboard
// state, so the characters depend on the real keyboard: with no modifier held and
// Caps Lock off they are the unshifted ones. Expected output assumes the US
// keyboard layout on the capturing machine.

#include <windows.h>
#include <stdio.h>

static const WCHAR class_name[] = L"BathyalWindowKeys";

static LRESULT CALLBACK wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    const char *name = NULL;
    switch (msg) {
    case WM_KEYDOWN: name = "WM_KEYDOWN"; break;
    case WM_KEYUP: name = "WM_KEYUP"; break;
    case WM_CHAR: name = "WM_CHAR"; break;
    case WM_DEADCHAR: name = "WM_DEADCHAR"; break;
    case WM_SYSKEYDOWN: name = "WM_SYSKEYDOWN"; break;
    case WM_SYSKEYUP: name = "WM_SYSKEYUP"; break;
    case WM_SYSCHAR: name = "WM_SYSCHAR"; break;
    case WM_SYSDEADCHAR: name = "WM_SYSDEADCHAR"; break;
    }
    if (name != NULL) {
        printf("  %s wParam=%04x lParam=%08lx\n", name, (unsigned)wp, (unsigned long)lp);
        // Leave WM_SYSKEYDOWN and WM_SYSCHAR out of DefWindowProcW, which would
        // start keyboard menu handling.
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

// lParam for a key message: repeat count 1, the scan code, and the context (ALT)
// and transition bits.
static LPARAM key_lparam(UINT scan, BOOL up, BOOL alt)
{
    LPARAM lp = 1 | ((LPARAM)scan << 16);
    if (alt) {
        lp |= (LPARAM)1 << 29;
    }
    if (up) {
        lp |= (LPARAM)3 << 30;
    }
    return lp;
}

static void pump(void)
{
    MSG m;
    while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) {
        BOOL translated = TranslateMessage(&m);
        printf(" dispatch %04x translated=%d\n", m.message, translated != 0);
        DispatchMessageW(&m);
    }
}

static void key(HWND hwnd, const char *label, UINT vk, UINT scan)
{
    printf("%s\n", label);
    PostMessageW(hwnd, WM_KEYDOWN, vk, key_lparam(scan, FALSE, FALSE));
    PostMessageW(hwnd, WM_KEYUP, vk, key_lparam(scan, TRUE, FALSE));
    pump();
}

int main(void)
{
    HINSTANCE inst = GetModuleHandleW(NULL);
    WNDCLASSEXW wc = {0};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = wndproc;
    wc.hInstance = inst;
    wc.lpszClassName = class_name;
    if (RegisterClassExW(&wc) == 0) {
        printf("RegisterClassExW: error %lu\n", GetLastError());
        return 1;
    }
    HWND hwnd = CreateWindowExW(0, class_name, L"keys", WS_OVERLAPPEDWINDOW, 0, 0, 200, 100, NULL,
                                NULL, inst, NULL);
    if (hwnd == NULL) {
        printf("CreateWindowExW: error %lu\n", GetLastError());
        return 1;
    }

    key(hwnd, "A", 'A', 0x1E);
    key(hwnd, "1", '1', 0x02);
    key(hwnd, "space", VK_SPACE, 0x39);
    key(hwnd, "return", VK_RETURN, 0x1C);
    key(hwnd, "backspace", VK_BACK, 0x0E);
    key(hwnd, "escape", VK_ESCAPE, 0x01);
    key(hwnd, "tab", VK_TAB, 0x0F);
    key(hwnd, "F1", VK_F1, 0x3B);
    key(hwnd, "left", VK_LEFT, 0x4B);
    key(hwnd, "shift", VK_SHIFT, 0x2A);

    printf("alt+A\n");
    PostMessageW(hwnd, WM_SYSKEYDOWN, 'A', key_lparam(0x1E, FALSE, TRUE));
    PostMessageW(hwnd, WM_SYSKEYUP, 'A', key_lparam(0x1E, TRUE, TRUE));
    pump();

    printf("not a key message\n");
    PostMessageW(hwnd, WM_USER, 0, 0);
    pump();

    DestroyWindow(hwnd);
    fflush(stdout);
    return 0;
}
