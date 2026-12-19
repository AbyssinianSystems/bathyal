// SPDX-License-Identifier: GPL-3.0-or-later
// bathyal-pending: user32 is not implemented yet (M5)
// bathyal-pending-32: user32 is not implemented yet (M5)
//
// M5: a window class, a hidden top-level window and a child push button, then a
// click on the button two ways: BM_CLICK, and a posted WM_LBUTTONDOWN/WM_LBUTTONUP
// pair. The parent's window procedure logs an allowlist of messages, so the output
// records which messages arrive, in what order, and whether they arrive while a
// call is still running or only when the queue is pumped. The window stays hidden
// so nothing appears on the desktop during a Windows capture and no compositor is
// needed. WM_CLOSE destroys the window, WM_DESTROY posts WM_QUIT with 7, and the
// program exits with the WM_QUIT wParam.

#include <windows.h>
#include <stdio.h>

#define BUTTON_ID 101

static const WCHAR class_name[] = L"BathyalWindowBasic";
static HWND button;

static void put_w(const WCHAR *s)
{
    for (; *s; s++) {
        if (*s >= 0x20 && *s < 0x7f) {
            printf("%c", (char)*s);
        } else {
            printf("\\u%04x", (unsigned)*s);
        }
    }
}

static void result(const char *label, BOOL ok)
{
    if (ok) {
        printf("%s: ok\n", label);
    } else {
        printf("%s: error %lu\n", label, GetLastError());
    }
}

static LRESULT CALLBACK wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    switch (msg) {
    case WM_NCCREATE: {
        const CREATESTRUCTW *cs = (const CREATESTRUCTW *)lp;
        printf("  WM_NCCREATE name=\"");
        put_w(cs->lpszName);
        printf("\" style=%08lx exstyle=%08lx x=%d y=%d cx=%d cy=%d parent=%d\n",
               (unsigned long)cs->style, (unsigned long)cs->dwExStyle, cs->x, cs->y,
               cs->cx, cs->cy, cs->hwndParent != NULL);
        break;
    }
    case WM_CREATE:
        printf("  WM_CREATE\n");
        button = CreateWindowExW(0, L"BUTTON", L"Click", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                                 10, 10, 100, 30, hwnd, (HMENU)(INT_PTR)BUTTON_ID,
                                 ((const CREATESTRUCTW *)lp)->hInstance, NULL);
        printf("  WM_CREATE: button %s\n", button != NULL ? "created" : "failed");
        return button != NULL ? 0 : -1;
    case WM_PARENTNOTIFY:
        printf("  WM_PARENTNOTIFY event=%04x id=%u\n", LOWORD(wp), HIWORD(wp));
        break;
    case WM_COMMAND:
        printf("  WM_COMMAND id=%u code=%u from_button=%d\n", LOWORD(wp), HIWORD(wp),
               (HWND)lp == button);
        return 0;
    case WM_USER:
        printf("  WM_USER %u\n", (unsigned)wp);
        return 0;
    case WM_CLOSE:
        printf("  WM_CLOSE\n");
        DestroyWindow(hwnd);
        return 0;
    case WM_DESTROY:
        printf("  WM_DESTROY\n");
        PostQuitMessage(7);
        return 0;
    case WM_NCDESTROY:
        printf("  WM_NCDESTROY\n");
        break;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

// Dispatch every queued message without waiting. Returns FALSE on WM_QUIT.
static BOOL pump(const char *label)
{
    MSG m;
    printf("pump %s\n", label);
    while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) {
        if (m.message == WM_QUIT) {
            printf("  WM_QUIT %u\n", (unsigned)m.wParam);
            return FALSE;
        }
        TranslateMessage(&m);
        DispatchMessageW(&m);
    }
    return TRUE;
}

int main(void)
{
    HINSTANCE inst = GetModuleHandleW(NULL);
    WNDCLASSEXW wc = {0};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = wndproc;
    wc.hInstance = inst;
    wc.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
    wc.lpszClassName = class_name;

    ATOM atom = RegisterClassExW(&wc);
    result("RegisterClassExW", atom != 0);
    printf("atom in 0xC000-0xFFFF: %d\n", atom >= 0xC000);
    SetLastError(0);
    result("RegisterClassExW again", RegisterClassExW(&wc) != 0);

    WNDCLASSEXW got = {0};
    got.cbSize = sizeof(got);
    result("GetClassInfoExW", GetClassInfoExW(inst, class_name, &got));
    printf("GetClassInfoExW wndproc matches: %d\n", got.lpfnWndProc == wndproc);

    printf("CreateWindowExW\n");
    HWND hwnd = CreateWindowExW(0, class_name, L"Bathyal M5", WS_OVERLAPPEDWINDOW,
                                100, 100, 320, 240, NULL, NULL, inst, NULL);
    result("CreateWindowExW", hwnd != NULL);
    if (hwnd == NULL) {
        return 1;
    }

    WCHAR text[64];
    int len = GetWindowTextW(hwnd, text, 64);
    printf("window text: %d \"", len);
    put_w(text);
    printf("\"\n");
    printf("IsWindow: %d IsWindowVisible: %d\n", IsWindow(hwnd) != 0, IsWindowVisible(hwnd) != 0);

    printf("button GetParent matches: %d\n", GetParent(button) == hwnd);
    printf("button GetDlgCtrlID: %d\n", GetDlgCtrlID(button));
    printf("button GetDlgItem matches: %d\n", GetDlgItem(hwnd, BUTTON_ID) == button);
    len = GetClassNameW(button, text, 64);
    printf("button class: %d \"", len);
    put_w(text);
    printf("\"\n");
    len = GetWindowTextW(button, text, 64);
    printf("button text: %d \"", len);
    put_w(text);
    printf("\"\n");
    RECT rc;
    result("button GetClientRect", GetClientRect(button, &rc));
    printf("button client: %ld %ld %ld %ld\n", rc.left, rc.top, rc.right, rc.bottom);
    printf("button IsWindowVisible: %d\n", IsWindowVisible(button) != 0);

    pump("after create");

    PostMessageW(hwnd, WM_USER, 1, 0);
    printf("SendMessageW BM_CLICK\n");
    SendMessageW(button, BM_CLICK, 0, 0);
    printf("SendMessageW BM_CLICK returned\n");
    pump("after BM_CLICK");

    PostMessageW(hwnd, WM_USER, 2, 0);
    printf("PostMessageW WM_LBUTTONDOWN, WM_LBUTTONUP\n");
    PostMessageW(button, WM_LBUTTONDOWN, MK_LBUTTON, MAKELPARAM(5, 5));
    PostMessageW(button, WM_LBUTTONUP, 0, MAKELPARAM(5, 5));
    pump("after posted click");

    printf("SendMessageW WM_CLOSE\n");
    SendMessageW(hwnd, WM_CLOSE, 0, 0);
    printf("SendMessageW WM_CLOSE returned\n");
    printf("after close IsWindow: %d button IsWindow: %d\n", IsWindow(hwnd) != 0,
           IsWindow(button) != 0);

    MSG m;
    BOOL r;
    while ((r = GetMessageW(&m, NULL, 0, 0)) > 0) {
        DispatchMessageW(&m);
    }
    printf("GetMessageW: %d wParam %u\n", r, (unsigned)m.wParam);
    fflush(stdout);
    return (int)m.wParam;
}
