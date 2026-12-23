// SPDX-License-Identifier: GPL-3.0-or-later
// bathyal-cflags: -lgdi32
// bathyal-pending: no window is shown on screen yet (M5)
// bathyal-pending-32: no window is shown on screen yet (M5)
//
// M5 gate: a window with a button opens on screen and responds to a click. A
// frameless topmost popup (so no nonclient metrics or other windows get in the
// way) with a child push button is shown and painted, then the test clicks the
// button through the real input path: SetCursorPos over its center, then
// SendInput with a left press and release. The window procedure logs painting,
// the button's WM_PARENTNOTIFY and its WM_COMMAND. Activation and focus messages
// are left out: they depend on which window had the foreground when the test
// started. The cursor goes back where it was. Exit code 0 when the click arrived.

#include <windows.h>
#include <stdio.h>

#define BUTTON_ID 101
#define WIN_X 100
#define WIN_Y 100
#define WIN_W 300
#define WIN_H 200
#define BTN_X 20
#define BTN_Y 20
#define BTN_W 120
#define BTN_H 40

static const WCHAR class_name[] = L"BathyalWindowVisible";
static HWND button;
static int clicked;

static LRESULT CALLBACK wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    switch (msg) {
    case WM_CREATE:
        button = CreateWindowExW(0, L"BUTTON", L"Click", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                                 BTN_X, BTN_Y, BTN_W, BTN_H, hwnd, (HMENU)(INT_PTR)BUTTON_ID,
                                 ((const CREATESTRUCTW *)lp)->hInstance, NULL);
        return button != NULL ? 0 : -1;
    case WM_SHOWWINDOW:
        printf("  WM_SHOWWINDOW %u\n", (unsigned)wp);
        break;
    case WM_PAINT: {
        PAINTSTRUCT ps;
        HDC dc = BeginPaint(hwnd, &ps);
        printf("  WM_PAINT dc=%d rcPaint=%ld %ld %ld %ld\n", dc != NULL, ps.rcPaint.left,
               ps.rcPaint.top, ps.rcPaint.right, ps.rcPaint.bottom);
        HBRUSH brush = CreateSolidBrush(RGB(0, 96, 160));
        FillRect(dc, &ps.rcPaint, brush);
        DeleteObject(brush);
        EndPaint(hwnd, &ps);
        return 0;
    }
    case WM_PARENTNOTIFY:
        // For WM_CREATE and WM_DESTROY lParam is the child window; for mouse
        // events it is the point in client coordinates.
        if (LOWORD(wp) == WM_CREATE || LOWORD(wp) == WM_DESTROY) {
            printf("  WM_PARENTNOTIFY event=%04x id=%u child_is_window=%d\n", LOWORD(wp),
                   HIWORD(wp), IsWindow((HWND)lp) != 0);
        } else {
            printf("  WM_PARENTNOTIFY event=%04x x=%d y=%d\n", LOWORD(wp), (short)LOWORD(lp),
                   (short)HIWORD(lp));
        }
        break;
    case WM_COMMAND:
        printf("  WM_COMMAND id=%u code=%u from_button=%d\n", LOWORD(wp), HIWORD(wp),
               (HWND)lp == button);
        clicked = 1;
        return 0;
    case WM_DESTROY:
        printf("  WM_DESTROY\n");
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static void pump(void)
{
    MSG m;
    while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) {
        TranslateMessage(&m);
        DispatchMessageW(&m);
    }
}

int main(void)
{
    HINSTANCE inst = GetModuleHandleW(NULL);
    WNDCLASSEXW wc = {0};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = wndproc;
    wc.hInstance = inst;
    wc.hCursor = NULL;
    wc.lpszClassName = class_name;
    if (RegisterClassExW(&wc) == 0) {
        printf("RegisterClassExW: error %lu\n", GetLastError());
        return 2;
    }

    HWND hwnd = CreateWindowExW(WS_EX_TOPMOST, class_name, L"Bathyal M5 visible", WS_POPUP, WIN_X,
                                WIN_Y, WIN_W, WIN_H, NULL, NULL, inst, NULL);
    if (hwnd == NULL) {
        printf("CreateWindowExW: error %lu\n", GetLastError());
        return 2;
    }
    RECT rc;
    GetClientRect(hwnd, &rc);
    printf("client: %ld %ld %ld %ld\n", rc.left, rc.top, rc.right, rc.bottom);

    printf("ShowWindow\n");
    ShowWindow(hwnd, SW_SHOW);
    printf("UpdateWindow\n");
    UpdateWindow(hwnd);
    printf("IsWindowVisible: %d button: %d\n", IsWindowVisible(hwnd) != 0,
           IsWindowVisible(button) != 0);
    pump();

    POINT saved;
    GetCursorPos(&saved);
    POINT center = {BTN_X + BTN_W / 2, BTN_Y + BTN_H / 2};
    ClientToScreen(hwnd, &center);
    printf("button center on screen: %ld %ld\n", center.x, center.y);
    printf("SetCursorPos: %d\n", SetCursorPos(center.x, center.y) != 0);

    INPUT in[2] = {0};
    in[0].type = INPUT_MOUSE;
    in[0].mi.dwFlags = MOUSEEVENTF_LEFTDOWN;
    in[1].type = INPUT_MOUSE;
    in[1].mi.dwFlags = MOUSEEVENTF_LEFTUP;
    printf("SendInput: %u\n", SendInput(2, in, sizeof(INPUT)));

    // Real input arrives asynchronously: pump for up to two seconds.
    for (int i = 0; i < 200 && !clicked; i++) {
        pump();
        if (!clicked) {
            Sleep(10);
        }
    }
    printf("clicked: %d\n", clicked);
    SetCursorPos(saved.x, saved.y);

    DestroyWindow(hwnd);
    pump();
    fflush(stdout);
    return clicked ? 0 : 1;
}
