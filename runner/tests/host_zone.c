// SPDX-License-Identifier: GPL-3.0-or-later
//
// For host_zone.rs: the machine's zone, and noon UTC in January and July in it.
// The year is this one, because the zone's rule is only sure to hold now.

#include <stdio.h>
#include <windows.h>

int main(void)
{
    TIME_ZONE_INFORMATION zone;
    SYSTEMTIME now, local;
    GetSystemTime(&now);
    DWORD id = GetTimeZoneInformation(&zone);
    printf("%d %d %d\n", id != TIME_ZONE_ID_INVALID, (int)zone.Bias, (int)zone.DaylightBias);
    for (int month = 1; month <= 7; month += 6) {
        SYSTEMTIME noon = {now.wYear, month, 0, 15, 12, 0, 0, 0};
        if (!SystemTimeToTzSpecificLocalTime(NULL, &noon, &local))
            return 1;
        printf("%02u:%02u\n", local.wHour, local.wMinute);
    }
    return 0;
}
