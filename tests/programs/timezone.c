// SPDX-License-Identifier: GPL-3.0-or-later
// bathyal-allow-stub-32: kernel32.GetModuleHandleA
//
// SystemTimeToTzSpecificLocalTime with zones the test spells out, so the machine's own
// zone does not matter, and the times and zones it refuses. The machine's zone is only
// checked against itself: GetTimeZoneInformation, and a null zone meaning that one.

#include <stdio.h>
#include <windows.h>

static void show(const char *name, const TIME_ZONE_INFORMATION *zone, SYSTEMTIME utc)
{
    SYSTEMTIME t;
    memset(&t, 0xAA, sizeof t);
    SetLastError(0);
    BOOL ok = SystemTimeToTzSpecificLocalTime(zone, &utc, &t);
    DWORD error = GetLastError();
    printf("%s %u-%02u-%02u %02u:%02u:%02u.%03u: %d", name, utc.wYear, utc.wMonth, utc.wDay, utc.wHour, utc.wMinute, utc.wSecond, utc.wMilliseconds, ok);
    if (ok)
        printf(", %u-%02u-%02u (%u) %02u:%02u:%02u.%03u\n", t.wYear, t.wMonth, t.wDay, t.wDayOfWeek, t.wHour, t.wMinute, t.wSecond, t.wMilliseconds);
    else
        printf(", error %lu, untouched %d\n", error, t.wYear == 0xAAAA && t.wMilliseconds == 0xAAAA);
}

// The day of the week is wrong on purpose: the input's is documented as ignored.
static SYSTEMTIME at(int year, int month, int day, int hour, int minute, int second, int ms)
{
    SYSTEMTIME t = {year, month, 6, day, hour, minute, second, ms};
    return t;
}

// The changes are {year, month, day of week, week or day, hour, minute, second, ms}.
static const TIME_ZONE_INFORMATION mountain = {420, L"MST", {0, 11, 0, 1, 2, 0, 0, 0}, 0, L"MDT", {0, 3, 0, 2, 2, 0, 0, 0}, -60};
static const TIME_ZONE_INFORMATION berlin = {-60, L"CET", {0, 10, 0, 5, 3, 0, 0, 0}, 0, L"CEST", {0, 3, 0, 5, 2, 0, 0, 0}, -60};
static const TIME_ZONE_INFORMATION sydney = {-600, L"AEST", {0, 4, 0, 1, 3, 0, 0, 0}, 0, L"AEDT", {0, 10, 0, 1, 2, 0, 0, 0}, -60};
static const TIME_ZONE_INFORMATION india = {-330, L"IST", {0}, 0, L"IST", {0}, -60};
// StandardBias counts while there are changes. Without them, does it?
static const TIME_ZONE_INFORMATION both_biases = {0, L"S", {0, 10, 0, 5, 3, 0, 0, 0}, 15, L"D", {0, 3, 0, 5, 2, 0, 0, 0}, -45};
static const TIME_ZONE_INFORMATION standard_bias = {60, L"S", {0}, 15, L"D", {0}, -45};
// Changes on a date in one year only.
static const TIME_ZONE_INFORMATION once = {0, L"S", {2024, 9, 0, 10, 2, 0, 0, 0}, 0, L"D", {2024, 5, 0, 20, 2, 0, 0, 0}, -60};
static const TIME_ZONE_INFORMATION saturday_midnight = {120, L"S", {0, 10, 6, 5, 23, 59, 59, 999}, 0, L"D", {0, 3, 6, 5, 22, 0, 0, 0}, -60};

static void refused_zones(void)
{
    SYSTEMTIME july = at(2024, 7, 15, 12, 0, 0, 0);
    TIME_ZONE_INFORMATION z = mountain;
    z.DaylightDate.wMonth = 0;
    show("only standard date", &z, july);
    z = mountain;
    z.StandardDate.wMonth = 0;
    show("only daylight date", &z, july);
    z = mountain;
    z.DaylightDate.wMonth = 13;
    show("month 13", &z, july);
    z = mountain;
    z.DaylightDate.wDay = 0;
    show("week 0", &z, july);
    z = mountain;
    z.DaylightDate.wDay = 6;
    show("week 6", &z, july);
    z = mountain;
    z.DaylightDate.wDayOfWeek = 7;
    show("weekday 7", &z, july);
    z = mountain;
    z.DaylightDate.wHour = 24;
    show("hour 24", &z, july);
}

static const char *yes_no(BOOL b)
{
    return b ? "yes" : "no";
}

static ULONGLONG ticks(const SYSTEMTIME *t)
{
    FILETIME f = {0, 0};
    SystemTimeToFileTime(t, &f);
    return (ULONGLONG)f.dwHighDateTime << 32 | f.dwLowDateTime;
}

static void machine_zone(void)
{
    TIME_ZONE_INFORMATION zone;
    memset(&zone, 0xAA, sizeof zone);
    DWORD id = GetTimeZoneInformation(&zone);
    BOOL changes = zone.StandardDate.wMonth != 0;
    printf("known id: %s\n", yes_no(id <= TIME_ZONE_ID_DAYLIGHT));
    printf("id is unknown exactly without changes: %s\n", yes_no((id == TIME_ZONE_ID_UNKNOWN) == !changes));
    printf("both changes or none: %s\n", yes_no(changes == (zone.DaylightDate.wMonth != 0)));
    printf("bias within 14 hours: %s\n", yes_no(zone.Bias >= -14 * 60 && zone.Bias <= 14 * 60));
    printf("names: %s\n", yes_no(zone.StandardName[0] && zone.StandardName[31] == 0 && zone.DaylightName[0] && zone.DaylightName[31] == 0));

    SYSTEMTIME now, local, expected;
    GetSystemTime(&now);
    BOOL ok = SystemTimeToTzSpecificLocalTime(NULL, &now, &local);
    LONG bias = zone.Bias;
    if (id == TIME_ZONE_ID_STANDARD)
        bias += zone.StandardBias;
    if (id == TIME_ZONE_ID_DAYLIGHT)
        bias += zone.DaylightBias;
    printf("the id gives the local time: %s\n", yes_no(ok && ticks(&now) == ticks(&local) + bias * 600000000LL));

    BOOL same = TRUE;
    for (int month = 1; month <= 12; month++) {
        SYSTEMTIME t = at(now.wYear, month, 15, 12, 34, 56, 789);
        same = same && SystemTimeToTzSpecificLocalTime(NULL, &t, &local) && SystemTimeToTzSpecificLocalTime(&zone, &t, &expected) && !memcmp(&local, &expected, sizeof local);
    }
    printf("a null zone is that zone: %s\n", yes_no(same));
}

int main(void)
{
    show("mountain", &mountain, at(2024, 1, 15, 12, 34, 56, 789));
    show("mountain", &mountain, at(2024, 7, 15, 12, 34, 56, 789));
    show("mountain", &mountain, at(2024, 3, 10, 8, 59, 59, 999));
    show("mountain", &mountain, at(2024, 3, 10, 9, 0, 0, 0));
    show("mountain", &mountain, at(2024, 11, 3, 7, 59, 59, 999));
    show("mountain", &mountain, at(2024, 11, 3, 8, 0, 0, 0));
    show("mountain", &mountain, at(2024, 11, 3, 9, 0, 0, 0));
    show("mountain", &mountain, at(2025, 1, 1, 3, 0, 0, 0));
    // The zone's rule, not the one in force that year.
    show("mountain", &mountain, at(1970, 3, 20, 12, 0, 0, 0));

    show("berlin", &berlin, at(2024, 3, 31, 0, 59, 59, 999));
    show("berlin", &berlin, at(2024, 3, 31, 1, 0, 0, 0));
    show("berlin", &berlin, at(2024, 10, 27, 0, 59, 59, 999));
    show("berlin", &berlin, at(2024, 10, 27, 1, 0, 0, 0));
    show("berlin", &berlin, at(2023, 12, 31, 23, 30, 0, 0));

    show("sydney", &sydney, at(2024, 1, 15, 12, 0, 0, 0));
    show("sydney", &sydney, at(2024, 7, 15, 12, 0, 0, 0));
    show("sydney", &sydney, at(2024, 4, 6, 15, 59, 59, 999));
    show("sydney", &sydney, at(2024, 4, 6, 16, 0, 0, 0));
    show("sydney", &sydney, at(2024, 10, 5, 15, 59, 59, 999));
    show("sydney", &sydney, at(2024, 10, 5, 16, 0, 0, 0));
    // The year is another one in local time.
    show("sydney", &sydney, at(2024, 12, 31, 13, 30, 0, 0));

    show("india", &india, at(2024, 2, 28, 20, 0, 0, 0));
    show("both biases", &both_biases, at(2024, 1, 15, 12, 0, 0, 0));
    show("both biases", &both_biases, at(2024, 7, 15, 12, 0, 0, 0));
    show("standard bias", &standard_bias, at(2024, 7, 15, 12, 0, 0, 0));
    show("once", &once, at(2024, 5, 20, 1, 59, 59, 999));
    show("once", &once, at(2024, 5, 20, 2, 0, 0, 0));
    show("once", &once, at(2024, 9, 10, 1, 0, 0, 0));
    show("once", &once, at(2023, 7, 15, 12, 0, 0, 0));
    show("once", &once, at(2025, 7, 15, 12, 0, 0, 0));
    show("saturday", &saturday_midnight, at(2024, 3, 30, 23, 59, 59, 999));
    show("saturday", &saturday_midnight, at(2024, 3, 31, 0, 0, 0, 0));
    show("saturday", &saturday_midnight, at(2024, 10, 27, 0, 59, 59, 998));
    show("saturday", &saturday_midnight, at(2024, 10, 27, 0, 59, 59, 999));

    show("mountain", &mountain, at(2023, 2, 29, 0, 0, 0, 0));
    show("mountain", &mountain, at(2024, 13, 1, 0, 0, 0, 0));
    show("mountain", &mountain, at(2024, 1, 1, 24, 0, 0, 0));
    show("mountain", &mountain, at(1600, 12, 31, 0, 0, 0, 0));
    show("mountain", &mountain, at(1601, 1, 1, 0, 0, 0, 0));
    show("mountain", &mountain, at(1601, 1, 1, 7, 0, 0, 0));
    show("berlin", &berlin, at(30827, 12, 31, 23, 30, 0, 0));
    refused_zones();

    SYSTEMTIME t = at(2024, 7, 15, 12, 0, 0, 0);
    BOOL ok = SystemTimeToTzSpecificLocalTime(&mountain, &t, &t);
    printf("in place: %d, %02u:%02u\n", ok, t.wHour, t.wMinute);

    machine_zone();
    return 0;
}
