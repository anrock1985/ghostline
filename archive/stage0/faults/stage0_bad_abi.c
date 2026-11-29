#include <stdint.h>

#define EXPORT __declspec(dllexport)

// Намеренно несовместимая DLL: версия ABI отличается от ожидаемой хостом.
// Остальные экспорты нужны, чтобы загрузка модуля дошла до проверки версии.

EXPORT uint32_t Stage0Version(void)
{
    return 99;
}

EXPORT uint32_t Stage0SetMarker(uint32_t marker)
{
    return marker;
}

EXPORT uint32_t Stage0Marker(void)
{
    return 0;
}

EXPORT uint32_t Stage0ObserveWindow(uint32_t minimized)
{
    return minimized;
}

EXPORT uint32_t Stage0Snapshot(void)
{
    return 0;
}
