#include "input_integrity.h"
#include "imports.h"
#include "events.h"
#include "kldr.h"
#include "anti_tamper.h"
#include "channels.h"
#include "handler_gate.h"

#define INPUT_INTG_MAX_SLOTS   32
#define INPUT_INTG_CLASS_MOUSE 0
#define INPUT_INTG_CLASS_KBD   1

typedef struct _INPUT_CALLBACK_SLOT
{
    volatile LONG   InUse;
    UCHAR           Class;
    BOOLEAN         BaselineOutOfRange;
    PDEVICE_OBJECT  UpperDevice;
    PDEVICE_OBJECT  ClassDevice;
    PULONG_PTR      SlotAddress;
    ULONG64         ExpectedCallback;
    ULONG64         AllowedModuleStart;
    ULONG64         AllowedModuleEnd;
} INPUT_CALLBACK_SLOT, *PINPUT_CALLBACK_SLOT;

static INPUT_CALLBACK_SLOT g_Slots[INPUT_INTG_MAX_SLOTS];
static volatile LONG g_SlotsUsed = 0;
static volatile LONG g_Initialized = 0;

static NTSTATUS ReferenceClassDriver(const WCHAR *name, PDRIVER_OBJECT *outDriver)
{
    UNICODE_STRING u;
    RtlInitUnicodeString(&u, name);
    PDRIVER_OBJECT drv = NULL;
    NTSTATUS s = ObReferenceObjectByName(&u, OBJ_CASE_INSENSITIVE, NULL, 0,
                                         *IoDriverObjectType, KernelMode, NULL,
                                         (PVOID *)&drv);
    if (!NT_SUCCESS(s)) return s;
    *outDriver = drv;
    return STATUS_SUCCESS;
}

static VOID GetDeviceExtensionBounds(PDEVICE_OBJECT dev, PULONG_PTR *outBase, SIZE_T *outCount)
{
    *outBase = NULL;
    *outCount = 0;

    PULONG_PTR base = (PULONG_PTR)dev->DeviceExtension;
    PVOID extObj = dev->DeviceObjectExtension;
    if (!base || !extObj || (ULONG_PTR)extObj <= (ULONG_PTR)base) return;

    ULONG_PTR span = (ULONG_PTR)extObj - (ULONG_PTR)base;
    if (span > 0x4000) span = 0x4000;

    *outBase = base;
    *outCount = span / sizeof(ULONG_PTR);
}

static BOOLEAN LocateCallbackSlot(PDEVICE_OBJECT upperDevice,
                                  PDEVICE_OBJECT classDevice,
                                  PDRIVER_OBJECT classDriver,
                                  PULONG_PTR *outSlotAddr,
                                  ULONG64 *outCallback)
{
    PULONG_PTR base = NULL;
    SIZE_T count = 0;
    GetDeviceExtensionBounds(upperDevice, &base, &count);
    if (!base || count < 2) return FALSE;

    BOOLEAN found = FALSE;
    __try
    {
        for (SIZE_T i = 0; i + 1 < count; i++)
        {
            if (base[i] == (ULONG_PTR)classDevice &&
                base[i + 1] > (ULONG_PTR)classDriver)
            {
                *outSlotAddr = &base[i + 1];
                *outCallback = (ULONG64)base[i + 1];
                found = TRUE;
                break;
            }
        }
    }
    __except (EXCEPTION_EXECUTE_HANDLER)
    {
        found = FALSE;
    }
    return found;
}

static VOID AddSlot(UCHAR classId,
                    PDEVICE_OBJECT upperDevice,
                    PDEVICE_OBJECT classDevice,
                    PULONG_PTR slotAddr,
                    ULONG64 callback,
                    PDRIVER_OBJECT classDriver)
{
    LONG used = InterlockedCompareExchange(&g_SlotsUsed, 0, 0);
    if (used >= INPUT_INTG_MAX_SLOTS) return;

    PINPUT_CALLBACK_SLOT slot = &g_Slots[used];
    RtlZeroMemory(slot, sizeof(*slot));
    slot->Class = classId;
    slot->UpperDevice = upperDevice;
    slot->ClassDevice = classDevice;
    slot->SlotAddress = slotAddr;
    slot->ExpectedCallback = callback;

    ULONG64 modStart = classDriver ? (ULONG64)classDriver->DriverStart : 0;
    ULONG64 modEnd   = (classDriver && classDriver->DriverSize)
                        ? modStart + (ULONG64)classDriver->DriverSize : 0;
    slot->AllowedModuleStart = modStart;
    slot->AllowedModuleEnd   = modEnd;

    BOOLEAN inRange = (modStart && modEnd && callback >= modStart && callback < modEnd);
    slot->BaselineOutOfRange = !inRange;

    if (!inRange)
    {
        WIRE_INPUT_HIJACK rec;
        RtlZeroMemory(&rec, sizeof(rec));
        rec.DeviceObject = (ULONG64)classDevice;
        rec.SlotAddress = (ULONG64)slotAddr;
        rec.ExpectedCallback = callback;
        rec.ObservedCallback = callback;
        rec.ObservedCallbackModuleBase = KldrAddressBelongsToKnownModule((PVOID)callback) ? callback : 0;
        rec.DeviceClass = classId;
        (VOID)EventsReportInputHijack(&rec);
        (VOID)EventsReportTamper(AC_TAMPER_REASON_INPUT, (PVOID)(ULONG_PTR)callback);
    }

    InterlockedExchange(&slot->InUse, 1);
    InterlockedIncrement(&g_SlotsUsed);
}

static VOID DiscoverClass(const WCHAR *upperName, const WCHAR *classDriverName, UCHAR classId)
{
    PDRIVER_OBJECT upperDrv = NULL;
    PDRIVER_OBJECT classDrv = NULL;

    if (!NT_SUCCESS(ReferenceClassDriver(upperName, &upperDrv))) return;
    if (!NT_SUCCESS(ReferenceClassDriver(classDriverName, &classDrv)))
    {
        ObDereferenceObject(upperDrv);
        return;
    }

    PDEVICE_OBJECT upper = upperDrv->DeviceObject;
    while (upper)
    {
        PDEVICE_OBJECT classDevice = classDrv->DeviceObject;
        while (classDevice)
        {
            PULONG_PTR slotAddr = NULL;
            ULONG64 callback = 0;
            if (LocateCallbackSlot(upper, classDevice, classDrv, &slotAddr, &callback))
            {
                AddSlot(classId, upper, classDevice, slotAddr, callback, classDrv);
            }
            classDevice = classDevice->NextDevice;
        }
        upper = upper->AttachedDevice;
    }

    ObDereferenceObject(classDrv);
    ObDereferenceObject(upperDrv);
}

#define INPUT_FILTER_SEEN_SLOTS   128
#define INPUT_STACK_MAX_DEPTH     16
#define INPUT_CLASS_ENUM_CAP      32

typedef struct _INPUT_LDR_ENTRY
{
    LIST_ENTRY     InLoadOrderLinks;
    PVOID          ExceptionTable;
    ULONG          ExceptionTableSize;
    PVOID          GpValue;
    PVOID          NonPagedDebugInfo;
    PVOID          DllBase;
    PVOID          EntryPoint;
    ULONG          SizeOfImage;
    UNICODE_STRING FullDllName;
    UNICODE_STRING BaseDllName;
} INPUT_LDR_ENTRY, *PINPUT_LDR_ENTRY;

// the in-box drivers that legitimately sit in a mouse/keyboard stack. vendor
// filters (logitech, razer, synaptics, vm tools) are not listed on purpose:
// they get reported at baseline with low weight and the fleet decides.
static const WCHAR *g_InputStackAllow[] =
{
    L"mouclass", L"kbdclass", L"mouhid", L"kbdhid", L"i8042prt",
    L"hidusb", L"hidclass", L"hidi2c", L"hidbth", L"hidbthle",
    L"mshidkmdf", L"mshidumdf", L"hidspi", L"hidspicx", L"hidinterrupt",
    L"usbccgp", L"usbhub3", L"usbxhci", L"usbhub", L"usbehci",
    L"acpi", L"pci", L"pnpmanager", L"termdd", L"rdpbus",
    L"vmbus", L"hyperkbd", L"umbus", L"wudfrd", L"swenum",
    L"bthenum", L"bthport", L"bthusb", L"bthleenum", L"msgpioclx",
};

static ULONG64 g_FilterSeen[INPUT_FILTER_SEEN_SLOTS];
static ULONG   g_FilterSeenCount = 0;
static BOOLEAN g_FilterBaselineDone = FALSE;

static BOOLEAN DriverNameAllowed(PDRIVER_OBJECT drv)
{
    PCUNICODE_STRING full = &drv->DriverName;
    SIZE_T wlen = full->Length / sizeof(WCHAR);
    SIZE_T start = 0;
    for (SIZE_T i = 0; i < wlen; i++)
        if (full->Buffer[i] == L'\\') start = i + 1;
    SIZE_T nlen = wlen - start;

    for (ULONG a = 0; a < ARRAYSIZE(g_InputStackAllow); a++)
    {
        const WCHAR *allow = g_InputStackAllow[a];
        SIZE_T i = 0;
        for (; i < nlen && allow[i]; i++)
        {
            WCHAR c = full->Buffer[start + i];
            if (c >= L'A' && c <= L'Z') c = (WCHAR)(c + 32);
            if (c != allow[i]) break;
        }
        if (i == nlen && allow[i] == 0) return TRUE;
    }
    return FALSE;
}

// keyed on the driver alone: hot-plugging a second mouse that uses the same
// vendor filter must not look like a fresh attach
static BOOLEAN FilterAlreadySeen(PDRIVER_OBJECT drv)
{
    ULONG64 key = (ULONG64)(ULONG_PTR)drv;
    for (ULONG i = 0; i < g_FilterSeenCount; i++)
        if (g_FilterSeen[i] == key) return TRUE;
    if (g_FilterSeenCount < INPUT_FILTER_SEEN_SLOTS) g_FilterSeen[g_FilterSeenCount++] = key;
    return FALSE;
}

static VOID ReportFilter(UCHAR classId, PDEVICE_OBJECT classDev, PDEVICE_OBJECT filterDev,
                         UCHAR depth, BOOLEAN aboveClass)
{
    PDRIVER_OBJECT drv = filterDev->DriverObject;

    WIRE_INPUT_FILTER rec;
    RtlZeroMemory(&rec, sizeof(rec));
    rec.ClassDevice = (ULONG64)classDev;
    rec.FilterDevice = (ULONG64)filterDev;
    rec.DriverStart = (ULONG64)drv->DriverStart;
    rec.DriverSize = drv->DriverSize;
    rec.DeviceClass = classId;
    rec.Depth = depth;
    rec.Flags = g_FilterBaselineDone ? INPUT_FILTER_FLAG_NEW : INPUT_FILTER_FLAG_BASELINE;
    rec.Flags |= aboveClass ? INPUT_FILTER_FLAG_ABOVE_CLASS : INPUT_FILTER_FLAG_BELOW_CLASS;

    PVOID owner = NULL;
    BOOLEAN backed = drv->DriverStart && RtlPcToFileHeader(drv->DriverStart, &owner);
    if (!backed) rec.Flags |= INPUT_FILTER_FLAG_UNBACKED;

    __try
    {
        USHORT nb = drv->DriverName.Length;
        if (nb > sizeof(rec.DriverName)) nb = sizeof(rec.DriverName);
        RtlCopyMemory(rec.DriverName, drv->DriverName.Buffer, nb);
        rec.DriverNameLen = nb;

        PINPUT_LDR_ENTRY ldr = (PINPUT_LDR_ENTRY)drv->DriverSection;
        if (ldr && ldr->FullDllName.Buffer && ldr->FullDllName.Length)
        {
            nb = ldr->FullDllName.Length;
            if (nb > sizeof(rec.ImagePath)) nb = sizeof(rec.ImagePath);
            RtlCopyMemory(rec.ImagePath, ldr->FullDllName.Buffer, nb);
            rec.ImagePathLen = nb;
        }
    }
    __except (EXCEPTION_EXECUTE_HANDLER)
    {
        rec.ImagePathLen = 0;
    }

    (VOID)ChannelEnqueueRecord(WIRE_REC_INPUT_FILTER, &rec, sizeof(rec));

    if (!backed)
    {
        (VOID)EventsReportTamper(AC_TAMPER_REASON_INPUT_FILTER, drv->DriverStart);
    }
    else if (g_FilterBaselineDone)
    {
        // a filter that attaches mid-session is how kernel input injectors
        // usually arrive; a vendor filter would have been there since boot
        (VOID)EventsEmitTrustSignal(AC_H_INPUTINTG, TRUST_SIGNAL_KIND_HEURISTIC,
                                    TRUST_SEVERITY_MEDIUM, TRUST_CONFIDENCE_MEDIUM,
                                    ((ULONG64)classId << 8) | depth, rec.DriverStart);
    }
}

static VOID WalkClassStack(UCHAR classId, PDEVICE_OBJECT classDev)
{
    PDEVICE_OBJECT cur = IoGetAttachedDeviceReference(classDev);
    BOOLEAN aboveClass = TRUE;

    for (UCHAR depth = 0; cur && depth < INPUT_STACK_MAX_DEPTH; depth++)
    {
        if (cur == classDev)
        {
            aboveClass = FALSE;
        }
        else if (cur->DriverObject && !DriverNameAllowed(cur->DriverObject) &&
                 !FilterAlreadySeen(cur->DriverObject))
        {
            ReportFilter(classId, classDev, cur, depth, aboveClass);
        }

        PDEVICE_OBJECT lower = IoGetLowerDeviceObject(cur);
        ObDereferenceObject(cur);
        cur = lower;
    }
    if (cur) ObDereferenceObject(cur);
}

static VOID ScanClassFilters(const WCHAR *classDriverName, UCHAR classId)
{
    PDRIVER_OBJECT classDrv = NULL;
    if (!NT_SUCCESS(ReferenceClassDriver(classDriverName, &classDrv))) return;

    PDEVICE_OBJECT devs[INPUT_CLASS_ENUM_CAP];
    ULONG count = 0;
    if (!NT_SUCCESS(IoEnumerateDeviceObjectList(classDrv, devs, sizeof(devs), &count))) count = 0;
    if (count > INPUT_CLASS_ENUM_CAP) count = INPUT_CLASS_ENUM_CAP;

    for (ULONG i = 0; i < count; i++)
    {
        WalkClassStack(classId, devs[i]);
        ObDereferenceObject(devs[i]);
    }
    ObDereferenceObject(classDrv);
}

static VOID ScanInputFilters(VOID)
{
    if (KeGetCurrentIrql() != PASSIVE_LEVEL) return;
    ScanClassFilters(L"\\Driver\\MouClass", INPUT_INTG_CLASS_MOUSE);
    ScanClassFilters(L"\\Driver\\KbdClass", INPUT_INTG_CLASS_KBD);
    g_FilterBaselineDone = TRUE;
}

NTSTATUS InputIntegrityInit(VOID)
{
    if (InterlockedCompareExchange(&g_Initialized, 1, 0) != 0) return STATUS_SUCCESS;
    RtlZeroMemory(g_Slots, sizeof(g_Slots));
    InterlockedExchange(&g_SlotsUsed, 0);
    return STATUS_SUCCESS;
}

VOID InputIntegrityShutdown(VOID)
{
    if (!InterlockedCompareExchange(&g_Initialized, 0, 0)) return;
    InterlockedExchange(&g_Initialized, 0);
    InterlockedExchange(&g_SlotsUsed, 0);
    RtlZeroMemory(g_Slots, sizeof(g_Slots));
}

NTSTATUS InputIntegritySnapshot(VOID)
{
    if (!InterlockedCompareExchange(&g_Initialized, 0, 0)) return STATUS_DEVICE_NOT_READY;

    InterlockedExchange(&g_SlotsUsed, 0);
    RtlZeroMemory(g_Slots, sizeof(g_Slots));

    DiscoverClass(L"\\Driver\\MouHID",   L"\\Driver\\MouClass", INPUT_INTG_CLASS_MOUSE);
    DiscoverClass(L"\\Driver\\KbdHid",   L"\\Driver\\KbdClass", INPUT_INTG_CLASS_KBD);
    DiscoverClass(L"\\Driver\\i8042prt", L"\\Driver\\MouClass", INPUT_INTG_CLASS_MOUSE);
    DiscoverClass(L"\\Driver\\i8042prt", L"\\Driver\\KbdClass", INPUT_INTG_CLASS_KBD);

    RtlZeroMemory(g_FilterSeen, sizeof(g_FilterSeen));
    g_FilterSeenCount = 0;
    g_FilterBaselineDone = FALSE;
    ScanInputFilters();

    return STATUS_SUCCESS;
}

NTSTATUS InputIntegrityVerify(VOID)
{
    if (!InterlockedCompareExchange(&g_Initialized, 0, 0)) return STATUS_DEVICE_NOT_READY;

    LONG used = InterlockedCompareExchange(&g_SlotsUsed, 0, 0);
    for (LONG i = 0; i < used; i++)
    {
        PINPUT_CALLBACK_SLOT slot = &g_Slots[i];
        if (!InterlockedCompareExchange(&slot->InUse, 0, 0)) continue;

        ULONG64 observed = 0;
        __try
        {
            observed = (ULONG64)(*slot->SlotAddress);
        }
        __except (EXCEPTION_EXECUTE_HANDLER)
        {
            continue;
        }

        BOOLEAN drifted = (observed != slot->ExpectedCallback);
        BOOLEAN inRange = (slot->AllowedModuleStart && slot->AllowedModuleEnd &&
                           observed >= slot->AllowedModuleStart &&
                           observed <  slot->AllowedModuleEnd);

        if (!drifted && inRange) continue;
        if (!drifted && slot->BaselineOutOfRange) continue;

        BOOLEAN stillBacked = KldrAddressBelongsToKnownModule((PVOID)observed);

        WIRE_INPUT_HIJACK rec;
        RtlZeroMemory(&rec, sizeof(rec));
        rec.DeviceObject = (ULONG64)slot->ClassDevice;
        rec.SlotAddress = (ULONG64)slot->SlotAddress;
        rec.ExpectedCallback = slot->ExpectedCallback;
        rec.ObservedCallback = observed;
        rec.ObservedCallbackModuleBase = stillBacked ? observed : 0;
        rec.DeviceClass = slot->Class;

        (VOID)EventsReportInputHijack(&rec);
        (VOID)EventsReportTamper(AC_TAMPER_REASON_INPUT, (PVOID)(ULONG_PTR)observed);
    }

    ScanInputFilters();
    return STATUS_SUCCESS;
}
