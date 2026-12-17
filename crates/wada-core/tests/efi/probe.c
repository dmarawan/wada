// The fixture contains this payload only at the Windows loader path. The
// debug port is attached exclusively to QEMU's disposable smoke test.
//
// No EFI headers: only the two fields this probe reads, at their offsets in
// the UEFI specification's x64 tables, so it builds with clang alone.
typedef unsigned long long u64;
typedef u64 EFI_STATUS;
typedef void (*Reset)(unsigned int type, EFI_STATUS status, u64 size, void *data);

#define EFI_RESET_SHUTDOWN 2
#define EFI_DEVICE_ERROR 0x8000000000000007ULL

// EFI_SYSTEM_TABLE.RuntimeServices, after a 24-byte header, FirmwareVendor,
// FirmwareRevision (padded to 8) and six console pointers.
#define SYSTEM_RUNTIME_SERVICES 88
// EFI_RUNTIME_SERVICES.ResetSystem, after a 24-byte header and ten services.
#define RUNTIME_RESET_SYSTEM 104

EFI_STATUS efi_main(void *image, void *system) {
    (void)image;
    const char *p = "WADA-OVMF-DISK";
    while (*p) {
        __asm__ volatile("outb %0, $0xe9" : : "a"(*p++));
    }
    char *runtime = *(char **)((char *)system + SYSTEM_RUNTIME_SERVICES);
    Reset reset = *(Reset *)(runtime + RUNTIME_RESET_SYSTEM);
    reset(EFI_RESET_SHUTDOWN, 0, 0, 0);
    return EFI_DEVICE_ERROR;
}
