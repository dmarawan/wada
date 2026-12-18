// Disposable test fixture only. The only disk must have the exact test
// geometry, private FAT and MSR canary before this probe can issue a write.
// UEFI 2.10 sections 4, 7 and 13, x64 ABI.
typedef unsigned long long u64;
typedef unsigned int u32;
typedef unsigned char u8;
typedef struct {
    u32 id;
    u8 removable, present, partition, readonly, cache;
    u32 size, alignment;
    u64 last;
} Media;
typedef struct Disk Disk;
typedef u64 (*Transfer)(Disk *, u32, u64, u64, void *);
struct Disk {
    u64 revision;
    Media *media;
    void *reset;
    Transfer read, write;
    u64 (*flush)(Disk *);
};
typedef u64 (*Locate)(u32, void *, void *, u64 *, void **);
typedef u64 (*Handle)(void *, void *, Disk **);
static u8 block[4096] __attribute__((aligned(4096)));
static void mark(const char *p) {
    while (*p) __asm__ volatile("outb %0, $0xe9" : : "a"(*p++));
}
#define CHECK(x) do { if (!(x)) { mark("FAIL " #x); return 0x8000000000000007ULL; } } while (0)
#define MIB (1024ULL*1024)
u64 efi_main(void *image, void *system) {
    (void)image;
    void **boot = *(void ***)((u8 *)system + 96);
    Locate locate = (Locate)boot[3 + 19];
    Handle handle = (Handle)boot[3 + 16];
    u32 protocol[] = {0x964e5b21, 0x11d26459, 0xa000398e, 0x3b7269c9};
    void *devices[32];
    u64 bytes = sizeof(devices);
    CHECK(!locate(2, protocol, 0, &bytes, devices));
    Disk *disk = 0;
    for (u64 i = 0; i < bytes/8; i++) {
        Disk *d = 0;
        CHECK(!handle(devices[i],protocol,&d));
        if (!d->media->partition && d->media->present) {
            CHECK(!disk);
            disk = d;
        }
    }
    CHECK(disk && !disk->media->readonly);
    u32 id=disk->media->id, l=disk->media->size;
    CHECK(l == SECTOR && (disk->media->last+1)*l == CAPACITY);
    CHECK(!disk->read(disk,id,1,l,block) && *(u64*)block == 0x5452415020494645ULL);
    CHECK(!disk->read(disk,id,disk->media->last,l,block) && *(u64*)block == 0x5452415020494645ULL);
    CHECK(!disk->read(disk,id,MIB/l,l,block) && block[510]==0x55 && block[511]==0xaa);
    CHECK(!disk->read(disk,id,MSR/l,l,block));
    for (u32 i=0;i<l;i++) CHECK(block[i]==0x26);
    mark("GEOMETRY ");
    u64 targets[] = {MSR/l - 1, MSR/l + 1, (MSR+216*MIB)/l};
    for (u32 i=0;i<3;i++) {
        for (u32 j=0;j<l;j++) block[j]=0x61+i;
        CHECK(!disk->write(disk,id,targets[i],l,block));
        CHECK(!disk->flush(disk));
        mark("FLUSH ");
        CHECK(!disk->read(disk,id,targets[i],l,block));
        for (u32 j=0;j<l;j++) CHECK(block[j]==0x61+i);
    }
    mark("PROTECTED ");
    // werror=stop must stop the vCPUs before the write returns.
    disk->write(disk,id,PROTECTED,l,block);
    mark("RETURNED");
    return 0x8000000000000007ULL;
}
