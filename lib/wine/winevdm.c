/* Minimal Wine-style Win16 VDM host (WINEVDM.EXE).
 *
 * Launched by the normal Win32 PE loader when executing a Windows NE binary.
 * Allocates the Wine LDT mirror in PEB->SpareUlongs[0], loads KRNL386.EXE16,
 * and hands the NE path and command tail to RetroWineStartTask().
 */
#include <stdint.h>

typedef uint32_t DWORD;
typedef uint16_t WORD;
typedef uint8_t BYTE;

extern void *__stdcall VirtualAlloc(void *addr, DWORD size, DWORD type, DWORD protect);
extern void *__stdcall LoadLibraryA(const char *name);
extern void *__stdcall GetProcAddress(void *mod, const char *name);
extern void __stdcall ExitProcess(DWORD code);

typedef void (__stdcall *ConfigureSelectorsFn)(DWORD data, DWORD teb);
typedef DWORD (__stdcall *StartTaskFn)(const char *path, const char *command);

struct unicode_string {
    WORD length;
    WORD max_length;
    const WORD *buffer;
};

static DWORD read_fs_dword(DWORD offset) {
    DWORD val;
    __asm__ volatile("movl %%fs:(%1), %0" : "=r"(val) : "r"(offset));
    return val;
}

static WORD read_ds(void) {
    WORD val;
    __asm__ volatile("movw %%ds, %0" : "=r"(val));
    return val;
}

static WORD read_fs(void) {
    WORD val;
    __asm__ volatile("movw %%fs, %0" : "=r"(val));
    return val;
}

static DWORD copy_utf16_to_ascii(const struct unicode_string *u, char *dst, DWORD cap) {
    DWORD n = 0;
    if (!u || !u->buffer || cap == 0) {
        if (cap) dst[0] = 0;
        return 0;
    }
    DWORD units = u->length / 2;
    if (units >= cap) units = cap - 1;
    for (DWORD i = 0; i < units; i++) {
        WORD c = u->buffer[i];
        dst[n++] = (c < 128) ? (char)c : '?';
    }
    dst[n] = 0;
    return n;
}

void __stdcall WineVdmMain(void) {
    DWORD teb = read_fs_dword(0x18);
    DWORD peb = read_fs_dword(0x30);
    DWORD params = *(const DWORD *)(peb + 0x10);

    char path[512];
    char cmd[512];
    DWORD path_len = copy_utf16_to_ascii((const struct unicode_string *)(params + 0x38), path, sizeof(path));
    copy_utf16_to_ascii((const struct unicode_string *)(params + 0x40), cmd, sizeof(cmd));

    const char *tail = cmd;
    DWORD i = 0;
    while (i < path_len && cmd[i] == path[i]) i++;
    if (i == path_len && (cmd[i] == 0 || cmd[i] == ' ' || cmd[i] == '\t')) {
        tail = cmd + i;
        while (*tail == ' ' || *tail == '\t') tail++;
    }

    BYTE *ldt_copy = (BYTE *)(*(DWORD *)(peb + 0x220));
    if (!ldt_copy) {
        ldt_copy = (BYTE *)VirtualAlloc(0, 65536, 0x3000, 0x04);
        if (!ldt_copy) ExitProcess(1);
        *(DWORD *)(peb + 0x220) = (DWORD)ldt_copy;
    }
    WORD teb_sel = read_fs();
    DWORD teb_idx = teb_sel >> 3;
    ((DWORD *)ldt_copy)[teb_idx] = teb;
    ((DWORD *)(ldt_copy + 32768))[teb_idx] = 4095u | (0x12u << 24) | (1u << 30);

    void *krnl386 = LoadLibraryA("C:\\RETROOS\\WINDOWS\\SYSTEM\\KRNL386.EXE16");
    if (!krnl386) ExitProcess(1);
    ConfigureSelectorsFn cfg = (ConfigureSelectorsFn)GetProcAddress(krnl386, "RetroWineConfigureSelectors");
    if (cfg) cfg(read_ds(), teb_sel);
    StartTaskFn start_task = (StartTaskFn)GetProcAddress(krnl386, "RetroWineStartTask");
    if (!start_task) ExitProcess(1);

    DWORD status = start_task(path, tail);
    ExitProcess(status);
}
