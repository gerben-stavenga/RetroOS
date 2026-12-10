/* Process ABI translation; execution uses RetroOS's shared binary loader. */
extern LONG WINAPI RetroSpawnProcess(const ULONG *);
extern NTSTATUS WINAPI RetroChild(ULONG,ULONG,const ULONG *,ULONG *);
extern void __cdecl RetroIpcLock(void);
extern void __cdecl RetroIpcUnlock(void);
#define RETRO_IPC_PTR ((unsigned char *)0xBFFF8000u)
static int utf16_to_utf8(const WCHAR *src, SIZE_T units, unsigned char *dst, SIZE_T cap, SIZE_T *out_len)
{
    SIZE_T i = 0, n = 0;
    if (!src && units) return 0;
    while (i < units) {
        ULONG cp = src[i++];
        if (cp >= 0xD800 && cp <= 0xDBFF && i < units && src[i] >= 0xDC00 && src[i] <= 0xDFFF) {
            cp = 0x10000 + (((cp - 0xD800) << 10) | (src[i++] - 0xDC00));
        } else if (cp >= 0xD800 && cp <= 0xDFFF) {
            return 0;
        }
        if (cp < 0x80) {
            if (n + 1 > cap) return 0;
            dst[n++] = (unsigned char)cp;
        } else if (cp < 0x800) {
            if (n + 2 > cap) return 0;
            dst[n++] = (unsigned char)(0xC0 | (cp >> 6));
            dst[n++] = (unsigned char)(0x80 | (cp & 0x3F));
        } else if (cp < 0x10000) {
            if (n + 3 > cap) return 0;
            dst[n++] = (unsigned char)(0xE0 | (cp >> 12));
            dst[n++] = (unsigned char)(0x80 | ((cp >> 6) & 0x3F));
            dst[n++] = (unsigned char)(0x80 | (cp & 0x3F));
        } else {
            if (n + 4 > cap) return 0;
            dst[n++] = (unsigned char)(0xF0 | (cp >> 18));
            dst[n++] = (unsigned char)(0x80 | ((cp >> 12) & 0x3F));
            dst[n++] = (unsigned char)(0x80 | ((cp >> 6) & 0x3F));
            dst[n++] = (unsigned char)(0x80 | (cp & 0x3F));
        }
    }
    *out_len = n;
    return 1;
}

NTSTATUS WINAPI RetroNtCreateUserProcess(HANDLE *process,HANDLE *thread,ACCESS_MASK process_access,
    ACCESS_MASK thread_access,OBJECT_ATTRIBUTES *process_attr,OBJECT_ATTRIBUTES *thread_attr,
    ULONG process_flags,ULONG thread_flags,RTL_USER_PROCESS_PARAMETERS *params,
    PS_CREATE_INFO *create,PS_ATTRIBUTE_LIST *attributes)
{
    ULONG p[8],handles[2],ignored=0;
    SIZE_T count=0,i,envlen=0;
    const WCHAR *environment;
    LONG pid;NTSTATUS status;
    if(!process || !thread || !params || !create || !(params->Flags & PROCESS_PARAMS_FLAG_NORMALIZED))
        return STATUS_INVALID_PARAMETER;
    if(process_flags & ~(PROCESS_CREATE_FLAGS_SUSPENDED | PROCESS_CREATE_FLAGS_NO_DEBUG_INHERIT) ||
       thread_flags!=THREAD_CREATE_FLAGS_CREATE_SUSPENDED) return STATUS_NOT_SUPPORTED;
    if((process_attr && (process_attr->ObjectName || process_attr->RootDirectory)) ||
       (thread_attr && (thread_attr->ObjectName || thread_attr->RootDirectory))) return STATUS_NOT_SUPPORTED;
    if(attributes){
        if(attributes->TotalLength<sizeof(SIZE_T) ||
            (attributes->TotalLength-sizeof(SIZE_T))%sizeof(PS_ATTRIBUTE)) return STATUS_INVALID_PARAMETER;
        count=(attributes->TotalLength-sizeof(SIZE_T))/sizeof(PS_ATTRIBUTE);
        if(count>16) return STATUS_INVALID_PARAMETER;
        for(i=0;i<count;i++) {
            PS_ATTRIBUTE *a=&attributes->Attributes[i];
            if(a->Attribute!=PS_ATTRIBUTE_IMAGE_NAME && a->Attribute!=PS_ATTRIBUTE_CLIENT_ID &&
               a->Attribute!=PS_ATTRIBUTE_IMAGE_INFO) return STATUS_NOT_SUPPORTED;
            if(!a->ValuePtr || (a->Attribute==PS_ATTRIBUTE_CLIENT_ID && a->Size!=sizeof(CLIENT_ID)) ||
               (a->Attribute==PS_ATTRIBUTE_IMAGE_INFO && a->Size!=sizeof(SECTION_IMAGE_INFORMATION)))
                return STATUS_INVALID_PARAMETER;
        }
    }
    environment=params->Environment?params->Environment:NtCurrentTeb()->Peb->ProcessParameters->Environment;
    if(environment){
        for(envlen=0;envlen<32767;envlen++) if(!environment[envlen] && !environment[envlen+1]) break;
        if(envlen==32767) return STATUS_INVALID_PARAMETER;
        envlen+=2;
    }
    if ((params->ImagePathName.Length & 1) || (params->CommandLine.Length & 1) || (params->CurrentDirectory.DosPath.Length & 1))
        return STATUS_INVALID_PARAMETER;
    RetroIpcLock();
    {
        SIZE_T off = 16, cap = 3648, l0 = 0, l1 = 0, l2 = 0, l3 = 0;
        int ok = utf16_to_utf8(params->ImagePathName.Buffer, params->ImagePathName.Length / 2, RETRO_IPC_PTR + off, cap - off, &l0);
        off += l0;
        if (ok) ok = utf16_to_utf8(params->CommandLine.Buffer, params->CommandLine.Length / 2, RETRO_IPC_PTR + off, cap - off, &l1);
        off += l1;
        if (ok) ok = utf16_to_utf8(params->CurrentDirectory.DosPath.Buffer, params->CurrentDirectory.DosPath.Length / 2, RETRO_IPC_PTR + off, cap - off, &l2);
        off += l2;
        if (ok) ok = utf16_to_utf8(environment, envlen, RETRO_IPC_PTR + off, cap - off, &l3);
        if (!ok) {
            RetroIpcUnlock();
            return STATUS_INVALID_PARAMETER;
        }
        p[0] = (ULONG)l0; p[1] = (ULONG)l1; p[2] = (ULONG)l2; p[3] = (ULONG)l3;
        memcpy(RETRO_IPC_PTR, p, 16);
        pid = RetroSpawnProcess(NULL);
    }
    RetroIpcUnlock();
    if(pid<0){
        RetroChild(3,0,NULL,&ignored);
        return pid==-2?STATUS_OBJECT_NAME_NOT_FOUND:pid==-22?STATUS_INVALID_PARAMETER:STATUS_INVALID_IMAGE_FORMAT;
    }
    RetroIpcLock();
    status=RetroChild(0,pid,NULL,NULL);
    if(!status) memcpy(handles, RETRO_IPC_PTR, 8);
    RetroIpcUnlock();
    if(status) return status;
    *process=ULongToHandle(handles[0]);*thread=ULongToHandle(handles[1]);
    memset(create,0,sizeof(*create));create->Size=sizeof(*create);create->State=PsCreateSuccess;
    for(i=0;i<count;i++) {
        PS_ATTRIBUTE *a=&attributes->Attributes[i];
        if(a->Attribute==PS_ATTRIBUTE_CLIENT_ID){
            CLIENT_ID *id=a->ValuePtr;id->UniqueProcess=ULongToHandle(pid);id->UniqueThread=ULongToHandle(pid);
        }else if(a->Attribute==PS_ATTRIBUTE_IMAGE_INFO){
            SECTION_IMAGE_INFORMATION *image=a->ValuePtr;
            memset(image,0,sizeof(*image));image->Machine=IMAGE_FILE_MACHINE_I386;
        }
        if(a->ReturnLength) *a->ReturnLength=a->Size;
    }
    return STATUS_SUCCESS;
}
