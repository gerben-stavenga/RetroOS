/* RetroOS display transport for Wine's portable USER/GDI implementation.
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */
#include "win32u_private.h"

__declspec(dllimport) NTSTATUS WINAPI RetroGraphics(ULONG,const ULONG *,ULONG *);

static UINT update_devices(const struct gdi_device_manager *manager,void *param)
{
    static const struct { ULONG w,h; } std_res[]={
        {320,200},{320,240},{640,400},{640,480},{800,600},{1024,768}
    };
    static const ULONG bpps[]={32,16,8};
    ULONG screen[3];
    struct pci_id pci={0};
    struct gdi_monitor monitor={0};
    DEVMODEW modes[24]={0},current={0};
    UINT count=0,i,j;
    NTSTATUS status=RetroGraphics(0,NULL,screen);
    if(status) return status;
    monitor.rc_monitor.right=monitor.rc_work.right=screen[0];
    monitor.rc_monitor.bottom=monitor.rc_work.bottom=screen[1];
    current.dmSize=sizeof(current);
    current.dmFields=DM_POSITION|DM_BITSPERPEL|DM_PELSWIDTH|DM_PELSHEIGHT|DM_DISPLAYFREQUENCY;
    current.dmBitsPerPel=32;current.dmPelsWidth=screen[0];current.dmPelsHeight=screen[1];current.dmDisplayFrequency=60;
    for(j=0;j<sizeof(bpps)/sizeof(bpps[0]);j++)
    {
        DEVMODEW m=current;
        m.dmBitsPerPel=bpps[j];
        modes[count++]=m;
        for(i=0;i<sizeof(std_res)/sizeof(std_res[0]);i++)
        {
            if(std_res[i].w>screen[0] || std_res[i].h>screen[1]) continue;
            if(std_res[i].w==screen[0] && std_res[i].h==screen[1]) continue;
            m.dmPelsWidth=std_res[i].w;
            m.dmPelsHeight=std_res[i].h;
            modes[count++]=m;
        }
    }
    manager->add_gpu("RetroOS compositor",&pci,NULL,param);
    manager->add_source("RetroOS desktop",DISPLAY_DEVICE_ATTACHED_TO_DESKTOP|DISPLAY_DEVICE_PRIMARY_DEVICE,96,param);
    manager->add_monitor(&monitor,param);
    manager->add_modes(&current,count,modes,param);
    return 0;
}

static LONG change_settings(DEVMODEW *modes,const WCHAR *primary,HWND hwnd,DWORD flags,void *param)
{
    ULONG screen[3];
    if(RetroGraphics(0,NULL,screen)) return DISP_CHANGE_FAILED;
    if(modes)
    {
        if((modes->dmFields&DM_PELSWIDTH) && (modes->dmPelsWidth==0 || modes->dmPelsWidth>screen[0]))
            return DISP_CHANGE_BADMODE;
        if((modes->dmFields&DM_PELSHEIGHT) && (modes->dmPelsHeight==0 || modes->dmPelsHeight>screen[1]))
            return DISP_CHANGE_BADMODE;
        if((modes->dmFields&DM_BITSPERPEL) && modes->dmBitsPerPel!=8 && modes->dmBitsPerPel!=16 && modes->dmBitsPerPel!=32)
            return DISP_CHANGE_BADMODE;
    }
    return DISP_CHANGE_SUCCESSFUL;
}

static void surface_clip(struct window_surface *surface,const RECT *rects,UINT count) {}
static void surface_destroy(struct window_surface *surface) {}
static BOOL surface_flush(struct window_surface *surface,const RECT *rect,const RECT *dirty,
                          const BITMAPINFO *info,const void *bits,BOOL shape_changed,
                          const BITMAPINFO *shape_info,const void *shape_bits)
{
    ULONG p[13]={0};
    RECT window,clip,damage;
    if(info->bmiHeader.biBitCount!=32 || info->bmiHeader.biCompression!=BI_RGB ||
       info->bmiHeader.biHeight>=0 || surface->shape_region || surface->alpha_mask ||
       surface->color_key!=CLR_INVALID) return FALSE;
    if(!get_window_rect(surface->hwnd,&window,96)) return FALSE;
    /* Wine rounds backing surfaces up. Only the actual window is visible;
     * the padded rows/columns are allocation space, not desktop contents. */
    clip=(RECT){0,0,info->bmiHeader.biWidth,-info->bmiHeader.biHeight};
    window.right-=window.left;window.bottom-=window.top;
    window.left=window.top=0;
    OffsetRect(&window,-surface->rect.left,-surface->rect.top);
    if(!intersect_rect(&clip,&clip,&window) || !intersect_rect(&damage,dirty,&clip)) return TRUE;
    if(!get_window_rect(surface->hwnd,&window,96)) return FALSE;
    p[0]=HandleToULong(surface->hwnd);p[1]=window.left+surface->rect.left+clip.left;p[2]=window.top+surface->rect.top+clip.top;
    p[3]=clip.right-clip.left;p[4]=clip.bottom-clip.top;
    p[5]=(ULONG)bits+(clip.top*info->bmiHeader.biWidth+clip.left)*4;
    p[6]=damage.left-clip.left;p[7]=damage.top-clip.top;p[8]=damage.right-clip.left;p[9]=damage.bottom-clip.top;
    p[12]=info->bmiHeader.biWidth;
    p[10]=!!(get_window_long(surface->hwnd,GWL_STYLE)&WS_VISIBLE);
    return !RetroGraphics(1,p,NULL);
}
static const struct window_surface_funcs surface_funcs={surface_clip,surface_flush,surface_destroy};

static BOOL create_surface(HWND hwnd,BOOL layered,const RECT *rect,struct window_surface **surface)
{
    BITMAPINFO info={0};
    struct window_surface *previous=*surface;
    if(layered) return FALSE;
    if(previous && previous->funcs==&surface_funcs) return TRUE;
    info.bmiHeader.biSize=sizeof(info.bmiHeader);
    info.bmiHeader.biWidth=rect->right-rect->left;info.bmiHeader.biHeight=rect->top-rect->bottom;
    info.bmiHeader.biPlanes=1;info.bmiHeader.biBitCount=32;info.bmiHeader.biCompression=BI_RGB;
    *surface=window_surface_create(sizeof(**surface),&surface_funcs,hwnd,rect,&info,0);
    if(previous) window_surface_release(previous);
    return TRUE;
}
static void retro_destroy_window(HWND hwnd)
{
    ULONG p[13]={HandleToULong(hwnd)};
    RetroGraphics(2,p,NULL);
}
static void position_changed(HWND hwnd,HWND after,HWND owner,UINT flags,
                             const struct window_rects *rects,struct window_surface *surface)
{
    ULONG p[13]={HandleToULong(hwnd)};
    RECT window;
    if(!surface || surface->funcs!=&surface_funcs){retro_destroy_window(hwnd);return;}
    if(!get_window_rect(hwnd,&window,96))return;
    p[1]=window.left+max(0,surface->rect.left);p[2]=window.top+max(0,surface->rect.top);
    p[10]=!!(get_window_long(hwnd,GWL_STYLE)&WS_VISIBLE);
    p[11]=HandleToULong(after);
    RetroGraphics(3,p,NULL);
}
static const struct user_driver_funcs driver={
    .pUpdateDisplayDevices=update_devices,
    .pChangeDisplaySettings=change_settings,
    .pCreateWindowSurface=create_surface,
    .pWindowPosChanged=position_changed,
    .pDestroyWindow=retro_destroy_window,
};
void retro_graphics_init(void) { __wine_set_user_driver(&driver,WINE_GDI_DRIVER_VERSION); }
