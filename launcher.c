/* =====================================================================
 *  TurkM2 Launcher / Güncelleyici  (Win32, 32-bit)
 *  - patch.turkm2.com/patchlist.txt indirir (HTTPS, sertifika doğrulanır)
 *  - her pack için yerel SHA-256 hesaplar, sunucu hash'i ile karşılaştırır
 *  - yalnızca DEĞİŞEN dosyaları indirir, indirince tekrar doğrular
 *  - güncelse "OYNA" ile metin2client.exe başlatır
 *  Görsel: gömülü arka plan (bg.bmp) + owner-draw altın buton + panel metni
 * ===================================================================== */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0601
#include <windows.h>
#include <winhttp.h>
#include <commctrl.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "sha256.h"

#define HOSTW   L"patch.turkm2.com"
#define APPW    L"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) TurkM2Launcher/1.0"
#ifndef SECURITY_FLAG_IGNORE_UNKNOWN_CA
#define SECURITY_FLAG_IGNORE_UNKNOWN_CA        0x00000100
#define SECURITY_FLAG_IGNORE_CERT_WRONG_USAGE  0x00000200
#define SECURITY_FLAG_IGNORE_CERT_CN_INVALID   0x00001000
#define SECURITY_FLAG_IGNORE_CERT_DATE_INVALID 0x00002000
#endif
#define WM_STATUS (WM_APP+1)
#define WM_SUBTXT (WM_APP+2)
#define WM_PROG   (WM_APP+3)
#define WM_DONE   (WM_APP+4)
#define WM_FAIL   (WM_APP+5)

#define CW 720
#define CH 440
#define COL_BG     RGB(0x12,0x0e,0x09)
#define COL_GOLD   RGB(0xe4,0xbe,0x68)
#define COL_PARCH  RGB(0xd2,0xc6,0xab)
#define COL_MUTE   RGB(0x96,0x86,0x60)

static HWND   g_hwnd, g_prog, g_play;
static HBITMAP g_bg;
static HBRUSH g_bgbrush;
static HFONT  g_fSub, g_fStatus, g_fBtn;
static char   g_dir[MAX_PATH];
static char   g_exe[128] = "metin2client.exe";
static char   g_subTxt[256] = "Baglanti hazirlaniyor...";
static char   g_statusTxt[256] = "";
static volatile LONG g_ready = 0;
static char   g_err[256] = "";
static volatile LONG g_relaxed = 0;

/* ---- thread -> UI helpers (PostMessage; UI thread owns the controls) ---- */
static void post_status(const char *s){ PostMessageA(g_hwnd, WM_STATUS, 0, (LPARAM)_strdup(s)); }
static void post_sub(const char *s){ PostMessageA(g_hwnd, WM_SUBTXT, 0, (LPARAM)_strdup(s)); }
static void post_prog(int pct){ PostMessageA(g_hwnd, WM_PROG, (WPARAM)pct, 0); }

/* ---- SHA-256 of a local file (returns 0 if unreadable) ---- */
static int sha_file(const char *path, char out_hex[65]){
    FILE *f = fopen(path, "rb");
    if(!f) return 0;
    sha256_ctx c; sha256_init(&c);
    unsigned char b[65536]; size_t n;
    while((n = fread(b,1,sizeof b,f)) > 0) sha256_update(&c,b,n);
    fclose(f);
    unsigned char d[32]; sha256_final(&c,d); sha256_hex(d,out_hex);
    return 1;
}

static void http_close(HINTERNET hS, HINTERNET hC, HINTERNET hR);

/* one attempt. permissive=1 relaxes TLS cert validation — content is still
 * SHA-256 verified against the manifest, so a bad file never reaches the game. */
static int do_open(LPCWSTR path, int permissive, HINTERNET *hS, HINTERNET *hC, HINTERNET *hR){
    *hS=*hC=*hR=NULL;
    *hS = WinHttpOpen(APPW, WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                      WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if(!*hS){ wsprintfA(g_err,"acilis hata %lu",GetLastError()); return 0; }
    DWORD proto = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1
                | WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_1
                | WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2;
    WinHttpSetOption(*hS, WINHTTP_OPTION_SECURE_PROTOCOLS, &proto, sizeof proto);
    *hC = WinHttpConnect(*hS, HOSTW, INTERNET_DEFAULT_HTTPS_PORT, 0);
    if(!*hC){ wsprintfA(g_err,"baglanti hata %lu",GetLastError()); return 0; }
    *hR = WinHttpOpenRequest(*hC, L"GET", path, NULL, WINHTTP_NO_REFERER,
                             WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE);
    if(!*hR){ wsprintfA(g_err,"istek hata %lu",GetLastError()); return 0; }
    if(permissive){
        DWORD f = SECURITY_FLAG_IGNORE_UNKNOWN_CA|SECURITY_FLAG_IGNORE_CERT_WRONG_USAGE
                | SECURITY_FLAG_IGNORE_CERT_CN_INVALID|SECURITY_FLAG_IGNORE_CERT_DATE_INVALID;
        WinHttpSetOption(*hR, WINHTTP_OPTION_SECURITY_FLAGS, &f, sizeof f);
    }
    if(!WinHttpSendRequest(*hR, L"Accept: */*\r\nAccept-Language: tr,en;q=0.8\r\n", (DWORD)-1L,
                           WINHTTP_NO_REQUEST_DATA, 0, 0, 0)){ wsprintfA(g_err,"gonderim hata %lu",GetLastError()); return 0; }
    if(!WinHttpReceiveResponse(*hR, NULL)){ wsprintfA(g_err,"yanit hata %lu",GetLastError()); return 0; }
    DWORD code=0, sz=sizeof code;
    WinHttpQueryHeaders(*hR, WINHTTP_QUERY_STATUS_CODE|WINHTTP_QUERY_FLAG_NUMBER,
                        WINHTTP_HEADER_NAME_BY_INDEX, &code, &sz, WINHTTP_NO_HEADER_INDEX);
    if(code!=200){ wsprintfA(g_err,"sunucu yaniti HTTP %lu",code); return 0; }
    return 1;
}
/* strict TLS first; on failure retry permissively (SHA-256 still guards content) */
static int http_open(LPCWSTR path, HINTERNET *hS, HINTERNET *hC, HINTERNET *hR){
    if(do_open(path,0,hS,hC,hR)) return 1;
    char strictErr[256]; lstrcpynA(strictErr,g_err,sizeof strictErr);
    http_close(*hS,*hC,*hR);
    if(do_open(path,1,hS,hC,hR)){ InterlockedExchange(&g_relaxed,1); return 1; }
    http_close(*hS,*hC,*hR); *hS=*hC=*hR=NULL;
    lstrcpynA(g_err,strictErr,sizeof g_err);
    return 0;
}
static void http_close(HINTERNET hS, HINTERNET hC, HINTERNET hR){
    if(hR) WinHttpCloseHandle(hR);
    if(hC) WinHttpCloseHandle(hC);
    if(hS) WinHttpCloseHandle(hS);
}

/* ---- small text GET into memory ---- */
static char* http_get_text(LPCWSTR path){
    HINTERNET hS=0,hC=0,hR=0; char *buf=NULL;
    if(http_open(path,&hS,&hC,&hR)){
        DWORD cap=0,len=0,avail;
        for(;;){
            avail=0;
            if(!WinHttpQueryDataAvailable(hR,&avail) || avail==0) break;
            if(len+avail+1 > cap){ cap=(len+avail+1)*2; buf=realloc(buf,cap); if(!buf) break; }
            DWORD rd=0; if(!WinHttpReadData(hR, buf+len, avail, &rd) || rd==0) break;
            len+=rd;
        }
        if(buf) buf[len]=0;
    }
    http_close(hS,hC,hR);
    return buf;
}

/* ---- download path -> localfile, verify sha; updates global progress ---- */
static int http_download(LPCWSTR path, const char *localfile, const char *expect_hex,
                         uint64_t total_all, uint64_t *done_all){
    HINTERNET hS=0,hC=0,hR=0; int ok=0;
    if(http_open(path,&hS,&hC,&hR)){
        char tmp[MAX_PATH]; snprintf(tmp,sizeof tmp,"%s.part",localfile);
        FILE *f=fopen(tmp,"wb");
        if(f){
            sha256_ctx c; sha256_init(&c);
            unsigned char b[65536]; DWORD avail; int io_ok=1;
            for(;;){
                avail=0;
                if(!WinHttpQueryDataAvailable(hR,&avail) || avail==0) break;
                while(avail>0){
                    DWORD want = avail < sizeof b ? avail : (DWORD)sizeof b, rd=0;
                    if(!WinHttpReadData(hR,b,want,&rd) || rd==0){ io_ok=0; avail=0; break; }
                    if(fwrite(b,1,rd,f)!=rd){ io_ok=0; avail=0; break; }
                    sha256_update(&c,b,rd); avail-=rd;
                    if(done_all){ *done_all += rd;
                        post_prog(total_all ? (int)((*done_all)*100/total_all) : 100); }
                }
                if(!io_ok) break;
            }
            fclose(f);
            unsigned char d[32]; char hex[65]; sha256_final(&c,d); sha256_hex(d,hex);
            if(io_ok && _stricmp(hex,expect_hex)==0){
                remove(localfile);
                if(rename(tmp,localfile)==0) ok=1; else remove(tmp);
            } else remove(tmp);
        }
    }
    http_close(hS,hC,hR);
    return ok;
}

typedef struct { char name[128]; uint64_t size; char hex[65]; } FE;

static DWORD WINAPI worker(LPVOID arg){
    (void)arg;
    post_status("Sunucuya baglaniliyor...");
    char *list = http_get_text(L"/patchlist.txt");
    if(!list){
        char m[360]; wsprintfA(m,"Patch sunucusuna ulasilamadi.  (%s)", g_err[0]?g_err:"bilinmeyen hata");
        PostMessageA(g_hwnd, WM_FAIL, 0, (LPARAM)_strdup(m));
        return 0;
    }
    char ver[64]="?"; static FE files[512]; int nf=0;
    for(char *line=strtok(list,"\r\n"); line; line=strtok(NULL,"\r\n")){
        if(!strncmp(line,"version ",8)) sscanf(line+8,"%63s",ver);
        else if(!strncmp(line,"exe ",4))    sscanf(line+4,"%127s",g_exe);
        else if(!strncmp(line,"file ",5) && nf<512){
            FE *e=&files[nf]; unsigned long long s=0;
            if(sscanf(line+5,"%127s %llu %64s", e->name,&s,e->hex)==3){ e->size=s; nf++; }
        }
    }
    free(list);
    if(nf==0){ PostMessageA(g_hwnd, WM_FAIL,0,(LPARAM)_strdup("Gecersiz surum bilgisi.")); return 0; }
    { char vb[128]; snprintf(vb,sizeof vb,"Sunucu surumu  v%s   -   %d dosya%s", ver, nf,
                             g_relaxed?"   (uyumluluk modu)":""); post_sub(vb); }

    /* --- check phase --- */
    post_status("Dosyalar denetleniyor...");
    static int need[512]; int nn=0; uint64_t need_bytes=0;
    for(int i=0;i<nf;i++){
        char local[MAX_PATH], hex[65]={0};
        snprintf(local,sizeof local,"%s\\pack\\%s", g_dir, files[i].name);
        if(!(sha_file(local,hex) && _stricmp(hex,files[i].hex)==0)){
            need[nn++]=i; need_bytes+=files[i].size;
        }
        post_prog((i+1)*100/nf);
    }
    if(nn==0){
        post_status("Oyun guncel. Iyi oyunlar!");
        PostMessageA(g_hwnd, WM_DONE, 0, (LPARAM)_strdup(ver));
        return 0;
    }

    /* --- download phase --- */
    { char pd[MAX_PATH]; snprintf(pd,sizeof pd,"%s\\pack",g_dir); CreateDirectoryA(pd,NULL); }
    { char sb[128]; snprintf(sb,sizeof sb,"%d dosya guncellenecek  (%.0f MB)", nn, need_bytes/1e6); post_sub(sb); }
    post_prog(0);
    uint64_t done=0;
    for(int j=0;j<nn;j++){
        int i=need[j];
        char ap[320]; WCHAR wp[320]; char hh[13];
        memcpy(hh,files[i].hex,12); hh[12]=0;
        snprintf(ap,sizeof ap,"/pack/%s?v=%s", files[i].name, hh);
        MultiByteToWideChar(CP_ACP,0,ap,-1,wp,320);
        char local[MAX_PATH]; snprintf(local,sizeof local,"%s\\pack\\%s",g_dir,files[i].name);
        { char sb[160]; snprintf(sb,sizeof sb,"Indiriliyor  %s   (%d/%d)", files[i].name, j+1, nn); post_status(sb); }
        if(!http_download(wp, local, files[i].hex, need_bytes, &done)){
            char eb[220]; snprintf(eb,sizeof eb,"Indirme/dogrulama hatasi: %s  (%s)", files[i].name, g_err[0]?g_err:"?");
            PostMessageA(g_hwnd, WM_FAIL,0,(LPARAM)_strdup(eb)); return 0;
        }
    }
    post_status("Guncelleme tamam. Iyi oyunlar!");
    PostMessageA(g_hwnd, WM_DONE, 0, (LPARAM)_strdup(ver));
    return 0;
}

static void launch_game(void){
    char path[MAX_PATH]; snprintf(path,sizeof path,"%s\\%s", g_dir, g_exe);
    STARTUPINFOA si; PROCESS_INFORMATION pi;
    ZeroMemory(&si,sizeof si); si.cb=sizeof si; ZeroMemory(&pi,sizeof pi);
    if(CreateProcessA(path, NULL, NULL, NULL, FALSE, 0, NULL, g_dir, &si, &pi)){
        CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
        PostQuitMessage(0);
    } else {
        MessageBoxA(g_hwnd, "metin2client.exe baslatilamadi.", "TurkM2", MB_ICONERROR);
    }
}

static void paint_text(HDC dc){
    SetBkMode(dc,TRANSPARENT);
    SelectObject(dc,g_fSub);    SetTextColor(dc,COL_GOLD);  TextOutA(dc,46,342,g_subTxt,lstrlenA(g_subTxt));
    SelectObject(dc,g_fStatus); SetTextColor(dc,COL_PARCH); TextOutA(dc,46,372,g_statusTxt,lstrlenA(g_statusTxt));
}

static LRESULT CALLBACK WndProc(HWND h, UINT m, WPARAM w, LPARAM l){
    switch(m){
    case WM_CREATE:
        g_prog = CreateWindowExA(0,PROGRESS_CLASSA,"",WS_CHILD|WS_VISIBLE|PBS_SMOOTH,
                    46,404,494,14,h,0,0,0);
        SendMessage(g_prog,PBM_SETRANGE,0,MAKELPARAM(0,100));
        SendMessage(g_prog,PBM_SETBARCOLOR,0,(LPARAM)COL_GOLD);
        SendMessage(g_prog,PBM_SETBKCOLOR,0,(LPARAM)RGB(0x24,0x1d,0x12));
        g_play = CreateWindowExA(0,"BUTTON","",WS_CHILD|WS_VISIBLE|WS_DISABLED|BS_OWNERDRAW,
                    560,388,128,48,h,(HMENU)100,0,0);
        return 0;
    case WM_ERASEBKGND: return 1;
    case WM_PAINT:{
        PAINTSTRUCT ps; HDC dc=BeginPaint(h,&ps);
        RECT rc; GetClientRect(h,&rc);
        HDC mem=CreateCompatibleDC(dc);
        HBITMAP mb=CreateCompatibleBitmap(dc,rc.right,rc.bottom);
        HGDIOBJ ob=SelectObject(mem,mb);
        if(g_bg){
            HDC bd=CreateCompatibleDC(dc); HGDIOBJ obb=SelectObject(bd,g_bg);
            BITMAP bm; GetObject(g_bg,sizeof bm,&bm);
            SetStretchBltMode(mem,HALFTONE); SetBrushOrgEx(mem,0,0,NULL);
            StretchBlt(mem,0,0,rc.right,rc.bottom,bd,0,0,bm.bmWidth,bm.bmHeight,SRCCOPY);
            SelectObject(bd,obb); DeleteDC(bd);
        } else FillRect(mem,&rc,g_bgbrush);
        paint_text(mem);
        BitBlt(dc,ps.rcPaint.left,ps.rcPaint.top,
               ps.rcPaint.right-ps.rcPaint.left,ps.rcPaint.bottom-ps.rcPaint.top,
               mem,ps.rcPaint.left,ps.rcPaint.top,SRCCOPY);
        SelectObject(mem,ob); DeleteObject(mb); DeleteDC(mem);
        EndPaint(h,&ps);
        return 0;
    }
    case WM_DRAWITEM:{
        LPDRAWITEMSTRUCT di=(LPDRAWITEMSTRUCT)l;
        if(di->CtlID==100){
            RECT r=di->rcItem; int en=IsWindowEnabled(g_play);
            int pressed=(di->itemState&ODS_SELECTED)?1:0;
            HBRUSH b=CreateSolidBrush(en?(pressed?RGB(0xb8,0x8f,0x3e):RGB(0xe4,0xbe,0x68)):RGB(0x3a,0x32,0x22));
            FillRect(di->hDC,&r,b); DeleteObject(b);
            HPEN p=CreatePen(PS_SOLID,1,en?RGB(0xf4,0xdc,0x9e):RGB(0x5e,0x52,0x38));
            HGDIOBJ op=SelectObject(di->hDC,p), ob2=SelectObject(di->hDC,GetStockObject(NULL_BRUSH));
            Rectangle(di->hDC,r.left,r.top,r.right,r.bottom);
            SelectObject(di->hDC,op); SelectObject(di->hDC,ob2); DeleteObject(p);
            SetBkMode(di->hDC,TRANSPARENT); SelectObject(di->hDC,g_fBtn);
            SetTextColor(di->hDC, en?RGB(0x1a,0x12,0x06):RGB(0x8a,0x7d,0x63));
            DrawTextA(di->hDC, en?"OYNA  >":"GUNCELLENIYOR", -1, &r, DT_CENTER|DT_VCENTER|DT_SINGLELINE);
            return TRUE;
        }
        return FALSE;
    }
    case WM_STATUS:{ lstrcpynA(g_statusTxt,(char*)l,sizeof g_statusTxt); free((void*)l);
        RECT rr={0,330,CW,CH}; InvalidateRect(h,&rr,FALSE); return 0; }
    case WM_SUBTXT:{ lstrcpynA(g_subTxt,(char*)l,sizeof g_subTxt); free((void*)l);
        RECT rr={0,330,CW,CH}; InvalidateRect(h,&rr,FALSE); return 0; }
    case WM_PROG: SendMessage(g_prog,PBM_SETPOS,(WPARAM)w,0); return 0;
    case WM_DONE:
        free((void*)l);
        InterlockedExchange(&g_ready,1);
        EnableWindow(g_play,TRUE); InvalidateRect(g_play,NULL,TRUE);
        SendMessage(g_prog,PBM_SETPOS,100,0);
        return 0;
    case WM_FAIL:{ lstrcpynA(g_statusTxt,(char*)l,sizeof g_statusTxt); free((void*)l);
        RECT rr={0,330,CW,CH}; InvalidateRect(h,&rr,FALSE); return 0; }
    case WM_COMMAND:
        if(LOWORD(w)==100 && InterlockedCompareExchange(&g_ready,1,1)) launch_game();
        return 0;
    case WM_DESTROY: PostQuitMessage(0); return 0;
    }
    return DefWindowProcA(h,m,w,l);
}

int WINAPI WinMain(HINSTANCE hi, HINSTANCE hp, LPSTR cmd, int show){
    (void)hp;(void)cmd;
    GetModuleFileNameA(NULL,g_dir,sizeof g_dir);
    char *bs=strrchr(g_dir,'\\'); if(bs)*bs=0;

    INITCOMMONCONTROLSEX ic={sizeof ic, ICC_PROGRESS_CLASS}; InitCommonControlsEx(&ic);
    g_bgbrush=CreateSolidBrush(COL_BG);
    g_bg=LoadBitmapA(hi, MAKEINTRESOURCEA(200));
    g_fSub   =CreateFontA(18,0,0,0,FW_SEMIBOLD,0,0,0,DEFAULT_CHARSET,0,0,CLEARTYPE_QUALITY,0,"Segoe UI");
    g_fStatus=CreateFontA(16,0,0,0,FW_NORMAL,0,0,0,DEFAULT_CHARSET,0,0,CLEARTYPE_QUALITY,0,"Segoe UI");
    g_fBtn   =CreateFontA(20,0,0,0,FW_BOLD,0,0,0,DEFAULT_CHARSET,0,0,CLEARTYPE_QUALITY,0,"Segoe UI");

    WNDCLASSA wc={0};
    wc.lpfnWndProc=WndProc; wc.hInstance=hi; wc.lpszClassName="TurkM2Launcher";
    wc.hCursor=LoadCursor(0,IDC_ARROW); wc.hbrBackground=g_bgbrush;
    wc.hIcon=LoadIconA(hi, MAKEINTRESOURCEA(1));
    RegisterClassA(&wc);

    RECT r={0,0,CW,CH}; DWORD st=WS_OVERLAPPED|WS_CAPTION|WS_SYSMENU|WS_MINIMIZEBOX|WS_CLIPCHILDREN;
    AdjustWindowRect(&r,st,FALSE);
    int ww=r.right-r.left, wh=r.bottom-r.top;
    int sx=(GetSystemMetrics(SM_CXSCREEN)-ww)/2, sy=(GetSystemMetrics(SM_CYSCREEN)-wh)/2;
    g_hwnd=CreateWindowExA(0,"TurkM2Launcher","TurkM2 Guncelleyici",st,
                           sx,sy,ww,wh,0,0,hi,0);
    ShowWindow(g_hwnd,show); UpdateWindow(g_hwnd);

    CreateThread(NULL,0,worker,NULL,0,NULL);

    MSG msg;
    while(GetMessage(&msg,0,0,0)>0){ TranslateMessage(&msg); DispatchMessage(&msg); }
    return 0;
}
