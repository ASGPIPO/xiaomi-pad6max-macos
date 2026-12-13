/* yudi-probe-v21.c -- strictly read-only UEFI probe v2.1 (offline, 2026-12-11)
 * v2.1 additions, ALL read-only (batch2; anything needing a write was not
 * added): FDT config-table base, boot_cpuid_phys, memreserve block, full
 * /reserved-memory walk (reg/no-map/reusable/size/alignment/alloc-ranges/
 * label/status/compatible), /chosen linux,initrd-start/end, cpu@ reg cells,
 * memory ddr_* allowlist attrs, mem-reg cap 8->32 with truncation marker,
 * LoadedImage base/size of THIS probe image. Still NOT collected, by design
 * or by impossibility from a UEFI app: entry x0 (config-table FDT base is
 * not x0), ABL load range, allocated addresses of dynamic reserved pools
 * that carry no reg, bootargs content (length only), chip identity, any
 * MMIO, any variable, any block content. Section tags stay [probe-v2/...]
 * so one parser reads v2 and v2.1; the banner names the version.
 * Base: yudi-probe-v2.c 62a5af4f... (18,505 B), unmodified in place.
 *
 * DO NOT BOOT / not approved for any real device.  Offline source + QEMU only.
 * Not derived from v1 text (office channel unavailable this round); written
 * from the v1 coverage spec in unlock-prereq-20261211.txt section 4.
 *
 * Read-only contract (enforced by construction, see report grep evidence):
 *  - Output is ConOut only. No file protocol, no network protocol.
 *  - No runtime variable calls at all (RuntimeServices is never dereferenced).
 *  - BlockIO struct is declared ONLY up to Media: the reset/read/write/flush
 *    members do not exist in this translation unit, so no block content is
 *    read and nothing can be written. Geometry only (see report rationale).
 *  - No ExitBootServices, no image load/start, no protocol install.
 *  - Only BootServices used: GetMemoryMap, LocateHandleBuffer,
 *    HandleProtocol, LocateProtocol, Stall, FreePool (frees the handle
 *    buffer LocateHandleBuffer itself allocated in RAM; not persistent).
 *  - MRS reads only; no MSR, no SMC/HVC, no PSCI calls.
 *  - FDT: bounds-checked summary only. /chosen bootargs CONTENT is never
 *    printed (it can carry device-unique values); only its length.
 *
 * MRS safety design:
 *  UEFI AArch64 applications run at EL1 or EL2 (never EL0), so CurrentEL is
 *  readable. At EL1/EL2, MPIDR_EL1/MIDR_EL1/CNTFRQ_EL0/CNTVCT_EL0 are
 *  architecturally readable, BUT a higher EL can trap some of them
 *  (HCR_EL2.TID* for ID registers at EL1, CNTHCTL_EL2.EL1TVT for the
 *  virtual timer at EL1). There is no in-band way to test trap enables from
 *  the trapped EL, so "cannot trap" is NOT claimed. Mitigation: CurrentEL
 *  is read and printed first, each subsequent MRS is preceded by its own
 *  flushed "MRS try <name>" line, so a video log shows exactly which read
 *  hung/trapped instead of losing the whole run silently. CNTVCT is read
 *  twice around a Stall to cross-check CNTFRQ plausibility.
 */
#include <stdint.h>
#include <stddef.h>
#include <stdarg.h>

typedef uint64_t UINTN; typedef UINTN EFI_STATUS; typedef void *EFI_HANDLE;
typedef uint16_t CHAR16; typedef uint8_t BOOLEAN;
#define EFI_SUCCESS 0
#define EFI_NOT_READY ((EFI_STATUS)0x8000000000000006ULL)

/* ---------- line emission, counting, checksum, paging ---------- */
static unsigned long g_lines;          /* counted content lines */
static uint32_t g_fnv = 2166136261u;   /* FNV-1a/32 over "line\n" bytes */
static unsigned g_since_page;
#define PAGE_LINES 22
#define PAGE_TIMEOUT_MS 10000

#ifndef PROBE_HOST_TEST
typedef struct EFI_SYSTEM_TABLE EFI_SYSTEM_TABLE;
static EFI_SYSTEM_TABLE *g_st;
static void conout_ascii(const char *s);
static void page_pause(void);
#else
#include <stdio.h>
static void conout_ascii(const char *s){ fputs(s,stdout); }
static void page_pause(void){ }
#endif

static void emit_raw(const char *line){ /* counted line, no trailing \n in arg */
  const unsigned char *p=(const unsigned char*)line;
  for(;*p;p++){ g_fnv^=*p; g_fnv*=16777619u; }
  g_fnv^=(unsigned char)'\n'; g_fnv*=16777619u;
  g_lines++; conout_ascii(line); conout_ascii("\r\n");
  if(++g_since_page>=PAGE_LINES){ g_since_page=0; page_pause(); }
}
/* tiny formatter: %s %d %u %x (32-bit) %U %X (64-bit) %% ; no width specs */
static char *put_u(char *o,char *end,uint64_t v,unsigned base,int upper){
  char tmp[32]; int n=0; const char *d=upper?"0123456789ABCDEF":"0123456789abcdef";
  if(!v) tmp[n++]='0'; while(v){ tmp[n++]=d[v%base]; v/=base; }
  while(n&&o<end) *o++=tmp[--n]; return o;
}
static void emitf(const char *fmt,...){
  char buf[256]; char *o=buf,*end=buf+sizeof(buf)-1; va_list ap; va_start(ap,fmt);
  for(const char *f=fmt;*f&&o<end;f++){
    if(*f!='%'){ *o++=*f; continue; }
    char c=*++f;
    if(c=='s'){ const char *s=va_arg(ap,const char*); if(!s)s="(null)";
      while(*s&&o<end)*o++=*s++; }
    else if(c=='d'){ int v=va_arg(ap,int); if(v<0&&o<end){*o++='-'; v=-v;}
      o=put_u(o,end,(uint64_t)(unsigned)v,10,0); }
    else if(c=='u') o=put_u(o,end,va_arg(ap,unsigned),10,0);
    else if(c=='x') o=put_u(o,end,va_arg(ap,unsigned),16,0);
    else if(c=='U') o=put_u(o,end,va_arg(ap,uint64_t),10,0);
    else if(c=='X') o=put_u(o,end,va_arg(ap,uint64_t),16,0);
    else if(o<end) *o++=c;
  }
  *o=0; va_end(ap); emit_raw(buf);
}
static int s_eq(const char *a,const char *b){ while(*a&&*a==*b){a++;b++;} return *a==*b; }
static int s_prefix(const char *s,const char *p){ while(*p){ if(*s++!=*p++) return 0; } return 1; }

/* ---------- FDT summary (bounds-checked; shared with host test) ---------- */
static uint32_t be32(const uint8_t *p){ return ((uint32_t)p[0]<<24)|((uint32_t)p[1]<<16)|((uint32_t)p[2]<<8)|p[3]; }
static uint64_t be64(const uint8_t *p){ return ((uint64_t)be32(p)<<32)|be32(p+4); }
static uint64_t cells_v(const uint8_t *v,uint32_t n){ uint64_t x=0;
  for(uint32_t i=0;i<n;i++) x=(x<<32)|be32(v+i*4); return x; }
static void san(char *buf,uint32_t cap,const uint8_t *s,uint32_t len){
  uint32_t n=0; for(uint32_t i=0;i<len&&s[i]&&n+1<cap;i++){ uint8_t c=s[i];
    buf[n++]=(c>0x20&&c<0x7f)?(char)c:'.'; } buf[n]=0; if(!n){buf[0]='.';buf[1]=0;} }
static void print_sanitized(const char *label,const uint8_t *s,uint32_t len){
  char buf[97]; uint32_t n=0;
  for(uint32_t i=0;i<len&&s[i]&&n<96;i++){ uint8_t c=s[i];
    buf[n++]=(c>=0x20&&c<0x7f)?(char)c:'.'; }
  buf[n]=0; emitf("%s %s",label,buf);
}
static void fdt_summary(const uint8_t *f,uint64_t base,int base_known){
  if(!f){ emitf("FDT absent"); return; }
  if(be32(f)!=0xd00dfeedu){ emitf("FDT bad-magic 0x%x",be32(f));
    if(base_known) emitf("FDT base=0x%X",base); else emitf("FDT base unavailable-host"); return; }
  uint32_t total=be32(f+4), off_s=be32(f+8), off_str=be32(f+12),
           ver=be32(f+20), sz_str=be32(f+32), sz_s=be32(f+36);
  emitf("FDT total=%u ver=%u struct_off=%u struct_sz=%u strings_off=%u strings_sz=%u",
        total,ver,off_s,sz_s,off_str,sz_str);
  if(base_known) emitf("FDT base=0x%X",base); else emitf("FDT base unavailable-host");
  if(total<40||total>16u*1024*1024||off_s>total||sz_s>total-off_s||
     off_str>total||sz_str>total-off_str){ emitf("FDT bounds FAIL, not walked"); return; }
  emitf("FDT boot_cpuid_phys=0x%x",be32(f+28));
  unsigned memrsv_n=0; int memrsv_trunc=0;
  { uint32_t off_r=be32(f+16); /* memreserve block: be64 addr/size pairs */
    if(off_r>=40&&off_r<total) for(uint32_t o=off_r;o+16<=total;o+=16){
      uint64_t a=be64(f+o),z=be64(f+o+8); if(!a&&!z) break;
      if(memrsv_n>=64){ memrsv_trunc=1; break; }
      emitf("FDT memrsv base=0x%X size=0x%X",a,z); memrsv_n++; }
    if(memrsv_trunc) emitf("FDT memrsv truncated cap=64"); }
  const uint8_t *p=f+off_s,*send=p+sz_s,*strs=f+off_str;
  const char *stack[16]; int depth=0;
  unsigned nodes=0,cpu_nodes=0,mem_nodes=0,psci=0,cpu_enable=0; int bad=0;
  uint32_t ac=2,sc=2,rac=0,rsc=0;
  unsigned rsv_nodes=0,rsv_regs=0,cpu_regs=0,initrd_seen=0; int rsv_cur=-1;
  while(p+4<=send){
    uint32_t tok=be32(p); p+=4;
    if(tok==9) break;                                   /* END */
    if(tok==4) continue;                                /* NOP */
    if(tok==2){ if(depth>0)depth--; continue; }         /* END_NODE */
    if(tok==1){                                         /* BEGIN_NODE */
      const char *name=(const char*)p; uint32_t n=0;
      while(p+n<send&&p[n]) n++;
      if(p+n>=send){ bad=1; break; }
      p+= (n+4)&~3u;
      if(depth<16) stack[depth]=name;
      depth++; nodes++;
      if(depth>=2&&s_eq(stack[depth-2],"cpus")&&s_prefix(name,"cpu@")) cpu_nodes++;
      if(s_prefix(name,"memory@")||s_eq(name,"memory")) mem_nodes++;
      if(s_eq(name,"psci")) psci++;
      if(depth>=2&&depth<=16&&s_eq(stack[depth-2],"reserved-memory")){
        char nb[80]; san(nb,sizeof nb,(const uint8_t*)name,n);
        rsv_cur=(int)rsv_nodes++; emitf("FDT rsv-node %u %s",(unsigned)rsv_cur,nb); }
      continue;
    }
    if(tok==3){                                         /* PROP */
      if(p+8>send){ bad=1; break; }
      uint32_t len=be32(p), nameoff=be32(p+4); p+=8;
      if(len> (uint32_t)(send-p)||nameoff>=sz_str){ bad=1; break; }
      const char *pn=(const char*)(strs+nameoff);
      /* string must terminate inside strings block */
      uint32_t k=nameoff; while(k<sz_str&&strs[k]) k++;
      if(k>=sz_str){ bad=1; break; }
      const uint8_t *v=p; p+= (len+3)&~3u;
      const char *node = depth>0&&depth<=16?stack[depth-1]:"";
      if(depth==1&&s_eq(pn,"model")) print_sanitized("FDT model",v,len);
      else if(depth==1&&s_eq(pn,"compatible")) print_sanitized("FDT compatible[0]",v,len);
      else if(depth==1&&s_eq(pn,"#address-cells")&&len>=4){ ac=be32(v); emitf("FDT #address-cells=%u",ac); }
      else if(depth==1&&s_eq(pn,"#size-cells")&&len>=4){ sc=be32(v); emitf("FDT #size-cells=%u",sc); }
      else if(s_eq(node,"reserved-memory")&&s_eq(pn,"#address-cells")&&len>=4) rac=be32(v);
      else if(s_eq(node,"reserved-memory")&&s_eq(pn,"#size-cells")&&len>=4) rsc=be32(v);
      else if(depth>=2&&depth<=16&&s_eq(stack[depth-2],"reserved-memory")&&rsv_cur>=0){
        uint32_t a=rac?rac:ac, s2=rsc?rsc:sc; char sb[80];
        if((s_eq(pn,"reg")||s_eq(pn,"alloc-ranges"))&&a>=1&&a<=2&&s2>=1&&s2<=2){
          uint32_t e=(a+s2)*4;
          for(uint32_t i=0;i+e<=len;i+=e){
            emitf("FDT rsv %u %s base=0x%X size=0x%X",(unsigned)rsv_cur,
                  s_eq(pn,"reg")?"reg":"alloc",cells_v(v+i,a),cells_v(v+i+a*4,s2));
            if(s_eq(pn,"reg")) rsv_regs++; } }
        else if(s_eq(pn,"no-map")||s_eq(pn,"reusable"))
          emitf("FDT rsv %u flag %s",(unsigned)rsv_cur,pn);
        else if((s_eq(pn,"size")||s_eq(pn,"alignment"))&&len>=4&&len<=8)
          emitf("FDT rsv %u %s=0x%X",(unsigned)rsv_cur,pn,cells_v(v,len/4));
        else if(s_eq(pn,"label")||s_eq(pn,"status")||s_eq(pn,"compatible")){
          san(sb,sizeof sb,v,len);
          emitf("FDT rsv %u %s %s",(unsigned)rsv_cur,s_eq(pn,"compatible")?"compatible0":pn,sb); }
        /* other reserved props (phandle etc.) deliberately not emitted */
      }
      else if(s_eq(node,"chosen")&&(s_eq(pn,"linux,initrd-start")||s_eq(pn,"linux,initrd-end")||
               s_eq(pn,"initrd-start")||s_eq(pn,"initrd-end"))&&len>=4&&len<=8){
        int is_start=s_eq(pn,"linux,initrd-start")||s_eq(pn,"initrd-start");
        initrd_seen|=is_start?1u:2u;
        emitf("FDT chosen initrd-%s=0x%X",is_start?"start":"end",cells_v(v,len/4)); }
      else if(s_prefix(node,"cpu@")&&s_eq(pn,"reg")&&len>=4){
        char nb[40]; san(nb,sizeof nb,(const uint8_t*)node,39); cpu_regs++;
        emitf("FDT cpu-reg %s len=%u v0=0x%x v1=0x%x",nb,len,be32(v),len>=8?be32(v+4):0); }
      else if((s_prefix(node,"memory@")||s_eq(node,"memory"))&&len==4&&
               (s_eq(pn,"ddr_manufacturer_id")||s_eq(pn,"ddr_device_type")||s_eq(pn,"ddr_size")))
        emitf("FDT mem-attr %s=0x%x",pn,be32(v));
      else if(s_eq(node,"chosen")&&s_eq(pn,"bootargs"))
        emitf("FDT chosen/bootargs present len=%u (content withheld)",len);
      else if(s_eq(node,"psci")&&(s_eq(pn,"compatible")||s_eq(pn,"method")))
        print_sanitized(s_eq(pn,"method")?"FDT psci/method":"FDT psci/compatible[0]",v,len);
      else if(s_prefix(node,"cpu@")&&s_eq(pn,"enable-method")) cpu_enable++;
      else if((s_prefix(node,"memory@")||s_eq(node,"memory"))&&s_eq(pn,"reg")){
        emitf("FDT %s reg_len=%u",node,len);
        if(ac>=1&&ac<=2&&sc>=1&&sc<=2){ uint32_t e=(ac+sc)*4;
          for(uint32_t i=0;i+e<=len&&i<32*e;i+=e){
            uint64_t b=0,z=0; for(uint32_t j=0;j<ac;j++) b=(b<<32)|be32(v+i+j*4);
            for(uint32_t j=0;j<sc;j++) z=(z<<32)|be32(v+i+(ac+j)*4);
            emitf("FDT mem-reg base=0x%X size=0x%X",b,z); }
          if(len/e>32) emitf("FDT mem-reg truncated total_entries=%u",len/e); }
        else emitf("FDT mem-reg unparsed (cells %u/%u)",ac,sc);
      }
      continue;
    }
    bad=1; break;
  }
  emitf("FDT walk nodes=%u cpu_nodes=%u cpu_enable_method=%u memory_nodes=%u psci_nodes=%u %s",
        nodes,cpu_nodes,cpu_enable,mem_nodes,psci,bad?"TRUNCATED/BAD":"ok");
  emitf("FDT ext rsv_nodes=%u rsv_regs=%u memrsv=%u cpu_regs=%u initrd=%s",
        rsv_nodes,rsv_regs,memrsv_n,cpu_regs,
        initrd_seen==3?"both":initrd_seen?"partial":"absent");
}

#ifdef PROBE_HOST_TEST
#include <stdlib.h>
int main(int argc,char **argv){
  emitf("[probe-v2/start] HOST-TEST v2.1 (FDT+checksum logic only)");
  if(argc>1){ FILE *fp=fopen(argv[1],"rb"); if(!fp){ emitf("host: cannot open dtb"); return 2; }
    fseek(fp,0,SEEK_END); long n=ftell(fp); fseek(fp,0,SEEK_SET);
    uint8_t *b=malloc(n); if(fread(b,1,n,fp)!=(size_t)n) return 2; fclose(fp);
    fdt_summary(b,0,0); }
  /* negative: truncated/bad header must be rejected, not walked */
  uint8_t badbuf[64]={0}; badbuf[0]=0xd0;badbuf[1]=0x0d;badbuf[2]=0xfe;badbuf[3]=0xed;
  badbuf[4]=0xff;badbuf[5]=0xff;badbuf[6]=0xff;badbuf[7]=0xff; fdt_summary(badbuf,0,0);
  emitf("[probe-v2/check] lines_before=%U fnv1a32=0x%x",(uint64_t)g_lines,g_fnv);
  emitf("[probe-v2/end]");
  return 0;
}
#else
/* ---------- minimal UEFI definitions (only what is used) ---------- */
typedef struct { uint32_t d1; uint16_t d2,d3; uint8_t d4[8]; } EFI_GUID;
typedef struct { uint64_t Sig; uint32_t Rev,HdrSize,Crc,Res; } EFI_TABLE_HEADER;
typedef struct EFI_SIMPLE_TEXT_OUTPUT {
  void *Reset;
  EFI_STATUS (*OutputString)(struct EFI_SIMPLE_TEXT_OUTPUT*,CHAR16*);
} EFI_SIMPLE_TEXT_OUTPUT;
typedef struct { uint16_t ScanCode; CHAR16 UnicodeChar; } EFI_INPUT_KEY;
typedef struct EFI_SIMPLE_TEXT_INPUT {
  void *Reset;
  EFI_STATUS (*ReadKeyStroke)(struct EFI_SIMPLE_TEXT_INPUT*,EFI_INPUT_KEY*);
  void *WaitForKey;
} EFI_SIMPLE_TEXT_INPUT;
typedef struct {
  EFI_TABLE_HEADER Hdr; void *RaiseTPL,*RestoreTPL,*AllocatePages,*FreePages;
  EFI_STATUS (*GetMemoryMap)(UINTN*,void*,UINTN*,UINTN*,uint32_t*);
  void *AllocatePool;
  EFI_STATUS (*FreePool)(void*);
  void *CreateEvent,*SetTimer,*WaitForEvent,*SignalEvent,*CloseEvent,*CheckEvent;
  void *InstallProtocolInterface,*ReinstallProtocolInterface,*UninstallProtocolInterface;
  EFI_STATUS (*HandleProtocol)(EFI_HANDLE,EFI_GUID*,void**);
  void *Reserved,*RegisterProtocolNotify,*LocateHandle,*LocateDevicePath;
  void *InstallConfigurationTable,*LoadImage,*StartImage,*Exit,*UnloadImage;
  void *ExitBootServices,*GetNextMonotonicCount;
  EFI_STATUS (*Stall)(UINTN);
  void *SetWatchdogTimer,*ConnectController,*DisconnectController;
  void *OpenProtocol,*CloseProtocol,*OpenProtocolInformation,*ProtocolsPerHandle;
  EFI_STATUS (*LocateHandleBuffer)(int,EFI_GUID*,void*,UINTN*,EFI_HANDLE**);
  EFI_STATUS (*LocateProtocol)(EFI_GUID*,void*,void**);
} EFI_BOOT_SERVICES;
typedef struct { EFI_GUID VendorGuid; void *VendorTable; } EFI_CONFIGURATION_TABLE;
struct EFI_SYSTEM_TABLE {
  EFI_TABLE_HEADER Hdr; CHAR16 *FirmwareVendor; uint32_t FirmwareRevision;
  EFI_HANDLE ConsoleInHandle; EFI_SIMPLE_TEXT_INPUT *ConIn;
  EFI_HANDLE ConsoleOutHandle; EFI_SIMPLE_TEXT_OUTPUT *ConOut;
  EFI_HANDLE StandardErrorHandle; void *StdErr,*RuntimeServices;
  EFI_BOOT_SERVICES *BootServices; UINTN NumberOfTableEntries;
  EFI_CONFIGURATION_TABLE *ConfigurationTable;
};
typedef struct { uint32_t Version,H,V,PixelFormat; uint32_t Masks[4]; uint32_t PixelsPerScanLine; } GOP_INFO;
typedef struct { uint32_t MaxMode,Mode; GOP_INFO *Info; UINTN SizeOfInfo;
                 uint64_t FrameBufferBase; UINTN FrameBufferSize; } GOP_MODE;
typedef struct { void *QueryMode,*SetMode,*Blt; GOP_MODE *Mode; } GOP;
typedef struct { uint32_t MediaId; BOOLEAN RemovableMedia,MediaPresent,
                 LogicalPartition,ReadOnly,WriteCaching;
                 uint32_t BlockSize,IoAlign; uint64_t LastBlock;
                 uint64_t LowestAlignedLba; uint32_t LogicalBlocksPerPhysicalBlock;
                 uint32_t OptimalTransferLengthGranularity; } BLOCK_IO_MEDIA;
/* Deliberately truncated: no function members exist in this unit. */
typedef struct { uint64_t Revision; BLOCK_IO_MEDIA *Media; } BLOCK_IO;
typedef struct MP_SERVICES {
  EFI_STATUS (*GetNumberOfProcessors)(struct MP_SERVICES*,UINTN*,UINTN*);
} MP_SERVICES; /* truncated: no AP startup members declared */

static EFI_GUID g_fdt ={0xB1B621D5,0xF19C,0x41A5,{0x83,0x0B,0xD9,0xD8,0x32,0xDC,0xDA,0x21}};
static EFI_GUID g_acpi={0x8868E871,0xE4F1,0x11D3,{0xBC,0x22,0x00,0x80,0xC7,0x3C,0x88,0x81}};
static EFI_GUID g_gop ={0x9042A9DE,0x23DC,0x4A38,{0x96,0xFB,0x7A,0xDE,0xD0,0x80,0x51,0x6A}};
static EFI_GUID g_bio ={0x964E5B21,0x6459,0x11D2,{0x8E,0x39,0x00,0xA0,0xC9,0x69,0x72,0x3B}};
typedef struct { uint32_t Revision; EFI_HANDLE ParentHandle; void *SystemTable;
  EFI_HANDLE DeviceHandle; void *FilePath; void *Reserved;
  uint32_t LoadOptionsSize; void *LoadOptions; void *ImageBase;
  uint64_t ImageSize; uint32_t ImageCodeType; uint32_t ImageDataType; void *Unload;
} LOADED_IMAGE; /* pinned MdePkg/Include/Protocol/LoadedImage.h layout */
static EFI_GUID g_li  ={0x5B1B31A1,0x9562,0x11D2,{0x8E,0x3F,0x00,0xA0,0xC9,0x69,0x72,0x3B}};
static EFI_GUID g_mp  ={0x3FDDA605,0xA76E,0x4F46,{0xAD,0x99,0x12,0xF4,0x53,0x1B,0x3D,0x08}};
static int guid_eq(const EFI_GUID*a,const EFI_GUID*b){
  const uint8_t *x=(const uint8_t*)a,*y=(const uint8_t*)b;
  for(int i=0;i<16;i++) if(x[i]!=y[i]) return 0; return 1; }

static void conout_ascii(const char *s){
  CHAR16 buf[300]; UINTN n=0;
  while(s[n]&&n<299){ buf[n]=(CHAR16)(uint8_t)s[n]; n++; } buf[n]=0;
  if(g_st&&g_st->ConOut) g_st->ConOut->OutputString(g_st->ConOut,buf);
}
static void page_pause(void){ /* key = continue; timeout = auto-continue */
  conout_ascii("-- page: press any key (auto in 10s) --\r\n");
  for(int ms=0;ms<PAGE_TIMEOUT_MS;ms+=100){
    EFI_INPUT_KEY k;
    if(g_st->ConIn&&g_st->ConIn->ReadKeyStroke(g_st->ConIn,&k)==EFI_SUCCESS) return;
    g_st->BootServices->Stall(100000);
  }
}
#if defined(__aarch64__)
#define MRS(reg) ({ uint64_t v_; __asm__ volatile("mrs %0," reg : "=r"(v_)); v_; })
#endif

static uint8_t g_map[128*1024];
EFI_STATUS EfiMain(EFI_HANDLE image, EFI_SYSTEM_TABLE *st){
  g_st=st; EFI_BOOT_SERVICES *bs=st->BootServices;
  emitf("[probe-v2/start] yudi read-only probe v2.1 (offline draft)");
  emitf("firmware_rev=0x%x config_tables=%U",st->FirmwareRevision,(uint64_t)st->NumberOfTableEntries);

#if defined(__aarch64__)
  emitf("MRS try CurrentEL");
  uint64_t el=MRS("CurrentEL");
  emitf("CPU CurrentEL=0x%X EL=%U",el,(el>>2)&3);
  emitf("MRS try MPIDR_EL1");  uint64_t mpidr=MRS("MPIDR_EL1");
  emitf("CPU MPIDR_EL1=0x%X aff0=%U aff1=%U aff2=%U aff3=%U MT=%U U=%U",mpidr,
        mpidr&0xff,(mpidr>>8)&0xff,(mpidr>>16)&0xff,(mpidr>>32)&0xff,(mpidr>>24)&1,(mpidr>>30)&1);
  emitf("MRS try MIDR_EL1");   uint64_t midr=MRS("MIDR_EL1");
  emitf("CPU MIDR_EL1=0x%X impl=0x%X part=0x%X variant=%U rev=%U",midr,
        (midr>>24)&0xff,(midr>>4)&0xfff,(midr>>20)&0xf,midr&0xf);
  emitf("MRS try CNTFRQ_EL0"); uint64_t frq=MRS("CNTFRQ_EL0");
  emitf("CPU CNTFRQ_EL0=%U",frq);
  emitf("MRS try CNTVCT_EL0"); uint64_t t0=MRS("CNTVCT_EL0");
  bs->Stall(100000); /* 100 ms */
  uint64_t t1=MRS("CNTVCT_EL0");
  emitf("CPU CNTVCT t0=%U t1=%U delta_100ms=%U",t0,t1,t1-t0);
#else
  emitf("CPU MRS skipped: not aarch64 build");
#endif

  /* MP protocol: count only, no AP is started */
  MP_SERVICES *mp=0;
  if(bs->LocateProtocol(&g_mp,0,(void**)&mp)==EFI_SUCCESS&&mp){
    UINTN total=0,enabled=0;
    EFI_STATUS s=mp->GetNumberOfProcessors(mp,&total,&enabled);
    emitf("MP GetNumberOfProcessors status=0x%X total=%U enabled=%U",s,(uint64_t)total,(uint64_t)enabled);
  } else emitf("MP protocol absent");

  /* GOP (v1 item) */
  GOP *gop=0;
  if(bs->LocateProtocol(&g_gop,0,(void**)&gop)==EFI_SUCCESS&&gop&&gop->Mode&&gop->Mode->Info){
    GOP_INFO *i=gop->Mode->Info;
    emitf("GOP %ux%u stride_px=%u format=%u%s",i->H,i->V,i->PixelsPerScanLine,i->PixelFormat,
          i->PixelFormat==3?" BltOnly":"");
    emitf("GOP fb_base=0x%X fb_bytes=%U",gop->Mode->FrameBufferBase,(uint64_t)gop->Mode->FrameBufferSize);
  } else emitf("GOP absent");

  /* config tables (v1 present/absent) + FDT summary */
  const uint8_t *fdt=0; int acpi=0;
  for(UINTN i=0;i<st->NumberOfTableEntries;i++){
    if(guid_eq(&st->ConfigurationTable[i].VendorGuid,&g_fdt)) fdt=st->ConfigurationTable[i].VendorTable;
    if(guid_eq(&st->ConfigurationTable[i].VendorGuid,&g_acpi)) acpi=1;
  }
  emitf("TABLE FDT %s ACPI2 %s",fdt?"present":"absent",acpi?"present":"absent");
  fdt_summary(fdt,(uint64_t)(uintptr_t)fdt,fdt!=0);

  /* LoadedImage of THIS probe only (read-only): not the ABL/kernel range */
  LOADED_IMAGE *li=0;
  if(bs->HandleProtocol(image,&g_li,(void**)&li)==EFI_SUCCESS&&li)
    emitf("IMAGE base=0x%X size=%U code_type=%u data_type=%u",
          (uint64_t)(uintptr_t)li->ImageBase,li->ImageSize,li->ImageCodeType,li->ImageDataType);
  else emitf("IMAGE absent");

  /* BlockIO geometry only -- no content read, see header comment */
  UINTN nh=0; EFI_HANDLE *handles=0;
  EFI_STATUS s=bs->LocateHandleBuffer(2 /*ByProtocol*/,&g_bio,0,&nh,&handles);
  emitf("BLOCKIO handles status=0x%X count=%U (geometry only, no content read)",s,(uint64_t)nh);
  if(s==EFI_SUCCESS){
    for(UINTN i=0;i<nh;i++){
      BLOCK_IO *b=0;
      if(bs->HandleProtocol(handles[i],&g_bio,(void**)&b)!=EFI_SUCCESS||!b||!b->Media){
        emitf("B %U no-media",(uint64_t)i); continue; }
      BLOCK_IO_MEDIA *m=b->Media;
      uint64_t bytes=m->MediaPresent?(m->LastBlock+1)*(uint64_t)m->BlockSize:0;
      emitf("B %U id=%u rev=0x%X present=%u removable=%u logical=%u readonly=%u",
            (uint64_t)i,m->MediaId,b->Revision,m->MediaPresent,m->RemovableMedia,
            m->LogicalPartition,m->ReadOnly);
      emitf("B %U block=%u last=%U bytes=%U ioalign=%u", (uint64_t)i,m->BlockSize,
            m->LastBlock,bytes,m->IoAlign);
    }
    bs->FreePool(handles);
  }

  /* memory map (v1 item, now paged) */
  UINTN sz=sizeof(g_map),key=0,dsz=0; uint32_t dver=0;
  s=bs->GetMemoryMap(&sz,g_map,&key,&dsz,&dver);
  emitf("[map/start] status=0x%X bytes=%U desc_sz=%U desc_ver=%u",s,(uint64_t)sz,(uint64_t)dsz,dver);
  if(s==EFI_SUCCESS&&dsz>=40){
    UINTN n=sz/dsz; uint64_t conv=0,largest=0;
    for(UINTN i=0;i<n;i++){
      const uint8_t *d=g_map+i*dsz; uint32_t type;
      uint64_t start,pages,attr;
      __builtin_memcpy(&type,d,4); __builtin_memcpy(&start,d+8,8);
      __builtin_memcpy(&pages,d+24,8); __builtin_memcpy(&attr,d+32,8);
      emitf("M type=%u start=0x%X pages=%U attr=0x%X",type,start,pages,attr);
      if(type==7){ conv+=pages; if(pages>largest)largest=pages; }
    }
    emitf("[map/end] entries=%U conventional_pages=%U largest_conventional_pages=%U",
          (uint64_t)n,conv,largest);
  } else emitf("[map/end] unavailable");

  emitf("[probe-v2/check] lines_before=%U fnv1a32=0x%x",(uint64_t)g_lines,g_fnv);
  emitf("[probe-v2/end]");
  return EFI_SUCCESS; /* return to firmware; nothing was booted or written */
}
#endif
#ifndef PROBE_HOST_TEST
void *memcpy(void *d,const void *s,size_t n){ uint8_t *a=d; const uint8_t *b=s;
  for(size_t i=0;i<n;i++)a[i]=b[i]; return d; }
void *memset(void *d,int c,size_t n){ uint8_t *a=d; for(size_t i=0;i<n;i++)a[i]=(uint8_t)c; return d; }
#endif
