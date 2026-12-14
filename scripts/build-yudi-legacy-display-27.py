#!/usr/bin/env python3
"""yudi-only macOS 27.3 (26C5035r) GopFramebuffer + AppleKeyStoreState + SoftwareAES archive builder.

Derived from UniXNU-sheng/scripts/build-gop-legacy-display-27.py, stripped of all SM8550/sheng-specific
hardware drivers (Adreno 740, Ath12k Wi-Fi, QCA Bluetooth, Iris video, ADSP audio, Wn8030 keyboard,
touch/buttons/USB/Ethernet) so Xiaomi Pad 6 Max 14 (yudi, SM8475) gets clean 2880x1800 GOP scanout,
software AppleKeyStore state, and software IOAESAccelerator (so AppleImage4 does not block IOKit quiet).
"""
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys

from kernel_target import ARCH, IOS_VERSION, TRIPLE, check_object

BUILD = os.environ.get('UNIXNU_IPSW_BUILD') or '26C5035r'
MACOS = os.environ.get('UNIXNU_XNU_TARGET') == 'macosx'
if ARCH != 'arm64e' or IOS_VERSION.split('.')[0] != '27' or (BUILD, MACOS) != ('26C5035r', True):
    raise SystemExit(f'build-yudi-legacy-display-27.py supports arm64e macOS 27.3 (26C5035r), got {ARCH}/{IOS_VERSION}/{BUILD}/macos={MACOS}.')

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'build/native-legacy-display'
OUT.mkdir(parents=True, exist_ok=True)
sys.path.insert(0, str(ROOT / 'kits/XnuPrelink'))

ABI_PATH = Path(__file__).resolve().with_name(f'legacy-display-{BUILD}.json')
abi = json.loads(ABI_PATH.read_text())
BASE = abi.get('base_slots', 168)
slide = int(abi['collection_slide'], 16)
slots = [(int(t, 16), int(d, 16)) for t, d in abi['slots']]
D, R, N = abi['display'], abi['request'], abi.get('notify', {})


def run(cmd, **kw):
    return subprocess.check_output([str(x) for x in cmd], timeout=300, **kw)


def require(v, why):
    if not v:
        raise SystemExit(why)


def sha(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def discriminator(name):
    """clang ptrauth_string_discriminator: SipHash-2-4 with fixed key, modulo 0xffff, plus one."""
    mask = (1 << 64) - 1
    rotl = lambda x, b: ((x << b) | (x >> (64 - b))) & mask  # noqa: E731
    key = bytes([0xb5, 0xd4, 0xc9, 0xeb, 0x79, 0x10, 0x4a, 0x79, 0x6f, 0xec, 0x8b, 0x1b, 0x42, 0x87, 0x81, 0xd4])
    k0, k1 = struct.unpack('<2Q', key)
    v = [0x736f6d6570736575 ^ k0, 0x646f72616e646f6d ^ k1, 0x6c7967656e657261 ^ k0, 0x7465646279746573 ^ k1]

    def rounds(n):
        for _ in range(n):
            v[0] = (v[0] + v[1]) & mask; v[1] = rotl(v[1], 13) ^ v[0]; v[0] = rotl(v[0], 32)
            v[2] = (v[2] + v[3]) & mask; v[3] = rotl(v[3], 16) ^ v[2]
            v[0] = (v[0] + v[3]) & mask; v[3] = rotl(v[3], 21) ^ v[0]
            v[2] = (v[2] + v[1]) & mask; v[1] = rotl(v[1], 17) ^ v[2]; v[2] = rotl(v[2], 32)

    data = name.encode()
    full = len(data) & ~7
    for i in range(0, full, 8):
        m = struct.unpack_from('<Q', data, i)[0]
        v[3] ^= m; rounds(2); v[0] ^= m
    b = len(data) << 56 & mask
    for i, c in enumerate(data[full:]):
        b |= c << (8 * i)
    v[3] ^= b; rounds(2); v[0] ^= b; v[2] ^= 0xff; rounds(4)
    return (v[0] ^ v[1] ^ v[2] ^ v[3]) % 0xffff + 1


def macho(data):
    magic, cpu, _, _, count = struct.unpack_from('<5I', data)
    require(magic == 0xfeedfacf and cpu == 0x100000c, 'arm64 Mach-O object')
    commands, segments, offset = [], [], 32
    for _ in range(count):
        command, size = struct.unpack_from('<2I', data, offset)
        commands.append((command, offset, size))
        if command == 0x19:
            nsects = struct.unpack_from('<I', data, offset + 64)[0]
            sections = []
            for i in range(nsects):
                at = offset + 72 + 80 * i
                va, length, fileoff = struct.unpack_from('<QQI', data, at + 32)
                sections.append({'name': data[at:at + 16].rstrip(b'\0').decode(), 'va': va, 'size': length,
                                 'fileoff': fileoff, 'command_offset': at})
            segments.append({'sections': sections})
        offset += size
    return {'commands': commands, 'segments': segments}


def object_symbols(data):
    commands = macho(data)['commands']
    st = next(p for c, p, _ in commands if c == 2)
    sy, count, strings, _ = struct.unpack_from('<4I', data, st + 8)
    found = []
    for i in range(count):
        ix, kind, _, _, va = struct.unpack_from('<IBBHQ', data, sy + i * 16)
        found.append((data[strings + ix:data.index(b'\0', strings + ix)].decode(), va, kind))
    return found


def object_vtable(data, found, name, count):
    va = next(v for n, v, _ in found if n == name)
    entries = {}
    for segment in macho(data)['segments']:
        for sec in segment['sections']:
            if sec['va'] <= va < sec['va'] + sec['size']:
                ro, rc = struct.unpack_from('<2I', data, sec['command_offset'] + 56)
                for i in range(rc):
                    offset, bits = struct.unpack_from('<2I', data, ro + i * 8)
                    if bits >> 27 & 1 and bits >> 25 & 3 == 3 and bits >> 28 == 11:
                        entries[sec['va'] + offset] = (found[bits & 0xffffff][0],
                                                       struct.unpack_from('<Q', data, sec['fileoff'] + offset)[0])
    return [entries.get(va + 16 + i * 8) for i in range(count)]


# 1. Generate OriginalLegacyFramebufferABI.h and compile NativeLegacyDisplay
PROTOTYPES = abi['prototypes']
by_slot = {slot: name for name, slot in abi['methods'].items()}
PURE_TARGET = int(abi['pure_target'], 16)
pure = {i for i, (t, _) in enumerate(slots) if t == PURE_TARGET}
renames = []
for base, (name, suffix) in abi['names'].items():
    mangled = f'_ZN25IOMobileFramebufferLegacy{len(name)}{name}{suffix}'
    slot = abi['methods'].get(base) or int(base[len('opaque'):])
    require(discriminator(mangled) == slots[slot][1], f'Reviewed name {name} has the diversity of slot {slot}')
    renames.append(f'#define {base} {name}\n')
leaves = ' '.join(f'LEAF({i})' for i in abi['leaves'])
MACOS_CONSTANTS = (
    '#define NATIVE_LEGACY_MACOS 1\n'
    f"static constexpr unsigned kLegacyCurrentSwap={D['current']};\n"
    f"static constexpr unsigned kRequestDropReasons={R.get('drop_reasons', 0)},kRequestSwapInfoA={R.get('swap_info_a', 0)},kRequestSwapInfoB={R.get('swap_info_b', 0)};\n"
    f"static constexpr unsigned kLegacySwapInfoTime={D.get('swap_info_time', 0)},kLegacySwapInfoHeld={D.get('swap_info_held', 0)};\n"
    f"static constexpr unsigned kNotifyAsyncReference={N.get('async_reference', 0)},kNotifyMask={N.get('mask', 0)},kNotifyLastTime={N.get('last_time', 0)};\n"
)

header = f'''// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
#include <IOKit/IOService.h>
#include <libkern/libkern.h>
extern "C" OSObject *native_legacy_default_surface_create(OSObject *,uint32_t,uint32_t);
struct OriginalLegacySwapRequest;
struct OriginalLegacyStateRequest {{uint32_t skipRequested,requested,skipPowered,powered;uint8_t changed;uint8_t pad[11];}};
static constexpr unsigned kLegacyVsyncClients={D['vsync_clients']};
static constexpr unsigned kRequestRect0={R['rect0']},kRequestRect1={R['rect1']},kRequestMasks={R['masks']},kRequestOptions={R['options']},kRequestDims={R['dims']},kRequestSurfaces={R['surfaces']},kRequestNext={R['next']};
#define NATIVE_LEGACY_LEAVES(LEAF) {leaves}
#define NATIVE_LEGACY_DEFAULT_SURFACE 1
#define NATIVE_LEGACY_CANCEL_SWAPS 1
{MACOS_CONSTANTS}static constexpr unsigned kLegacyDefaultSurface={D['default_surface']};
{''.join(renames)}class IOMobileFramebufferLegacy : public IOService {{
 OSDeclareAbstractStructors(IOMobileFramebufferLegacy)
 unsigned char originalPrivate[{abi['instance_size']}-sizeof(IOService)];
public:
 bool installDefaultSurface(uint32_t width,uint32_t height) {{
  auto self=reinterpret_cast<unsigned char *>(this);
  OSObject *root=nullptr,*surface=nullptr;
  memcpy(&surface,self+kLegacyDefaultSurface,sizeof(surface));
  if(surface)return true;
  memcpy(&root,self+{D['surface_root']},sizeof(root));
  if(!root)return false;
  surface=native_legacy_default_surface_create(root,width,height);
  if(!surface)return false;
  memcpy(self+kLegacyDefaultSurface,&surface,sizeof(surface));
  return true;
 }}
 void installBootDimensions(uint32_t width,uint32_t height) {{
  memcpy(reinterpret_cast<unsigned char *>(this)+{D['width']},&width,4);memcpy(reinterpret_cast<unsigned char *>(this)+{D['height']},&height,4);
 }}
 const OriginalLegacySwapRequest *pendingSwapRequest() const {{
  const OriginalLegacySwapRequest *request=nullptr;
  memcpy(&request,reinterpret_cast<const unsigned char *>(this)+{D['head']},sizeof(request));return request;
 }}
 const OriginalLegacySwapRequest *queuedAfter(const OriginalLegacySwapRequest *request) const {{
  if(!request)return nullptr;
  const OriginalLegacySwapRequest *next=nullptr;
  memcpy(&next,reinterpret_cast<const unsigned char *>(request)+kRequestNext,sizeof(next));return next;
 }}
 bool activateOnlyPendingSwap(const OriginalLegacySwapRequest *request) {{
  auto self=reinterpret_cast<unsigned char *>(this);
  auto bytes=reinterpret_cast<const unsigned char *>(request);
  const void *current=nullptr,*head=nullptr,*tail=nullptr,*next=nullptr,*previous=nullptr;
  memcpy(&current,self+{D['current']},8);memcpy(&head,self+{D['head']},8);memcpy(&tail,self+{D['tail']},8);
  if(!request || current || head!=request)return false;
  memcpy(&next,bytes+{R['next']},8);memcpy(&previous,bytes+{R['prev']},8);
  if(previous!=self+{D['head']})return false;
  if(next) {{
   const void *link=self+{D['head']};
   memcpy(const_cast<unsigned char *>(reinterpret_cast<const unsigned char *>(next))+{R['prev']},&link,8);
  }} else if(tail!=bytes+{R['next']})return false;
  memcpy(self+{D['current']},&request,8);
  if(next) {{memcpy(self+{D['head']},&next,8);}}
  else {{const void *empty=nullptr,*emptyTail=self+{D['head']};memcpy(self+{D['head']},&empty,8);memcpy(self+{D['tail']},&emptyTail,8);}}
  return true;
 }}
 void free() override;
 bool init(OSDictionary *properties=nullptr) override;
 IOReturn setProperties(OSObject *) override;
 void systemWillShutdown(IOOptionBits) override;
 IOService *probe(IOService *,SInt32 *) override;
 bool start(IOService *) override;
 void stop(IOService *) override;
 IOWorkLoop *getWorkLoop() const override;
 IOReturn newUserClient(task_t,void *,UInt32,IOUserClient **) override;
 IOReturn setPowerState(unsigned long,IOService *) override;
'''
for i in range(BASE, len(slots)):
    if i in by_slot:
        header += f' virtual {PROTOTYPES[by_slot[i]]};\n'
    elif i in pure:
        header += f' virtual __attribute__((noreturn)) void opaque{i}()=0;\n'
    else:
        header += f' virtual __attribute__((deprecated("Unclassified ABI: never call from source"))) void opaque{i}();\n'
header += f'}};\nstatic_assert(sizeof(IOMobileFramebufferLegacy)=={abi["instance_size"]},"Actual original instance extent");\n'
(OUT / 'OriginalLegacyFramebufferABI.h').write_text(header)

r = json.loads((ROOT / 'build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837/iokit/DEVELOPMENT/IOPlatformExpert.cpo.json').read_text().strip().rstrip(','))


def compile_cpp(src, dst, extra=()):
    cmd, args, i = [], r['arguments'], 0
    while i < len(args):
        value = args[i]
        if value == r['file']:
            cmd.append(str(src))
        elif value == '-o':
            cmd += ['-o', str(dst)]
            i += 1
        elif value in ('-MF', '-MT', '-MJ'):
            i += 1
        elif value == '-Xclang' and args[i + 1].startswith('-W'):
            i += 1
        elif not value.startswith('-W'):
            cmd.append(value)
        i += 1
    cmd += ['-Wall', '-Wextra', '-Werror', '-Wno-unused-parameter', '-Wno-unnecessary-virtual-specifier', '-Wno-c99-designator',
            '-Wno-reorder-init-list', '-Wno-deprecated-enum-enum-conversion', '-I', str(ROOT / '.cache/xnu-work/osfmk'), *extra]
    run(cmd, cwd=r['directory'])


def yudi_display_child(src):
    """Try a concrete EDID carrier only for ydisp=2 ydc=1 on this target."""
    def edit(old, new):
        nonlocal src
        if src.count(old) != 1 or new in src:
            raise ValueError('Unexpected NativeLegacyDisplay worker: ' + old[:60])
        src = src.replace(old, new, 1)

    edit('class NativeLegacyDisplay;', '''extern "C" { unsigned yudiChildState, yudiChildLoad; }
class NativeLegacyDisplay;''')
    anchor = '        const OSReturn loaded=OSKextLoadKextWithIdentifier("com.apple.iokit.IOGraphicsFamily");'
    edit(anchor, '''        unsigned mode=0,child=0;
        PE_parse_boot_argn("ydisp",&mode,sizeof(mode));
        PE_parse_boot_argn("ydc",&child,sizeof(child));
        const bool watch=mode==2 && child==1;
        if(watch)__atomic_store_n(&yudiChildState,1u,__ATOMIC_RELEASE);
''' + anchor)
    edit('''        OSObject *object=(loaded==kOSReturnSuccess || loaded==kOSKextReturnStartStopError)?OSMetaClass::allocClassWithName("IODisplay"):nullptr;
        IOService *display=OSDynamicCast(IOService,object);''',
         '''        const bool allowed=loaded==kOSReturnSuccess || loaded==kOSKextReturnStartStopError;
        if(watch) {
            __atomic_store_n(&yudiChildLoad,(unsigned)loaded,__ATOMIC_RELAXED);
            __atomic_store_n(&yudiChildState,2u,__ATOMIC_RELEASE);
        }
        OSObject *object=allowed?OSMetaClass::allocClassWithName("IODisplay"):nullptr;
        const bool tried=watch && allowed && !object;
        if(tried) {
            __atomic_store_n(&yudiChildState,3u,__ATOMIC_RELEASE);
            object=OSMetaClass::allocClassWithName("AppleDisplay");
        }
        IOService *display=OSDynamicCast(IOService,object);
        if(watch && display && !object->metaCast("IODisplay"))display=nullptr;''')
    edit('''        bool attached=false;
        if(display && edid && display->init()) {''',
         '''        bool attached=false;
        const bool valid=edid && edid->getLength()>=12 && edid->getBytesNoCopy();
        if(watch)__atomic_store_n(&yudiChildState,4u,__ATOMIC_RELEASE);
        const bool ready=display && valid && display->init();
        if(ready) {''')
    edit('            attached=display->attach(self);', '''            if(watch)__atomic_store_n(&yudiChildState,5u,__ATOMIC_RELEASE);
            attached=display->attach(self);''')
    anchor = '        IOLog("NativeLegacyDisplay: display object %s'
    edit(anchor, '''        if(watch) {
            const unsigned flags=0x100u | ((unsigned)tried<<5) | ((unsigned)(object!=nullptr)<<4) |
                ((unsigned)(display!=nullptr)<<3) | ((unsigned)valid<<2) | ((unsigned)ready<<1) | (unsigned)attached;
            __atomic_store_n(&yudiChildState,flags,__ATOMIC_RELEASE);
        }
''' + anchor)
    return src


# Keep the input tree unchanged. Use the same recipe and arm64e audit for
# the generated unit, including the source basename used by llvm-objcopy.
native_input = ROOT / 'drivers/GopFramebuffer/NativeLegacyDisplay.cpp'
native_src = OUT / native_input.name
native_src.write_text(yudi_display_child(native_input.read_text()))
obj = OUT / 'NativeLegacyDisplay.o'
compile_cpp(native_src, obj, ['-iquote', str(native_input.parent), '-I', str(OUT)])
raw = obj.read_bytes()
check_object(raw, 'NativeLegacyDisplay')
symbols = object_symbols(raw)
compiled = object_vtable(raw, symbols, '__ZTV19NativeLegacyDisplay', len(slots))
require(all(compiled), f'Exact owned {len(slots)}-entry vtable')
for i, (name, word) in enumerate(compiled):
    require(word >> 63 and word >> 48 & 1 and word >> 49 & 3 == 0 and (word >> 32) & 0xffff == slots[i][1],
            f'Slot {i} ({name}) signed with IA, address diversity and original diversity {slots[i][1]:#x}')
family = range(*(int(x, 16) for x in abi['family_text']))
bindings = {name: int(va, 16) + slide for name, va in abi['bindings'].items()}
owned, native = [], []
for i, (name, _) in enumerate(compiled):
    if name.startswith(('__ZN19NativeLegacyDisplay', '__ZNK19NativeLegacyDisplay')):
        owned.append(i)
    elif '25IOMobileFramebufferLegacy' in name:
        require(i not in pure, f'No unresolved original abstract target at slot {i}')
        require(bindings.get(name, slots[i][0] + slide) == slots[i][0] + slide, 'One original address per name')
        bindings[name] = slots[i][0] + slide
    else:
        require(i < BASE and slots[i][0] not in family, f'Slot {i} ({name}) is inherited unchanged')
        native.append(i)
require(pure <= set(owned), 'Every original abstract slot is implemented by the owned backend')
undefined = {n for n, _, k in symbols if k == 1 and 'IOMobileFramebufferLegacy' in n}
require(undefined <= set(bindings), 'Every original-class import is bound: ' + ', '.join(sorted(undefined - set(bindings))))

DATA = {'__ZN25IOMobileFramebufferLegacy10gMetaClassE', '__ZTV25IOMobileFramebufferLegacy'}
text, addresses = '.text\n.p2align 2\n', ''
for name, va in sorted(bindings.items()):
    if name in DATA:
        addresses += f'.globl {name}\n.set {name}, {va:#x}\n'
    else:
        addresses += f'.globl {name}.original\n.set {name}.original, {va:#x}\n'
        text += f'.globl {name}\n{name}:\n bti c\n b {name}.original\n'
(OUT / 'original-bindings.S').write_text(text)
(OUT / 'original-addresses.S').write_text(addresses)
sdk = run(['xcrun', '--sdk', 'iphoneos', '--show-sdk-path'], text=True).strip()
run(['xcrun', 'clang', '-target', TRIPLE, '-isysroot', sdk, '-c', OUT / 'original-bindings.S', '-o', OUT / 'original-bindings.o'])
run(['xcrun', 'clang', '-target', TRIPLE, '-isysroot', sdk, '-c', OUT / 'original-addresses.S', '-o', OUT / 'original-addresses.o'])
llvm = Path(run(['brew', '--prefix', 'llvm'], text=True).strip()) / 'bin'
late = OUT / 'NativeLegacyDisplay.late.o'
run([llvm / 'llvm-objcopy', '--remove-section=__DATA,__mod_init_func', '--globalize-symbol=__GLOBAL__sub_I_NativeLegacyDisplay.cpp', obj, late])

# 2. Compile LegacyDisplayProbe, LegacyDisplaySupport27, KeyStoreProbe, NativeKeyStoreEvents, NativeGOPPresenter
KITS = ROOT / 'kits/sheng'


def yudi_gpu_diagnostics(src):
    """Extend the existing GPU observer. Publish only four unsigned counters."""
    def replace(old, new):
        nonlocal src
        if src.count(old) != 1:
            raise ValueError(f'yudi GPU: expected one anchor: {old[:72]}')
        src = src.replace(old, new, 1)

    if 'yudiWsSnapshot' in src:
        raise ValueError('yudi GPU: observer already present')
    anchor = 'namespace {\nunsigned mode() {'
    replace(anchor, '''extern "C" { unsigned yudiWsSnapshot[4], yudiGpuHistory[8]; }
static unsigned yudiWsEnabled;
''' + anchor)
    replace('int scanProcess(void *proc, void *) {',
            'int scanProcess(void *proc, void *wsSeen) {')
    anchor = '    const char *name = proc_name_address(proc);'
    replace(anchor, anchor + '''
    if (wsSeen && name && !strcmp(name, "WindowServer")) *static_cast<unsigned *>(wsSeen) = 1;''')
    replace('    proc_iterate(1 /* PROC_ALLPROCLIST */, scanProcess, nullptr, nullptr, nullptr);',
            '''    unsigned wsSeen = 0;
    const bool watchWs = __atomic_load_n(&yudiWsEnabled, __ATOMIC_RELAXED) != 0;
    proc_iterate(1 /* PROC_ALLPROCLIST */, scanProcess, watchWs ? &wsSeen : nullptr, nullptr, nullptr);
    // Publish after a nonempty walk. The local proc_iterate declaration
    // does not document a return-value contract.
    if (watchWs && gProcTotal) {
        __atomic_store_n(&yudiWsSnapshot[1], wsSeen, __ATOMIC_RELAXED);
        __atomic_fetch_add(&yudiWsSnapshot[0], 1u, __ATOMIC_RELEASE);
    }''')
    anchor = '        if (!strncmp(name, "adrenoprobed", 12)) gExecDaemon = gExecDaemon + 1;'
    replace(anchor, '''        if (__atomic_load_n(&yudiWsEnabled, __ATOMIC_RELAXED) && !strcmp(name, "WindowServer"))
            __atomic_fetch_add(&yudiWsSnapshot[2], 1u, __ATOMIC_RELAXED);
''' + anchor)
    anchor = '    if (!gExecListener) gExecListener = kauth_listen_scope("com.apple.kauth.fileop", execObserver, nullptr);'
    replace(anchor, '''    const unsigned wsMode = bootArg("ydisp", 0);
    const unsigned wsEnabled = wsMode == 1 || wsMode == 2;
    __atomic_store_n(&yudiWsEnabled, wsEnabled, __ATOMIC_RELAXED);
''' + anchor + '''
    if (wsEnabled) __atomic_store_n(&yudiWsSnapshot[3], gExecListener != nullptr, __ATOMIC_RELAXED);''')
    # Preserve full Metal status before the row formatter truncates it.
    anchor = '    const NativeAdrenoMetalDiagView &d = native_adreno_metal_diag;'
    replace(anchor, anchor + '''
    __atomic_store_n(&yudiGpuHistory[3],d.ext_entries,__ATOMIC_RELAXED);
    __atomic_store_n(&yudiGpuHistory[4],d.calls,__ATOMIC_RELAXED);
    __atomic_store_n(&yudiGpuHistory[5],gMetalStage,__ATOMIC_RELAXED);
    __atomic_store_n(&yudiGpuHistory[6],gMetalRegistered,__ATOMIC_RELAXED);
    const unsigned metalStatus=(unsigned)gMetalStatus, apiStatus=d.last_status;
    if(metalStatus) {
        __atomic_store_n(&yudiGpuHistory[1],metalStatus,__ATOMIC_RELAXED);
        __atomic_fetch_or(&yudiGpuHistory[0],1u,__ATOMIC_RELEASE);
    }
    if(apiStatus) {
        __atomic_store_n(&yudiGpuHistory[2],apiStatus,__ATOMIC_RELAXED);
        __atomic_fetch_or(&yudiGpuHistory[0],2u,__ATOMIC_RELEASE);
    }''')
    # The GPU console line is injected by the workflow before this builder runs.
    start = 'void setRow(unsigned slot, const char *text) {\n'
    log = r'    IOLog("[YUDI-GPU r%u] %s\n", slot, text);'
    replace(start + log, r'''// The workflow adds an IOLog to setRow. Filter that copy only: keep the
// original rows, the capture buffer and all GPU observations up to date.
static unsigned yudiField(const char *s, char key, unsigned skip=0) {
    while(*s) {
        if(*s++!=' ' || *s!=key)continue;
        ++s;
        if(skip) {
            while(*s && *s!=' ' && *s!='/')++s;
            if(*s!='/')return 0;
            ++s;
        }
        unsigned v=0;
        for(;*s;++s) {
            if(*s>='0' && *s<='9')v=v*16+unsigned(*s-'0');
            else if(*s>='a' && *s<='f')v=v*16+unsigned(*s-'a'+10);
            else break;
        }
        return v;
    }
    return 0;
}
static bool yudiGpuChanged(unsigned slot,const char *text) {
    // Different row families can share a framebuffer slot. Keep separate
    // histories so that multiplexing does not look like a state transition.
    static uint64_t last[16];
    static unsigned result[64];
    bool resultChanged=false;
    if(slot>=8 || !text || !*text)return false;
    unsigned family=slot;
    uint64_t h=14695981039346656037ULL;
    auto add=[&](unsigned x){h=(h^x)*1099511628211ULL;};
    auto prefix=[&](const char *stop) {
        for(const char *p=text;*p;++p) {
            if(stop && p[0]==stop[0] && p[1]==stop[1])break;
            add((unsigned char)*p);
        }
    };
    if(slot==2 && !strncmp(text,"Q br ",5)) {
        family=8; add(1); // PCs and packet headers move on every iteration
    } else if(slot==2 && text[0]=='C' && text[1]>='0' && text[1]<='9') {
        family=9; add(yudiField(text,'m')!=0);
    } else if(slot==3 && text[0]=='S' && text[1]!=' ') {
        family=10;
        // STATUS3 bit 24, interrupt, protection and fault words.
        unsigned slashes=0, status3=0;
        for(const char *p=text;*p && *p!=' ';++p) {
            if(*p=='/')++slashes;
            else if(slashes==2)status3=status3*16+unsigned(*p<='9'?*p-'0':*p-'a'+10);
        }
        add(status3 & (1u<<24));add(yudiField(text,'I'));add(yudiField(text,'P'));
        add(yudiField(text,'P',1));add(yudiField(text,'f'));
        const unsigned fsr=yudiField(text,'f');
        if(fsr) {
            __atomic_store_n(&yudiGpuHistory[7],fsr,__ATOMIC_RELAXED);
            __atomic_fetch_or(&yudiGpuHistory[0],4u,__ATOMIC_RELEASE);
        }
    } else if(slot==3 && !strncmp(text,"L e",3)) {
        family=11; add(yudiField(text,'e')!=0);add(yudiField(text,'b')!=0);
        add(yudiField(text,'B')!=0);
    } else if(slot==4 && text[0]=='H' && text[1]>='0' && text[1]<='9') {
        family=12;
        const char *p=text;
        while(*p && *p!=' ')++p;
        bool idle=false;
        for(const char *q=p;*q;++q)if(q[0]==' ' && q[1]=='I')idle=true;
        add(!*p || p[1]!='R'?0u:idle?1u:2u); // GX off, drained, work outstanding
        add(yudiField(text,'F')); add(yudiField(text,'s')); add(yudiField(text,'G'));
        add(yudiField(text,'u')!=0);
    } else if(slot==5 && !strncmp(text,"S ",2)) {
        family=13;
        prefix(" x"); // opener, type, MACF result
        add(yudiField(text,'x')!=0);add(yudiField(text,'c')!=0);
        const unsigned selector=yudiField(text,'l');
        const unsigned code=yudiField(text,'l',1);
        // Track errors per selector. Switching methods alone is routine.
        if(selector<64)resultChanged=__atomic_exchange_n(&result[selector],code,__ATOMIC_RELAXED)!=code;
        else add(code);
        add(yudiField(text,'u')!=0);
    } else if(slot==6 && !strncmp(text,"M a",3)) {
        family=14; prefix(" o");add(yudiField(text,'o')!=0);
        add(yudiField(text,'o',1)!=0);add(yudiField(text,'n')!=0);
        // Ignore the changing process count and the daemon's observation count.
        for(const char *p=text;*p;++p)if(*p==' ' && p[1]=='d' && p[2] && p[3]) {
            add((unsigned char)p[2]);add((unsigned char)p[3]);break;
        }
    } else if(slot==7 && text[0]=='K' && text[1]>='0' && text[1]<='9') {
        family=15;
        const char *p=text;while(*p && *p!=' ')++p;
        while(*p)add((unsigned char)*p++);
    } else prefix(nullptr);
    if(!h)h=1;
    return __atomic_exchange_n(&last[family],h,__ATOMIC_RELAXED)!=h || resultChanged;
}


''' + start + '    if(ml_get_interrupts_enabled() && !ml_at_interrupt_context() && yudiGpuChanged(slot,text))' + log.lstrip())
    return src


def yudi_display_diagnostics(src):
    """Instrument the generated yudi probe only. Do not edit the cached feed."""
    def replace_once(text, old, new):
        if text.count(old) != 1:
            raise ValueError(f'yudi display: expected a single anchor: {old[:72]}')
        return text.replace(old, new, 1)

    # Borrow the existing reporter without changing swaps or client lifetimes.
    # Phase 4 retains its active display for the entire boot. Fail closed on
    # changes to that ownership contract in the upstream probe.
    if src.count('activeLegacyDisplay') != 2:
        raise ValueError('Recheck lifetime of activeLegacyDisplay')
    anchor = 'activeLegacyDisplay=display;activeGOPNub=nub;native_legacy_stage=10;'
    src = replace_once(src, anchor, anchor + '''
                        __atomic_store_n(&yudiReady,1u,__ATOMIC_RELEASE);''')
    anchor = 'static IOReturn wrappedExternal('
    src = replace_once(src, anchor, r'''static unsigned yudiS6Calls, yudiS6Failures, yudiS6Last;
extern "C" unsigned yudiWsSnapshot[4], yudiGpuHistory[8];
extern "C" unsigned yudiChildState, yudiChildLoad;
static bool yudiChildEnabled() {
    unsigned enabled=0;
    PE_parse_boot_argn("ydc",&enabled,sizeof(enabled));
    return enabled==1;
}
static unsigned yudiReady, yudiProvider;
static unsigned yudiDisplayMode() {
    unsigned mode=0;
    PE_parse_boot_argn("ydisp",&mode,sizeof(mode));
    return mode==1 || mode==2 ? mode : 0;
}
''' + anchor)
    anchor = '        if(selector==6 && args && args->scalarInput && args->scalarInputCount>=3) {'
    src = replace_once(src, anchor, r'''        if(selector==6) {
            __atomic_fetch_add(&yudiS6Calls,1u,__ATOMIC_RELAXED);
            if(status)__atomic_fetch_add(&yudiS6Failures,1u,__ATOMIC_RELAXED);
            __atomic_store_n(&yudiS6Last,(unsigned)status,__ATOMIC_RELAXED);
        }
''' + anchor)
    anchor = 'void busyReport(void *, wait_result_t) {'
    src = replace_once(src, anchor, r'''// 9 means the property or child list was not observed. Check only
// immediate children: IODisplay may be attached asynchronously after start.
static unsigned yudiDisplayChild(IOService *display) {
    if(!display)return 9;
    OSIterator *it=display->getChildIterator(gIOServicePlane);
    if(!it)return 9;
    unsigned state=9;
    for(unsigned i=0;i<16;++i) {
        OSObject *child=it->getNextObject();
        if(!child){state=it->isValid()?0u:9u;break;}
        if(child->metaCast("IODisplay")){state=1;break;}
    }
    it->release();
    return state;
}
static void yudiChildSample(unsigned n) {
    const unsigned state=__atomic_load_n(&yudiChildState,__ATOMIC_ACQUIRE);
    const unsigned load=__atomic_load_n(&yudiChildLoad,__ATOMIC_RELAXED);
    if(!(state&0x100u)) {
        IOLog("[YCHILD %u] pending=%u\n",n,state);
        return;
    }
    IOLog("[YCHILD %u] state=%x load=%x try=%u obj=%u isa=%u edid=%u init=%u link=%u\n",
        n,state,load,(state>>5)&1u,(state>>4)&1u,(state>>3)&1u,(state>>2)&1u,(state>>1)&1u,state&1u);
}
// Called by the one busyReport thread only. Sample as before but exclude
// round numbers, increasing totals and the WS scan index from the key.
// The probe is inside an extern "C" block. Templates require C++ linkage.
extern "C++" {
template<unsigned N>
static bool yudiDisplayChanged(unsigned group,const unsigned (&now)[N]) {
    static_assert(N<=12,"display state key");
    static unsigned old[8][12];
    static bool seen[8];
    bool changed=!seen[group];
    for(unsigned i=0;i<N;++i) {
        if(old[group][i]!=now[i])changed=true;
        old[group][i]=now[i];
    }
    seen[group]=true;
    return changed;
}
} // extern "C++"
static void yudiDisplaySample(unsigned n) {
    if(!yudiCanPrint())return;
    yudiDrain();
    static uint64_t priorPeriod;
    static unsigned sequence;
    if(n)sequence=n;else n=++sequence;
    const uint64_t seconds=probeNowUs()/1000000ULL;
    const uint64_t period=seconds/30;
    const bool periodic=period!=priorPeriod;
    priorPeriod=period;
    bool changed=false;
    const unsigned provider=__atomic_load_n(&yudiProvider,__ATOMIC_ACQUIRE);
    IOService *display=__atomic_load_n(&yudiReady,__ATOMIC_ACQUIRE)?activeLegacyDisplay:nullptr;
    const unsigned scans=__atomic_load_n(&yudiWsSnapshot[0],__ATOMIC_ACQUIRE);
    const unsigned p[]={yudiDisplayMode(),provider?(provider>>4)&1u:9u,provider?(provider>>1)&3u:9u,
        provider?provider&1u:9u,native_legacy_parent_match,native_legacy_pm_ordinal,(unsigned)native_legacy_pm_status};
    if(yudiDisplayChanged(3,p))changed=true;
    const unsigned a[]={display?(unsigned)(display->getProperty("DisplayAttributes")!=nullptr):9u,
        display?(unsigned)(display->getProperty("TimingElements")!=nullptr):9u,
        display?(unsigned)(display->getProperty("NativeDisplayEDID")!=nullptr):9u,
        yudiDisplayChild(display),display?(unsigned)((display->getState()&kIOServiceMatchedState)!=0):9u};
    if(yudiDisplayChanged(4,a))changed=true;
    const unsigned w[]={scans?__atomic_load_n(&yudiWsSnapshot[1],__ATOMIC_RELAXED):9u,
        __atomic_load_n(&yudiWsSnapshot[2],__ATOMIC_RELAXED),__atomic_load_n(&yudiWsSnapshot[3],__ATOMIC_RELAXED)};
    if(yudiDisplayChanged(5,w))changed=true;
    const unsigned stage=native_legacy_stage, pm=native_legacy_pm_stage, reg=native_legacy_registration_calls;
    const unsigned client=native_legacy_client_calls, status=(unsigned)native_legacy_client_status;
#if __has_feature(ptrauth_calls)
    const unsigned c[]={stage,pm,reg,client!=0,status};
    if(yudiDisplayChanged(0,c))changed=true;
#else
    const unsigned calls=__atomic_load_n(&yudiS6Calls,__ATOMIC_RELAXED);
    const unsigned failures=__atomic_load_n(&yudiS6Failures,__ATOMIC_RELAXED);
    const unsigned last=__atomic_load_n(&yudiS6Last,__ATOMIC_RELAXED);
    const unsigned c[]={stage,pm,reg,client!=0,status,calls!=0,failures!=0,last};
    if(yudiDisplayChanged(0,c))changed=true;
#endif
    const unsigned val=native_legacy_swap_validation_calls, ok=native_legacy_swap_accepted_count;
    const unsigned no=native_legacy_swap_rejected_count;
    const unsigned v[]={val!=0,ok!=0,no,native_legacy_rej_reason,native_legacy_rej_size[0],
        native_legacy_rej_size[1],native_legacy_swap_validation_reason};
    if(yudiDisplayChanged(1,v))changed=true;
    const unsigned prep=native_legacy_prepare_calls,xfer=native_legacy_transfer_calls;
    const unsigned retire=native_legacy_retirement_calls, fallback=native_legacy_gpu_fallbacks;
    const unsigned t[]={prep!=0,native_legacy_prepare_reason,xfer!=0,(unsigned)native_legacy_transfer_status,
        retire!=0,fallback};
    if(yudiDisplayChanged(2,t))changed=true;
    const bool withChild=p[0]==2 && yudiChildEnabled();
    if(withChild) {
        const unsigned childState[]={__atomic_load_n(&yudiChildState,__ATOMIC_ACQUIRE),
            __atomic_load_n(&yudiChildLoad,__ATOMIC_RELAXED)};
        if((childState[0]&0x101u)==0x100u)
            __atomic_fetch_or(&yudiErrMask,0x80u,__ATOMIC_RELEASE);
        if(yudiDisplayChanged(6,childState))changed=true;
    }
    const unsigned errs=__atomic_load_n(&yudiErrMask,__ATOMIC_ACQUIRE);
    unsigned hist[8],codes[7];
    hist[0]=__atomic_load_n(&yudiGpuHistory[0],__ATOMIC_ACQUIRE);
    for(unsigned i=1;i<8;++i)hist[i]=__atomic_load_n(&yudiGpuHistory[i],__ATOMIC_RELAXED);
    for(unsigned i=0;i<7;++i)codes[i]=__atomic_load_n(&yudiLastError[i],__ATOMIC_RELAXED);
    const unsigned mask=errs|(hist[0]<<8);
    const unsigned history[]={mask,codes[0],codes[1],codes[2],codes[4],codes[5],codes[6],
        hist[1],hist[2],hist[5],hist[6],hist[7]};
    if(yudiDisplayChanged(7,history))changed=true;
    if(!changed && !periodic)return;
    IOLog("[YHUD %u] up=%llus git=@YUDI_COMMIT@ seen_err=%u mask=%x max_try=%u\n",
        n,(unsigned long long)seconds,(unsigned)(mask!=0),mask,native_legacy_prepare_max_attempts);
    IOLog("[YERR %u] client=%x reject=%x xfer=%x fallback=%x prep=%x pm=%x\n",
        n,codes[0],codes[1],codes[2],codes[4],codes[5],codes[6]);
    IOLog("[YGPU %u] stage=%u reg=%u x=%u c=%u seen_m=%x api=%x fsr=%x\n",
        n,hist[5],hist[6],hist[3],hist[4],hist[1],hist[2],hist[7]);
#if __has_feature(ptrauth_calls)
    IOLog("[YDISP %u] stage=%u pm=%u reg=%u client=%u/%x s6=NA\n",n,stage,pm,reg,client,status);
#else
    IOLog("[YDISP %u] stage=%u pm=%u reg=%u client=%u/%x s6=%u/%u/%x\n",
            n,stage,pm,reg,client,status,calls,failures,last);
#endif
    IOLog("[YDISP %u] val=%u ok=%u no=%u why=%u size=%ux%u last=%u\n",
            n,val,ok,no,v[3],v[4],v[5],v[6]);
    IOLog("[YDISP %u] prep=%u/%u xfer=%u/%x retire=%u fallback=%u\n",
            n,prep,t[1],xfer,t[3],retire,fallback);
    IOLog("[YDISP %u] mode=%u dt=%u set=%u type=%u parent=%u power=%u/%x\n",
            n,p[0],p[1],p[2],p[3],p[4],p[5],p[6]);
    IOLog("[YDISP %u] attr=%u timing=%u edid=%u child=%u matched=%u\n",n,a[0],a[1],a[2],a[3],a[4]);
    IOLog("[YDISP %u] ws=%u scans=%u exec=%u listener=%u\n",n,w[0],scans,w[1],w[2]);
    if(withChild)yudiChildSample(n);
}
''' + anchor + '\n    const unsigned yMode=yudiDisplayMode();')
    anchor = '        IOSleep(10000);\n        IOService *root = IOService::getServiceRoot();'
    src = replace_once(src, anchor, '''        IOSleep(10000);
        if(yMode && (round<=18 || (yMode==2 && yudiChildEnabled())))yudiDisplaySample(round);
        IOService *root = IOService::getServiceRoot();''')
    # Never restart the recursive busy walk. Keep the first 18 polls.
    src = replace_once(src, '        if (!busy && round > 3) break;', '''        if (!busy && round > 3) {
            if(yMode)for(unsigned more=round+1;more<=18;++more) {
                IOSleep(10000);
                yudiDisplaySample(more);
            }
            break;
        }''')
    # Continue on the same reporter after the busy walk. No new threads or recursive walks.
    tail = '    thread_terminate(current_thread());'
    start = src.index('void busyReport(void *, wait_result_t) {')
    end = src.index(tail, start)
    src = src[:end] + r'''    if(yMode==2 && yudiChildEnabled()) {
        for(;;) {
            IOSleep(10000);
            yudiDisplaySample(0);
        }
    }
''' + src[end:]
    # Optional independent test: advertise the real display type while leaving
    # the DT plane detached. Mode 1 observes the original behaviour unchanged.
    anchor = 'if(noDtAttach){dtAttached=true;} OSSafeReleaseNULL(data);'
    src = replace_once(src, anchor, r'''const unsigned yMode=yudiDisplayMode();
                    unsigned typeResult=2; // 2: no set attempted, 0: failed, 1: succeeded
                    if(yMode==2 && noDtAttach && data) {
                        const bool ok=nub->setProperty("device_type",data);
                        typeResult=(unsigned)ok;
                        IOLog("[YDISP] type-set=%u\n",(unsigned)ok);
                    }
                    if(yMode) {
                        const unsigned hasType=nub->getProperty("device_type")!=nullptr;
                        const unsigned snapshot=0x20u|((unsigned)dtAttached<<4)|(typeResult<<1)|hasType;
                        __atomic_store_n(&yudiProvider,snapshot,__ATOMIC_RELEASE);
                        IOLog("[YDISP] mode=%u dt-real=%u type=%u\n",yMode,(unsigned)dtAttached,hasType);
                    }
                    if(noDtAttach){dtAttached=true;} OSSafeReleaseNULL(data);''')
    # Report changes at the callbacks as well as sampling the aggregate.
    # Silence on identical status. A failure and recovery within one poll
    # remain visible. Do not change any return value or console ownership.
    anchor = 'static IOService *pendingLegacyDisplay;'
    src = replace_once(src, anchor, r'''static unsigned yudiEventEnabled, yudiErrMask, yudiLastError[7];
static_assert(__atomic_always_lock_free(8,nullptr),"64-bit diagnostics must not need locks");
static uint64_t yudiEvents[128];
static unsigned yudiWrite;
extern "C" int get_preemption_level(void);
// Producers only touch fixed memory. No console calls, waits or allocations.
static void yudiEvent(unsigned which,const char *,unsigned code,bool failed) {
    static uint64_t seen[7];
    if(!__atomic_load_n(&yudiEventEnabled,__ATOMIC_RELAXED) || which>=7)return;
    if(failed) {
        __atomic_store_n(&yudiLastError[which],code,__ATOMIC_RELAXED);
        __atomic_fetch_or(&yudiErrMask,1u<<which,__ATOMIC_RELEASE);
    }
    const uint64_t value=(1ULL<<33)|((uint64_t)failed<<32)|code;
    if(__atomic_exchange_n(&seen[which],value,__ATOMIC_RELAXED)==value)return;
    const unsigned seq=__atomic_fetch_add(&yudiWrite,1u,__ATOMIC_RELAXED);
    const uint64_t entry=((uint64_t)(seq&0xffffffu)<<40)|(1ULL<<39)|((uint64_t)which<<33)|((uint64_t)failed<<32)|code;
    __atomic_store_n(&yudiEvents[seq&127],entry,__ATOMIC_RELEASE);
}
// Single consumer, invoked only by the late reporter, after its initial sleep.
static bool yudiCanPrint() {
    if(ml_at_interrupt_context() || !ml_get_interrupts_enabled() || get_preemption_level()!=0)return false;
    PE_Video video={};
    return !PE_current_console(&video) && video.v_baseAddr && video.v_width && video.v_height && video.v_depth==32;
}
static void yudiDrain() {
    static unsigned next;
    const unsigned end=__atomic_load_n(&yudiWrite,__ATOMIC_ACQUIRE);
    if(end-next>128) {
        IOLog("[YEV] overflow=%u\n",end-next-128);
        next=end-128;
    }
    while(next!=end) {
        const uint64_t word=__atomic_load_n(&yudiEvents[next&127],__ATOMIC_ACQUIRE);
        if(!(word&(1ULL<<39)) || (word>>40)!=(next&0xffffffu))break;
        const unsigned tag=(unsigned)(word>>33)&7u;
        const char *label=tag==0?"client":tag==1?"validate":tag==2?"transfer":
            tag==3?"retire":tag==4?"fallback":tag==5?"prepare":"power";
        IOLog("[YEV] %s failed=%u code=%x\n",label,(unsigned)(word>>32)&1u,(unsigned)word);
        ++next;
    }
}
''' + anchor)
    for site, call in [
        ('native_legacy_prepare_reason=1;', '5,"prepare",1,true'),
        ('native_legacy_prepare_reason=2;', '5,"prepare",2,true'),
        ('native_legacy_prepare_reason=3;', '5,"prepare",3,true'),
        ('native_legacy_pm_status=status;', '6,"power",(unsigned)status,status!=0'),
        ('native_legacy_client_status=status;', '0,"client",(unsigned)status,status!=0'),
        ('native_legacy_swap_validation_reason=reason;', '1,"validate",reason,!accepted'),
        ('native_legacy_transfer_status=status;', '2,"transfer",(unsigned)status,status!=0'),
        ('native_legacy_retirement_calls=native_legacy_retirement_calls+1;', '3,"retire",0,false'),
        ('native_legacy_gpu_fallbacks=native_legacy_gpu_fallbacks+1;', '4,"fallback",(unsigned)status,true')]:
        src = replace_once(src, site, site + '\n    yudiEvent(' + call + ');')
    site = 'if (boot_progress_prepare_scanout()) {'
    src = replace_once(src, site, site + '\n            yudiEvent(5,"prepare",0,false);')
    site = 'const unsigned yMode=yudiDisplayMode();\n                    unsigned typeResult'
    src = replace_once(src, site, '''const unsigned yMode=yudiDisplayMode();
                    __atomic_store_n(&yudiEventEnabled,(unsigned)(yMode!=0),__ATOMIC_RELAXED);
                    unsigned typeResult''')
    return src


# Set Xiaomi Pad 6 Max 14 (yudi) 14.0" 2880x1800 panel density (242 DPI) + IOLog breadcrumbs + yudi-no-dt-attach=1 bypass
probe_src = OUT / 'YudiLegacyDisplayProbe.cpp'
probe_txt = (KITS / 'LegacyDisplayProbe.cpp').read_text()
probe_txt = probe_txt.replace('const uint32_t dotsPerInch=294;', 'const uint32_t dotsPerInch=242;')
probe_txt = probe_txt.replace(
    'displayTreeParent=IORegistryEntry::fromPath("/arm-io",gIODTPlane);',
    'unsigned noDtAttach=0; PE_parse_boot_argn("yudi-no-dt-attach",&noDtAttach,sizeof(noDtAttach)); '
    'IOLog("YUDI_DISP: 1 phase=4 noDtAttach=%u\\n", noDtAttach); '
    'displayTreeParent=noDtAttach?nullptr:IORegistryEntry::fromPath("/arm-io",gIODTPlane); '
    'IOLog("YUDI_DISP: 2 displayTreeParent=%p\\n", displayTreeParent);'
)
probe_txt = probe_txt.replace(
    'dtAttached=nub->attachToParent(displayTreeParent,gIODTPlane);',
    'IOLog("YUDI_DISP: 3 before attachToParent\\n"); dtAttached=nub->attachToParent(displayTreeParent,gIODTPlane); IOLog("YUDI_DISP: 4 dtAttached=%u\\n", dtAttached);'
)
probe_txt = probe_txt.replace(
    'OSSafeReleaseNULL(data);native_legacy_dt_attached=dtAttached;',
    'if(noDtAttach){dtAttached=true;} OSSafeReleaseNULL(data);native_legacy_dt_attached=dtAttached; IOLog("YUDI_DISP: 4b final dtAttached=%u\\n", dtAttached);'
)
probe_txt = probe_txt.replace(
    'SInt32 score=0;native_legacy_probe_match=(phase!=4 || dtAttached) && display->probe(nub,&score)==display;',
    'IOLog("YUDI_DISP: 5 before probe phase=%u dt=%u\\n", phase, dtAttached); SInt32 score=0;native_legacy_probe_match=(phase!=4 || dtAttached) && display->probe(nub,&score)==display; IOLog("YUDI_DISP: 6 probe=%u\\n", native_legacy_probe_match);'
)
probe_txt = probe_txt.replace(
    'if(attached){native_legacy_stage=5;started=display->start(nub);native_legacy_start_result=started;}',
    'if(attached){IOLog("YUDI_DISP: 7 before display->start\\n"); native_legacy_stage=5;started=display->start(nub);native_legacy_start_result=started; IOLog("YUDI_DISP: 8 after display->start=%u\\n", started);}'
)
probe_txt = probe_txt.replace(
    'if(dtAttached)nub->detachFromParent(displayTreeParent,gIODTPlane);',
    'if(dtAttached && displayTreeParent)nub->detachFromParent(displayTreeParent,gIODTPlane);'
)
def yudi_revision():
    # The workflow checks out yudi-port-lab alongside UniXNU. Some build
    # environments do not forward the runner's GITHUB_SHA.
    sha = os.environ.get('GITHUB_SHA', '')
    if not sha:
        for folder in ROOT.parents:
            repo = folder / 'yudi-port-lab'
            if (repo / '.git').exists():
                sha = run(['git', '-C', repo, 'rev-parse', 'HEAD'], text=True).strip()
                break
    if len(sha)==40 and all(c in '0123456789abcdef' for c in sha):
        return sha[:8]
    return 'local'

probe_src.write_text(yudi_display_diagnostics(probe_txt).replace('@YUDI_COMMIT@',yudi_revision()))
compile_cpp(probe_src, OUT / 'LegacyDisplayProbe.o')

support = OUT / 'LegacyDisplaySupport27.cpp'
support.write_text('''// SPDX-License-Identifier: BSD-2-Clause-Patent
#include <IOKit/IOMemoryDescriptor.h>
#include <libkern/c++/OSDictionary.h>
#include <libkern/c++/OSNumber.h>
extern "C" IOMemoryDescriptor *native_legacy_surface_descriptor(OSObject *);
extern "C" OSObject *native_legacy_surface_create(OSObject *,void *,OSDictionary *);
extern "C" IOReturn native_legacy_surface_allocate(OSObject *);
extern "C" uint64_t native_legacy_surface_width(OSObject *),native_legacy_surface_height(OSObject *);
extern "C" uint64_t native_legacy_surface_stride(OSObject *);
extern "C" uint32_t native_legacy_surface_format(OSObject *),native_legacy_surface_planes(OSObject *);
extern "C" OSObject *native_legacy_default_surface_create(OSObject *root,uint32_t width,uint32_t height) {
    if(!root || !width || !height || width>16384 || height>16384)return nullptr;
    const uint64_t stride=(uint64_t(width)*4+127)&~uint64_t(127);
    const uint64_t bytes=(stride*height+4095)&~uint64_t(4095);
    OSDictionary *properties=OSDictionary::withCapacity(6);
    if(!properties)return nullptr;
    const char *keys[]={"IOSurfaceWidth","IOSurfaceHeight","IOSurfaceBytesPerRow",
                        "IOSurfaceBytesPerElement","IOSurfacePixelFormat","IOSurfaceAllocSize"};
    const uint64_t values[]={width,height,stride,4,0x42475241,bytes};
    bool valid=true;
    for(unsigned i=0;i<6 && valid;++i) {
        OSNumber *number=OSNumber::withNumber(values[i],64);
        valid=number && properties->setObject(keys[i],number);
        if(number)number->release();
    }
    OSObject *surface=valid?native_legacy_surface_create(root,nullptr,properties):nullptr;
    properties->release();
    if(!surface){printf("yudi-fb: default surface factory failed\\n");return nullptr;}
    IOReturn status=native_legacy_surface_allocate(surface);
    IOMemoryDescriptor *memory=native_legacy_surface_descriptor(surface);
    valid=status==kIOReturnSuccess && memory && memory->getLength()>=bytes &&
          native_legacy_surface_width(surface)==width && native_legacy_surface_height(surface)==height &&
          native_legacy_surface_stride(surface)==stride && native_legacy_surface_format(surface)==0x42475241 &&
          native_legacy_surface_planes(surface)==0;
    printf("yudi-fb: default surface %p status 0x%x valid %u %ux%u stride %llu bytes %llu\\n",
           surface,status,valid,width,height,stride,bytes);
    if(!valid){surface->release();return nullptr;}
    return surface;
}
extern "C" uint64_t native_legacy_surface_allocation(OSObject *surface) {
    IOMemoryDescriptor *memory=native_legacy_surface_descriptor(surface);return memory?memory->getLength():0;
}
extern "C" {char boot_progress_ext[8][48];}
extern "C" int boot_progress_prepare_scanout(void) {return 1;}
extern "C" void boot_progress_cancel_scanout(void) {}
extern "C" void boot_progress_stage(const char *) {}
extern "C" int boot_progress_pulse_anchor(uintptr_t,uint64_t,unsigned,unsigned,unsigned) {return 0;}
''')
compile_cpp(support, OUT / 'LegacyDisplaySupport27.o')

compile_cpp(KITS / 'KeyStoreProbe.cpp', OUT / 'KeyStoreProbe.o')
print(run(['python3', ROOT / 'scripts/build-arm-driver.py', 'NativeKeyStoreEvents'], text=True), end='')
keyevents = ROOT / 'build/apple-key-store-state'
keyevents_late = keyevents / 'NativeKeyStoreEvents.late.o'
run([llvm / 'llvm-objcopy', '--remove-section=__DATA,__mod_init_func', '--globalize-symbol=__GLOBAL__sub_I_NativeKeyStoreEvents.cpp',
     keyevents / 'NativeKeyStoreEvents.o', keyevents_late])

print(run(['python3', ROOT / 'scripts/build-arm-driver.py', 'NativeGOPPresenter'], text=True), end='')
gop = ROOT / 'build/native-gop-presenter'
gop_late = gop / 'NativeGOPPresenter.late.o'
run([llvm / 'llvm-objcopy', '--remove-section=__DATA,__mod_init_func', '--globalize-symbol=__GLOBAL__sub_I_NativeGOPPresenter.cpp',
     gop / 'NativeGOPPresenter.o', gop_late])

# 3. Compile SoftwareAES (IOAESAccelerator for AppleImage4; CONFIG_XNU_NATIVE_AES stays unset)
AES_OUT = OUT / 'software-aes'
AES_OUT.mkdir(parents=True, exist_ok=True)
aes_abi = json.loads(Path(__file__).resolve().with_name(f'software-aes-{BUILD}.json').read_text())
require(aes_abi['kernelcache_sha256'] == abi['kernelcache_sha256'], 'AES fixture of the same collection')
require(int(aes_abi['instance_size'], 16) == 0x120, 'IOAESAccelerator instance size of OriginalAESABI.h')
compile_cpp(ROOT / 'drivers/SoftwareAES/NativeAES.cpp', AES_OUT / 'NativeAES.o', ('-DNATIVE_AES_DARWIN26=1',))
aes_raw = (AES_OUT / 'NativeAES.o').read_bytes()
aes_found = object_symbols(aes_raw)
aes_slots = [(int(t, 16), int(d, 16)) for t, d in aes_abi['slots']]
aes_pure = int(aes_abi['pure_target'], 16)
aes_bindings = {n: int(v, 16) + slide for n, v in aes_abi['bindings'].items()}
aes_vt = '__ZTV9NativeAES'
aes_family = ('19IOCryptoAccelerator', '16IOAESAccelerator')
aes_entries = object_vtable(aes_raw, aes_found, aes_vt, len(aes_slots) + 1)
require(all(aes_entries[:len(aes_slots)]) and not aes_entries[len(aes_slots)], f'{aes_vt}: exact {len(aes_slots)} IOAESAccelerator entries')
aes_own = ('__ZN9NativeAES', '__ZNK9NativeAES')
for i, (name, word) in enumerate(aes_entries[:len(aes_slots)]):
    require(word >> 63 and word >> 48 & 1 and word >> 49 & 3 == 0 and (word >> 32) & 0xffff == aes_slots[i][1],
            f'{aes_vt} slot {i} ({name}) signed with original diversity {aes_slots[i][1]:#x}')
    if name.startswith(aes_own):
        continue
    if any(c in name for c in aes_family):
        require(aes_slots[i][0] != aes_pure, f'{aes_vt} slot {i}: abstract original slot implemented')
        require(aes_bindings.setdefault(name, aes_slots[i][0] + slide) == aes_slots[i][0] + slide,
                f'{aes_vt} slot {i} ({name}) is original entry')
    else:
        require(i < BASE, f'{aes_vt} slot {i} ({name}) is a kernel method')
aes_used = {n for n, _, k in aes_found if k == 1 and any(c in n for c in aes_family)}
require(not (aes_used - set(aes_bindings)), f'AES imports bound: {sorted(aes_used - set(aes_bindings))}')
aes_used |= {e[0] for e in aes_entries[:len(aes_slots)] if not e[0].startswith(aes_own) and any(c in e[0] for c in aes_family)}
aes_text, aes_addresses = '.text\n.p2align 2\n', ''
for name in sorted(aes_used):
    va = aes_bindings[name]
    if name.endswith('10gMetaClassE') or name.startswith('__ZTV'):
        aes_addresses += f'.globl {name}\n.set {name}, {va:#x}\n'
    else:
        aes_addresses += f'.globl {name}.original\n.set {name}.original, {va:#x}\n'
        aes_text += f'.globl {name}\n{name}:\n bti c\n b {name}.original\n'
(AES_OUT / 'aes-bindings.S').write_text(aes_text)
(AES_OUT / 'aes-addresses.S').write_text(aes_addresses)
for stem in ('aes-bindings', 'aes-addresses'):
    run(['xcrun', 'clang', '-target', TRIPLE, '-isysroot', sdk, '-c', AES_OUT / (stem + '.S'), '-o', AES_OUT / (stem + '.o')])
aes_late = AES_OUT / 'NativeAES.late.o'
run([llvm / 'llvm-objcopy', '--remove-section=__DATA,__mod_init_func', '--globalize-symbol=__GLOBAL__sub_I_NativeAES.cpp',
     AES_OUT / 'NativeAES.o', aes_late])
compile_cpp(KITS / 'SoftwareAesProbe.cpp', AES_OUT / 'SoftwareAesProbe.o', ())
print(f'AES: {len(aes_used)} original bindings, {aes_vt} matches {len(aes_slots)} diversities')

# 3b. Compile virtual en0 (ShengEthernet, IOEthernetController for IOTimeSyncFamily / clocksyncd / WindowServer)
ETH_OUT = OUT / 'ethernet'
ETH_OUT.mkdir(parents=True, exist_ok=True)
eth_abi = json.loads(Path(__file__).resolve().with_name(f'net-ether-{BUILD}.json').read_text())
require(eth_abi['kernelcache_sha256'] == abi['kernelcache_sha256'], 'Ethernet fixture of the same collection')
macsdk = run(['xcrun', '--sdk', 'macosx', '--show-sdk-path'], text=True).strip()
ionet = ROOT / '.cache/IONetworkingFamily-188'
if not (ionet / 'IONetworkController.h').is_file():
    subprocess.run(['git', 'clone', '-q', '--depth', '1', '--branch', 'IONetworkingFamily-188',
                    'https://github.com/apple-oss-distributions/IONetworkingFamily.git', str(ionet)], check=True)
ionet_include = ETH_OUT / 'include/IOKit'
ionet_include.mkdir(parents=True, exist_ok=True)
if not (ionet_include / 'network').exists():
    (ionet_include / 'network').symlink_to(ionet)
compile_cpp(KITS / 'ShengEthernet.cpp', ETH_OUT / 'ShengEthernet.o',
            ('-I', str(ETH_OUT / 'include'), '-idirafter', f'{macsdk}/System/Library/Frameworks/Kernel.framework/Headers',
             f'-DSHENG_ETHERNET_CONTROLLER_SIZE={eth_abi["instance_size"]}',
             f'-DSHENG_ETHERNET_INTERFACE_SIZE={eth_abi["interface_instance_size"]}'))
eth_raw = (ETH_OUT / 'ShengEthernet.o').read_bytes()
eth_found = object_symbols(eth_raw)
eth_pure = int(eth_abi['pure_target'], 16)
eth_bindings = {n: int(v, 16) + slide for n, v in eth_abi['bindings'].items()}
eth_family = tuple(f'{len(c)}{c}' for c in ('IONetworkController', 'IOEthernetController', 'IONetworkMedium', 'IONetworkInterface',
                                            'IOEthernetInterface', 'IOOutputQueue'))
eth_used = {n for n, _, k in eth_found if k == 1 and any(c in n for c in eth_family)}


def eth_family_vtable(cls, base, fslots):
    vt = f'__ZTV{len(cls)}{cls}'
    own = (f'__ZN{len(cls)}{cls}', f'__ZNK{len(cls)}{cls}')
    entries = object_vtable(eth_raw, eth_found, vt, len(fslots) + 1)
    require(all(entries[:len(fslots)]) and not entries[len(fslots)], f'{vt}: exact {len(fslots)} {base} entries')
    override_slot = {}
    for i, (name, word) in enumerate(entries[:len(fslots)]):
        require(word >> 63 and word >> 48 & 1 and word >> 49 & 3 == 0 and (word >> 32) & 0xffff == fslots[i][1],
                f'{vt} slot {i} ({name}) signed with original diversity {fslots[i][1]:#x}')
        if name.startswith(own):
            override_slot[name[len(own[0]) if name.startswith(own[0]) else len(own[1]):]] = i
        elif any(c in name for c in eth_family):
            require(fslots[i][0] != eth_pure, f'{vt} slot {i}: abstract original slot implemented')
            require(eth_bindings.setdefault(name, fslots[i][0] + slide) == fslots[i][0] + slide,
                    f'{vt} slot {i} ({name}) is original entry')
        else:
            require(i < BASE, f'{vt} slot {i} ({name}) is a kernel method')
    for name in sorted(eth_used - set(eth_bindings)):
        tail = next((name[len(q):] for q in (f'__ZN{len(base)}{base}', f'__ZNK{len(base)}{base}') if name.startswith(q)), None)
        if tail in override_slot:
            eth_bindings[name] = fslots[override_slot[tail]][0] + slide
    eth_used.update(e[0] for e in entries[:len(fslots)] if not e[0].startswith(own) and any(c in e[0] for c in eth_family))
    return vt


eth_slots = [(int(t, 16), int(d, 16)) for t, d in eth_abi['slots']]
interface_slots = [(int(t, 16), int(d, 16)) for t, d in eth_abi['interface_slots']]
eth_vt = eth_family_vtable('ShengEthernet', 'IOEthernetController', eth_slots)
interface_vt = eth_family_vtable('ShengWifiInterface', 'IOEthernetInterface', interface_slots)
require(not (eth_used - set(eth_bindings)), f'Ethernet imports bound: {sorted(eth_used - set(eth_bindings))}')
eth_text, eth_addresses = '.text\n.p2align 2\n', ''
for name in sorted(eth_used):
    va = eth_bindings[name]
    if name.endswith('10gMetaClassE') or name.startswith('__ZTV'):
        eth_addresses += f'.globl {name}\n.set {name}, {va:#x}\n'
    else:
        eth_addresses += f'.globl {name}.original\n.set {name}.original, {va:#x}\n'
        eth_text += f'.globl {name}\n{name}:\n bti c\n b {name}.original\n'
(ETH_OUT / 'eth-bindings.S').write_text(eth_text)
(ETH_OUT / 'eth-addresses.S').write_text(eth_addresses)
for stem in ('eth-bindings', 'eth-addresses'):
    run(['xcrun', 'clang', '-target', TRIPLE, '-isysroot', sdk, '-c', ETH_OUT / (stem + '.S'), '-o', ETH_OUT / (stem + '.o')])
eth_late = ETH_OUT / 'ShengEthernet.late.o'
run([llvm / 'llvm-objcopy', '--remove-section=__DATA,__mod_init_func', '--globalize-symbol=__GLOBAL__sub_I_ShengEthernet.cpp',
     ETH_OUT / 'ShengEthernet.o', eth_late])
print(f'Ethernet: {len(eth_used)} original bindings, {eth_vt} ({len(eth_slots)}), {interface_vt} ({len(interface_slots)})')

# 3c. SM8475 (yudi) Adreno 730 GPU power/GMU/Metal probe + GPU memory pool
GPU_OUT = OUT / 'yudi-gpu'
GPU_OUT.mkdir(parents=True, exist_ok=True)
compile_cpp(KITS / 'GpuMemoryPool.cpp', GPU_OUT / 'GpuMemoryPool.o', ())
gpu_inc = tuple(x for d in ('drivers/Adreno740', 'kits/ArmSmmu4K', 'kits/AdrenoFirmware', 'kits/AdrenoPM4', 'kits/Sm8550Platform')
                for x in ('-I', str(ROOT / d)))
gpu_src = GPU_OUT / 'YudiGpuPowerProbe.cpp'
gpu_src.write_text(yudi_gpu_diagnostics((KITS / 'GpuPowerProbe.cpp').read_text()))
compile_cpp(gpu_src, GPU_OUT / 'GpuPowerProbe.o', ('-iquote', str(KITS), *gpu_inc))
print('GPU: compiled GpuMemoryPool.o + GpuPowerProbe.o (SM8475 Adreno 730v3)')

# 4. Archive everything into libNativeLegacyDisplay.late.a
archive = OUT / 'libNativeLegacyDisplay.late.a'
archive.unlink(missing_ok=True)
run(['xcrun', 'ar', 'rcs', archive,
     late, OUT / 'original-bindings.o', OUT / 'original-addresses.o',
     OUT / 'LegacyDisplayProbe.o', OUT / 'LegacyDisplaySupport27.o', gop_late,
     OUT / 'KeyStoreProbe.o', keyevents_late,
     aes_late, AES_OUT / 'aes-bindings.o', AES_OUT / 'aes-addresses.o', AES_OUT / 'SoftwareAesProbe.o',
     eth_late, ETH_OUT / 'eth-bindings.o', ETH_OUT / 'eth-addresses.o',
     GPU_OUT / 'GpuMemoryPool.o', GPU_OUT / 'GpuPowerProbe.o'])

sources = [
    ROOT / 'drivers/GopFramebuffer/NativeLegacyDisplay.cpp',
    ROOT / 'drivers/GopFramebuffer/NativeGOPPresenter.cpp',
    KITS / 'LegacyDisplayProbe.cpp',
    KITS / 'GpuPowerProbe.cpp',
    KITS / 'KeyStoreProbe.cpp',
    ROOT / 'drivers/AppleKeyStoreState/NativeKeyStoreEvents.cpp',
    ROOT / 'drivers/SoftwareAES/NativeAES.cpp',
    KITS / 'SoftwareAesProbe.cpp',
    ROOT / 'scripts' / ABI_PATH.name,
    ROOT / 'scripts' / f'software-aes-{BUILD}.json',
]
(OUT / 'build-report.json').write_text(json.dumps(dict(
    source_sha256={str(p.relative_to(ROOT)): sha(p) for p in sources if p.is_file()},
    generated_abi_sha256=sha(OUT / 'OriginalLegacyFramebufferABI.h'),
    generated_native_display_sha256=sha(native_src),
    generated_display_probe_sha256=sha(probe_src),
    generated_gpu_probe_sha256=sha(gpu_src),
    kernelcache_sha256=abi['kernelcache_sha256'],
    compiled_object_sha256=sha(obj),
    archive_sha256=sha(archive),
    bindings={n: hex(v) for n, v in bindings.items()},
    virtual_entries=len(slots),
    owned_entries=owned,
    inherited_native_entries=native,
    original_bindings='fixed-collection-addresses',
    original_instructions_modified=False,
), indent=2) + '\n')

print(f'Built yudi LegacyDisplay+KeyStore+SoftwareAES archive: {archive} ({len(owned)} owned, {len(native)} native, {len(bindings)} bindings)')
