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

from kernel_target import ARCH, IOS_VERSION, TRIPLE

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
# SM8475 (yudi): DPU 8.0 MDP range is 0xae01000+0x83000 (capep.dts 0xae00000+0x84000) and boot stride is 2880*4 = 0x2d00.
nld_src = ROOT / 'drivers/GopFramebuffer/NativeLegacyDisplay.cpp'
nld_txt = nld_src.read_text()
if 'kBootStride=0x2fa0;' in nld_txt:
    nld_txt = nld_txt.replace('kBootStride=0x2fa0;', 'kBootStride=0x2d00;', 1)
require('kBootStride=0x2d00;' in nld_txt, 'NativeLegacyDisplay.cpp missing yudi kBootStride=0x2d00')
if 'IODeviceMemory::withRange(0xae01000,0x8f000);' in nld_txt:
    nld_txt = nld_txt.replace('IODeviceMemory::withRange(0xae01000,0x8f000);', 'IODeviceMemory::withRange(0xae01000,0x83000);', 1)
require('IODeviceMemory::withRange(0xae01000,0x83000);' in nld_txt, 'NativeLegacyDisplay.cpp missing yudi MDP range 0x83000')
nld_src.write_text(nld_txt)
print(run(['python3', ROOT / 'scripts/build-arm-driver.py', 'NativeLegacyDisplay'], text=True), end='')

obj = OUT / 'NativeLegacyDisplay.o'
raw = obj.read_bytes()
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


def compile_c(src, dst, recipe='osfmk/DEVELOPMENT/startup.o.json', extra=()):
    rc = json.loads((ROOT / 'build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837' / recipe).read_text().strip().rstrip(','))
    cmd, args, i = [], rc['arguments'], 0
    while i < len(args):
        value = args[i]
        if value == rc['file']:
            cmd.append(str(src))
        elif value in ('-o', '-MF', '-MT', '-MJ'):
            if value == '-o':
                cmd += ['-o', str(dst)]
            i += 1
        elif value == '-Xclang' and args[i + 1].startswith('-W'):
            i += 1
        elif not value.startswith('-W'):
            cmd.append(value)
        i += 1
    cmd += ['-Wall', '-Wextra', '-Werror', '-mgeneral-regs-only', '-I', str(ROOT / '.cache/xnu-work/osfmk'), '-I', str(ROOT / 'kits/sheng'), *extra]
    run(cmd, cwd=rc['directory'])


KITS = ROOT / 'kits/sheng'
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
probe_src.write_text(probe_txt)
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
compile_cpp(KITS / 'GpuPowerProbe.cpp', GPU_OUT / 'GpuPowerProbe.o', gpu_inc)
print('GPU: compiled GpuMemoryPool.o + GpuPowerProbe.o (SM8475 Adreno 730v3)')

# 3d. SM8475 (yudi) HID + Novatek NT36532 SPI Touchscreen + PMK8350/PM8350 Buttons
DEVICE = Path(os.environ.get('UNIXNU_DEVICE') or (ROOT / 'kits/sheng').resolve().parent)
HID_OUT = OUT / 'yudi-hid'
HID_OUT.mkdir(parents=True, exist_ok=True)
hid_inc = HID_OUT / 'include'
hid_ref = ROOT / 'refer/IOHIDFamily'
require((hid_ref / 'IOHIDFamily/IOHIDDevice.h').is_file(), f'IOHIDFamily refer source missing at {hid_ref}')
import shutil
for src_dir, rel in ((hid_ref / 'IOHIDFamily', 'IOKit/hid'),
                     (hid_ref / 'IOHIDSystem/IOKit/hidsystem', 'IOKit/hidsystem')):
    dst_dir = hid_inc / rel
    dst_dir.mkdir(parents=True, exist_ok=True)
    for hp in sorted(src_dir.glob('*.h')):
        shutil.copyfile(hp, dst_dir / hp.name)
shutil.copyfile(Path(macsdk) / 'usr/include/TargetConditionals.h', hid_inc / 'TargetConditionals.h')

hid_src_orig = DEVICE / 'drivers/ShengHidInput/NativeHidInput.cpp'
require(hid_src_orig.is_file(), f'Missing {hid_src_orig}')
hid_src = HID_OUT / 'NativeHidInput.cpp'
hid_txt = hid_src_orig.read_text()
# Patch panel dimensions from sheng (3048x2032) to yudi (2880x1800)
for old, new in [
    ('48*65536/3048,kEdgeY=48*65536/2032', '48*65536/2880,kEdgeY=48*65536/1800'),
    ('transformCoordinate(xs[i],30480),y=transformCoordinate(ys[i],20320)',
     'transformCoordinate(xs[i],28800),y=transformCoordinate(ys[i],18000)'),
    # touch-props=N (diagnostic, default 0): bit0 drops the Built-In property, bit1 DisplayIntegrated, bit2 DigitizerCollectionDispatch.
    # Taps are absolute but drags behave like a transposed trackpad delta; these properties decide how macOS treats the digitizer.
    ('if(touchOnly||touchEnabled){setProperty("Built-In",true);setProperty("DisplayIntegrated",true);setProperty("DigitizerCollectionDispatch",true);}',
     'if(touchOnly||touchEnabled){unsigned tp=0;PE_parse_boot_argn("touch-props",&tp,sizeof(tp));if(!(tp&1u))setProperty("Built-In",true);if(!(tp&2u))setProperty("DisplayIntegrated",true);if(!(tp&4u))setProperty("DigitizerCollectionDispatch",true);}'),
]:
    require(old in hid_txt, f'NativeHidInput.cpp missing: {old}')
    hid_txt = hid_txt.replace(old, new, 1)
hid_src.write_text(hid_txt)

compile_cpp(hid_src, HID_OUT / 'NativeHidInput.o', (
    '-I', str(hid_inc),
    '-idirafter', f'{macsdk}/System/Library/Frameworks/Kernel.framework/Versions/A/Headers',
    '-DNATIVE_HID_SOURCE_API=1',
    '-mgeneral-regs-only',
))
# SM8475 (yudi) Nanosic 803 magnetic keyboard + touchpad HID cover (compiled against the same IOHIDDevice ABI)
KBD_OUT = OUT / 'yudi-keyboard'
KBD_OUT.mkdir(parents=True, exist_ok=True)
wn_h_src = KBD_OUT / 'Wn8030.h'
wn_h_txt = (KITS / 'Wn8030.h').read_text()
# yudi nanosic,803 prefixes I2C write commands with client addr 0x4c (not 0x5c)
require('#define WN8030_REG_WRITE 0x5cu' in wn_h_txt, 'Wn8030.h missing WN8030_REG_WRITE')
wn_h_src.write_text(wn_h_txt.replace('#define WN8030_REG_WRITE 0x5cu', '#define WN8030_REG_WRITE 0x4cu', 1))
wn_c_src = KBD_OUT / 'Wn8030.c'
shutil.copyfile(KITS / 'Wn8030.c', wn_c_src)
compile_c(wn_c_src, KBD_OUT / 'Wn8030.o', extra=('-I', str(KBD_OUT), '-I', str(KITS)))

compile_cpp(KITS / 'KeyboardCover.cpp', KBD_OUT / 'KeyboardCover.o', (
    '-I', str(KBD_OUT),
    '-I', str(hid_inc),
    '-I', str(KITS),
    '-idirafter', f'{macsdk}/System/Library/Frameworks/Kernel.framework/Versions/A/Headers',
    '-DXNU_TARGET_OS_OSX=1',
    '-mgeneral-regs-only',
))
hid_abi = json.loads(Path(__file__).resolve().with_name(f'hid-device-{BUILD}.json').read_text())
hid_slots = [(int(t, 16), int(d, 16)) for t, d in hid_abi['slots']]
hid_pure = {i for i, (t, _) in enumerate(hid_slots) if t == PURE_TARGET}
hid_bindings = {n: int(v, 16) + slide for n, v in hid_abi['bindings'].items()}
hid_by_div = {}
for i, (_, d) in enumerate(hid_slots):
    hid_by_div.setdefault(d, []).append(i)
hid_vtables = []
hid_slot_of = {}
for hid_obj in (HID_OUT / 'NativeHidInput.o', KBD_OUT / 'KeyboardCover.o'):
    hid_raw = hid_obj.read_bytes()
    hid_found = object_symbols(hid_raw)
    vtables = [n for n, _, k in hid_found if n.startswith('__ZTV') and k != 1 and '9MetaClassE' not in n]
    for vt_name in vtables:
        for i, entry in enumerate(object_vtable(hid_raw, hid_found, vt_name, len(hid_slots))):
            if entry and '11IOHIDDevice' in entry[0]:
                require(hid_slot_of.setdefault(entry[0], i) == i, f'{entry[0]}: one slot')
    for name in sorted({n for n, _, k in hid_found if k == 1 and '11IOHIDDevice' in n} - set(hid_bindings)):
        if name in hid_slot_of:
            slot = hid_slot_of[name]
        else:
            matches = hid_by_div.get(discriminator(name[1:]), [])
            require(len(matches) == 1, f'{name}: one original IOHIDDevice slot')
            slot = matches[0]
        require(slot not in hid_pure, f'{name}: not abstract')
        hid_bindings[name] = hid_slots[slot][0] + slide
    for vt_name in vtables:
        entries = object_vtable(hid_raw, hid_found, vt_name, len(hid_slots))
        require(all(entries), f'{vt_name}: {len(hid_slots)} IOHIDDevice entries')
        for i, (name, word) in enumerate(entries):
            require(word >> 63 and word >> 48 & 1 and word >> 49 & 3 == 0 and (word >> 32) & 0xffff == hid_slots[i][1],
                    f'{vt_name} slot {i} ({name}) diversity {hid_slots[i][1]:#x}')
            if '11IOHIDDevice' in name:
                require(hid_bindings.get(name) == hid_slots[i][0] + slide, f'{vt_name} slot {i} ({name}) original entry')
    hid_vtables += vtables
HID_DATA = {'__ZN11IOHIDDevice10gMetaClassE', '__ZTV11IOHIDDevice'}
hid_text, hid_addrs = '.text\n.p2align 2\n', ''
for name, va in sorted(hid_bindings.items()):
    if name in HID_DATA:
        hid_addrs += f'.globl {name}\n.set {name}, {va:#x}\n'
    else:
        hid_addrs += f'.globl {name}.original\n.set {name}.original, {va:#x}\n'
        hid_text += f'.globl {name}\n{name}:\n bti c\n b {name}.original\n'
(HID_OUT / 'hid-bindings.S').write_text(hid_text)
(HID_OUT / 'hid-addresses.S').write_text(hid_addrs)
for stem in ('hid-bindings', 'hid-addresses'):
    run(['xcrun', 'clang', '-target', TRIPLE, '-isysroot', sdk, '-c', HID_OUT / (stem + '.S'), '-o', HID_OUT / (stem + '.o')])
hid_late = HID_OUT / 'NativeHidInput.late.o'
run([llvm / 'llvm-objcopy', '--remove-section=__DATA,__mod_init_func', '--globalize-symbol=__GLOBAL__sub_I_NativeHidInput.cpp',
     HID_OUT / 'NativeHidInput.o', hid_late])
kbd_late = KBD_OUT / 'KeyboardCover.late.o'
run([llvm / 'llvm-objcopy', '--remove-section=__DATA,__mod_init_func', '--globalize-symbol=__GLOBAL__sub_I_KeyboardCover.cpp',
     KBD_OUT / 'KeyboardCover.o', kbd_late])

# Patch KeyboardProbe.cpp for SM8475 (yudi): QUP1 SE5 (i2c@a94000, SPI 358), GCC 0x62008, TLMM pins 46/42/83/48/49/50/10/23, internal-flash nanosic,803
kbp_src = KBD_OUT / 'KeyboardProbe.cpp'
kbp_txt = (KITS / 'KeyboardProbe.cpp').read_text()
kbp_repls = [
    ('extern "C" const uint8_t native_keyboard_firmware[];\nextern "C" const uint32_t native_keyboard_firmware_size;',
     'extern "C" { volatile uint8_t native_keyboard_last_frame[16]; volatile uint32_t native_keyboard_diag[12]; }\n'
     'static unsigned gKbdUseHall = 0;\n'
     'static bool gKbdProbed = false;'),
    ('constexpr uint64_t kGcc = 0x00100000ULL, kTlmm = 0x0f100000ULL, kSe = 0x00884000ULL, kRsc = 0x17a20000ULL, kCmdDb = 0x81c60000ULL;\n'
     'constexpr uint32_t kCmdDbSize = 0x20000, kRscTcs = 0xd00, kTcs = 2;\n'
     '// gcc-sm8550.c: QUP2 branch votes in 0x52010 (bit 0 wrap2 core, 1 S AHB, 2 M AHB, 3 core 2x, 5 SE1), their halt registers, the SE1 RCG.\n'
     'constexpr uint32_t kVote = 0x52010, kVoteBits = (1u << 0) | (1u << 1) | (1u << 2) | (1u << 3) | (1u << 5);\n'
     'constexpr uint32_t kHalts[] = {0x233d4, 0x233d0, 0x233cc, 0x23004, 0x1e13c};\n'
     'constexpr uint32_t kRcg = 0x1e148;\n'
     'constexpr uint32_t kSeIntid = 32 + 583, kTlmmIntid = 32 + 208;\n'
     'constexpr unsigned kStatusPin = 56, kSleepPin = 57, kResetPin = 58, kSdaPin = 60, kSclPin = 61, kIrqPin = 62, kLidPin = 171, kTabletPin = 172;',
     'constexpr uint64_t kGcc = 0x00100000ULL, kTlmm = 0x0f100000ULL, kSe = 0x00a94000ULL, kRsc = 0x17a20000ULL, kCmdDb = 0x80860000ULL;\n'
     'constexpr uint32_t kCmdDbSize = 0x20000, kRscTcs = 0xd00, kTcs = 4;\n'
     '// gcc-sm8450.c: QUP1 SE5 (qupv3_se13_i2c @ 0xa94000) branch votes in 0x62008 (bits 18,19,20,21,27), halt regs, SE5 RCG 0x28618.\n'
     'constexpr uint32_t kVote = 0x62008, kVoteBits = (1u << 18) | (1u << 19) | (1u << 20) | (1u << 21) | (1u << 27);\n'
     'constexpr uint32_t kHalts[] = {0x3314c, 0x33140, 0x28004, 0x28008, 0x28610};\n'
     'constexpr uint32_t kRcg = 0x28618;\n'
     'constexpr uint32_t kSeIntid = 32 + 358, kTlmmIntid = 32 + 208;\n'
     'constexpr unsigned kStatusPin = 46, kSleepPin = 42, kResetPin = 83, kSdaPin = 48, kSclPin = 49, kIrqPin = 50, kLidPin = 10, kTabletPin = 23;'),
    ('    for (PinIndex i : kHallPins) {\n'
     '        if (!(rd32(pin(i), kIntrStatus) & 1u)) continue;\n'
     '        wr32(pin(i), kIntrStatus, 0);\n'
     '        __atomic_fetch_add(&kb->hallIrqs, 1, __ATOMIC_RELEASE);\n'
     '        wake = true;\n'
     '    }',
     '    if (gKbdUseHall) {\n'
     '        for (PinIndex i : kHallPins) {\n'
     '            if (!pin(i) || !(rd32(pin(i), kIntrStatus) & 1u)) continue;\n'
     '            wr32(pin(i), kIntrStatus, 0);\n'
     '            __atomic_fetch_add(&kb->hallIrqs, 1, __ATOMIC_RELEASE);\n'
     '            wake = true;\n'
     '        }\n'
     '    }'),
    ('bool setupPins() {\n'
     '    for (unsigned i = 0; i < sizeof kPins / sizeof *kPins; ++i)\n'
     '        if (!mapRegion(kTlmm + tb_tlmm_ctl(kPins[i]), 0x1000, gKb->pin[i])) return fail(1, (int32_t)kPins[i]);\n'
     '    // Every pin interrupt off until it is armed.\n'
     '    for (PinIndex i : kInterruptPins) wr32(pin(i), kIntrCfg, rd32(pin(i), kIntrCfg) & ~1u);\n'
     '    setOutput(PinReset, false); wr32(pin(PinReset), kCtl, 1u << 9);           // output low, no pull, 2 mA\n'
     '    setOutput(PinSleep, false); wr32(pin(PinSleep), kCtl, 1u << 9 | 1u);      // output low, pull-down\n'
     '    wr32(pin(PinStatus), kCtl, 0);                                            // input, no pull\n'
     '    wr32(pin(PinIrq), kCtl, rd32(pin(PinIrq), kCtl) & 3u);                    // input, pull as found\n'
     '    for (PinIndex i : kBusPins) wr32(pin(i), kCtl, 1u << 2);          // qup2_se1, no pull, 2 mA\n'
     '    for (PinIndex i : kHallPins) wr32(pin(i), kCtl, 3u);            // input, pull-up\n'
     '    return true;\n'
     '}',
     'bool setupPins() {\n'
     '    PE_parse_boot_argn("keyboard-hall", &gKbdUseHall, sizeof gKbdUseHall);\n'
     '    const unsigned nPins = gKbdUseHall ? (unsigned)(sizeof kPins / sizeof *kPins) : (unsigned)PinLid;\n'
     '    for (unsigned i = 0; i < nPins; ++i)\n'
     '        if (!mapRegion(kTlmm + tb_tlmm_ctl(kPins[i]), 0x1000, gKb->pin[i])) return fail(1, (int32_t)kPins[i]);\n'
     '    // Disable IRQ on PinIrq (and hall pins only if keyboard-hall=1).\n'
     '    wr32(pin(PinIrq), kIntrCfg, rd32(pin(PinIrq), kIntrCfg) & ~1u);\n'
     '    if (gKbdUseHall) for (PinIndex i : kHallPins) wr32(pin(i), kIntrCfg, rd32(pin(i), kIntrCfg) & ~1u);\n'
     '    setOutput(PinReset, false); wr32(pin(PinReset), kCtl, 1u << 9);           // output low, no pull, 2 mA\n'
     '    setOutput(PinSleep, false); wr32(pin(PinSleep), kCtl, 1u << 9 | 1u);      // output low, pull-down\n'
     '    wr32(pin(PinStatus), kCtl, 0);                                            // input, no pull\n'
     '    wr32(pin(PinIrq), kCtl, rd32(pin(PinIrq), kCtl) & 3u);                    // input, pull as found\n'
     '    // Sample SDA/SCL as plain GPIO input with pull-up before switching to QUP13 func 1.\n'
     '    for (PinIndex i : kBusPins) wr32(pin(i), kCtl, 3u);\n'
     '    IODelay(50);\n'
     '    native_keyboard_diag[4] = (rd32(pin(PinSda), kIo) & 1u) | ((rd32(pin(PinScl), kIo) & 1u) << 1);\n'
     '    for (PinIndex i : kBusPins) wr32(pin(i), kCtl, 3u | (1u << 2));           // qup13 (func 1), pull-up, 2 mA\n'
     '    if (gKbdUseHall) for (PinIndex i : kHallPins) wr32(pin(i), kCtl, 3u);     // input, pull-up\n'
     '    IOLog("[YUDI-KBD] pins ok hall=%u gpio_i2c=0x%x\\n", gKbdUseHall, native_keyboard_diag[4]);\n'
     '    return true;\n'
     '}'),
    ('bool setupRails() {\n',
     'bool setupRails() {\n'
     '    unsigned wantRails = 0;\n'
     '    if (!PE_parse_boot_argn("keyboard-rails", &wantRails, sizeof wantRails) || !wantRails) { native_keyboard_diag[11] = 0; return true; }\n'
     '    native_keyboard_diag[11] = 1;\n'),
    ('    for (unsigned i = 0; i < 2; ++i) {\n'
     '        send(res[i].address + 8, 7);\n'
     '        send(res[i].address, rails[i].millivolts);\n'
     '        send(res[i].address + 4, 1);\n'
     '    }\n'
     '    return true;',
     '    for (unsigned i = 0; i < 2; ++i) {\n'
     '        send(res[i].address + 8, 7);\n'
     '        send(res[i].address, rails[i].millivolts);\n'
     '        send(res[i].address + 4, 1);\n'
     '    }\n'
     '    native_keyboard_diag[11] = 2;\n'
     '    return true;'),
    ('    const struct {const char *name; uint32_t millivolts;} rails[] = {{"ldob12", 1800}, {"ldob13", 3296}};',
     '    const struct {const char *name; uint32_t millivolts;} rails[] = {{"ldoc12", 1800}, {"ldoc13", 3296}};'),
    ('    if (!mapRegion(kGcc, 0x1000, kb->gccLow) || !mapRegion(kGcc + 0x1e000, 0x1000, kb->gcc1e) ||\n'
     '        !mapRegion(kGcc + 0x23000, 0x1000, kb->gcc23) || !mapRegion(kGcc + 0x52000, 0x1000, kb->gccVote)) return fail(3, -12);\n'
     '    wr32(kb->gccVote.va, TB_GCC_GPLL0_ENABLE & 0xfff, rd32(kb->gccVote.va, TB_GCC_GPLL0_ENABLE & 0xfff) | 1u);',
     '    if (!mapRegion(kGcc, 0x1000, kb->gccLow) || !mapRegion(kGcc + 0x28000, 0x1000, kb->gcc1e) ||\n'
     '        !mapRegion(kGcc + 0x33000, 0x1000, kb->gcc23) || !mapRegion(kGcc + 0x62000, 0x1000, kb->gccVote)) return fail(3, -12);\n'
     '    wr32(kb->gccVote.va, 0x018u, rd32(kb->gccVote.va, 0x018u) | 1u);'),
    ('            const uint32_t v = rd32((reg >> 12) == 0x1e ? kb->gcc1e.va : kb->gcc23.va, reg & 0xfff);',
     '            const uint32_t v = rd32((reg >> 12) == 0x28 ? kb->gcc1e.va : kb->gcc23.va, reg & 0xfff);'),
    ('    for (unsigned i = 0; i < 2000; ++i) {\n'
     '        bool running = true;\n'
     '        for (uint32_t reg : kHalts) {\n'
     '            const uint32_t v = rd32((reg >> 12) == 0x28 ? kb->gcc1e.va : kb->gcc23.va, reg & 0xfff);\n'
     '            if ((v & TB_CBCR_CLK_OFF) && !(v & 2u)) running = false;\n'
     '        }\n'
     '        if (running) return true;\n'
     '        IODelay(10);\n'
     '    }',
     '    const uintptr_t rcg = kb->gcc1e.va + (kRcg & 0xfff);\n'
     '    const uint32_t dfsr = rd32(rcg, TB_RCG_DFSR_CMD);\n'
     '    if (!(dfsr & 1u)) {\n'
     '        // ABL never initializes QUP1 SE5 DFS; explicitly select XO 19.2 MHz + ROOT_EN on RCG 0x28618.\n'
     '        wr32(rcg, TB_RCG_CFG, (rd32(rcg, TB_RCG_CFG) & ~0x371fu) | 1u);\n'
     '        wr32(rcg, TB_RCG_CMD, rd32(rcg, TB_RCG_CMD) | 3u);\n'
     '        for (unsigned j = 0; j < 500 && (rd32(rcg, TB_RCG_CMD) & 1u); ++j) IODelay(10);\n'
     '    }\n'
     '    native_keyboard_diag[5] = rd32(rcg, TB_RCG_CMD);\n'
     '    native_keyboard_diag[6] = rd32(rcg, TB_RCG_CFG);\n'
     '    IOLog("[YUDI-KBD] rcg dfsr=0x%x cmd=0x%x cfg=0x%x\\n", dfsr, native_keyboard_diag[5], native_keyboard_diag[6]);\n'
     '    for (unsigned i = 0; i < 2000; ++i) {\n'
     '        bool running = true;\n'
     '        for (uint32_t reg : kHalts) {\n'
     '            const uint32_t v = rd32((reg >> 12) == 0x28 ? kb->gcc1e.va : kb->gcc23.va, reg & 0xfff);\n'
     '            if ((v & TB_CBCR_CLK_OFF) && !(v & 2u)) running = false;\n'
     '        }\n'
     '        if (running) { native_keyboard_diag[7] = rd32(kb->gcc1e.va, 0x610u); return true; }\n'
     '        IODelay(10);\n'
     '    }\n'
     '    native_keyboard_diag[7] = rd32(kb->gcc1e.va, 0x610u);'),
    ('    const uint32_t proto = (rd32(se, GENI_FW_REVISION) >> 8) & 0xff;',
     '    const uint32_t proto = (rd32(se, GENI_FW_REVISION) >> 8) & 0xff;\n'
     '    const uint32_t dfsrBus = rd32(rcg, TB_RCG_DFSR_CMD);\n'
     '    if (!(dfsrBus & 1u)) level = 0; // direct 19.2 MHz XO RCG enabled in setupClocks\n'
     '    native_keyboard_diag[0] = rd32(se, 0x908u);\n'
     '    IOLog("[YUDI-KBD] se=0xa94000 proto=0x%x dfsr=0x%x dfs=%u khz=%u clkcfg=0x%x ios=0x%x irq=%u st=%u\\n",\n'
     '          proto, dfsrBus, level, kb->khz, rd32(se, GENI_CLK_CFG), native_keyboard_diag[0], rd32(pin(PinIrq), kIo) & 1u, rd32(pin(PinStatus), kIo) & 1u);'),
    ('template <typename Start> int transfer(Start start, uint32_t bytes) {\n'
     '    Keyboard *kb = gKb;\n'
     '    const uint32_t ms = 10 + bytes * 9 * 2 / kb->khz;\n'
     '    IOInterruptState state = IOSimpleLockLockDisableInterrupt(kb->busLock);\n'
     '    kb->busResult = GeniPending;\n'
     '    const int started = start(&kb->bus);\n'
     '    IOSimpleLockUnlockEnableInterrupt(kb->busLock, state);\n'
     '    if (started) {bump(11); return GeniFailed;}\n'
     '    int result = GeniPending;\n'
     '    for (unsigned step = 0; step < 4 && result == GeniPending; ++step) {\n'
     '        const uint64_t deadline = deadlineMs(ms);\n'
     '        wait_result_t waited = THREAD_AWAKENED;\n'
     '        while ((result = __atomic_load_n(&kb->busResult, __ATOMIC_ACQUIRE)) == GeniPending && waited != THREAD_TIMED_OUT) {\n'
     '            assert_wait_deadline((event_t)&gBusWake, THREAD_UNINT, deadline);\n'
     '            if ((result = __atomic_load_n(&kb->busResult, __ATOMIC_ACQUIRE)) != GeniPending) {clear_wait(current_thread(), THREAD_AWAKENED); break;}\n'
     '            waited = thread_block(THREAD_CONTINUE_NULL);\n'
     '        }\n'
     '        if (result != GeniPending) break;\n'
     '        // This step\'s deadline passed: cancel, then abort, then give up (geni_i2c_timeout).\n'
     '        state = IOSimpleLockLockDisableInterrupt(kb->busLock);\n'
     '        result = __atomic_load_n(&kb->busResult, __ATOMIC_ACQUIRE);\n'
     '        if (result == GeniPending) result = geni_i2c_timeout(&kb->bus);\n'
     '        IOSimpleLockUnlockEnableInterrupt(kb->busLock, state);\n'
     '    }\n'
     '    if (result != GeniDone) {\n'
     '        bump(11);\n'
     '        native_keyboard_stats[13] = (int32_t)(kb->bus.error | (kb->bus.error_status << 8));\n'
     '    }\n'
     '    return result == GeniPending ? GeniFailed : result;\n'
     '}',
     'template <typename Start> int transfer(Start start, uint32_t bytes) {\n'
     '    Keyboard *kb = gKb;\n'
     '    const uint32_t ms = 25 + bytes * 9 * 3 / (kb->khz ? kb->khz : 100);\n'
     '    // Pure polling GENI I2C transfer: avoids level-triggered SPI 358 / TLMM SPI 208 IRQ storms on SM8475.\n'
     '    wr32(kb->se.va, GENI_SE_IRQ_EN, 0);\n'
     '    if (rd32(kb->se.va, 0x40u) & 1u) {\n'
     '        wr32(kb->se.va, GENI_M_CMD_CTRL, GENI_CMD_CTRL_CANCEL);\n'
     '        IODelay(200);\n'
     '        if (rd32(kb->se.va, 0x40u) & 1u) { wr32(kb->se.va, GENI_M_CMD_CTRL, GENI_CMD_CTRL_ABORT); IODelay(200); }\n'
     '    }\n'
     '    wr32(kb->se.va, GENI_M_IRQ_CLEAR, 0xffffffffu);\n'
     '    if (start(&kb->bus)) {bump(11); return GeniFailed;}\n'
     '    int result = GeniPending;\n'
     '    for (unsigned step = 0; step < 3 && result == GeniPending; ++step) {\n'
     '        const uint64_t endMs = nowMs() + ms;\n'
     '        while (result == GeniPending) {\n'
     '            const uint32_t st = rd32(kb->se.va, GENI_M_IRQ_STATUS);\n'
     '            if (st) {\n'
     '                if (!native_keyboard_diag[8]) native_keyboard_diag[8] = st;\n'
     '                wr32(kb->se.va, GENI_M_IRQ_CLEAR, st);\n'
     '                result = geni_i2c_event(&kb->bus, st);\n'
     '                bump(12);\n'
     '                if (result != GeniPending) break;\n'
     '            }\n'
     '            if (nowMs() >= endMs) break;\n'
     '            IOSleep(1);\n'
     '        }\n'
     '        if (result == GeniPending) result = geni_i2c_timeout(&kb->bus);\n'
     '    }\n'
     '    if (result != GeniDone) {\n'
     '        bump(11);\n'
     '        const uint32_t errVal = (uint32_t)(kb->bus.error | (kb->bus.error_status << 8));\n'
     '        if (!native_keyboard_diag[9]) native_keyboard_diag[9] = errVal;\n'
     '        native_keyboard_stats[13] = (int32_t)errVal;\n'
     '    }\n'
     '    return result == GeniPending ? GeniFailed : result;\n'
     '}'),
    ('bool setupInterrupts() {\n'
     '    if (!armcpu_spi_attach || !armcpu_spi_share) return fail(4, -78);\n'
     '    int rc = 0;\n'
     '    for (unsigned tries = 0;; ++tries) {\n'
     '        rc = armcpu_spi_attach(kSeIntid, false, busIrq, nullptr, nullptr, nullptr);\n'
     '        if (rc != kIOReturnNotReady || tries == 240) break;\n'
     '        IOSleep(250);\n'
     '    }\n'
     '    if (rc) return fail(4, rc);\n'
     '    for (PinIndex i : kInterruptPins) {\n'
     '        uint32_t cfg = rd32(pin(i), kIntrCfg) & ~((7u << 5) | (3u << 2) | (1u << 1) | 1u);\n'
     '        cfg |= (3u << 5) | ((i == PinIrq ? 1u : 3u) << 2) | (1u << 1) | (1u << 4);   // AP, rising (controller) or both edges (hall)\n'
     '        wr32(pin(i), kIntrCfg, cfg);\n'
     '        wr32(pin(i), kIntrStatus, 0);\n'
     '    }\n'
     '    rc = armcpu_spi_share(kTlmmIntid, tlmmIrq, nullptr);\n'
     '    if (rc) return fail(4, 0x1000 | rc);\n'
     '    for (PinIndex i : kInterruptPins) wr32(pin(i), kIntrCfg, rd32(pin(i), kIntrCfg) | 1u);\n'
     '    return true;\n'
     '}',
     'bool setupInterrupts() {\n'
     '    // Poll-only mode on SM8475 yudi: arming shared TLMM SPI 208 while touch-poll=1 leaves GPIO 21 pending\n'
     '    // causes an immediate level-triggered IRQ storm. Keep GIC IRQ lines masked and poll PinIrq raw edge latch.\n'
     '    wr32(gKb->se.va, GENI_SE_IRQ_EN, 0);\n'
     '    uint32_t cfg = rd32(pin(PinIrq), kIntrCfg) & ~((7u << 5) | (3u << 2) | (1u << 1) | 1u);\n'
     '    cfg |= (3u << 5) | (1u << 2) | (1u << 1) | (1u << 4);   // rising edge raw status latch, summary IRQ disabled (bit0=0)\n'
     '    wr32(pin(PinIrq), kIntrCfg, cfg);\n'
     '    wr32(pin(PinIrq), kIntrStatus, 0);\n'
     '    IOLog("[YUDI-KBD] poll mode ok (no GIC IRQ storm)\\n");\n'
     '    return true;\n'
     '}'),
    ('        kb->service.step(io);\n'
     '        const uint64_t next = kb->service.deadline(nowMs(), io.irqs());\n'
     '        const uint64_t hallDeadline = kb->hallPending ? kb->hallDue : kb->hallPoll;\n'
     '        const uint64_t due = next < hallDeadline ? next : hallDeadline;\n'
     '        const uint64_t current = nowMs();\n'
     '        assert_wait_deadline((event_t)&gWake, THREAD_UNINT, deadlineMs(due > current ? (uint32_t)(due - current) : 1));\n'
     '        if (kb->service.deadline(nowMs(), io.irqs()) <= nowMs() ||\n'
     '            kb->hallSeen != __atomic_load_n(&kb->hallIrqs, __ATOMIC_ACQUIRE) ||\n'
     '            kb->capsSeen != __atomic_load_n(&kb->capsRequests, __ATOMIC_ACQUIRE) ||\n'
     '            __atomic_load_n(&kb->authTokenReady, __ATOMIC_ACQUIRE) != 0)\n'
     '            clear_wait(current_thread(), THREAD_AWAKENED);\n'
     '        else thread_block(THREAD_CONTINUE_NULL);',
     '        // Stage-4.12k low-risk poll: rising-edge latch (kIntrStatus & 1u) + 5 ms idle sleep + 50 ms fallback safety read.\n'
     '        static uint64_t lastFallbackMs = 0;\n'
     '        const bool edge = (rd32(pin(PinIrq), kIntrStatus) & 1u) != 0;\n'
     '        const uint64_t pollNow = nowMs();\n'
     '        if (edge) {\n'
     '            wr32(pin(PinIrq), kIntrStatus, 0);\n'
     '            __atomic_fetch_add(&kb->mcuIrqs, 1, __ATOMIC_RELEASE);\n'
     '            lastFallbackMs = pollNow;\n'
     '        } else if (pollNow - lastFallbackMs >= 50u) {\n'
     '            lastFallbackMs = pollNow;\n'
     '            __atomic_fetch_add(&kb->mcuIrqs, 1, __ATOMIC_RELEASE);\n'
     '        }\n'
     '        kb->service.step(io);\n'
     '        if (rd32(pin(PinIrq), kIntrStatus) & 1u) continue;\n'
     '        IOSleep(5);'),
    ('bool powerOn() {\n'
     '    setOutput(PinSleep, false);\n'
     '    setOutput(PinReset, false);\n'
     '    IOSleep(10);                       // supplies settle with the controller in reset\n'
     '    setOutput(PinReset, true);\n'
     '    IOSleep(20);                       // the boot ROM starts\n'
     '    setOutput(PinSleep, true);\n'
     '    IOSleep(5);\n'
     '    if (!romWrite(WN8030_ROM_ID)) return fail(5, 1);\n'
     '    const int id = romRead();\n'
     '    const int state = romState();\n'
     '    native_keyboard_stats[3] = (id & 0xff) | (state & 0xff) << 8;\n'
     '    if (id != (int)WN8030_BOOT_ID) return fail(5, id);\n'
     '    if (state != Wn8030RomIdle) return fail(5, 0x100 | state);\n'
     '    return true;\n'
     '}\n'
     '\n'
     'bool loadImage() {\n'
     '    Keyboard *kb = gKb;\n'
     '    const uint64_t start = nowMs();\n'
     '    uint32_t code = 0;\n'
     '    const int checked = wn8030_image_check(native_keyboard_firmware, native_keyboard_firmware_size, &code);\n'
     '    if (checked) return fail(6, checked);\n'
     '    uint32_t n = wn8030_header_command(kb->command, native_keyboard_firmware, code);\n'
     '    if (!writeBuffer(kb->command, n)) return fail(6, -10);\n'
     '    const int header = romState();\n'
     '    native_keyboard_stats[3] |= (header & 0xff) << 16;\n'
     '    if (header != Wn8030RomHeader) return fail(6, 0x100 | (header & 0xff));\n'
     '    for (uint32_t offset = 0, next = 0; offset < code; offset = next) {\n'
     '        n = wn8030_data_command(kb->command, native_keyboard_firmware, code, offset, &next);\n'
     '        if (!n || !writeBuffer(kb->command, n)) return fail(6, (int32_t)(0x10000 | offset));\n'
     '    }\n'
     '    if (!romWrite(WN8030_ROM_VERIFY)) return fail(6, -11);\n'
     '    IOSleep(10);\n'
     '    const int verified = romState();\n'
     '    native_keyboard_stats[3] |= (verified & 0xff) << 24;\n'
     '    if (verified != Wn8030RomVerified) return fail(6, 0x200 | (verified & 0xff));\n'
     '    // Edges of the interrupt line before the firmware runs are not frames.\n'
     '    kb->service.seen = __atomic_load_n(&kb->mcuIrqs, __ATOMIC_ACQUIRE);\n'
     '    if (!romWrite(WN8030_ROM_BOOT)) return fail(6, -12);\n'
     '    IOSleep(50);\n'
     '    native_keyboard_stats[4] = (int32_t)(nowMs() - start);\n'
     '    return true;\n'
     '}',
     'bool powerOn() {\n'
     '    // Xiaomi yudi nanosic,803 MCU has internal flash: release reset/sleep and probe firmware version over 0x4c.\n'
     '    Keyboard *kb = gKb;\n'
     '    setOutput(PinSleep, false);\n'
     '    setOutput(PinReset, false);\n'
     '    IOSleep(15);\n'
     '    setOutput(PinReset, true);\n'
     '    IOSleep(60);\n'
     '    setOutput(PinSleep, true);\n'
     '    IOSleep(30);\n'
     '    native_keyboard_diag[1] = rd32(kb->se.va, 0x908u);\n'
     '    native_keyboard_diag[3] = (rd32(pin(PinSda), kIo) & 1u) | ((rd32(pin(PinScl), kIo) & 1u) << 1) |\n'
     '        ((rd32(pin(PinIrq), kIo) & 1u) << 2) | ((rd32(pin(PinStatus), kIo) & 1u) << 3) |\n'
     '        ((rd32(pin(PinReset), kIo) & 1u) << 4) | ((rd32(pin(PinSleep), kIo) & 1u) << 5);\n'
     '    // Also probe 2-byte WN8030_ROM_ID (0x5c, 0x04 -> read 0x5c) to distinguish boot-ROM vs internal-flash mode.\n'
     '    if (romWrite(WN8030_ROM_ID)) {\n'
     '        const int rid = romRead();\n'
     '        native_keyboard_diag[10] = (rid >= 0) ? (0x100u | (uint32_t)(rid & 0xff)) : 0xeeu;\n'
     '    } else {\n'
     '        native_keyboard_diag[10] = 0xffu;\n'
     '    }\n'
     '    uint8_t verCmd[1 + WN8030_COMMAND_BYTES] = {};\n'
     '    verCmd[0] = WN8030_REG_WRITE;\n'
     '    verCmd[1] = 0x32; verCmd[2] = 0x00; verCmd[3] = 0x4f; verCmd[4] = 0x30; verCmd[5] = 0x80;\n'
     '    verCmd[6] = 0x18; verCmd[7] = 0x01; verCmd[8] = 0x00; verCmd[9] = 0x18;\n'
     '    bool probed = false;\n'
     '    for (unsigned tries = 0; tries < 5; ++tries) {\n'
     '        const bool wr = writeBuffer(verCmd, sizeof verCmd);\n'
     '        IOSleep(10);\n'
     '        const bool rd = readFrame();\n'
     '        if (rd) {\n'
     '            for (unsigned i = 0; i < 16; ++i) native_keyboard_last_frame[i] = kb->frame[i];\n'
     '            native_keyboard_stats[3] = (int32_t)((uint32_t)kb->frame[0] | ((uint32_t)kb->frame[2] << 8) | ((uint32_t)kb->frame[3] << 16) | ((uint32_t)kb->frame[7] << 24));\n'
     '        }\n'
     '        IOLog("[YUDI-KBD] probe try=%u wr=%d rd=%d err=0x%x ios=0x%x f=%02x %02x %02x %02x %02x %02x %02x %02x\\n",\n'
     '              tries, wr ? 1 : 0, rd ? 1 : 0, (unsigned)native_keyboard_stats[13], rd32(kb->se.va, 0x908u),\n'
     '              kb->frame[0], kb->frame[1], kb->frame[2], kb->frame[3],\n'
     '              kb->frame[4], kb->frame[5], kb->frame[6], kb->frame[7]);\n'
     '        if (wr && rd && (kb->frame[0] == 0x57 || kb->frame[0] == 0x32)) { probed = true; break; }\n'
     '        IOSleep(40);\n'
     '    }\n'
     '    native_keyboard_diag[2] = rd32(kb->se.va, 0x40u);\n'
     '    gKbdProbed = probed;\n'
     '    if (!probed) native_keyboard_stats[1] = 0x803;\n'
     '    return true;\n'
     '}\n'
     '\n'
     'bool loadImage() {\n'
     '    // nanosic,803 runs from internal flash; no RAM download required.\n'
     '    Keyboard *kb = gKb;\n'
     '    kb->service.seen = __atomic_load_n(&kb->mcuIrqs, __ATOMIC_ACQUIRE);\n'
     '    (void)control(WN8030_CMD_KEYBOARD_POWER, 1);\n'
     '    (void)control(WN8030_CMD_TOUCHPAD, 1);\n'
     '    return true;\n'
     '}'),
    ('void keyboardThread(void *, wait_result_t) {\n'
     '    thread_set_thread_name(current_thread(), "keyboard");\n'
     '    Keyboard *kb = gKb;\n'
     '    stage(1);\n'
     '    if (!setupPins()) return;\n'
     '    stage(2);\n'
     '    if (!setupRails()) return;\n'
     '    stage(3);\n'
     '    if (!setupClocks() || !setupBus()) return;\n'
     '    stage(4);\n'
     '    if (!setupInterrupts()) return;\n'
     '    // The hall state before the cover can attach.\n'
     '    kb->lid = !level(PinLid);\n'
     '    kb->tablet = !level(PinTablet);\n'
     '    kb->inputEnabled = !kb->lid && !kb->tablet;\n'
     '    native_keyboard_stats[9] = (kb->lid ? 1 : 0) | (kb->tablet ? 2 : 0);\n'
     '    native_keyboard_stats[10] = kb->inputEnabled;\n'
     '    stage(5);\n'
     '    if (!powerOn()) return;\n'
     '    stage(6);\n'
     '    if (!loadImage()) return;\n'
     '    sheng_keyboard_cover_output_sink(ledRequest, nullptr);\n'
     '    stage(7);\n'
     '    publishLid(kb->lid, kb->lid);   // the state read at stage 4; serve() reads the sensor again within kHallPollMs\n'
     '    serve();\n'
     '}',
     'void keyboardThread(void *, wait_result_t) {\n'
     '    thread_set_thread_name(current_thread(), "keyboard");\n'
     '    unsigned delayMs = 6000, stopStage = 99;\n'
     '    PE_parse_boot_argn("keyboard-delay-ms", &delayMs, sizeof delayMs);\n'
     '    PE_parse_boot_argn("keyboard-stop", &stopStage, sizeof stopStage);\n'
     '    if (delayMs > 30000) delayMs = 30000;\n'
     '    if (delayMs) IOSleep(delayMs);\n'
     '    Keyboard *kb = gKb;\n'
     '    IOLog("[YUDI-KBD] start delay=%u stop=%u khz=%u\\n", delayMs, stopStage, kb->khz);\n'
     '    stage(1);\n'
     '    if (!setupPins() || stopStage <= 1) return;\n'
     '    stage(2);\n'
     '    if (!setupRails() || stopStage <= 2) return;\n'
     '    stage(3);\n'
     '    IOLog("[YUDI-KBD] clocks enter\\n");\n'
     '    if (!setupClocks() || stopStage <= 3) return;\n'
     '    IOLog("[YUDI-KBD] bus enter\\n");\n'
     '    if (!setupBus() || stopStage <= 4) return;\n'
     '    stage(4);\n'
     '    if (!setupInterrupts() || stopStage <= 5) return;\n'
     '    kb->lid = gKbdUseHall ? !level(PinLid) : false;\n'
     '    kb->tablet = gKbdUseHall ? !level(PinTablet) : false;\n'
     '    kb->inputEnabled = gKbdUseHall ? (!kb->lid && !kb->tablet) : true;\n'
     '    native_keyboard_stats[9] = (kb->lid ? 1 : 0) | (kb->tablet ? 2 : 0);\n'
     '    native_keyboard_stats[10] = kb->inputEnabled;\n'
     '    stage(5);\n'
     '    if (!powerOn() || stopStage <= 6) return;\n'
     '    stage(6);\n'
     '    if (!loadImage()) return;\n'
     '    sheng_keyboard_cover_output_sink(ledRequest, nullptr);\n'
     '    stage(7);\n'
     '    publishLid(kb->lid, kb->lid);\n'
     '    { unsigned forceAtt = gKbdProbed ? 1u : 0u; PE_parse_boot_argn("keyboard-attach", &forceAtt, sizeof forceAtt); if (forceAtt && !kb->attached) attachCover(); }\n'
     '    IOLog("[YUDI-KBD] serving att=%d probed=%d\\n", kb->attached ? 1 : 0, gKbdProbed ? 1 : 0);\n'
     '    serve();\n'
     '}'),
    ('void readHall() {\n'
     '    Keyboard *kb = gKb;\n'
     '    const bool wasLid = kb->lid;\n'
     '    kb->lid = !level(PinLid);\n'
     '    kb->tablet = !level(PinTablet);\n'
     '    native_keyboard_stats[9] = (native_keyboard_stats[9] & ~3) | (kb->lid ? 1 : 0) | (kb->tablet ? 2 : 0);\n'
     '    publishLid(kb->lid, kb->lid != wasLid);\n'
     '    const bool enabled = !kb->lid && !kb->tablet;',
     'void readHall() {\n'
     '    if (!gKbdUseHall) return;\n'
     '    Keyboard *kb = gKb;\n'
     '    const bool wasLid = kb->lid;\n'
     '    kb->lid = !level(PinLid);\n'
     '    kb->tablet = !level(PinTablet);\n'
     '    native_keyboard_stats[9] = (native_keyboard_stats[9] & ~3) | (kb->lid ? 1 : 0) | (kb->tablet ? 2 : 0);\n'
     '    publishLid(kb->lid, kb->lid != wasLid);\n'
     '    const bool enabled = !kb->lid && !kb->tablet;'),
    ('void publishLid(bool closed, bool changed) {\n'
     '    __atomic_store_n(&native_keyboard_lid_closed, closed ? 1u : 0u, __ATOMIC_RELEASE);\n'
     '    if (changed) IOLog(kLidLog, closed ? "closed" : "open");\n'
     '#if defined(XNU_TARGET_OS_OSX) && XNU_TARGET_OS_OSX',
     'void publishLid(bool closed, bool changed) {\n'
     '    unsigned lidSleep = 0;\n'
     '    PE_parse_boot_argn("keyboard-lid", &lidSleep, sizeof lidSleep);\n'
     '    __atomic_store_n(&native_keyboard_lid_closed, (lidSleep && closed) ? 1u : 0u, __ATOMIC_RELEASE);\n'
     '    if (changed) IOLog(kLidLog, closed ? "closed" : "open");\n'
     '    if (!lidSleep) return;\n'
     '#if defined(XNU_TARGET_OS_OSX) && XNU_TARGET_OS_OSX'),
    ('    if (!readFrame()) return false;\n    bump(6);',
     '    if (!readFrame()) return false;\n'
     '    for (unsigned i = 0; i < 16; ++i) native_keyboard_last_frame[i] = kb->frame[i];\n'
     '    bump(6);'),
    ('    case Wn8030Keyboard: case Wn8030Consumer: case Wn8030Touchpad:\n'
     '        if (kb->hid && kb->inputEnabled) {',
     '    case Wn8030Keyboard: case Wn8030Consumer: case Wn8030Touchpad:\n'
     '        if (!kb->attached) attachCover();\n'
     '        if (kb->hid && kb->inputEnabled) {'),
    ('    bool recover() const {\n'
     '        Keyboard *kb = gKb;\n'
     '        ++kb->reloads;',
     '    bool recover() const {\n'
     '        Keyboard *kb = gKb;\n'
     '        if (kb->reloads >= 3) { IOSleep(5000); return false; }\n'
     '        ++kb->reloads;'),
    ('    unsigned khz = 1000, backlight = 0;',
     '    unsigned khz = 100, backlight = 0;'),
]
for old, new in kbp_repls:
    require(old in kbp_txt, f'KeyboardProbe.cpp missing: {old[:80]}')
    kbp_txt = kbp_txt.replace(old, new, 1)
kbp_src.write_text(kbp_txt)
compile_cpp(kbp_src, KBD_OUT / 'KeyboardProbe.o', (
    '-I', str(KBD_OUT), '-I', str(KITS), '-DXNU_TARGET_OS_OSX=1', '-mgeneral-regs-only',
    '-Wno-unused-function', '-Wno-unused-variable', '-Wno-unused-const-variable'
))
print('Keyboard: compiled SM8475 yudi Nanosic 803 magnetic keyboard + trackpad (QUP1 SE5 @ 0xa94000, SPI 358)')

compile_cpp(KITS / 'HidInputProbe.cpp', HID_OUT / 'HidInputProbe.o')
compile_cpp(KITS / 'YudiTouchProbe.cpp', HID_OUT / 'YudiTouchProbe.o', ('-mgeneral-regs-only',))
compile_cpp(KITS / 'ButtonProbe.cpp', HID_OUT / 'ButtonProbe.o', ('-I', str(KITS), '-mgeneral-regs-only'))

touch_fw_path = DEVICE / 'firmware/novatek/novatek_nt36532_m80_fw_csot.bin'
require(touch_fw_path.is_file(), f'Missing yudi Novatek touch firmware at {touch_fw_path}')
touch_fw_bytes = touch_fw_path.read_bytes()
require(hashlib.sha256(touch_fw_bytes).hexdigest() == 'ae80f4f83041fb763293acc4cde7f656fcbacc5b566c3fe64f362dd8c8d7aae4',
        'novatek_nt36532_m80_fw_csot.bin sha256 mismatch')
(HID_OUT / 'NvtFirmware.c').write_text(
    '/* Xiaomi yudi OEM Novatek NT36532 firmware */\n#include <stdint.h>\n'
    f'const uint32_t native_touch_firmware_size = {len(touch_fw_bytes)};\n'
    f'__attribute__((section("__DATA,__firmware"))) const uint8_t native_touch_firmware[{len(touch_fw_bytes)}] = {{'
    + ','.join(str(b) for b in touch_fw_bytes) + '};\n'
)
compile_c(HID_OUT / 'NvtFirmware.c', HID_OUT / 'NvtFirmware.o')
print(f'HID+Touch+Buttons: {len(hid_bindings)} IOHIDDevice bindings, NT36532 fw={len(touch_fw_bytes)} B')

# 3e. SM8475 (yudi) Dual KTZ8866 Backlight (QUP0 SE1 @ 0x984000 + QUP0 SE5 @ 0x994000) + GeniI2c
BL_OUT = OUT / 'yudi-backlight'
BL_OUT.mkdir(parents=True, exist_ok=True)
compile_c(KITS / 'GeniI2c.c', BL_OUT / 'GeniI2c.o')
compile_cpp(KITS / 'BacklightProbe.cpp', BL_OUT / 'BacklightProbe.o', ('-I', str(KITS), '-mgeneral-regs-only'))

bl_src = BL_OUT / 'AppleARMBacklight.cpp'
bl_txt = (KITS / 'AppleARMBacklight.cpp').read_text()
bl_repls = [
    ('#include <libkern/c++/OSSymbol.h>',
     '#include <libkern/c++/OSSymbol.h>\n#include <libkern/libkern.h>'),
    ('extern "C" {extern volatile int32_t native_backlight_stats[16];}',
     'extern "C" {extern volatile int32_t native_backlight_stats[16];}\n'
     'extern "C" int armcpu_spi_mask(uint32_t, bool) __attribute__((weak_import));\n'
     'static volatile uint32_t gSe5External;\n'
     'class ShengBacklight;\n'
     'static ShengBacklight *volatile gSe5Owner;\n'
     'static const uint8_t kKtzRegs[7] = {0x02u, 0x03u, 0x04u, 0x05u, 0x08u, 0x09u, 0x0fu};\n'
     'static uint8_t gBootRegs[2][7];\n'
     'static uint8_t gBootRegsOk[2];\n'
     'static uint32_t gBlDiag[8];'),
    ('Window gGcc, gSe[2];',
     'Window gGcc, gSe[2], gTlmm;\nconstexpr uint64_t kTlmm = 0x0f100000ULL;'),
    ('void seIrq(void *context) {\n    const unsigned index = (unsigned)(uintptr_t)context;',
     'void seIrq(void *context) {\n    const unsigned index = (unsigned)(uintptr_t)context;\n'
     '    if (index == 1 && __atomic_load_n(&gSe5External, __ATOMIC_ACQUIRE)) return;\n'
     '    const uint32_t sSt = rd(gSe[index].va, 0x640u);\n'
     '    if (sSt) wr(gSe[index].va, 0x648u, sSt);\n'
     '    if (native_backlight_request[4] > 50000 && armcpu_spi_mask) { armcpu_spi_mask(32 + kSpi[index], true); return; }'),
    ('constexpr uint64_t kGcc = 0x100000, kSeA = 0xa84000, kSeB = 0x988000;',
     'constexpr uint64_t kGcc = 0x100000, kSeA = 0x984000, kSeB = 0x994000;'),
    ('constexpr uint32_t kSpi[2] = {354, 466};',
     'constexpr uint32_t kSpi[2] = {602, 606};'),
    ('constexpr uint32_t kGccVote = 0x52008;',
     'constexpr uint32_t kGccVote = 0x62008;'),
    ('constexpr uint32_t kVoteBits = (1u << 18) | (1u << 19) | (1u << 20) | (1u << 21) | (1u << 23) | (1u << 7) | (1u << 8) | (1u << 12);',
     'constexpr uint32_t kVoteBits = (1u << 6) | (1u << 7) | (1u << 8) | (1u << 9) | (1u << 11) | (1u << 15);'),
    ('constexpr uint32_t kHalt[] = {0x23294, 0x23284, 0x2327c, 0x23280, 0x1813c, 0x23140, 0x23144, 0x1703c};',
     'constexpr uint32_t kHalt[] = {0x3300c, 0x33000, 0x27004, 0x27008};'),
    ('    static void attachFired(OSObject *owner, IOTimerEventSource *sender) {\n'
     '        ShengBacklight *self = static_cast<ShengBacklight *>(owner);   // see impersonate()\n'
     '        if (!self || self->irqMode) return;',
     '    static void attachFired(OSObject *owner, IOTimerEventSource *sender) {\n'
     '        ShengBacklight *self = static_cast<ShengBacklight *>(owner);   // see impersonate()\n'
     '        if (!self || self->irqMode) return;\n'
     '        unsigned useIrq = 0;\n'
     '        PE_parse_boot_argn("backlight-irq", &useIrq, sizeof useIrq);\n'
     '        if (!useIrq) { native_backlight_stats[12] = 0; return; }'),
    ('    static IOReturn begin(OSObject *owner, void *, void *, void *, void *) {\n'
     '        ShengBacklight *self = static_cast<ShengBacklight *>(owner);   // see impersonate()\n'
     '        if (!self) return kIOReturnBadArgument;\n'
     '        self->kick(0); self->kick(1);\n'
     '        if (!self->published && self->engine[0].started && self->engine[1].started) self->publishFirst();\n'
     '        self->armTick();\n'
     '        self->attachTimer->setTimeoutMS(1);\n'
     '        return kIOReturnSuccess;\n'
     '    }',
     '    static IOReturn begin(OSObject *owner, void *, void *, void *, void *) {\n'
     '        ShengBacklight *self = static_cast<ShengBacklight *>(owner);   // see impersonate()\n'
     '        if (!self) return kIOReturnBadArgument;\n'
     '        self->snapshotBootRegs();\n'
     '        self->kick(0); self->kick(1);\n'
     '        if (!self->published && self->engine[0].started && self->engine[1].started) self->publishFirst();\n'
     '        self->armTick();\n'
     '        unsigned useIrq = 0;\n'
     '        PE_parse_boot_argn("backlight-irq", &useIrq, sizeof useIrq);\n'
     '        if (useIrq) self->attachTimer->setTimeoutMS(1);\n'
     '        return kIOReturnSuccess;\n'
     '    }'),
    ('        loop->runAction(&ShengBacklight::begin, this);\n        return true;\n    }',
     '        __atomic_store_n(&gSe5Owner, this, __ATOMIC_RELEASE);\n'
     '        loop->runAction(&ShengBacklight::begin, this);\n'
     '        return true;\n    }\n'
     '    static bool polledXfer(volatile uint32_t *se, uint8_t addr, uint8_t reg, uint8_t val, bool isRead, uint8_t *out) {\n'
     '        if (!se) return false;\n'
     '        const GeniIo io = {ioRead, ioWrite, (void *)se};\n'
     '        GeniI2c tmp = {}; uint32_t cfg = 0;\n'
     '        bool ok = geni_i2c_prepare(&tmp, &io, addr, &cfg) == 0;\n'
     '        if (ok) ok = (isRead ? geni_i2c_start_read(&tmp, reg) : geni_i2c_start_write(&tmp, reg, val)) == 0;\n'
     '        for (unsigned step = 0; ok && step < 3; ++step) {\n'
     '            bool done = false;\n'
     '            for (unsigned i = 0; i < 2500; ++i) {\n'
     '                const uint32_t st = rd(se, GENI_M_IRQ_STATUS);\n'
     '                if (st) {\n'
     '                    if (st & GENI_M_TX_WATERMARK) wr(se, GENI_TX_WATERMARK, 0);\n'
     '                    wr(se, GENI_M_IRQ_CLEAR, st);\n'
     '                    const int r = geni_i2c_event(&tmp, st);\n'
     '                    if (r == GeniDone) { done = true; break; }\n'
     '                    if (r == GeniFailed) { ok = false; break; }\n'
     '                }\n'
     '                IODelay(10);\n'
     '            }\n'
     '            if (done) break;\n'
     '            if (!ok || geni_i2c_timeout(&tmp) != GeniPending) { ok = false; break; }\n'
     '        }\n'
     '        if (ok && isRead && out) *out = tmp.data;\n'
     '        wr(se, GENI_M_IRQ_CLEAR, 0xffffffffu);\n'
     '        return ok;\n'
     '    }\n'
     '    void restoreEngine(unsigned idx) {\n'
     '        if (idx >= 2 || !engine[idx].usable || !gSe[idx].va) return;\n'
     '        const GeniIo io = {ioRead, ioWrite, (void *)gSe[idx].va};\n'
     '        uint32_t cfg = 0;\n'
     '        (void)geni_i2c_prepare(&engine[idx].bus, &io, kAddress, &cfg);\n'
     '        wr(gSe[idx].va, GENI_M_IRQ_CLEAR, 0xffffffffu);\n'
     '    }\n'
     '    void waitIdle(unsigned idx) {\n'
     '        for (unsigned w = 0; w < 30 && geni_i2c_busy(&engine[idx].bus); ++w) { service(); IOSleep(1); }\n'
     '    }\n'
     '    void snapshotBootRegs() {\n'
     '        for (unsigned idx = 0; idx < 2; ++idx) {\n'
     '            gBootRegsOk[idx] = 0;\n'
     '            if (!engine[idx].usable || !gSe[idx].va) continue;\n'
     '            unsigned okCnt = 0;\n'
     '            for (unsigned r = 0; r < 7; ++r) {\n'
     '                uint8_t v = 0;\n'
     '                if (polledXfer(gSe[idx].va, kAddress, kKtzRegs[r], 0, true, &v)) { gBootRegs[idx][r] = v; ++okCnt; }\n'
     '                else gBootRegs[idx][r] = 0xffu;\n'
     '            }\n'
     '            gBootRegsOk[idx] = (uint8_t)okCnt;\n'
     '            restoreEngine(idx);\n'
     '        }\n'
     '        IOLog("[YUDI-BL] boot a(%u)=[%02x %02x %02x %02x %02x %02x %02x] b(%u)=[%02x %02x %02x %02x %02x %02x %02x]\\n",\n'
     '              gBootRegsOk[0], gBootRegs[0][0], gBootRegs[0][1], gBootRegs[0][2], gBootRegs[0][3], gBootRegs[0][4], gBootRegs[0][5], gBootRegs[0][6],\n'
     '              gBootRegsOk[1], gBootRegs[1][0], gBootRegs[1][1], gBootRegs[1][2], gBootRegs[1][3], gBootRegs[1][4], gBootRegs[1][5], gBootRegs[1][6]);\n'
     '    }\n'
     '    struct Se5Req { uint8_t addr, reg, val; int isRead; uint8_t *out; int rc; };\n'
     '    static IOReturn se5ExternalAction(OSObject *owner, void *arg0, void *, void *, void *) {\n'
     '        ShengBacklight *self = static_cast<ShengBacklight *>(owner);\n'
     '        Se5Req *req = static_cast<Se5Req *>(arg0);\n'
     '        if (!self || !req || !gSe[1].va) { if (req) req->rc = -1; return kIOReturnSuccess; }\n'
     '        self->waitIdle(1);\n'
     '        __atomic_store_n(&gSe5External, 1u, __ATOMIC_RELEASE);\n'
     '        if (self->irqMode && armcpu_spi_mask) armcpu_spi_mask(32 + kSpi[1], true);\n'
     '        __asm__ volatile("dsb sy" ::: "memory");\n'
     '        const bool ok = polledXfer(gSe[1].va, req->addr, req->reg, req->val, req->isRead != 0, req->out);\n'
     '        self->restoreEngine(1);\n'
     '        __atomic_store_n(&gSe5External, 0u, __ATOMIC_RELEASE);\n'
     '        if (self->irqMode && armcpu_spi_mask) armcpu_spi_mask(32 + kSpi[1], false);\n'
     '        req->rc = ok ? 0 : 1;\n'
     '        return kIOReturnSuccess;\n'
     '    }\n'
     '    int runSe5External(uint8_t addr, uint8_t reg, uint8_t val, int isRead, uint8_t *out) {\n'
     '        if (!loop) return -1;\n'
     '        Se5Req req = {addr, reg, val, isRead, out, -1};\n'
     '        loop->runAction(&ShengBacklight::se5ExternalAction, this, &req);\n'
     '        return req.rc;\n'
     '    }\n'
     '    struct DumpReq { uint8_t live[2][7]; uint8_t ok[2]; };\n'
     '    static IOReturn dumpAction(OSObject *owner, void *arg0, void *, void *, void *) {\n'
     '        ShengBacklight *self = static_cast<ShengBacklight *>(owner);\n'
     '        DumpReq *req = static_cast<DumpReq *>(arg0);\n'
     '        if (!self || !req) return kIOReturnSuccess;\n'
     '        for (unsigned idx = 0; idx < 2; ++idx) {\n'
     '            req->ok[idx] = 0;\n'
     '            if (!self->engine[idx].usable || !gSe[idx].va) continue;\n'
     '            self->waitIdle(idx);\n'
     '            unsigned okCnt = 0;\n'
     '            for (unsigned r = 0; r < 7; ++r) {\n'
     '                uint8_t v = 0;\n'
     '                if (polledXfer(gSe[idx].va, kAddress, kKtzRegs[r], 0, true, &v)) { req->live[idx][r] = v; ++okCnt; }\n'
     '                else req->live[idx][r] = 0xffu;\n'
     '            }\n'
     '            req->ok[idx] = (uint8_t)okCnt;\n'
     '            self->restoreEngine(idx);\n'
     '        }\n'
     '        return kIOReturnSuccess;\n'
     '    }\n'
     '    void runDump(DumpReq &req) {\n'
     '        if (loop) loop->runAction(&ShengBacklight::dumpAction, this, &req);\n'
     '    }\n'
     '    struct SetReq { uint32_t level; int kickEn; int rc; };\n'
     '    static IOReturn manualSetAction(OSObject *owner, void *arg0, void *, void *, void *) {\n'
     '        ShengBacklight *self = static_cast<ShengBacklight *>(owner);\n'
     '        SetReq *req = static_cast<SetReq *>(arg0);\n'
     '        if (!self || !req) return kIOReturnSuccess;\n'
     '        uint32_t lv = req->level;\n'
     '        if (lv == 0xffffffffu) {\n'
     '            lv = self->level ? self->level : (native_backlight_stats[3] > 0 ? (uint32_t)native_backlight_stats[3] : (kMaxLevel / 2));\n'
     '        }\n'
     '        if (lv > kMaxLevel) lv = kMaxLevel;\n'
     '        unsigned okChips = 0;\n'
     '        for (unsigned idx = 0; idx < 2; ++idx) {\n'
     '            if (!self->engine[idx].usable || !gSe[idx].va) continue;\n'
     '            self->waitIdle(idx);\n'
     '            bool ok = true;\n'
     '            if (req->kickEn) {\n'
     '                const uint8_t cfg1 = (gBootRegsOk[idx] >= 5 && gBootRegs[idx][0] != 0xffu) ? gBootRegs[idx][0] : 0x00u;\n'
     '                const uint8_t cfg2 = (gBootRegsOk[idx] >= 5 && gBootRegs[idx][1] != 0xffu) ? gBootRegs[idx][1] : 0x00u;\n'
     '                const uint8_t blEn = (gBootRegsOk[idx] >= 5 && gBootRegs[idx][4] != 0xffu && gBootRegs[idx][4] != 0) ? gBootRegs[idx][4] : 0x5fu;\n'
     '                if (cfg1) (void)polledXfer(gSe[idx].va, kAddress, 0x02u, cfg1, false, nullptr);\n'
     '                if (cfg2) (void)polledXfer(gSe[idx].va, kAddress, 0x03u, cfg2, false, nullptr);\n'
     '                ok = polledXfer(gSe[idx].va, kAddress, 0x08u, blEn, false, nullptr);\n'
     '            }\n'
     '            ok = polledXfer(gSe[idx].va, kAddress, kBrtLsb, (uint8_t)(lv & 7u), false, nullptr) && ok;\n'
     '            ok = polledXfer(gSe[idx].va, kAddress, kBrtMsb, (uint8_t)((lv >> 3) & 0xffu), false, nullptr) && ok;\n'
     '            self->restoreEngine(idx);\n'
     '            if (ok) { self->engine[idx].written = (int32_t)lv; ++okChips; }\n'
     '        }\n'
     '        if (okChips) {\n'
     '            self->level = self->from = self->to = self->target = lv;\n'
     '            native_backlight_stats[2] = (int32_t)lv;\n'
     '            if (self->published) self->publish(lv);\n'
     '        }\n'
     '        req->rc = okChips ? 0 : -1;\n'
     '        return kIOReturnSuccess;\n'
     '    }\n'
     '    int runManualSet(uint32_t lv, int kickEn) {\n'
     '        if (!loop) return -1;\n'
     '        SetReq req = {lv, kickEn, -1};\n'
     '        loop->runAction(&ShengBacklight::manualSetAction, this, &req);\n'
     '        return req.rc;\n'
     '    }'),
    ('extern "C" void sheng_backlight_lid(bool closed) {',
     'extern "C" int yudi_se5_i2c_xfer(uint8_t addr, uint8_t reg, uint8_t val, int is_read, uint8_t *out) {\n'
     '    ShengBacklight *owner = __atomic_load_n(&gSe5Owner, __ATOMIC_ACQUIRE);\n'
     '    return owner ? owner->runSe5External(addr, reg, val, is_read, out) : -1;\n'
     '}\n'
     'extern "C" int yudi_backlight_set(uint32_t level, int kick_en) {\n'
     '    ShengBacklight *owner = __atomic_load_n(&gSe5Owner, __ATOMIC_ACQUIRE);\n'
     '    return owner ? owner->runManualSet(level, kick_en) : -1;\n'
     '}\n'
     'extern "C" size_t yudi_backlight_info(char *buf, size_t cap) {\n'
     '    if (!buf || !cap) return 0;\n'
     '    ShengBacklight *owner = __atomic_load_n(&gSe5Owner, __ATOMIC_ACQUIRE);\n'
     '    ShengBacklight::DumpReq d = {};\n'
     '    if (owner) owner->runDump(d);\n'
     '    uint32_t g6c = 0, g6v = 0, g66c = 0, g66v = 0, g53c = 0, g53v = 0, g20c = 0, g20v = 0, g116c = 0, g116v = 0;\n'
     '    uint32_t p4 = 0, p5 = 0, p206 = 0, p207 = 0;\n'
     '    if (gTlmm.va) {\n'
     '        g6c = rd(gTlmm.va, 6u * 0x1000u); g6v = rd(gTlmm.va, 6u * 0x1000u + 4u);\n'
     '        g66c = rd(gTlmm.va, 66u * 0x1000u); g66v = rd(gTlmm.va, 66u * 0x1000u + 4u);\n'
     '        g53c = rd(gTlmm.va, 53u * 0x1000u); g53v = rd(gTlmm.va, 53u * 0x1000u + 4u);\n'
     '        g20c = rd(gTlmm.va, 20u * 0x1000u); g20v = rd(gTlmm.va, 20u * 0x1000u + 4u);\n'
     '        g116c = rd(gTlmm.va, 116u * 0x1000u); g116v = rd(gTlmm.va, 116u * 0x1000u + 4u);\n'
     '        p4 = rd(gTlmm.va, 4u * 0x1000u); p5 = rd(gTlmm.va, 5u * 0x1000u);\n'
     '        p206 = rd(gTlmm.va, 206u * 0x1000u); p207 = rd(gTlmm.va, 207u * 0x1000u);\n'
     '    }\n'
     '    int n = snprintf(buf, cap,\n'
     '        "bl st=%d req=%d wr=%d rd=(%d,%d) err=%d last=0x%x irq_st=0x%x to=%d done=%d irq_mode=%d lid=%u sleep=%u\\r\\n"\n'
     '        "bl_diag cbcr=(%x,%x) rcg=(%x,%x) proto=(%x,%x) clk=(%x,%x)\\r\\n"\n'
     '        "bl_gpio hwen6=(%x,%x) enp66=(%x,%x) enn53=(%x,%x) esd20=(%x,%x) esd116=(%x,%x) i2c=(%x,%x,%x,%x)\\r\\n"\n'
     '        "bl_boot a(%u)=[02:%02x 03:%02x 04:%02x 05:%02x 08:%02x 09:%02x 0f:%02x] b(%u)=[02:%02x 03:%02x 04:%02x 05:%02x 08:%02x 09:%02x 0f:%02x]\\r\\n"\n'
     '        "bl_live a(%u)=[02:%02x 03:%02x 04:%02x 05:%02x 08:%02x 09:%02x 0f:%02x] b(%u)=[02:%02x 03:%02x 04:%02x 05:%02x 08:%02x 09:%02x 0f:%02x]\\r\\n",\n'
     '        native_backlight_stats[0], native_backlight_stats[1], native_backlight_stats[2],\n'
     '        native_backlight_stats[3], native_backlight_stats[4], native_backlight_stats[5],\n'
     '        native_backlight_stats[9], native_backlight_stats[6], native_backlight_stats[13],\n'
     '        native_backlight_stats[15], native_backlight_stats[12],\n'
     '        __atomic_load_n(&gLidClosed, __ATOMIC_ACQUIRE), __atomic_load_n(&gSystemAsleep, __ATOMIC_ACQUIRE),\n'
     '        gBlDiag[0], gBlDiag[1], gBlDiag[2], gBlDiag[3], gBlDiag[4], gBlDiag[5], gBlDiag[6], gBlDiag[7],\n'
     '        g6c, g6v, g66c, g66v, g53c, g53v, g20c, g20v, g116c, g116v, p4, p5, p206, p207,\n'
     '        gBootRegsOk[0], gBootRegs[0][0], gBootRegs[0][1], gBootRegs[0][2], gBootRegs[0][3], gBootRegs[0][4], gBootRegs[0][5], gBootRegs[0][6],\n'
     '        gBootRegsOk[1], gBootRegs[1][0], gBootRegs[1][1], gBootRegs[1][2], gBootRegs[1][3], gBootRegs[1][4], gBootRegs[1][5], gBootRegs[1][6],\n'
     '        d.ok[0], d.live[0][0], d.live[0][1], d.live[0][2], d.live[0][3], d.live[0][4], d.live[0][5], d.live[0][6],\n'
     '        d.ok[1], d.live[1][0], d.live[1][1], d.live[1][2], d.live[1][3], d.live[1][4], d.live[1][5], d.live[1][6]);\n'
     '    return n > 0 ? (size_t)n : 0;\n'
     '}\n'
     'extern "C" void sheng_backlight_lid(bool closed) {'),
    ('extern "C" void sheng_backlight_start(void) {\n'
     '    if (!mapWindow(gGcc, kGcc, 0x60000) || !mapWindow(gSe[0], kSeA, 0x4000) || !mapWindow(gSe[1], kSeB, 0x4000)) {fail(1, -12); return;}\n'
     '    native_backlight_stats[0] = 1;\n'
     '    wr(gGcc.va, kGccVote, rd(gGcc.va, kGccVote) | kVoteBits);\n'
     '    for (uint32_t halt : kHalt) {\n'
     '        // The AHB branches run under hardware clock gating (HW_CTL, bit 1 of the branch register): their CLK_OFF bit says off while the\n'
     '        // bus is idle, so, as clk-branch.c does in that mode, they are not waited for (int-231 failed here on wrap 1 s_ahb, 0x23280).\n'
     '        if (rd(gGcc.va, halt) & (1u << 1)) continue;\n'
     '        unsigned us = 0;\n'
     '        while ((rd(gGcc.va, halt) & (1u << 31)) && us < 200) {IODelay(1); ++us;}\n'
     '        if (us == 200) {fail(2, (int)halt); return;}\n'
     '    }\n'
     '    const bool usable[2] = {true, true};',
     'extern "C" void sheng_backlight_start(void) {\n'
     '    if (!mapWindow(gGcc, kGcc, 0x70000) || !mapWindow(gSe[0], kSeA, 0x4000) || !mapWindow(gSe[1], kSeB, 0x4000)) {fail(1, -12); return;}\n'
     '    (void)mapWindow(gTlmm, kTlmm, 0xd0000);\n'
     '    native_backlight_stats[0] = 1;\n'
     '    wr(gGcc.va, kGccVote, rd(gGcc.va, kGccVote) | kVoteBits);\n'
     '    const uint32_t seRcg[2] = {0x27148u, 0x27618u};\n'
     '    const uint32_t seCbcr[2] = {0x27140u, 0x27610u};\n'
     '    for (unsigned idx = 0; idx < 2; ++idx) {\n'
     '        const uint32_t dfsr = rd(gGcc.va, seRcg[idx] + 0x14u);\n'
     '        const uint32_t cmd = rd(gGcc.va, seRcg[idx]);\n'
     '        if (!(dfsr & 1u) && !(cmd & 2u)) {\n'
     '            // Ensure 19.2 MHz XO + ROOT_EN on QUP0 SE1/SE5 RCG before polling CBCR\n'
     '            wr(gGcc.va, seRcg[idx] + 0x4u, (rd(gGcc.va, seRcg[idx] + 0x4u) & ~0x371fu) | 1u);\n'
     '            wr(gGcc.va, seRcg[idx], cmd | 3u);\n'
     '            for (unsigned j = 0; j < 500 && (rd(gGcc.va, seRcg[idx]) & 1u); ++j) IODelay(10);\n'
     '        }\n'
     '        gBlDiag[2 + idx] = rd(gGcc.va, seRcg[idx]);\n'
     '    }\n'
     '    for (uint32_t halt : kHalt) {\n'
     '        if (rd(gGcc.va, halt) & (1u << 1)) continue;\n'
     '        unsigned us = 0;\n'
     '        while ((rd(gGcc.va, halt) & (1u << 31)) && us < 2000) {IODelay(1); ++us;}\n'
     '        if (us == 2000) {fail(2, (int)halt); return;}\n'
     '    }\n'
     '    bool usable[2] = {false, false};\n'
     '    const unsigned i2cPins[2][2] = {{4u, 5u}, {206u, 207u}};\n'
     '    for (unsigned idx = 0; idx < 2; ++idx) {\n'
     '        unsigned us = 0;\n'
     '        if (!(rd(gGcc.va, seCbcr[idx]) & (1u << 1))) {\n'
     '            while ((rd(gGcc.va, seCbcr[idx]) & (1u << 31)) && us < 2000) {IODelay(1); ++us;}\n'
     '        }\n'
     '        gBlDiag[idx] = rd(gGcc.va, seCbcr[idx]);\n'
     '        if ((gBlDiag[idx] & (1u << 31)) && !(gBlDiag[idx] & (1u << 1))) continue;\n'
     '        if (gTlmm.va) {\n'
     '            for (unsigned p : i2cPins[idx]) {\n'
     '                const uint32_t old = rd(gTlmm.va, p * 0x1000u);\n'
     '                if (((old >> 2) & 0xfu) != 1u) {\n'
     '                    uint32_t cfg = (old & ~0x3ffu) | 3u | (1u << 2);\n'
     '                    if (old & (1u << 11)) cfg |= 1u << 12;\n'
     '                    wr(gTlmm.va, p * 0x1000u, cfg);\n'
     '                }\n'
     '            }\n'
     '        }\n'
     '        volatile uint32_t *se = gSe[idx].va;\n'
     '        const uint32_t fw = rd(se, GENI_FW_REVISION);\n'
     '        gBlDiag[4 + idx] = (fw >> 8) & 0xffu;\n'
     '        if (gBlDiag[4 + idx] == GENI_PROTO_I2C && !(rd(se, GENI_CLK_CFG) & 1u)) {\n'
     '            unsigned lv = 0;\n'
     '            if (rd(gGcc.va, seRcg[idx] + 0x14u) & 1u) {\n'
     '                for (unsigned l = 0; l < 8; ++l) {\n'
     '                    const uint32_t c = rd(gGcc.va, seRcg[idx] + 0x1cu + 4u * l);\n'
     '                    if (((c >> 8) & 7u) == 0 && ((c >> 12) & 3u) == 0 && (c & 31u) <= 1) { lv = l; break; }\n'
     '                }\n'
     '            }\n'
     '            wr(se, 0x28u, rd(se, 0x28u) | 0x7fu);\n'
     '            wr(se, 0xe30u, rd(se, 0xe30u) | 0xfu);\n'
     '            wr(se, 0x24u, 0x7fu);\n'
     '            wr(se, 0x20u, 1u);\n'
     '            wr(se, 0xe18u, 0u);\n'
     '            wr(se, 0xe1cu, rd(se, 0xe1cu) | 0xcu);\n'
     '            wr(se, 0x7cu, lv);\n'
     '            wr(se, GENI_CLK_CFG, (7u << 4) | 1u);\n'
     '            wr(se, GENI_SCL_COUNTERS, (10u << 20) | (12u << 10) | 26u);\n'
     '        }\n'
     '        gBlDiag[6 + idx] = rd(se, GENI_CLK_CFG);\n'
     '        usable[idx] = (gBlDiag[4 + idx] == GENI_PROTO_I2C);\n'
     '    }\n'
     '    IOLog("[YUDI-BL] start usable=(%u,%u) cbcr=(0x%x,0x%x) rcg=(0x%x,0x%x) proto=(0x%x,0x%x) clk=(0x%x,0x%x)\\n",\n'
     '          usable[0] ? 1u : 0u, usable[1] ? 1u : 0u, gBlDiag[0], gBlDiag[1], gBlDiag[2], gBlDiag[3],\n'
     '          gBlDiag[4], gBlDiag[5], gBlDiag[6], gBlDiag[7]);\n'
     '    if (!usable[0] && !usable[1]) { fail(2, (int)seCbcr[0]); return; }'),
]
for old, new in bl_repls:
    require(old in bl_txt, f'AppleARMBacklight.cpp missing: {old[:80]}')
    bl_txt = bl_txt.replace(old, new, 1)
bl_src.write_text(bl_txt)

compile_cpp(bl_src, BL_OUT / 'AppleARMBacklight.o', ('-I', str(KITS), '-DXNU_TARGET_OS_OSX=1', '-mgeneral-regs-only', '-Wno-unused-function'))
bl_late = BL_OUT / 'AppleARMBacklight.late.o'
run([llvm / 'llvm-objcopy', '--remove-section=__DATA,__mod_init_func', '--globalize-symbol=__GLOBAL__sub_I_AppleARMBacklight.cpp',
     BL_OUT / 'AppleARMBacklight.o', bl_late])
print('Backlight: compiled SM8475 yudi dual KTZ8866 (SE1 0x984000 + SE5 0x994000, poll-only + Port 0 diag)')

# 3f. SM8475 (yudi) USB-C Device (AppleUSBXDCI) + Host (AppleUSBXHCI) via QcomDwc3 + NXP eusb2_repeater@4f
USB_SRC = DEVICE / 'drivers/QcomDwc3'
require((USB_SRC / 'QcomDwc3.cpp').is_file(), f'Missing {USB_SRC / "QcomDwc3.cpp"}')
USB_OUT = OUT / 'yudi-usb'
USB_OUT.mkdir(parents=True, exist_ok=True)
compile_c(KITS / 'QcomRpmh.c', USB_OUT / 'QcomRpmh.o')

usb_abi = json.loads(Path(__file__).resolve().with_name(f'usb-xdci-{BUILD}.json').read_text())
usb_slots = [(int(t, 16), int(d, 16)) for t, d in usb_abi['slots']]
usb_methods = {int(k): v for k, v in usb_abi['methods'].items()}
usb_pure = {i for i, (t, _) in enumerate(usb_slots) if t == PURE_TARGET}
usb_names = ({int(k): v for k, v in usb_abi['macros'].items()} if 'macros' in usb_abi else
             {179: 'XDCI_KEEP_CONFIGURATIONS', 227: 'XDCI_DESIRED_POWER', 267: 'XDCI_TRANSPORT_ACTIVE', 268: 'XDCI_POWER_ON',
              269: 'XDCI_POWER_OFF', 270: 'XDCI_PARAMETERS', 275: 'XDCI_CONTROLLER_RESET', 277: 'XDCI_PERIODIC_USAGE',
              278: 'XDCI_PERIODIC_SET'})
usb_header = '// Generated from reviewed AppleUSBXDCI fixture\n#pragma once\n#include <IOKit/IOService.h>\n'
for slot, macro in usb_names.items():
    usb_header += f'#define {macro} {usb_methods[slot]["name"]}\n'
usb_header += f'''class AppleUSBXDCI : public IOService {{
 OSDeclareAbstractStructors(AppleUSBXDCI)
 unsigned char originalPrivate[{usb_abi['instance_size']}-sizeof(IOService)];
public:
 void free() override;
 bool init(OSDictionary *properties=nullptr) override;
 IOReturn setProperties(OSObject *) override;
 bool start(IOService *) override;
 void stop(IOService *) override;
 bool terminate(IOOptionBits options=0) override;
 IOWorkLoop *getWorkLoop() const override;
 IOReturn callPlatformFunction(const OSSymbol *,bool,void *,void *,void *,void *) override;
 IOReturn setPowerState(unsigned long,IOService *) override;
 unsigned long maxCapabilityForDomainState(IOPMPowerFlags) override;
 unsigned long initialPowerStateForDomainState(IOPMPowerFlags) override;
 IOReturn powerStateWillChangeTo(IOPMPowerFlags,unsigned long,IOService *) override;
 IOReturn powerStateDidChangeTo(IOPMPowerFlags,unsigned long,IOService *) override;
'''
for i in range(usb_abi.get('base_slots', 168), len(usb_slots)):
    m = usb_methods[i]
    suffix = '=0' if i in usb_pure else ''
    usb_header += f' virtual {m["returns"]} {m["name"]}({m["parameters"]}){suffix};\n'
usb_header += f'}};\nstatic_assert(sizeof(AppleUSBXDCI)=={usb_abi["instance_size"]},"Original controller instance size");\n'
(USB_OUT / 'OriginalUsbXdciABI.h').write_text(usb_header)

xhci_abi = json.loads(Path(__file__).resolve().with_name(f'usb-xhci-{BUILD}.json').read_text())
xhci_slots = [(int(t, 16), int(d, 16)) for t, d in xhci_abi['slots']]
xhci_methods = {int(k): v for k, v in xhci_abi['methods'].items()}
xhci_names = ({int(k): v for k, v in xhci_abi['macros'].items()} if 'macros' in xhci_abi else
              {188: 'XHCI_DESIRED_POWER', 315: 'XHCI_READ64', 317: 'XHCI_WRITE64'})
xhci_header = '// Generated from reviewed AppleUSBXHCI fixture\n#pragma once\n#include <IOKit/IOService.h>\n'
for slot, macro in xhci_names.items():
    xhci_header += f'#define {macro} {xhci_methods[slot]["name"]}\n'
xhci_header += f'''class AppleUSBXHCI : public IOService {{
 OSDeclareAbstractStructors(AppleUSBXHCI)
 unsigned char originalPrivate[{xhci_abi['instance_size']}-sizeof(IOService)];
public:
 void free() override;
 bool init(OSDictionary *properties=nullptr) override;
 IOReturn setProperties(OSObject *) override;
 bool didTerminate(IOService *,IOOptionBits,bool *) override;
 void systemWillShutdown(IOOptionBits) override;
 void registerService(IOOptionBits options=0) override;
 bool start(IOService *) override;
 void stop(IOService *) override;
 bool open(IOService *,IOOptionBits options=0,void *arg=nullptr) override;
 void close(IOService *,IOOptionBits options=0) override;
 bool handleOpen(IOService *,IOOptionBits,void *) override;
 void handleClose(IOService *,IOOptionBits) override;
 bool handleIsOpen(const IOService *) const override;
 bool terminate(IOOptionBits options=0) override;
 bool matchPropertyTable(OSDictionary *,SInt32 *) override;
 bool attach(IOService *) override;
 IOWorkLoop *getWorkLoop() const override;
 IOReturn message(UInt32,IOService *,void *arg=nullptr) override;
 void PMstop() override;
 IOReturn setPowerState(unsigned long,IOService *) override;
 unsigned long maxCapabilityForDomainState(IOPMPowerFlags) override;
 unsigned long initialPowerStateForDomainState(IOPMPowerFlags) override;
 IOReturn powerStateWillChangeTo(IOPMPowerFlags,unsigned long,IOService *) override;
 IOReturn powerStateDidChangeTo(IOPMPowerFlags,unsigned long,IOService *) override;
'''
for i in range(xhci_abi.get('base_slots', 168), len(xhci_slots)):
    m = xhci_methods[i]
    xhci_header += f' virtual {m["returns"]} {m["name"]}({m["parameters"]});\n'
xhci_header += f'}};\nstatic_assert(sizeof(AppleUSBXHCI)=={xhci_abi["instance_size"]},"Original controller instance size");\n'
(USB_OUT / 'OriginalUsbXhciABI.h').write_text(xhci_header)

# Patch QcomDwc3.cpp for SM8475 (yudi): cmd-db 0x80860000, SID 0x00, TCS 4, SM8475 rails/GCC/NXP repeater@4f/eUSB2 PHY/safe SMMU bank
dwc_src = USB_OUT / 'QcomDwc3.cpp'
dwc_txt = (USB_SRC / 'QcomDwc3.cpp').read_text()
dwc_repls = [
    ('bool sm8550_gcc_update32(volatile uint32_t *, uint32_t, uint32_t);',
     'inline bool sm8550_gcc_update32(volatile uint32_t *reg, uint32_t clear, uint32_t set) { *reg = (*reg & ~clear) | set; __asm__ volatile("dsb sy" ::: "memory"); return true; }\n'
     'int yudi_se5_i2c_xfer(uint8_t, uint8_t, uint8_t, int, uint8_t *);'),
    ('    kPhy = 0x088e3000, kSmmu = 0x15000000, kRsc = 0x17a20000, kCmdDb = 0x81c60000;\n'
     'constexpr uint32_t kCmdDbSize = 0x20000, kIrq = 133 + 32, kSid = 0x40;\n'
     'constexpr unsigned kOwnedTcs = 2;',
     '    kPhy = 0x088e3000, kSmmu = 0x15000000, kRsc = 0x17a20000, kCmdDb = 0x80860000;\n'
     'constexpr uint32_t kCmdDbSize = 0x20000, kIrq = 133 + 32, kSid = 0x00;\n'
     'constexpr unsigned kOwnedTcs = 4;'),
    ('            {"ldoe1", 880}, {"ldoe3", 1200}, {"ldob15", 1800}, {"ldob5", 3104}, {"ldof3", 912}};',
     '            {"ldob5", 880}, {"ldoc10", 1200}, {"smpb10", 1800}, {"ldob2", 3075}};'),
    ('            send(res.address + 8, 7);',
     '            if (rails[i].name[0] != \'s\') send(res.address + 8, 4);'),
    ('        if (ok && !qcom_cmd_db_find(db, kCmdDbSize, "SN2", &res)) {\n'
     '            uint32_t vote = 0x400;\n'
     '            if (res.level_count >= 3 && (res.levels[0] | (uint32_t)res.levels[1] << 16) && res.levels[2]) {\n'
     '                const uint64_t unit = res.levels[0] | (uint32_t)res.levels[1] << 16;\n'
     '                const uint64_t x = (((2500000ull * res.levels[2] + 15) / 16) * 1000 + unit - 1) / unit;\n'
     '                vote = x < 1 ? 1 : x > 0x3fff ? 0x3fff : (uint32_t)x;\n'
     '            }\n'
     '            send(res.address, 1u << 30 | 1u << 29 | vote << 14 | vote);\n'
     '            native_usb_stats[9] = native_usb_stats[9] | 0x80000000u;\n'
     '        } else ok = false;',
     '        if (ok && (!qcom_cmd_db_find(db, kCmdDbSize, "SN2", &res) || !qcom_cmd_db_find(db, kCmdDbSize, "SN0", &res))) {\n'
     '            uint32_t vote = 0x400;\n'
     '            if (res.level_count >= 3 && (res.levels[0] | (uint32_t)res.levels[1] << 16) && res.levels[2]) {\n'
     '                const uint64_t unit = res.levels[0] | (uint32_t)res.levels[1] << 16;\n'
     '                const uint64_t x = (((2500000ull * res.levels[2] + 15) / 16) * 1000 + unit - 1) / unit;\n'
     '                vote = x < 1 ? 1 : x > 0x3fff ? 0x3fff : (uint32_t)x;\n'
     '            }\n'
     '            send(res.address, 1u << 30 | 1u << 29 | vote << 14 | vote);\n'
     '            native_usb_stats[9] = native_usb_stats[9] | 0x80000000u;\n'
     '        }'),
    ('bool gdsc(uint32_t offset, unsigned statIndex) {\n'
     '    volatile uint32_t *reg = gGcc.va + offset / 4;\n'
     '    if (!sm8550_gcc_update32(reg, 1u, 1u << 11)) return false;   // SW_COLLAPSE off, RETAIN_FF_ENABLE on\n'
     '    const bool ok = waitBits(reg, 0x80000000u, 0x80000000u, 100);\n'
     '    native_usb_stats[statIndex] = *reg;\n'
     '    return ok;\n'
     '}',
     'bool gdsc(uint32_t offset, unsigned statIndex) {\n'
     '    volatile uint32_t *reg = gGcc.va + offset / 4;\n'
     '    const uint32_t cur = *reg;\n'
     '    if (cur & 0x80000000u) { native_usb_stats[statIndex] = cur; return true; }\n'
     '    if (!sm8550_gcc_update32(reg, 1u, 1u << 11)) return false;\n'
     '    const bool ok = waitBits(reg, 0x80000000u, 0x80000000u, 100);\n'
     '    native_usb_stats[statIndex] = *reg;\n'
     '    return ok;\n'
     '}'),
    ('    return waitBits(reg, 0x80000000u, 0, 100);',
     '    for (unsigned i = 0; i < 1000; ++i) { const uint32_t v = *reg; if (!(v & 0x80000000u) || (v & 2u)) return true; IODelay(100); } return false;'),
    ('bool clocksAndResets() {\n'
     '    // gcc-sm8550.c: USB30_PRIM_BCR 0x39000, QUSB2PHY_PRIM_BCR 0x12000; the core reset of dwc3_qcom_probe, the PHY reset of its init.\n'
     '    volatile uint32_t *core = gGcc.va + 0x39000 / 4, *phy = gGcc.va + 0x12000 / 4;\n'
     '    *core = *core | 1u; barrier(); IODelay(20);\n'
     '    *core = *core & ~1u; barrier();\n'
     '    // Master 200 MHz from GPLL0 (source 1, half divider 5), mock UTMI 19.2 MHz from XO, as the dtsi assigns them.\n'
     '    if (!rcg(0x3902c, 1u << 8 | 5u) || !rcg(0x39044, 0)) return false;\n'
     '    if (!branch(0x39088) || !branch(0x39018) || !branch(0x3908c) || !branch(0x39024) || !branch(0x39028)) return false;\n'
     '    gTcsrMap.va[0x118 / 4] = gTcsrMap.va[0x118 / 4] | 1u;\n'
     '    gTcsrMap.va[0x108 / 4] = gTcsrMap.va[0x108 / 4] | 1u;\n'
     '    barrier();\n'
     '    *phy = *phy | 1u; barrier(); IODelay(150);\n'
     '    *phy = *phy & ~1u; barrier();\n'
     '    return true;\n'
     '}',
     'bool clocksAndResets() {\n'
     '    // gcc-sm8450.c: USB30_PRIM_BCR 0x49000, QUSB2PHY_PRIM_BCR 0x22000.\n'
     '    unsigned wantReset = 0;\n'
     '    PE_parse_boot_argn("usb-reset", &wantReset, sizeof wantReset);\n'
     '    const bool masterRunning = (gGcc.va[0x49018 / 4] & 0x80000000u) == 0;\n'
     '    if (wantReset || !masterRunning) {\n'
     '        volatile uint32_t *core = gGcc.va + 0x49000 / 4, *phy = gGcc.va + 0x22000 / 4;\n'
     '        *core = *core | 1u; barrier(); IODelay(20);\n'
     '        *core = *core & ~1u; barrier();\n'
     '        if (!rcg(0x49028, 1u << 8 | 5u) || !rcg(0x49040, 0)) return false;\n'
     '        if (!branch(0x49088) || !branch(0x49018) || !branch(0x49084) || !branch(0x49020) || !branch(0x49024) || !branch(0x9c00c)) return false;\n'
     '        *phy = *phy | 1u; barrier(); IODelay(150);\n'
     '        *phy = *phy & ~1u; barrier();\n'
     '        return true;\n'
     '    }\n'
     '    // Keep ABL working USB/PHY state intact; only ensure branches are unhalted.\n'
     '    if (!branch(0x49088) || !branch(0x49018) || !branch(0x49084) || !branch(0x49020) || !branch(0x49024) || !branch(0x9c00c)) return false;\n'
     '    IOLog("[YUDI-USB] kept ABL clocks (master=0x%x)\\n", gGcc.va[0x49018 / 4]);\n'
     '    return true;\n'
     '}'),
    ('bool repeater(bool init, bool host) {\n'
     '    Region core = {}, cnfg = {}, obs = {}, chn = {};\n'
     '    if (!mapRegion(core, 0xc400000, 0x3000) || !mapRegion(cnfg, 0xc42d000, 0x1000 * 2)) return false;\n'
     '    Spmi s = {core.va, cnfg.va, nullptr, nullptr, 0, 0, -1};\n'
     '    const uint32_t count = core.va[0x4 / 4] & 0x7ffu;\n'
     '    for (uint32_t i = 0; i < count && i < 1024; ++i) {\n'
     '        const uint32_t map = core.va[(0x2000 + 4 * i) / 4];\n'
     '        if (((map >> 8) & 0xfffu) != 0x7fdu) continue;   // SID 7, peripheral 0xfd\n'
     '        const int owner = (int)(cnfg.va[i] & 7u);\n'
     '        if (s.apid < 0 || owner == 0) s.apid = (int)i;\n'
     '    }\n'
     '    bool ok = s.apid >= 0 && mapRegion(obs, 0xc440000, 0x20ull * (uint32_t)(s.apid + 1)) && mapRegion(chn, 0xc500000, 0x1000ull * (uint32_t)(s.apid + 1));\n'
     '    if (ok) {\n'
     '        s.obs = obs.va; s.chn = chn.va;\n'
     '        if (init) {\n'
     '            ok = spmiWrite(s, kQcomRepeaterEnable, kQcomRepeaterEnableBit);\n'
     '            for (const auto &t : kQcomRepeaterTune) ok = ok && spmiWrite(s, t.offset, t.value);\n'
     '        }\n'
     '        const uint8_t force = host ? 1u << 6 : 0;   // F_CLK_19P2M_EN, V_CLK_19P2M_EN\n'
     '        ok = ok && spmiWrite(s, kQcomRepeaterForceEn5, force) && spmiWrite(s, kQcomRepeaterForceVal5, force);\n'
     '        if (init) {\n'
     '            IODelay(50);\n'
     '            uint8_t status = 0;\n'
     '            ok = ok && spmiRead(s, kQcomRepeaterStatus, &status);\n'
     '            native_usb_stats[8] = status | (uint32_t)s.apid << 16;\n'
     '            ok = ok && (status & kQcomRepeaterOk);\n'
     '        }\n'
     '    }\n'
     '    Region *regions[] = {&core, &cnfg, &obs, &chn};\n'
     '    for (Region *r : regions) if (r->map) r->map->release();\n'
     '    return ok;\n'
     '}\n'
     'void phyInit() {\n'
     '    for (const auto &w : kQcomEusb2Init) {\n'
     '        volatile uint32_t *reg = gPhy.va + w.offset / 4;\n'
     '        *reg = (*reg & ~(uint32_t)w.mask) | w.value;\n'
     '        barrier();\n'
     '    }\n'
     '}',
     'static uint32_t yudiI2cRd(void *ctx, uint32_t reg) { return static_cast<volatile uint32_t *>(ctx)[reg / 4]; }\n'
     'static void yudiI2cWr(void *ctx, uint32_t reg, uint32_t val) { static_cast<volatile uint32_t *>(ctx)[reg / 4] = val; barrier(); }\n'
     'static bool yudiI2cWait(GeniI2c *bus, volatile uint32_t *se) {\n'
     '    for (unsigned step = 0; step < 3; ++step) {\n'
     '        for (unsigned i = 0; i < 2500; ++i) {\n'
     '            const uint32_t st = se[GENI_M_IRQ_STATUS / 4];\n'
     '            if (st) {\n'
     '                if (st & GENI_M_TX_WATERMARK) se[GENI_TX_WATERMARK / 4] = 0;\n'
     '                se[GENI_M_IRQ_CLEAR / 4] = st;\n'
     '                const int r = geni_i2c_event(bus, st);\n'
     '                if (r == GeniDone) return true;\n'
     '                if (r == GeniFailed) return false;\n'
     '            }\n'
     '            IODelay(10);\n'
     '        }\n'
     '        if (geni_i2c_timeout(bus) != GeniPending) return false;\n'
     '    }\n'
     '    return false;\n'
     '}\n'
     'bool repeater(bool init, bool host) {\n'
     '    // Xiaomi yudi SM8475 NXP eusb2_repeater@4f on QUP0 SE5 (i2c@994000, gpio206/207, shared with ktz8866b@11)\n'
     '    static const uint8_t devSeq[4][2]  = {{0x06, 0x40}, {0x07, 0x01}, {0x08, 0x65}, {0x0a, 0x03}};\n'
     '    static const uint8_t hostSeq[4][2] = {{0x06, 0x30}, {0x07, 0x00}, {0x08, 0x64}, {0x0a, 0x03}};\n'
     '    const auto &seq = host ? hostSeq : devSeq;\n'
     '    if (true) {\n'
     '        uint8_t rev = 0;\n'
     '        int rc = init ? yudi_se5_i2c_xfer(0x4f, 0x13, 0, 1, &rev) : yudi_se5_i2c_xfer(0x4f, seq[0][0], seq[0][1], 0, nullptr);\n'
     '        if (rc >= 0) {\n'
     '            bool ok = (rc == 0);\n'
     '            if (ok && init) native_usb_stats[8] = rev | 0x4f0000u;\n'
     '            for (unsigned i = (init ? 0u : 1u); i < 4 && ok; ++i) ok = yudi_se5_i2c_xfer(0x4f, seq[i][0], seq[i][1], 0, nullptr) == 0;\n'
     '            return ok;\n'
     '        }\n'
     '    }\n'
     '    Region se5 = {}, tlmm = {};\n'
     '    if (!mapRegion(se5, 0x994000, 0x4000) || !mapRegion(tlmm, 0xf100000, 0xd0000)) {\n'
     '        if (se5.map) se5.map->release(); if (tlmm.map) tlmm.map->release(); return false;\n'
     '    }\n'
     '    sm8550_gcc_update32(gGcc.va + 0x62008 / 4, 0, (1u << 6) | (1u << 7) | (1u << 8) | (1u << 9) | (1u << 15));\n'
     '    static const uint32_t qupCbcrs[5] = {0x27004u, 0x27008u, 0x33000u, 0x3300cu, 0x27610u};\n'
     '    for (uint32_t cb : qupCbcrs) {\n'
     '        if (!waitBits(gGcc.va + cb / 4, 0x80000000u, 0u, 20)) {\n'
     '            IOLog("[YUDI-USB] SE5 CBCR 0x%x still off=0x%x\\n", cb, gGcc.va[cb / 4]);\n'
     '            se5.map->release(); tlmm.map->release(); return false;\n'
     '        }\n'
     '    }\n'
     '    for (unsigned i = 0; i < 200 && (se5.va[0x40 / 4] & 3u); ++i) IOSleep(1);\n'
     '    const unsigned pins[2] = {206u, 207u};\n'
     '    for (unsigned p : pins) {\n'
     '        uint32_t old = tlmm.va[(p * 0x1000u) / 4];\n'
     '        uint32_t cfg = (old & ~0x3ffu) | 3u | (1u << 2);\n'
     '        if (old & (1u << 11)) cfg |= 1u << 12;\n'
     '        tlmm.va[(p * 0x1000u) / 4] = cfg;\n'
     '    }\n'
     '    barrier();\n'
     '    volatile uint32_t *se = se5.va;\n'
     '    if (!(se[GENI_CLK_CFG / 4] & 1u)) {\n'
     '        unsigned lv = 0;\n'
     '        for (unsigned i = 0; i < 8; ++i) {\n'
     '            const uint32_t c = gGcc.va[(0x27618 + 0x1c + 4 * i) / 4];\n'
     '            if (((c >> 8) & 7u) == 0 && ((c >> 12) & 3u) == 0 && (c & 31u) <= 1) { lv = i; break; }\n'
     '        }\n'
     '        se[0x28 / 4] = se[0x28 / 4] | 0x7fu; se[0xe30 / 4] = se[0xe30 / 4] | 0xfu;\n'
     '        se[0x24 / 4] = 0x7fu; se[0x20 / 4] = 1u; se[0xe18 / 4] = 0u;\n'
     '        se[0xe1c / 4] = se[0xe1c / 4] | 0xcu;\n'
     '        se[0x7c / 4] = lv; se[GENI_CLK_CFG / 4] = 0x21u;\n'
     '        se[GENI_SCL_COUNTERS / 4] = (5u << 20) | (11u << 10) | 22u;\n'
     '        barrier();\n'
     '    }\n'
     '    GeniI2c bus = {};\n'
     '    const GeniIo io = {yudiI2cRd, yudiI2cWr, const_cast<uint32_t *>(se)};\n'
     '    uint32_t cfg = 0;\n'
     '    bool ok = geni_i2c_prepare(&bus, &io, 0x4f, &cfg) == 0;\n'
     '    if (ok && init) {\n'
     '        uint8_t rev = 0;\n'
     '        ok = geni_i2c_start_read(&bus, 0x13) == 0 && yudiI2cWait(&bus, se);\n'
     '        if (ok) { rev = bus.data; native_usb_stats[8] = rev | 0x4f0000u; }\n'
     '    }\n'
     '    for (unsigned i = 0; i < 4 && ok; ++i) {\n'
     '        ok = geni_i2c_start_write(&bus, seq[i][0], seq[i][1]) == 0 && yudiI2cWait(&bus, se);\n'
     '    }\n'
     '    se5.map->release(); tlmm.map->release();\n'
     '    return ok;\n'
     '}\n'
     'void phyInit() {\n'
     '    // SM8475 SNPS eUSB2 19.2 MHz XO sequence (verified on SM8475 PongUsbPhy.h)\n'
     '    static const uint32_t prog[][3] = {\n'
     '        {0x94,2,2},{0x50,2,2},{0x54,9,9},{0x130,4,4},{0x98,0x40,0},{0xb8,1,1},\n'
     '        {0x54,0x70,0},{0x5c,0xff,0x90},{0x60,0xf,1},{0x60,0xf0,0},\n'
     '        {0x58,0xfe,2},{0x68,0xfc,0x20},{0x68,3,1},{0x6c,0x1f,0x10},\n'
     '        {0x70,7,0},{0x6c,0xc0,0x40},{0x64,0x10,0x10},{0x64,0xc,0xc},\n'
     '        {0x3c,1,1},{0x54,2,2},{0x54,4,0},{0x50,2,0},{0x64,8,0}\n'
     '    };\n'
     '    for (const auto &w : prog) {\n'
     '        volatile uint32_t *reg = gPhy.va + w[0] / 4;\n'
     '        *reg = (*reg & ~w[1]) | (w[2] & w[1]);\n'
     '        barrier();\n'
     '    }\n'
     '}'),
    ('bool smmuIdentity() {\n'
     '    if (!mapRegion(gSmmu, kSmmu, 0xd0000)) return false;\n'
     '    AppsSmmuLock guard;\n'
     '    if (!guard.ready()) return false;\n'
     '    const uint32_t idr0 = gSmmu.va[0x20 / 4], idr1 = gSmmu.va[0x24 / 4];\n'
     '    unsigned groups = idr0 & 255;\n'
     '    if (groups > 128) groups = 128;\n'
     '    const unsigned banks = idr1 & 255, pages = 1u << (((idr1 >> 28) & 7) + 1);\n'
     '    if ((idr1 >> 31) || !groups || banks < 2 || banks > 128 || pages > 128 || (pages + banks) * 4096u > 0xd0000u) return false;\n'
     '    uint64_t used[2] = {};\n'
     '    unsigned slot = 0xffffffffu;\n'
     '    for (unsigned i = 0; i < groups; ++i) {\n'
     '        const uint32_t smr = gSmmu.va[(0x800 + 4 * i) / 4];\n'
     '        if (!(smr & 0x80000000u)) {if (slot == 0xffffffffu) slot = i; continue;}\n'
     '        const uint32_t s2cr = gSmmu.va[(0xc00 + 4 * i) / 4];\n'
     '        if (((smr ^ kSid) & 0xffff & ~((smr >> 16) & 0x7fff)) == 0) {IOLog("qcom-dwc3: stream already mapped %x %x\\n", smr, s2cr); return false;}\n'
     '        if (((s2cr >> 16) & 3) == 0) used[(s2cr & 127) / 64] |= 1ull << ((s2cr & 127) % 64);\n'
     '    }\n'
     '    if (slot == 0xffffffffu) return false;\n'
     '    // The last bank is the shared bypass bank. Take the highest bank no stream uses and no firmware left enabled.\n'
     '    unsigned bank = 0xffffffffu;\n'
     '    for (unsigned b = banks - 1; b-- > 0;) {\n'
     '        if ((used[b / 64] >> (b % 64)) & 1) continue;\n'
     '        if (gSmmu.va[(pages + b) * 1024] & 1u) continue;\n'
     '        bank = b;\n'
     '        break;\n'
     '    }\n'
     '    if (bank == 0xffffffffu) return false;\n'
     '    gSmmuTable = IOBufferMemoryDescriptor::withOptions((IOOptionBits)kIODirectionInOut | (IOOptionBits)kIOMemoryPhysicallyContiguous, 4096, 4096);\n'
     '    if (!gSmmuTable || gSmmuTable->prepare() != kIOReturnSuccess) return false;\n'
     '    uint64_t *table = static_cast<uint64_t *>(gSmmuTable->getBytesNoCopy());\n'
     '    bzero(table, 4096);\n'
     '    // T0SZ 28: 64 GiB, the walk starts at level 1. Blocks: AF, inner shareable, AP unprivileged read/write, attribute 0. Below 2 GiB\n'
     '    // there is no DRAM, and a stray access should fault.\n'
     '    for (uint64_t i = 2; i < 64; ++i) table[i] = i << 30 | 1ull << 10 | 3ull << 8 | 1ull << 6 | 1ull;\n'
     '    for (uintptr_t at = reinterpret_cast<uintptr_t>(table); at < reinterpret_cast<uintptr_t>(table) + 4096; at += 64) __asm__ volatile("dc cvac, %0" :: "r"(at) : "memory");\n'
     '    barrier();\n'
     '    const uint64_t tablePa = gSmmuTable->getPhysicalSegment(0, nullptr, 0);\n'
     '    volatile uint32_t *cb = gSmmu.va + (pages + bank) * 1024;\n'
     '    gSmmu.va[(0x1800 + 4 * bank) / 4] = 1;                                      // CBA2R: AArch64\n'
     '    gSmmu.va[(0x1000 + 4 * bank) / 4] = 1u << 16 | 0xfu << 12 | 3u << 8;        // CBAR: stage 1 with stage 2 bypass\n'
     '    cb[kCbTcr2 / 4] = 2u | 7u << 15;                                            // 40-bit output, upstream sign extension\n'
     '    cb[kCbTcr / 4] = 28u | 1u << 8 | 1u << 10 | 3u << 12 | 1u << 23;            // walks cacheable inner shareable, 4 KiB, no TTBR1\n'
     '    cb[kCbTtbr0 / 4] = (uint32_t)tablePa; cb[kCbTtbr0 / 4 + 1] = (uint32_t)(tablePa >> 32);\n'
     '    cb[kCbTtbr1 / 4] = 0; cb[kCbTtbr1 / 4 + 1] = 0;\n'
     '    cb[kCbMair0 / 4] = 0xff; cb[kCbMair1 / 4] = 0;                              // attribute 0: Normal write-back\n'
     '    barrier();\n'
     '    cb[kCbTlbiAsid / 4] = 0;\n'
     '    cb[kCbTlbSync / 4] = 0;\n'
     '    barrier();\n'
     '    for (unsigned i = 0; i < 1000 && (cb[kCbTlbStatus / 4] & 1u); ++i) IODelay(10);\n'
     '    cb[kCbFsr / 4] = cb[kCbFsr / 4];\n'
     '    cb[kCbSctlr / 4] = 1u | 1u << 1 | 1u << 2 | 1u << 5 | 1u << 12;             // M, TRE, AFE, CFRE, ASIDPNE\n'
     '    barrier();\n'
     '    gSmmu.va[(0xc00 + 4 * slot) / 4] = bank;                                    // S2CR translate to the bank, then the match\n'
     '    barrier();\n'
     '    gSmmu.va[(0x800 + 4 * slot) / 4] = 0x80000000u | kSid;\n'
     '    barrier();\n'
     '    native_usb_stats[7] = slot | bank << 16;\n'
     '    gSmmuBank = bank; gSmmuPages = pages;\n'
     '    const bool ok = (cb[kCbSctlr / 4] & 1u) && (gSmmu.va[(0xc00 + 4 * slot) / 4] & 255) == bank &&\n'
     '                    gSmmu.va[(0x800 + 4 * slot) / 4] == (0x80000000u | kSid);\n'
     '    if (!ok) IOLog("qcom-dwc3: SMMU context readback %x %x %x\\n", cb[kCbSctlr / 4], gSmmu.va[(0xc00 + 4 * slot) / 4], gSmmu.va[(0x800 + 4 * slot) / 4]);\n'
     '    return ok;\n'
     '}',
     'bool smmuIdentity() {\n'
     '    // usb-smmu: 1 (default) = Stage-4.8 proven bank 21 + CBAR=0x10000 + table[0] self-ref (no CFIE);\n'
     '    //           3 = Full coherent QcomDwc3 (CBAR=0x1f300 + WB-IS TCR + M|TRE|AFE|CFRE|ASIDPNE + table[0] self-ref);\n'
     '    //           4 = CBAR=0x10000 + WB-IS TCR + M|TRE|AFE|CFRE|ASIDPNE + table[0] self-ref;\n'
     '    //           0 = VA64 bypass; 2 = keep ABL SMMU untouched.\n'
     '    unsigned smmuMode = 1;\n'
     '    PE_parse_boot_argn("usb-smmu", &smmuMode, sizeof smmuMode);\n'
     '    if (smmuMode == 2) { IOLog("[YUDI-USB] keeping ABL SMMU (usb-smmu=2)\\n"); return true; }\n'
     '    if (!mapRegion(gSmmu, kSmmu, 0xd0000)) return false;\n'
     '    bool smmuLocked = false;\n'
     '    for (unsigned w = 0; w < 200 && !smmuLocked; ++w) {\n'
     '        if (!sm8550_apps_smmu_lock || !sm8550_apps_smmu_unlock) { smmuLocked = true; break; }\n'
     '        if (sm8550_apps_smmu_lock()) { smmuLocked = true; break; }\n'
     '        IOSleep(1);\n'
     '    }\n'
     '    if (!smmuLocked) { IOLog("[YUDI-USB] smmu lock timeout\\n"); return false; }\n'
     '    struct SmmuUnlocker { ~SmmuUnlocker() { if (sm8550_apps_smmu_unlock) sm8550_apps_smmu_unlock(); } } guard;\n'
     '    const uint32_t idr0 = gSmmu.va[0x20 / 4], idr1 = gSmmu.va[0x24 / 4], idr2 = gSmmu.va[0x28 / 4];\n'
     '    unsigned groups = idr0 & 255;\n'
     '    if (groups > 120) groups = 120;\n'
     '    const unsigned banks = idr1 & 255, pages = 1u << (((idr1 >> 28) & 7) + 1);\n'
     '    if ((idr1 >> 31) || !groups || banks < 2 || banks > 128 || pages > 128 || (pages + banks) * 4096u > 0xd0000u) return false;\n'
     '    uint64_t used[2] = {};\n'
     '    unsigned slot = 0xffffffffu;\n'
     '    for (unsigned i = 0; i < groups; ++i) {\n'
     '        const uint32_t smr = gSmmu.va[(0x800 + 4 * i) / 4];\n'
     '        if (!(smr & 0x80000000u)) { if (slot == 0xffffffffu) slot = i; continue; }\n'
     '        const uint32_t s2cr = gSmmu.va[(0xc00 + 4 * i) / 4];\n'
     '        if (((smr ^ kSid) & 0xffff & ~((smr >> 16) & 0x7fff)) == 0) {\n'
     '            if (((smr >> 16) & 0x7fff) != 0) { IOLog("[YUDI-USB] masked stream conflict %x %x\\n", smr, s2cr); return false; }\n'
     '            IOLog("[YUDI-USB] reusing ABL SMR slot %u (%x -> %x)\\n", i, smr, s2cr);\n'
     '            slot = i;\n'
     '        }\n'
     '        if (((s2cr >> 16) & 3) == 0) used[(s2cr & 127) / 64] |= 1ull << ((s2cr & 127) % 64);\n'
     '    }\n'
     '    if (slot == 0xffffffffu) return false;\n'
     '    // Default to bank 21 (adjacent to ShengUfs proven-safe bank 20 on SM8475); override with usb-bank=N.\n'
     '    unsigned wantBank = 21;\n'
     '    PE_parse_boot_argn("usb-bank", &wantBank, sizeof wantBank);\n'
     '    unsigned bank = 0xffffffffu;\n'
     '    for (unsigned b = wantBank; b < banks && b < 28; ++b) {\n'
     '        if ((used[b / 64] >> (b % 64)) & 1) continue;\n'
     '        if (gSmmu.va[(pages + b) * 1024] & 1u) continue;\n'
     '        bank = b;\n'
     '        break;\n'
     '    }\n'
     '    if (bank == 0xffffffffu) { IOLog("[YUDI-USB] no free safe bank from %u\\n", wantBank); return false; }\n'
     '    volatile uint32_t *cb = gSmmu.va + (pages + bank) * 1024;\n'
     '    cb[kCbSctlr / 4] = 0; barrier();\n'
     '    gSmmu.va[(0x1800 + 4 * bank) / 4] = 1; barrier();\n'
     '    gSmmu.va[(0x1000 + 4 * bank) / 4] = (smmuMode == 3) ? (0x10000u | (0xfu << 12) | (3u << 8)) : 0x10000u; barrier();\n'
     '    if (smmuMode == 1 || smmuMode == 3 || smmuMode == 4) {\n'
     '        gSmmuTable = IOBufferMemoryDescriptor::inTaskWithOptions(\n'
     '            kernel_task, (IOOptionBits)kIODirectionInOut | (IOOptionBits)kIOMemoryPhysicallyContiguous | (IOOptionBits)kIOMemoryMapperNone, 4096, 4096);\n'
     '        if (!gSmmuTable || gSmmuTable->prepare() != kIOReturnSuccess) return false;\n'
     '        uint64_t *table = static_cast<uint64_t *>(gSmmuTable->getBytesNoCopy());\n'
     '        const uint64_t tablePa = gSmmuTable->getPhysicalSegment(0, nullptr, kIOMemoryMapperNone);\n'
     '        bzero(table, 4096);\n'
     '        // SM8475 qcom,use-3-lvl-tables requires table[0] self-ref L0->L1 + 2..63 GiB WB-IS blocks!\n'
     '        table[0] = (tablePa & ~0xfffull) | 3ull;\n'
     '        const uint64_t ngBit = (smmuMode == 1) ? (1ull << 11) : 0ull;\n'
     '        for (uint64_t i = 2; i < 64; ++i) table[i] = (i << 30) | ngBit | (1ull << 10) | (3ull << 8) | (1ull << 6) | 1ull;\n'
     '        for (uintptr_t at = reinterpret_cast<uintptr_t>(table); at < reinterpret_cast<uintptr_t>(table) + 4096; at += 64)\n'
     '            __asm__ volatile("dc civac, %0" :: "r"(at) : "memory");\n'
     '        barrier();\n'
     '        const uint32_t oasCode = (idr2 >> 4) & 0xfu;\n'
     '        const uint32_t paSize = oasCode < 5u ? oasCode : 5u;\n'
     '        cb[kCbTcr2 / 4] = paSize | (7u << 15);\n'
     '        cb[kCbTcr / 4] = (smmuMode == 1) ? (28u | (1u << 23)) : (28u | (1u << 8) | (1u << 10) | (3u << 12) | (1u << 23));\n'
     '        cb[kCbTtbr0 / 4] = (uint32_t)tablePa; cb[kCbTtbr0 / 4 + 1] = (uint32_t)(tablePa >> 32);\n'
     '        cb[kCbTtbr1 / 4] = 0; cb[kCbTtbr1 / 4 + 1] = 0;\n'
     '        cb[kCbMair0 / 4] = 0xffu; cb[kCbMair1 / 4] = 0;\n'
     '        barrier();\n'
     '        cb[0x618 / 4] = 0; cb[kCbTlbSync / 4] = 0; barrier(); // TLBIALL + TLBSYNC\n'
     '        for (unsigned i = 0; i < 10000 && (cb[kCbTlbStatus / 4] & 1u); ++i) IODelay(10);\n'
     '        cb[kCbFsr / 4] = cb[kCbFsr / 4];\n'
     '        cb[kCbSctlr / 4] = (smmuMode == 1) ? (1u | (1u << 5)) : (1u | (1u << 1) | (1u << 2) | (1u << 5) | (1u << 12));\n'
     '        barrier();\n'
     '    }\n'
     '    gSmmu.va[(0xc00 + 4 * slot) / 4] = bank; barrier();\n'
     '    gSmmu.va[(0x800 + 4 * slot) / 4] = 0x80000000u | kSid; barrier();\n'
     '    native_usb_stats[7] = slot | (bank << 16);\n'
     '    gSmmuBank = bank; gSmmuPages = pages;\n'
     '    const bool ok = (smmuMode == 0 || (cb[kCbSctlr / 4] & 1u)) &&\n'
     '                    (gSmmu.va[(0xc00 + 4 * slot) / 4] & 255u) == bank &&\n'
     '                    gSmmu.va[(0x800 + 4 * slot) / 4] == (0x80000000u | kSid);\n'
     '    IOLog("[YUDI-USB] smmu mode=%u slot=%u bank=%u sctlr=0x%x cbar=0x%x ok=%d\\n", smmuMode, slot, bank, cb[kCbSctlr / 4], gSmmu.va[(0x1000 + 4 * bank) / 4], ok ? 1 : 0);\n'
     '    return ok;\n'
     '}'),
    ('    stage(2);\n'
     '    if (!powerRails()) {stage(-2); return false;}\n'
     '    stage(3);\n'
     '    if (!gdsc(0x50018, 6) || !gdsc(0x39004, 5)) {stage(-3); return false;}\n'
     '    stage(4);\n'
     '    if (!clocksAndResets()) {stage(-4); return false;}\n'
     '    stage(5);\n'
     '    if (!smmuIdentity()) {stage(-5); return false;}\n'
     '    stage(6);\n'
     '    if (!repeater(true, false)) {stage(-6); return false;}\n'
     '    stage(7);\n'
     '    phyInit();\n'
     '    IOSleep(2);\n'
     '    gSuperSpeed = superSpeedInit();\n'
     '    if (!gSuperSpeed) selectUtmiClock();',
     '    stage(2);\n'
     '    unsigned wantRails = 0; PE_parse_boot_argn("usb-rails", &wantRails, sizeof wantRails);\n'
     '    unsigned wantNoc = 0; PE_parse_boot_argn("usb-noc", &wantNoc, sizeof wantNoc);\n'
     '    if (wantRails) {\n'
     '        if (!powerRails()) {stage(-2); IOLog("[YUDI-USB] rails fail 0x%x\\n", native_usb_stats[9]); return false;}\n'
     '    } else if (wantNoc) {\n'
     '        uint8_t *db = static_cast<uint8_t *>(IOMallocData(kCmdDbSize));\n'
     '        Region dbw = {}, rsc = {};\n'
     '        if (db && mapRegion(dbw, kCmdDb, kCmdDbSize) && mapRegion(rsc, kRsc, 0x10000)) {\n'
     '            for (uint32_t i = 0; i < kCmdDbSize; i += 4) { const uint32_t w = dbw.va[i / 4]; memcpy(db + i, &w, 4); }\n'
     '            const QcomRscLayout layout = qcom_rsc_layout(rsc.va[0]);\n'
     '            IOLog("[YUDI-USB] noc mode=%u rsc_id=0x%x\\n", wantNoc, rsc.va[0]);\n'
     '            auto sendOne = [&](const char *nm, uint32_t addr, uint32_t val) {\n'
     '                if (wantNoc >= 3) { IOLog("[YUDI-USB] noc probe %s addr=0x%x val=0x%x\\n", nm, addr, val); return; }\n'
     '                bool locked = false;\n'
     '                for (unsigned w = 0; w < 200 && !locked; ++w) {\n'
     '                    if (!sm8550_apps_smmu_lock || !sm8550_apps_smmu_unlock) { locked = true; break; }\n'
     '                    if (sm8550_apps_smmu_lock()) { locked = true; break; }\n'
     '                    IOSleep(1);\n'
     '                }\n'
     '                if (!locked) { IOLog("[YUDI-USB] noc lock timeout for %s\\n", nm); return; }\n'
     '                QcomRpmhWrite writes[16];\n'
     '                const unsigned n = qcom_rpmh_active_request(&layout, kOwnedTcs, &addr, &val, 1, writes, 16);\n'
     '                for (unsigned i = 0; i < n; ++i) rsc.va[(0xd00 + writes[i].offset) / 4] = writes[i].value;\n'
     '                barrier();\n'
     '                bool done = false;\n'
     '                const uint32_t tcsBase = layout.tcs_stride * kOwnedTcs;\n'
     '                for (unsigned w = 0; w < 100 && !done; ++w) {\n'
     '                    const uint32_t irqSt = rsc.va[(0xd00 + layout.irq_status) / 4];\n'
     '                    const uint32_t st = rsc.va[(0xd00 + tcsBase + layout.status) / 4];\n'
     '                    const uint32_t cmdSt = rsc.va[(0xd00 + tcsBase + layout.cmd_data + 4) / 4];\n'
     '                    if ((irqSt & (1u << kOwnedTcs)) || ((st & 1u) && (cmdSt & (1u << 16)))) done = true;\n'
     '                    else IODelay(100);\n'
     '                }\n'
     '                const unsigned m = qcom_rpmh_finish(&layout, kOwnedTcs, writes, 16);\n'
     '                for (unsigned i = 0; i < m; ++i) rsc.va[(0xd00 + writes[i].offset) / 4] = writes[i].value;\n'
     '                barrier();\n'
     '                if (sm8550_apps_smmu_unlock) sm8550_apps_smmu_unlock();\n'
     '                IOLog("[YUDI-USB] noc vote %s addr=0x%x val=0x%x done=%d\\n", nm, addr, val, done ? 1 : 0);\n'
     '            };\n'
     '            QcomRpmhResource res;\n'
     '            if (!qcom_cmd_db_find(db, kCmdDbSize, "xo.lvl", &res)) sendOne("xo.lvl", res.address, 3);\n'
     '            const char *bcms[] = {"SN2", "SN0", "CN0", "SH0", "MC0"};\n'
     '            const unsigned maxBcm = (wantNoc == 1) ? 3u : 5u;\n'
     '            for (unsigned bi = 0; bi < maxBcm; ++bi) {\n'
     '                if (!qcom_cmd_db_find(db, kCmdDbSize, bcms[bi], &res)) {\n'
     '                    uint32_t vote = 0x400;\n'
     '                    if (res.level_count >= 3 && (res.levels[0] | (uint32_t)res.levels[1] << 16) && res.levels[2]) {\n'
     '                        const uint64_t unit = res.levels[0] | (uint32_t)res.levels[1] << 16;\n'
     '                        const uint64_t x = (((2500000ull * res.levels[2] + 15) / 16) * 1000 + unit - 1) / unit;\n'
     '                        vote = x < 1 ? 1 : x > 0x3fff ? 0x3fff : (uint32_t)x;\n'
     '                    }\n'
     '                    sendOne(bcms[bi], res.address, (1u << 30) | (1u << 29) | (vote << 14) | vote);\n'
     '                    native_usb_stats[9] = native_usb_stats[9] | (1u << (24 + bi));\n'
     '                }\n'
     '            }\n'
     '        } else {\n'
     '            IOLog("[YUDI-USB] noc map fail\\n");\n'
     '        }\n'
     '        if (dbw.map) dbw.map->release();\n'
     '        if (rsc.map) rsc.map->release();\n'
     '        if (db) IOFreeData(db, kCmdDbSize);\n'
     '    } else {\n'
     '        IOLog("[YUDI-USB] keeping ABL rails (usb-rails=0 usb-noc=0)\\n");\n'
     '    }\n'
     '    stage(3);\n'
     '    if (!gdsc(0x49004, 5)) {stage(-3); IOLog("[YUDI-USB] gdsc fail 0x%x\\n", native_usb_stats[5]); return false;}\n'
     '    stage(4);\n'
     '    if (!clocksAndResets()) {stage(-4); IOLog("[YUDI-USB] clocks fail\\n"); return false;}\n'
     '    stage(5);\n'
     '    if (!smmuIdentity()) {stage(-5); IOLog("[YUDI-USB] smmu fail\\n"); return false;}\n'
     '    stage(6);\n'
     '    unsigned wantPhy = 0; PE_parse_boot_argn("usb-phy-init", &wantPhy, sizeof wantPhy);\n'
     '    if (wantPhy) {\n'
     '        if (!repeater(true, false)) {stage(-6); IOLog("[YUDI-USB] repeater fail\\n"); return false;}\n'
     '        stage(7);\n'
     '        phyInit();\n'
     '        IOSleep(2);\n'
     '        gSuperSpeed = false;\n'
     '        selectUtmiClock();\n'
     '    } else {\n'
     '        IOLog("[YUDI-USB] keeping ABL repeater+PHY (usb-phy-init=0)\\n");\n'
     '        stage(7);\n'
     '        gSuperSpeed = false;\n'
     '        unsigned wantUtmi = 0; PE_parse_boot_argn("usb-utmi", &wantUtmi, sizeof wantUtmi);\n'
     '        if (wantUtmi || (gScratch.va[0x8 / 4] & 9u) != 9u) selectUtmiClock();\n'
     '    }'),
    ('    if (!mapRegion(gGcc, kGcc, 0x1f0000) || !mapRegion(gTcsrMap, kTcsr, 0x1000) || !mapRegion(gPhy, kPhy, 0x1000) ||\n'
     '        !mapRegion(gScratch, kQscratch & ~0xfffull, 0x1000)) {stage(-1); return false;}\n'
     '    gScratch.va += (kQscratch & 0xfff) / 4;',
     '    if (!mapRegion(gGcc, kGcc, 0xa0000) || !mapRegion(gPhy, kPhy, 0x1000) ||\n'
     '        !mapRegion(gScratch, kQscratch & ~0xfffull, 0x1000)) {stage(-1); IOLog("[YUDI-USB] map fail\\n"); return false;}\n'
     '    gScratch.va += (kQscratch & 0xfff) / 4;'),
    # SM8475 capep.dts quirks: GCTL.DSBLCLKGTNG (bit 0), usb2-gadget-lpm-disable (DCFG bit 22), GUCTL1.DEV_FORCE_20_CLK_FOR_30_CLK (bit 26), GSBUSCFG0/1 inspect/restore
    ('    IOReturn XDCI_CONTROLLER_RESET() override {\n'
     '        const IOReturn result = AppleUSBXDCI::XDCI_CONTROLLER_RESET();',
     '    IOReturn XDCI_CONTROLLER_RESET() override {\n'
     '        const uint32_t preBus0 = read(0x100), preBus1 = read(0x104), preGuctl1 = read(0x11c);\n'
     '        const IOReturn result = AppleUSBXDCI::XDCI_CONTROLLER_RESET();'),
    ('        write(0x110, (gctl & ~(3u << 12)) | 2u << 12);',
     '        write(0x110, (gctl & ~(3u << 12)) | (2u << 12) | 1u);'),
    ('        if (!gSuperSpeed) write(0x700, read(0x700) & ~7u);   // High speed\n'
     '        native_usb_stats[16] = read(0x700); native_usb_stats[17] = read(0x110); native_usb_stats[18] = read(0x200);',
     '        const uint32_t postBus0 = read(0x100), postBus1 = read(0x104), postGuctl1 = read(0x11c), postDcfg = read(0x700);\n'
     '        unsigned usbQuirks = 3; PE_parse_boot_argn("usb-quirks", &usbQuirks, sizeof usbQuirks);\n'
     '        unsigned usbBusCfg = 0; PE_parse_boot_argn("usb-buscfg", &usbBusCfg, sizeof usbBusCfg);\n'
     '        if (!gSuperSpeed) {\n'
     '            uint32_t dcfgMask = 7u;\n'
     '            if (usbQuirks & 1u) { dcfgMask |= (1u << 22); write(0x704, read(0x704) & ~(1u << 23)); }\n'
     '            write(0x700, read(0x700) & ~dcfgMask);\n'
     '            if (usbQuirks & 2u) write(0x11c, read(0x11c) | (1u << 26));\n'
     '        }\n'
     '        if (usbBusCfg == 1) { write(0x100, preBus0); write(0x104, preBus1); }\n'
     '        else if (usbBusCfg == 2) { write(0x100, 0xeu); write(0x104, preBus1); }\n'
     '        IOLog("[YUDI-USB] reset q=%u bc=%u bus0=0x%x->0x%x->0x%x bus1=0x%x->0x%x guctl1=0x%x->0x%x->0x%x dcfg=0x%x->0x%x dctl=0x%x gctl=0x%x\\n",\n'
     '              usbQuirks, usbBusCfg, preBus0, postBus0, read(0x100), preBus1, postBus1,\n'
     '              preGuctl1, postGuctl1, read(0x11c), postDcfg, read(0x700), read(0x704), read(0x110));\n'
     '        native_usb_stats[16] = read(0x700); native_usb_stats[17] = read(0x110); native_usb_stats[18] = read(0x200);'),
    ('        if (!(tick % 400)) {\n'
     '            native_usb_stats[22] = window.va[0x100 / 4]; native_usb_stats[23] = window.va[0x104 / 4]; native_usb_stats[24] = window.va[0x11c / 4];\n'
     '            native_usb_stats[25] = gSmmu.va[0x48 / 4];\n'
     '            native_usb_stats[26] = window.va[0x70c / 4]; native_usb_stats[27] = window.va[0x720 / 4]; native_usb_stats[28] = window.va[0x40c / 4];\n'
     '            native_usb_stats[29] = window.va[0x80c / 4]; native_usb_stats[30] = gSmmu.va[(pages + bank) * 1024 + 0x58 / 4]; native_usb_stats[31] = window.va[0x408 / 4];\n'
     '            native_usb_stats[38] = window.va[0x2c0 / 4];\n'
     '        }',
     '        if (!(tick % 400)) {\n'
     '            native_usb_stats[22] = window.va[0x100 / 4]; native_usb_stats[23] = window.va[0x104 / 4]; native_usb_stats[24] = window.va[0x11c / 4];\n'
     '            native_usb_stats[25] = gSmmu.va[0x48 / 4];\n'
     '            native_usb_stats[26] = window.va[0x70c / 4]; native_usb_stats[27] = window.va[0x720 / 4]; native_usb_stats[28] = window.va[0x40c / 4];\n'
     '            native_usb_stats[29] = window.va[0x80c / 4]; native_usb_stats[30] = gSmmu.va[(pages + bank) * 1024 + 0x58 / 4]; native_usb_stats[31] = window.va[0x408 / 4];\n'
     '            native_usb_stats[38] = window.va[0x2c0 / 4];\n'
     '            static uint32_t lastGfsr = 0, lastCbfsr = 0;\n'
     '            if (!(tick % 800) || native_usb_stats[25] != lastGfsr || native_usb_stats[30] != lastCbfsr) {\n'
     '                lastGfsr = native_usb_stats[25]; lastCbfsr = native_usb_stats[30];\n'
     '                IOLog("[YUDI-USB-DIAG] bus0=0x%x bus1=0x%x guctl1=0x%x gfsr=0x%x cbfsr=0x%x dsts=0x%x dalep=0x%x gevt=0x%x dep0=0x%x\\n",\n'
     '                      native_usb_stats[22], native_usb_stats[23], native_usb_stats[24], native_usb_stats[25], native_usb_stats[30],\n'
     '                      native_usb_stats[26], native_usb_stats[27], native_usb_stats[28], native_usb_stats[29]);\n'
     '            }\n'
     '        }'),
    ('        nub->setProperty("configuration-string", (void *)"standardMuxOnly", 16);',
     '        unsigned usbCfg = 0; PE_parse_boot_argn("usb-cfg", &usbCfg, sizeof usbCfg);\n'
     '        if (usbCfg == 1) nub->setProperty("configuration-string", (void *)"AppleUSBNCM", 12);\n'
     '        else nub->setProperty("configuration-string", (void *)"standardMuxOnly", 16);'),
    ('    stage(9);\n    return true;',
     '    stage(9);\n    IOLog("[YUDI-USB] bringUp OK id=0x%x smmu=0x%x rep=0x%x gdsc=0x%x\\n", id, native_usb_stats[7], native_usb_stats[8], native_usb_stats[5]);\n    return true;'),
    ('    repeater(false, role == kRoleHost);',
     '    { unsigned wp = 0; if (PE_parse_boot_argn("usb-phy-init", &wp, sizeof wp) && wp) repeater(false, role == kRoleHost); }'),
    ('void followOrientation() {',
     'void followOrientation() { return;'),
    # Staged bring-up gate (yudi): usb-stop=N panics when stage N is reached, and at any failing (negative) stage, so the panic screen
    # (no reset) names the last step that completed. Stages: 2 mapped, 3 rails voted, 4 GDSC on, 5 clocks/resets, 6 SMMU bank,
    # 7 eUSB2 repeater, 8 PHY, 9 core up, 10 nub, 11 XDCI started, 12 role thread (gadget). Without usb-stop only an IOLog per stage.
    # Each stop has a literal message because the panic screen draws the format string, not the formatted text.
    # The panic screen path turned out to reset the tablet (no marker seen, instant black, back to fastboot), so usb-stop now halts WITHOUT panic():
    # the marker is printed to the verbose console (printf) and IOLog every second by the calling thread, which then sleeps forever. No reset.
    ('void stage(int value) {native_usb_stats[0] = (uint32_t)value;}',
     'extern "C" int printf(const char *, ...);\n'
     'void stage(int value) {\n'
     '    native_usb_stats[0] = (uint32_t)value;\n'
     '    static int stopAt = -1;\n'
     '    if (stopAt < 0) {unsigned v = 0; stopAt = PE_parse_boot_argn("usb-stop", &v, sizeof v) ? (int)(v & 0xffu) : 0;}\n'
     '    IOLog("[YUDI-USB] stage %d\\n", value);\n'
     '    if (stopAt <= 0 || (value > 0 && value < stopAt)) return;\n'
     '    const char *msg = "OTHER STAGE";\n'
     '    switch (value) {\n'
     '    case 1: msg = "REACHED STAGE 1 (entry, nothing done)"; break;\n'
     '    case 2: msg = "REACHED STAGE 2 (MMIO mapped)"; break;\n'
     '    case 3: msg = "REACHED STAGE 3 (power rails voted)"; break;\n'
     '    case 4: msg = "REACHED STAGE 4 (GDSC on)"; break;\n'
     '    case 5: msg = "REACHED STAGE 5 (clocks and resets)"; break;\n'
     '    case 6: msg = "REACHED STAGE 6 (SMMU bank)"; break;\n'
     '    case 7: msg = "REACHED STAGE 7 (eUSB2 repeater)"; break;\n'
     '    case 8: msg = "REACHED STAGE 8 (PHY and UTMI clock)"; break;\n'
     '    case 9: msg = "REACHED STAGE 9 (core ID ok)"; break;\n'
     '    case 10: msg = "REACHED STAGE 10 (nub registered)"; break;\n'
     '    case 11: msg = "REACHED STAGE 11 (XDCI started)"; break;\n'
     '    case 12: msg = "REACHED STAGE 12 (role thread, device mode)"; break;\n'
     '    case -1: msg = "FAILED AT STAGE -1 (map)"; break;\n'
     '    case -2: msg = "FAILED AT STAGE -2 (rails)"; break;\n'
     '    case -3: msg = "FAILED AT STAGE -3 (GDSC)"; break;\n'
     '    case -4: msg = "FAILED AT STAGE -4 (clocks)"; break;\n'
     '    case -5: msg = "FAILED AT STAGE -5 (SMMU)"; break;\n'
     '    case -6: msg = "FAILED AT STAGE -6 (repeater)"; break;\n'
     '    case -9: msg = "FAILED AT STAGE -9 (core ID)"; break;\n'
     '    case -12: msg = "FAILED AT STAGE -12 (nub alloc)"; break;\n'
     '    case -13: msg = "FAILED AT STAGE -13 (nub attach)"; break;\n'
     '    case -14: msg = "FAILED AT STAGE -14 (XDCI init)"; break;\n'
     '    case -15: msg = "FAILED AT STAGE -15 (XDCI attach)"; break;\n'
     '    case -16: msg = "FAILED AT STAGE -16 (XDCI start)"; break;\n'
     '    case -17: msg = "FAILED AT STAGE -17 (role thread)"; break;\n'
     '    default: break;\n'
     '    }\n'
     '    for (;;) {\n'
     '        printf("\\n*** [YUDI-USB] usb-stop: %s ***\\n", msg);\n'
     '        IOLog("[YUDI-USB] usb-stop: %s\\n", msg);\n'
     '        IOSleep(1000);\n'
     '    }\n'
     '}'),
    ('#include <kern/thread.h>\n', '#include <kern/thread.h>\n#include <kern/task.h>\n#include <kern/debug.h>\n#include <pexpert/pexpert.h>\n'),
    # yudi maps no TCSR window (the SM8550 TCSR writes were dropped from clocksAndResets), so drop the now-unused Region.
    ('Region gGcc, gScratch, gPhy, gTcsrMap;',
     'Region gGcc, gScratch, gPhy;'),
]
for old, new in dwc_repls:
    require(old in dwc_txt, f'QcomDwc3.cpp missing: {old[:80]}')
    dwc_txt = dwc_txt.replace(old, new, 1)
dwc_src.write_text(dwc_txt)

usb_flags = ('-I', str(USB_OUT), '-I', str(USB_SRC), '-I', str(KITS), '-Wno-unused-function', '-Wno-unused-const-variable')
compile_cpp(dwc_src, USB_OUT / 'QcomDwc3.o', usb_flags)
compile_cpp(KITS / 'YudiUsbCdc.cpp', USB_OUT / 'YudiUsbCdc.o', ('-I', str(KITS), '-mgeneral-regs-only'))
usb_probe_src = USB_OUT / 'UsbProbe.cpp'
usb_probe_txt = (KITS / 'UsbProbe.cpp').read_text()
usb_probe_txt = usb_probe_txt.replace(
    'extern "C" void qcom_dwc3_host_load(int);',
    'extern "C" void qcom_dwc3_host_load(int);\n'
    'extern "C" void yudi_usb_cdc_run(void);\n'
    'extern "C" int boot_reset_probe(char *, unsigned);\n'
    'extern "C" int boot_reset_mark_bootloader(char *, unsigned);',
    1
)
usb_probe_txt = usb_probe_txt.replace(
    '    IOSleep(3000);\n',
    '    unsigned usbDelay = 3000;\n'
    '    PE_parse_boot_argn("usb-delay", &usbDelay, sizeof usbDelay);\n'
    '    if (usbDelay > 60000) usbDelay = 60000;\n'
    '    unsigned markFb = 0;\n'
    '    if (PE_parse_boot_argn("boot-fastboot", &markFb, sizeof markFb) && markFb) {\n'
    '        char pbuf[200] = {}, mbuf[80] = {};\n'
    '        int prc = boot_reset_probe(pbuf, sizeof pbuf);\n'
    '        int mrc = (prc == 0) ? boot_reset_mark_bootloader(mbuf, sizeof mbuf) : -1;\n'
    '        IOLog("[YUDI-FASTBOOT] probe=%d (%s) mark=%d (%s)\\n", prc, pbuf, mrc, mbuf);\n'
    '    }\n'
    '    IOSleep(usbDelay);\n'
    '    unsigned yudiCdc = 0;\n'
    '    if (PE_parse_boot_argn("yudi-cdc", &yudiCdc, sizeof yudiCdc) && yudiCdc) {\n'
    '        yudi_usb_cdc_run();\n'
    '        thread_terminate(current_thread());\n'
    '    }\n',
    1
)
usb_probe_txt = usb_probe_txt.replace(
    '    unsigned enabled = 0;\n    if (!PE_parse_boot_argn("usb", &enabled, sizeof enabled) || !enabled) return;',
    '    unsigned enabled = 0, yudiCdc = 0;\n    PE_parse_boot_argn("usb", &enabled, sizeof enabled);\n    PE_parse_boot_argn("yudi-cdc", &yudiCdc, sizeof yudiCdc);\n    if (!enabled && !yudiCdc) return;',
    1
)
usb_probe_old = '                qcom_dwc3_publish();\n'
usb_probe_new = (
    '                qcom_dwc3_publish();\n'
    '                IOLog("[YUDI-USB] stats st=%d id=0x%x gdsc=0x%x smmu=0x%x kext=0x%x start=%u pwr=%u dsts=0x%x dcfg=0x%x gctl=0x%x host=0x%x\\n",\n'
    '                      (int)native_usb_stats[0], native_usb_stats[1], native_usb_stats[5], native_usb_stats[7],\n'
    '                      native_usb_stats[21], native_usb_stats[19], native_usb_stats[20], native_usb_stats[15],\n'
    '                      native_usb_stats[16], native_usb_stats[17], native_usb_stats[46]);\n'
)
require(usb_probe_old in usb_probe_txt, 'UsbProbe.cpp missing qcom_dwc3_publish')
usb_probe_txt = usb_probe_txt.replace(usb_probe_old, usb_probe_new, 1)
usb_probe_txt = usb_probe_txt.replace(
    'if (loaded != kOSReturnSuccess && loaded != kOSKextReturnStartStopError) {native_usb_stats[0] = (uint32_t)-9; thread_terminate(current_thread());}',
    'IOLog("[YUDI-USB] AppleUSBXDCI load=0x%x\\n", (unsigned)loaded);\n'
    '        if (loaded != kOSReturnSuccess && loaded != kOSKextReturnStartStopError) {native_usb_stats[0] = (uint32_t)-9; thread_terminate(current_thread());}',
    1
)
usb_probe_src.write_text(usb_probe_txt)
compile_cpp(usb_probe_src, USB_OUT / 'UsbProbe.o', usb_flags)

usb_raw = (USB_OUT / 'QcomDwc3.o').read_bytes()
usb_found = object_symbols(usb_raw)
usb_bindings = {n: int(v, 16) + slide for n, v in usb_abi['bindings'].items()}
usb_vt = '__ZTV12QcomDwc3Xdci'
usb_entries = object_vtable(usb_raw, usb_found, usb_vt, len(usb_slots))
require(all(usb_entries), f'{usb_vt}: {len(usb_slots)} AppleUSBXDCI entries')
for i, (name, word) in enumerate(usb_entries):
    require(word >> 63 and word >> 48 & 1 and word >> 49 & 3 == 0 and (word >> 32) & 0xffff == usb_slots[i][1],
            f'{usb_vt} slot {i} ({name}) diversity {usb_slots[i][1]:#x}')
    if '12AppleUSBXDCI' in name:
        require(i not in usb_pure, f'{usb_vt} slot {i} abstract')
        require(usb_bindings.setdefault(name, usb_slots[i][0] + slide) == usb_slots[i][0] + slide, f'{name} address')
    elif not name.startswith(('__ZN12QcomDwc3Xdci', '__ZNK12QcomDwc3Xdci')):
        require(i < usb_abi.get('base_slots', 168), f'{usb_vt} slot {i} inherited')
usb_slot_by_div = {d: i for i, (_, d) in enumerate(usb_slots)}
for name in sorted({n for n, _, k in usb_found if k == 1 and '12AppleUSBXDCI' in n} - set(usb_bindings)):
    slot = usb_slot_by_div.get(discriminator(name[1:]))
    require(slot is not None and slot not in usb_pure, f'{name}: concrete AppleUSBXDCI slot')
    usb_bindings[name] = usb_slots[slot][0] + slide

xhci_bindings = {n: int(v, 16) + slide for n, v in xhci_abi['bindings'].items()}
xhci_vt = '__ZTV12QcomDwc3Xhci'
xhci_entries = object_vtable(usb_raw, usb_found, xhci_vt, len(xhci_slots))
require(all(xhci_entries), f'{xhci_vt}: {len(xhci_slots)} AppleUSBXHCI entries')
for i, (name, word) in enumerate(xhci_entries):
    require(word >> 63 and word >> 48 & 1 and word >> 49 & 3 == 0 and (word >> 32) & 0xffff == xhci_slots[i][1],
            f'{xhci_vt} slot {i} ({name}) diversity {xhci_slots[i][1]:#x}')
    if '12AppleUSBXHCI' in name:
        require(xhci_bindings.setdefault(name, xhci_slots[i][0] + slide) == xhci_slots[i][0] + slide, f'{name} address')
    elif not name.startswith(('__ZN12QcomDwc3Xhci', '__ZNK12QcomDwc3Xhci')):
        require(i < xhci_abi.get('base_slots', 168), f'{xhci_vt} slot {i} inherited')
XHCI_BASE = xhci_abi.get('base_slots', 168)
kernel_text = range(*(int(x, 16) for x in xhci_abi['kernel_text']))
xhci_io = {i for i, (t, _) in enumerate(xhci_slots[:XHCI_BASE]) if t not in kernel_text and i not in (0, 1, 7)}
for i in sorted(xhci_io):
    require('12AppleUSBXHCI' in xhci_entries[i][0] or 'QcomDwc3Xhci' in xhci_entries[i][0], f'{xhci_vt} slot {i} override')
xhci_slot_by_div = {d: i for i, (_, d) in enumerate(xhci_slots)}
for name in sorted({n for n, _, k in usb_found if k == 1 and '12AppleUSBXHCI' in n} - set(xhci_bindings)):
    slot = xhci_slot_by_div.get(discriminator(name[1:]))
    require(slot is not None, f'{name}: concrete AppleUSBXHCI slot')
    xhci_bindings[name] = xhci_slots[slot][0] + slide
usb_bindings.update(xhci_bindings)
USB_DATA = {'__ZN12AppleUSBXDCI10gMetaClassE', '__ZTV12AppleUSBXDCI', '__ZN12AppleUSBXHCI10gMetaClassE', '__ZTV12AppleUSBXHCI'}
usb_text, usb_addrs = '.text\n.p2align 2\n', ''
for name, va in sorted(usb_bindings.items()):
    if name in USB_DATA:
        usb_addrs += f'.globl {name}\n.set {name}, {va:#x}\n'
    else:
        usb_addrs += f'.globl {name}.original\n.set {name}.original, {va:#x}\n'
        usb_text += f'.globl {name}\n{name}:\n bti c\n b {name}.original\n'
(USB_OUT / 'usb-bindings.S').write_text(usb_text)
(USB_OUT / 'usb-addresses.S').write_text(usb_addrs)
for stem in ('usb-bindings', 'usb-addresses'):
    run(['xcrun', 'clang', '-target', TRIPLE, '-isysroot', sdk, '-c', USB_OUT / (stem + '.S'), '-o', USB_OUT / (stem + '.o')])
usb_late = USB_OUT / 'QcomDwc3.late.o'
run([llvm / 'llvm-objcopy', '--remove-section=__DATA,__mod_init_func', '--globalize-symbol=__GLOBAL__sub_I_QcomDwc3.cpp',
     USB_OUT / 'QcomDwc3.o', usb_late])
print(f'USB: {len(usb_bindings)} original bindings, {usb_vt} and {xhci_vt} verified')

# 3g. SM8475 (yudi) 3-Cluster EPSS CPU Frequency Governor + L3 DCVS (4xA510 + 3xA710 + 1xX2)
CF_OUT = OUT / 'yudi-cpufreq'
CF_OUT.mkdir(parents=True, exist_ok=True)
cf_src = CF_OUT / 'CpuFreqProbe.cpp'
cf_txt = (KITS / 'CpuFreqProbe.cpp').read_text()
cf_repls = [
    ('constexpr unsigned kDomainCpus[3] = {3, 4, 1};',
     'constexpr unsigned kDomainCpus[3] = {4, 3, 1};'),
    ('constexpr unsigned kRscSharedTcs = 2u; // Shared with AudioProbe/VideoProbe via AppsSmmuLock',
     'constexpr unsigned kRscSharedTcs = 4u; // SM8475 ACTIVE TCS 4 (TCS 2 is WAKE on CapeP)'),
    ('constexpr uint64_t kCmdDbBase = 0x81c60000ULL, kCmdDbSize = 0x20000ULL;',
     'constexpr uint64_t kCmdDbBase = 0x80860000ULL, kCmdDbSize = 0x20000ULL;'),
    ('constexpr unsigned kDomainFirstCpu[3] = {0, 3, 7};',
     'constexpr unsigned kDomainFirstCpu[3] = {0, 4, 7};'),
    ('constexpr int kCpuDomain[] = {0, 0, 0, 1, 1, 1, 1, 2};',
     'constexpr int kCpuDomain[] = {0, 0, 0, 0, 1, 1, 1, 2};'),
    ('bool gMemBcmEnabled = true;',
     'bool gMemBcmEnabled = false;\nbool gMemBcmPin = false;'),
    ('    gMemBcmEnabled = (memBcmEn != 0);',
     '    gMemBcmEnabled = (memBcmEn != 0);\n    gMemBcmPin = (memBcmEn >= 2u);'),
    ('            if (framing || boost || busy[2] >= 500 || busy[1] >= 500 || sumBusy >= 3000) wantTier = 2;',
     '            if (gMemBcmPin || framing || boost || busy[2] >= 500 || busy[1] >= 500 || sumBusy >= 3000) wantTier = 2;'),
    ('unsigned gGoldShedMode = 1u;',
     'unsigned gGoldShedMode = 0u;'),
    ('        for (unsigned c = 3; c <= 6; ++c) if (cpuBusy[c] >= 750u) ++d1HotCores;',
     '        for (unsigned c = 4; c <= 6; ++c) if (cpuBusy[c] >= 750u) ++d1HotCores;'),
    ('            if (!w.va || !(rd32(w.va, kRegEnable) & 1)) {',
     '            if (!w.va || !((rd32(w.va, kRegEnable) & 1) || (rd32(w.va, kRegDomainState) & 0xff))) {'),
    ('                ready[d] = true;\n            }',
     '                ready[d] = true;\n'
     '                IOLog("[YUDI-CPUFREQ] d%u ready en=%u pre=%uMHz min=%uMHz max=%uMHz boost=%uMHz\\n",\n'
     '                      d, rd32(w.va, kRegEnable) & 1, w.preKHz / 1000, l.khz[0] / 1000, l.khz[l.count - 1] / 1000,\n'
     '                      l.hasBoost ? l.boostKHz / 1000 : 0);\n            }'),
    ('        if (gL3.va && gMode >= 3 && gL3.voted < 0 && (rd32(gL3.va, kRegEnable) & 1)) voteL3();',
     '        if (gL3.va && gMode >= 3 && gL3.voted < 0 && ((rd32(gL3.va, kRegEnable) & 1) || rd32(gL3.va, kRegFreqLut) != 0)) voteL3();'),
    ('    const char *const cpus[] = {"0-2", "3-6", "7"}, *const cores[] = {"A510/E", "A715+A710/M", "X3/P"};',
     '    const char *const cpus[] = {"0-3", "4-6", "7"}, *const cores[] = {"A510/E", "A710/M", "X2/P"};'),
    ('        if (w.va && wanted && w.voted < 0 && (rd32(w.va, kRegEnable) & 1)) voteDomain(d);',
     '        if (w.va && wanted && w.voted < 0 && ((rd32(w.va, kRegEnable) & 1) || (rd32(w.va, kRegDomainState) & 0xff))) voteDomain(d);'),
    ('    if (gL3.va && gMode >= 3 && gL3.voted < 0 && (rd32(gL3.va, kRegEnable) & 1)) voteL3();',
     '    if (gL3.va && gMode >= 3 && gL3.voted < 0 && ((rd32(gL3.va, kRegEnable) & 1) || rd32(gL3.va, kRegFreqLut) != 0)) voteL3();'),
    ('            snapshotDomain(d, gDomain[d].va && (rd32(gDomain[d].va, kRegEnable) & 1), false, 0);',
     '            snapshotDomain(d, gDomain[d].va && ((rd32(gDomain[d].va, kRegEnable) & 1) || (rd32(gDomain[d].va, kRegDomainState) & 0xff)), false, 0);'),
    ('    // Drop the levels under the floor, keeping at least the highest.\n'
     '    unsigned first = 0;\n'
     '    while (first + 1 < l.count && l.khz[first] < gFloorKHz) ++first;',
     '    // Drop the levels under the floor (E-floor for d0, P-floor for d1/d2), keeping at least the highest.\n'
     '    const uint32_t domFloor = (d == 0) ? gEFloorKHz : gFloorKHz;\n'
     '    unsigned first = 0;\n'
     '    while (first + 1 < l.count && l.khz[first] < domFloor) ++first;'),
    ('    unsigned boostEn = 0, boostMaxC = 95, boostResumeC = 0, memBcmEn = 1, thermalLegacy = 0, eShedEn = 1, goldShedEn = 1, d2ShedTurbo = 0;',
     '    unsigned boostEn = 0, boostMaxC = 95, boostResumeC = 0, memBcmEn = 0, thermalLegacy = 0, eShedEn = 1, goldShedEn = 0, d2ShedTurbo = 0;'),
    ('    if (cachedSnap) {\n'
     '        if (!cachedValid) {\n'
     '            gBoostThermalLatched[d] = true;\n'
     '            return false;\n'
     '        }\n'
     '        snap = *cachedSnap;\n'
     '    }',
     '    if (gBoostEnabled > 1u && (!cachedSnap || !cachedValid)) {\n'
     '        // cpufreq-boost=2: LMh hardware-feedback-guarded turbo fallback when thermal probe is inactive.\n'
     '        if (stateKHz && votedKHz && (uint64_t)stateKHz * 100ull < (uint64_t)votedKHz * 88ull) return false;\n'
     '        return true;\n'
     '    }\n'
     '    if (cachedSnap) {\n'
     '        if (!cachedValid) {\n'
     '            gBoostThermalLatched[d] = true;\n'
     '            return false;\n'
     '        }\n'
     '        snap = *cachedSnap;\n'
     '    }'),
    ('bool gBoostEnabled;',
     'unsigned gBoostEnabled;'),
    ('    gBoostEnabled = (boostEn != 0);',
     '    // SM8475 yudi: ignore PE_builtin_boot_args cpufreq-boost=1 (SM8475 3.19 GHz is already non-turbo); only enable turbo if cpufreq-boost=2.\n'
     '    gBoostEnabled = (boostEn >= 2u) ? boostEn : 0u;'),
]
for old, new in cf_repls:
    require(old in cf_txt, f'CpuFreqProbe.cpp missing: {old[:80]}')
    cf_txt = cf_txt.replace(old, new, 1)
cf_src.write_text(cf_txt)

# SM8475 (yudi) real TSENS v2 thermal sensor driver (2 controllers: 0x0c263000/0x0c222000 + 0x0c265000/0x0c223000)
th_hdr = CF_OUT / 'ThermalProbe.h'
th_htxt = (KITS / 'ThermalProbe.h').read_text()
th_hrepls = [
    ('static const uint64_t thermal_tm_base[THERMAL_CONTROLLERS] = {0x0c271000, 0x0c272000, 0x0c273000};\n'
     'static const uint64_t thermal_srot_base[THERMAL_CONTROLLERS] = {0x0c222000, 0x0c223000, 0x0c224000};',
     'static const uint64_t thermal_tm_base[THERMAL_CONTROLLERS] = {0x0c263000, 0x0c265000, 0};\n'
     'static const uint64_t thermal_srot_base[THERMAL_CONTROLLERS] = {0x0c222000, 0x0c223000, 0};'),
    ('static const char *const thermal_group_name[THERMAL_GROUPS] = {"cpu0-2", "cpu3-6", "cpu7", "cpuss", "gpu", "modem", "other", "unnamed"};',
     'static const char *const thermal_group_name[THERMAL_GROUPS] = {"cpu0-3", "cpu4-6", "cpu7", "cpuss", "gpu", "modem", "other", "unnamed"};'),
    ('    /* aoss0, cpuss0..3, cpu3 top/bottom, cpu4, cpu5, cpu6, cpu7 top/middle/bottom */\n'
     '    {TG(OTHER), TG(CPUSS), TG(CPUSS), TG(CPUSS), TG(CPUSS), TG(CPU_D1), TG(CPU_D1), TG(CPU_D1), TG(CPU_D1), TG(CPU_D1), TG(CPU_D1),\n'
     '     TG(CPU_D1), TG(CPU_D1), TG(CPU_D2), TG(CPU_D2), TG(CPU_D2)},\n'
     '    /* aoss1, cpu0..2, four without a zone, video, mem, modem0..3, camera0..1 */\n'
     '    {TG(OTHER), TG(CPU_D0), TG(CPU_D0), TG(CPU_D0), TG(UNNAMED), TG(UNNAMED), TG(UNNAMED), TG(UNNAMED), TG(OTHER), TG(OTHER), TG(MODEM),\n'
     '     TG(MODEM), TG(MODEM), TG(MODEM), TG(OTHER), TG(OTHER)},\n'
     '    /* aoss2, gpuss-0..7, seven without a zone */\n'
     '    {TG(OTHER), TG(GPU), TG(GPU), TG(GPU), TG(GPU), TG(GPU), TG(GPU), TG(GPU), TG(GPU), TG(UNNAMED), TG(UNNAMED), TG(UNNAMED),\n'
     '     TG(UNNAMED), TG(UNNAMED), TG(UNNAMED), TG(UNNAMED)},',
     '    /* SM8475 tsens0 (0x0c263000): aoss0, cpuss0..3, cpu4..6 (6 sensors), cpu7 (3 sensors), gpuss-0..1 */\n'
     '    {TG(OTHER), TG(CPUSS), TG(CPUSS), TG(CPUSS), TG(CPUSS), TG(CPU_D1), TG(CPU_D1), TG(CPU_D1), TG(CPU_D1), TG(CPU_D1), TG(CPU_D1),\n'
     '     TG(CPU_D2), TG(CPU_D2), TG(CPU_D2), TG(GPU), TG(GPU)},\n'
     '    /* SM8475 tsens1 (0x0c265000): aoss1, cpu0..3, other(5..8), ddr(9), other(10..15) */\n'
     '    {TG(OTHER), TG(CPU_D0), TG(CPU_D0), TG(CPU_D0), TG(CPU_D0), TG(OTHER), TG(OTHER), TG(OTHER), TG(OTHER), TG(OTHER), TG(OTHER),\n'
     '     TG(OTHER), TG(OTHER), TG(OTHER), TG(OTHER), TG(OTHER)},\n'
     '    /* SM8475 has 2 TSENS controllers; slot 2 unused */\n'
     '    {TG(UNNAMED), TG(UNNAMED), TG(UNNAMED), TG(UNNAMED), TG(UNNAMED), TG(UNNAMED), TG(UNNAMED), TG(UNNAMED), TG(UNNAMED), TG(UNNAMED),\n'
     '     TG(UNNAMED), TG(UNNAMED), TG(UNNAMED), TG(UNNAMED), TG(UNNAMED), TG(UNNAMED)},'),
]
for old, new in th_hrepls:
    require(old in th_htxt, f'ThermalProbe.h missing: {old[:80]}')
    th_htxt = th_htxt.replace(old, new, 1)
th_hdr.write_text(th_htxt)

th_src = CF_OUT / 'ThermalProbe.cpp'
th_txt = (KITS / 'ThermalProbe.cpp').read_text()
th_repls = [
    ('constexpr unsigned kDomainFirstCpu[3] = {0, 3, 7}, kDomainCpus[3] = {3, 4, 1};',
     'constexpr unsigned kDomainFirstCpu[3] = {0, 4, 7}, kDomainCpus[3] = {4, 3, 1};'),
    ('    for (unsigned c = 0; c < THERMAL_CONTROLLERS; ++c) {\n'
     '        uint32_t upper = 0, critical = 0;',
     '    for (unsigned c = 0; c < THERMAL_CONTROLLERS; ++c) {\n'
     '        if (!gTm[c].va) { native_thermal_over[c] = 0; for (unsigned s = 0; s < THERMAL_SENSORS; ++s) mc[c][s] = THERMAL_NONE; continue; }\n'
     '        uint32_t upper = 0, critical = 0;'),
    ('    for (unsigned c = 0; c < THERMAL_CONTROLLERS; ++c) {\n'
     '        if (!mapWindow(gTm[c], thermal_tm_base[c])) {native_thermal_info[0] = 0x10 + c; return;}',
     '    for (unsigned c = 0; c < THERMAL_CONTROLLERS; ++c) {\n'
     '        if (!thermal_tm_base[c] || !thermal_srot_base[c]) { gCtrl[c] = 0; for (unsigned s = 0; s < THERMAL_SENSORS; ++s) native_thermal_mc[c][s] = THERMAL_NONE; continue; }\n'
     '        if (!mapWindow(gTm[c], thermal_tm_base[c])) {native_thermal_info[0] = 0x10 + c; return;}'),
]
for old, new in th_repls:
    require(old in th_txt, f'ThermalProbe.cpp missing: {old[:80]}')
    th_txt = th_txt.replace(old, new, 1)
th_src.write_text(th_txt)

compile_cpp(cf_src, CF_OUT / 'CpuFreqProbe.o', ('-I', str(CF_OUT), '-I', str(KITS), '-mgeneral-regs-only', '-Wno-unused-function'))
compile_cpp(th_src, CF_OUT / 'ThermalProbe.o', ('-I', str(CF_OUT), '-I', str(KITS), '-mgeneral-regs-only', '-Wno-unused-function'))

# SM8475 (yudi) DPU 8.0 read-only timing & pipe inspector (DisplayTimingProbe.cpp, dpu=1/2)
# SM8475 MDP range is 0xae01000+0x83000 and has 8 SSPP pipes (4 VIG + 4 DMA; no DMA4/DMA5 at 0x2c000/0x2e000).
dpu_src = CF_OUT / 'DisplayTimingProbe.cpp'
dpu_txt = (KITS / 'DisplayTimingProbe.cpp').read_text()
require('IOSleep(150000);' in dpu_txt, 'DisplayTimingProbe.cpp missing IOSleep(150000)')
require('kMdpBytes = 0x8f000;' in dpu_txt, 'DisplayTimingProbe.cpp missing kMdpBytes')
require('for (unsigned p = 0; p < 10; ++p) {' in dpu_txt, 'DisplayTimingProbe.cpp missing 10-pipe loop')
dpu_txt = dpu_txt.replace('IOSleep(150000);', 'IOSleep(15000);', 1)
dpu_txt = dpu_txt.replace('kMdpBytes = 0x8f000;', 'kMdpBytes = 0x83000;', 1)
dpu_txt = dpu_txt.replace('for (unsigned p = 0; p < 10; ++p) {', 'for (unsigned p = 0; p < 8; ++p) {', 1)
dpu_src.write_text(dpu_txt)
compile_cpp(dpu_src, CF_OUT / 'DisplayTimingProbe.o', ('-I', str(KITS), '-mgeneral-regs-only', '-Wno-unused-function'))
print('CpuFreq+Thermal+DPU: compiled SM8475 3-cluster EPSS governor + L3 DCVS + 2xTSENS v2 + DPU 8.0 inspector')

# 4. Archive everything into libNativeLegacyDisplay.late.a
archive = OUT / 'libNativeLegacyDisplay.late.a'
archive.unlink(missing_ok=True)
run(['xcrun', 'ar', 'rcs', archive,
     late, OUT / 'original-bindings.o', OUT / 'original-addresses.o',
     OUT / 'LegacyDisplayProbe.o', OUT / 'LegacyDisplaySupport27.o', gop_late,
     OUT / 'KeyStoreProbe.o', keyevents_late,
     aes_late, AES_OUT / 'aes-bindings.o', AES_OUT / 'aes-addresses.o', AES_OUT / 'SoftwareAesProbe.o',
     eth_late, ETH_OUT / 'eth-bindings.o', ETH_OUT / 'eth-addresses.o',
     GPU_OUT / 'GpuMemoryPool.o', GPU_OUT / 'GpuPowerProbe.o',
     hid_late, kbd_late, HID_OUT / 'hid-bindings.o', HID_OUT / 'hid-addresses.o',
     HID_OUT / 'HidInputProbe.o', HID_OUT / 'YudiTouchProbe.o', HID_OUT / 'ButtonProbe.o', HID_OUT / 'NvtFirmware.o',
     KBD_OUT / 'Wn8030.o', KBD_OUT / 'KeyboardProbe.o',
     BL_OUT / 'GeniI2c.o', BL_OUT / 'BacklightProbe.o', bl_late,
     USB_OUT / 'QcomRpmh.o', usb_late, USB_OUT / 'usb-bindings.o', USB_OUT / 'usb-addresses.o', USB_OUT / 'YudiUsbCdc.o', USB_OUT / 'UsbProbe.o',
     CF_OUT / 'CpuFreqProbe.o', CF_OUT / 'ThermalProbe.o', CF_OUT / 'DisplayTimingProbe.o'])

sources = [
    ROOT / 'drivers/GopFramebuffer/NativeLegacyDisplay.cpp',
    ROOT / 'drivers/GopFramebuffer/NativeGOPPresenter.cpp',
    KITS / 'LegacyDisplayProbe.cpp',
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
