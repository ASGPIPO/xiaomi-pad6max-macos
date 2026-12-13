#!/usr/bin/env python3
"""yudi minimal source storage: public IOBlockStorageDevice + RamBlock + own starter.

No device package, no policy bundle, no recorded addresses. The pinned
public IOStorageFamily single file is compiled with the same renamed,
late-registered metaclass adaptation the core source-storage recipe uses;
NativeRamBlock.cpp and the yudi starter (scripts/YudiStorageStart.cpp)
join it in one archive. The prelinked family and APFS stay in the
collection; binary ABI is gated at runtime by the starter's class-size
check, not assumed here.
"""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
from unixnu.util import tool  # noqa: E402


def helper(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def main():
    tree = ROOT
    storage = tree / 'refer/IOStorageFamily'
    if not (storage / 'IOBlockStorageDevice.cpp').is_file():
        raise SystemExit(f'pinned public IOStorageFamily missing: {storage}')
    build = helper('yudi_source_compile', ROOT / 'scripts/build-sheng-source-drivers.py')
    headers = helper('yudi_source_headers', ROOT / 'scripts/prepare-storage-headers.py')
    target = helper('yudi_source_target', ROOT / 'scripts/kernel_target.py')
    out = tree / 'build/yudi-source-storage'
    out.mkdir(parents=True, exist_ok=True)
    header_report = headers.prepare(storage, '7edb88fbae296fb7c8ce2f64e115e116e566d51c', out / 'headers')

    base = out / 'IOBlockStorageDevice.cpp'
    original = (storage / 'IOBlockStorageDevice.cpp').read_text()
    macro = 'OSDefineMetaClassAndAbstractStructors(IOBlockStorageDevice,IOService)'
    if original.count(macro) != 1:
        raise SystemExit('Pinned IOBlockStorageDevice registration macro changed')
    base.write_text(original.replace(macro, '''
extern "C" const OSMetaClass *native_source_storage_parent(void);
OSDefineMetaClassWithInit(IOBlockStorageDevice, IOService, )
IOBlockStorageDevice::MetaClass::MetaClass()
    : OSMetaClass("UniXNUBlockStorageDevice", native_source_storage_parent(), sizeof(IOBlockStorageDevice)) {}
OSDefineAbstractStructors(IOBlockStorageDevice, IOService)
OSDefineOperatorMethods(IOBlockStorageDevice)
'''))

    obj = tree / 'build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837'
    cpp = json.loads((obj / 'iokit/DEVELOPMENT/IOPlatformExpert.cpo.json').read_text().strip().rstrip(','))
    includes = ['-I', str(out / 'headers/include'), '-I', str(tree / '.cache/xnu-work/osfmk')]
    flags = []
    if os.environ.get('UNIXNU_XNU_TARGET') == 'macosx':
        # iOS-triple kernel, macOS family shape (see core source-storage recipe):
        # without TARGET_OS_OSX the IOBlockStorageDevice vtable is 3 slots short.
        osx = out / 'macos-target.h'
        osx.write_text('/* Generated: the macOS IOStorageFamily ABI on the iOS-triple kernel. */\n'
                       '#include <TargetConditionals.h>\n#undef TARGET_OS_OSX\n#define TARGET_OS_OSX 1\n')
        flags += ['-include', str(osx)]
    sources = [base, tree / 'drivers/RamBlock/NativeRamBlock.cpp',
               ROOT / 'scripts/YudiStorageStart.cpp']
    for source in sources:
        if not source.is_file():
            raise SystemExit(f'source missing: {source}')
    objects, inputs = [], {}
    objcopy = tool('llvm-objcopy')
    for source in sources:
        output = out / (source.stem + '.o')
        command = build.compile_command(cpp, source, output, includes, flags)
        if source == base:
            command.append('-Wno-error')
        result = subprocess.run(command, cwd=cpp['directory'], text=True,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        (out / (source.stem + '.command.json')).write_text(json.dumps(command, indent=2) + '\n')
        (out / (source.stem + '.log')).write_text(result.stdout)
        print(result.stdout, end='')
        if result.returncode:
            raise SystemExit(f'{source.name} compile failed ({result.returncode})')
        target.check_object(output.read_bytes(), source.name)
        if source.name in ('IOBlockStorageDevice.cpp', 'NativeRamBlock.cpp'):
            late = output.with_suffix('.late.o')
            subprocess.run([objcopy, '--remove-section=__DATA,__mod_init_func',
                            f'--globalize-symbol=__GLOBAL__sub_I_{source.name}', output, late], check=True)
            output = late
        objects.append(output)
        inputs[str(source)] = hashlib.sha256(source.read_bytes()).hexdigest()
    archive = out / 'libYudiSourceStorage.a'
    archive.unlink(missing_ok=True)
    subprocess.run(['xcrun', 'ar', 'rcs', archive, *objects], check=True)
    # Full undefined/defined record for the log; no totals are claimed elsewhere.
    print(subprocess.check_output(['xcrun', 'nm', '-u', archive], text=True))
    report = dict(archive=str(archive), archive_sha256=hashlib.sha256(archive.read_bytes()).hexdigest(),
                  sources=inputs, headers=header_report, target=target.TRIPLE, runtime_qualified=False)
    (out / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
    print(f"yudi source storage archive {archive} {report['archive_sha256']}")


if __name__ == '__main__':
    main()
