#!/usr/bin/env python3
"""Apply yudi Adreno 730v3 Mesa errata patch and IR3/FD debug hooks to UniXNU."""
import json
import shutil
from pathlib import Path

src_patch = Path("yudi-port-lab/patches/yudi-a730-errata.patch")
dst_patch = Path("UniXNU/patches/mesa/yudi-a730-errata.patch")
shutil.copy2(src_patch, dst_patch)

pins_path = Path("UniXNU/scripts/data/adreno-compiler-inputs.json")
pins = json.loads(pins_path.read_text())
if "patches/mesa/yudi-a730-errata.patch" not in pins["patches"]:
    pins["patches"].append("patches/mesa/yudi-a730-errata.patch")
pins_path.write_text(json.dumps(pins, indent=2) + "\n")

mm_path = Path("UniXNU/drivers/AdrenoMetal/NativeAdrenoMetalPlugin.mm")
mm = mm_path.read_text()
anchor = (
    '        if (FILE *flags = fopen("/private/var/ngpu/tu_debug", "r")) {\n'
    '            char line[128] = {};\n'
    '            if (fgets(line, sizeof line, flags)) {line[strcspn(line, "\\n")] = 0; setenv("TU_DEBUG", line, 1);}\n'
    '            fclose(flags);\n'
    '        }'
)
addition = anchor + (
    '\n        if (FILE *ir3f = fopen("/private/var/ngpu/ir3_debug", "r")) {\n'
    '            char line[128] = {};\n'
    '            if (fgets(line, sizeof line, ir3f)) {line[strcspn(line, "\\n")] = 0; if (line[0]) setenv("IR3_SHADER_DEBUG", line, 1);}\n'
    '            fclose(ir3f);\n'
    '        }\n'
    '        if (FILE *fdf = fopen("/private/var/ngpu/fd_debug", "r")) {\n'
    '            char line[128] = {};\n'
    '            if (fgets(line, sizeof line, fdf)) {line[strcspn(line, "\\n")] = 0; if (line[0]) setenv("FD_MESA_DEBUG", line, 1);}\n'
    '            fclose(fdf);\n'
    '        }\n'
    '        {\n'
    '            char ir3val[64] = {};\n'
    '            if (bootArgValue("ir3-debug=", ir3val, sizeof ir3val) && ir3val[0])\n'
    '                setenv("IR3_SHADER_DEBUG", ir3val, 1);\n'
    '        }'
)
assert anchor in mm, "NativeAdrenoMetalPlugin.mm tu_debug anchor missing"
mm_path.write_text(mm.replace(anchor, addition, 1))

fe_path = Path("UniXNU/drivers/AdrenoMetal/NativeBridgeMetalFrontend.mm")
fe = fe_path.read_text()
fe_old = (
    'static BOOL familyForCaller(id self,SEL _cmd,NSUInteger family) {\n'
    ' if(family>=1003 && family<2000) {   // MTLGPUFamilyApple3 and up\n'
    '  Dl_info caller;\n'
    '  if(dladdr(__builtin_return_address(0),&caller) && caller.dli_fname && strstr(caller.dli_fname,"/RenderBox.framework/"))return NO;\n'
    ' }\n'
    ' return gFamilyAnswer(self,_cmd,family);\n'
    '}'
)
fe_new = (
    'static BOOL familyForCaller(id self,SEL _cmd,NSUInteger family) {\n'
    ' if(family>=1003 && family<2000) {   // MTLGPUFamilyApple3 and up\n'
    '  Dl_info caller;\n'
    '  if(dladdr(__builtin_return_address(0),&caller) && caller.dli_fname) {\n'
    '   if(strstr(caller.dli_fname,"/RenderBox.framework/"))return NO;\n'
    '   if(family==1005 && strstr(caller.dli_fname,"AppleMetalOpenGLRenderer"))return YES;\n'
    '  }\n'
    ' }\n'
    ' return gFamilyAnswer(self,_cmd,family);\n'
    '}'
)
assert fe_old in fe, "NativeBridgeMetalFrontend.mm familyForCaller anchor missing"
fe_path.write_text(fe.replace(fe_old, fe_new, 1))
print("Applied yudi A730 Mesa errata + IR3/FD hooks + AppleMetalOpenGLRenderer Apple5 (1005) compat cleanly.")
