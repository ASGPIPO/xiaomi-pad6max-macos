# Firmware & Storage Reference Patches (CANDIDATE / DO NOT BOOT)

This directory mirrors the isolated reference artifacts from `yudi-evidence` for
post-BL-unlock board integration:

- `entry-handoff/`: The 3-layer PrePi/MemoryInitPeiLib entry-argument HOB
  (`mUniXNUEntryArgHobGuid = DAEE82E6-8090-4E72-BFB9-78C13CD4E359`) and
  `YudiRuntimeEvidence.h` compile-time hard gate (`Pi.c`). Without a verified
  real-device F1–F9 runtime evidence pack (`YUDI_RUNTIME_EVIDENCE_PACK_VERIFIED`),
  the build fails intentionally at compile time so unreviewed SM8475 PCDs
  cannot ship silently.
- `storage/build-yudi-source-storage.py`: Minimal `IOBlockStorageDevice` +
  `NativeRamBlock` archive builder reference for macOS ABI (`TARGET_OS_OSX=1`).
  Still requires `YudiStorageStart.cpp`, `refer/IOStorageFamily`, and a valid
  `VROOTB01` owner-signed root-policies bundle before linking.
