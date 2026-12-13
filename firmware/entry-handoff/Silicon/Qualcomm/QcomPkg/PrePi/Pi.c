// Pi.c: Entry point for SEC(Security).

#include <PiPei.h>
#include <Pi/PiBootMode.h>

#include <Library/PrePiLib.h>
#include <Library/PrintLib.h>
#include <Library/PrePiHobListPointerLib.h>
#include <Library/CacheMaintenanceLib.h>
#include <Library/PlatformPrePiLib.h>

#include <Ppi/GuidedSectionExtraction.h>

#include "Pi.h"

// (2) Board configuration hard gate (review R2a/R2b). This header is
// deliberately ABSENT from this diff: without the runtime evidence
// pack the build must fail here, before any pool/stack/HOB-list value
// can be used. The pack, reviewed as one unit, must supply the header
// (defining YUDI_RUNTIME_EVIDENCE_PACK_VERIFIED) TOGETHER WITH the
// evidenced PcdUefiMemPoolBase/Size, stack and PlatformMemoryMapLib
// table -- current PCD values are not reviewed values and must not be
// carried over. Evidence required: ABL memory map / real DRAM limit,
// landing spots of the 16 dynamic pools and trust_ui_vm, UEFI-stage
// reuse and ABL protection, whole-pool (HOB list + heap + tail stack)
// disjointness from stock no-map, dynamic pools, FD, payload and
// framebuffer, per-row ownership of the 8 overlapping Conventional
// rows, Sec variable mapping and secondary-core adjudication.
// No runtime self-check may hot-swap the pool (R2c): stack and HOB
// list are already in use, so a conflict can only stop.
#include "YudiRuntimeEvidence.h"
#ifndef YUDI_RUNTIME_EVIDENCE_PACK_VERIFIED
#error yudi runtime evidence pack not verified - see comment above
#endif

extern UINT64  gYudiEntryArg0;
UINT64         gYudiFdBase;
UINT64         gYudiFdSize;

STATIC CONST EFI_GUID  mUniXNUEntryArgHobGuid = {
  0xDAEE82E6, 0x8090, 0x4E72,
  { 0xBF, 0xB9, 0x78, 0xC1, 0x3C, 0xD4, 0xE3, 0x59 }
};

#define IS_XIP()  (((UINT64)FixedPcdGet64 (PcdFdBaseAddress) > mSystemMemoryEnd) ||\
                  ((FixedPcdGet64 (PcdFdBaseAddress) + FixedPcdGet32 (PcdFdSize)) <= FixedPcdGet64 (PcdSystemMemoryBase)))

UINT64  mSystemMemoryEnd = FixedPcdGet64 (PcdSystemMemoryBase) +
                           FixedPcdGet64 (PcdSystemMemorySize) - 1;

VOID EFIAPI ProcessLibraryConstructorList(VOID);

VOID
PrePiMain(
  IN VOID *StackBase,
  IN UINTN StackSize
  )
{

  EFI_HOB_HANDOFF_INFO_TABLE *HobList;
  EFI_STATUS                  Status;

  UINTN MemoryBase     = 0;
  UINTN MemorySize     = 0;
  UINTN UefiMemoryBase = 0;
  UINTN UefiMemorySize = 0;

  // Architecture-specific initialization
  // Enable Floating Point
  ArmEnableVFP();

  if (ArmReadCurrentEL() == AARCH64_EL2) {
    // Trap General Exceptions. All exceptions that would be routed to EL1 are routed to EL2
    ArmWriteHcr(ARM_HCR_TGE);

    /* Enable Timer access for non-secure EL1 and EL0
       The cnthctl_el2 register bits are architecturally
       UNKNOWN on reset.
       Disable event stream as it is not in use at this stage
    */
    ArmWriteCntHctl(CNTHCTL_EL2_EL1PCTEN | CNTHCTL_EL2_EL1PCEN);
  }

  /* Enable program flow prediction, if supported */
  ArmEnableBranchPrediction();

  // Declare UEFI region
  MemoryBase     = FixedPcdGet32(PcdSystemMemoryBase);
  MemorySize     = FixedPcdGet32(PcdSystemMemorySize);
  UefiMemoryBase = FixedPcdGet32(PcdUefiMemPoolBase);
  UefiMemorySize = FixedPcdGet32(PcdUefiMemPoolSize);
  StackBase      = (VOID *)(UefiMemoryBase + UefiMemorySize - StackSize);

  DEBUG(
      (EFI_D_INFO | EFI_D_LOAD,
       "UEFI Memory Base = 0x%llx, Size = 0x%llx \n"
       "Stack Base = 0x%llx, Stack Size = 0x%llx \n",
       UefiMemoryBase, UefiMemorySize, StackBase, StackSize));

  // Set up HOB
  HobList = HobConstructor(
      (VOID *)UefiMemoryBase, UefiMemorySize, (VOID *)UefiMemoryBase,
      StackBase);

  PrePeiSetHobList (HobList);

  // Invalidate cache
  InvalidateDataCacheRange(
      (VOID *)(UINTN)PcdGet64(PcdFdBaseAddress), PcdGet32(PcdFdSize));

  // Initialize MMU
  gYudiFdBase = FixedPcdGet64 (PcdFdBaseAddress);
  gYudiFdSize = FixedPcdGet32 (PcdFdSize);
  Status = MemoryPeim(UefiMemoryBase, UefiMemorySize);
  // ASSERT alone is not a gate (it may be compiled out in RELEASE):
  // a payload validation/carve failure stops PrePi in every build
  // type; no entry HOB is published and DXE is not entered.
  if (EFI_ERROR (Status)) {
    while (TRUE) {
    }
  }

  // Add HOBs
  BuildStackHob ((UINTN)StackBase, StackSize);

  // TODO: Call CpuPei as a library
  BuildCpuHob (ArmGetPhysicalAddressBits (), PcdGet8 (PcdPrePiCpuIoSize));

  // Set the Boot Mode
  SetBootMode (BOOT_WITH_DEFAULT_SETTINGS);

  // Initialize Platform HOBs (CpuHob and FvHob)
  DEBUG((EFI_D_INFO, "PlatformPeim In \n"));
  Status = PlatformPeim();
  ASSERT_EFI_ERROR (Status);

  // Only reachable when (2) configuration, (1) slotless save and
  // (3) MemoryPeim payload carve have all passed. First UINT64 is
  // the raw entry x0; consumers still validate the FDT themselves.
  BuildGuidDataHob (
    &mUniXNUEntryArgHobGuid, &gYudiEntryArg0, sizeof (gYudiEntryArg0));

  // Now, the HOB List has been initialized, we can register performance information
  // PERF_START (NULL, "PEI", NULL, StartTimeStamp);

  // SEC phase needs to run library constructors by hand.
  ProcessLibraryConstructorList();

  // Assume the FV that contains the SEC (our code) also contains a compressed FV.
  DEBUG((EFI_D_INFO, "DecompressFirstFv In \n"));
  Status = DecompressFirstFv();
  ASSERT_EFI_ERROR (Status);

  // Load the DXE Core and transfer control to it
  DEBUG((EFI_D_INFO, "LoadDxeCoreFromFv In \n"));
  Status = LoadDxeCoreFromFv(NULL, 0);
  ASSERT_EFI_ERROR (Status);
}

VOID
CEntryPoint(
  IN VOID *StackBase,
  IN UINTN StackSize
  )
{
  // Do platform specific initialization here
  PlatformInitialize();

  // Goto primary Main.
  PrePiMain(StackBase, StackSize);

  // DXE Core should always load and never return
  ASSERT(FALSE);
}

VOID
SecondaryCEntryPoint(
  IN  UINTN  MpId
  )
{
  // We must never get into this function on UniCore system
  ASSERT(FALSE);
}