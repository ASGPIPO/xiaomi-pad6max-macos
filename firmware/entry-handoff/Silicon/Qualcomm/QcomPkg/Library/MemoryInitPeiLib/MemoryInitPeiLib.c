/** @file

  Copyright (c) 2011-2015, ARM Limited. All rights reserved.

  SPDX-License-Identifier: BSD-2-Clause-Patent

**/

#define FDT_DIRECT
#include <PiPei.h>

#include <Library/ArmMmuLib.h>
#include <Library/ArmPlatformLib.h>
#include <Library/DebugLib.h>
#include <Library/HobLib.h>
#include <Library/MemoryAllocationLib.h>
#include <Library/PcdLib.h>
#include <Library/FdtParserLib.h>
#include <Library/PlatformMemoryMapLib.h>

#define SIZE_KB ((UINTN)(1024))
#define SIZE_MB ((UINTN)(SIZE_KB * 1024))
#define SIZE_GB ((UINTN)(SIZE_MB * 1024))
#define SIZE_MB_BIG(_Size,_Value) ((_Size) > ((_Value) * SIZE_MB))
#define SIZE_MB_SMALL(_Size,_Value) ((_Size) < ((_Value) * SIZE_MB))
#define SIZE_MB_IN(_Min,_Max,_Size) \
  if (SIZE_MB_BIG((MemoryTotal), (_Min)) && SIZE_MB_SMALL((MemoryTotal), (_Max)))\
    Mem = Mem##_Size##G, MemGB = _Size

extern UINT64 mSystemMemoryEnd;
extern UINT64 gYudiEntryArg0;
extern UINT64 gYudiFdBase;
extern UINT64 gYudiFdSize;

#include "YudiPayloadRanges.h"

/* (3) Payload carve state: 4 KiB-expanded FDT/initrd ranges, sorted.
   Filled and fully validated before the static table is published. */
STATIC UINT64  mYudiPayload[2][2];

STATIC
BOOLEAN
YudiPublishedConventional (
  IN PARM_MEMORY_REGION_DESCRIPTOR_EX  Desc,
  IN DeviceMemoryAddHob                Mem
  )
{
  return (BOOLEAN)((Desc->MemoryType == EfiConventionalMemory) &&
                   ((Desc->HobOption == AddMem) ||
                    (Desc->HobOption == Mem)));
}

/* Validate the live payload against the table that is about to be
   published. Each expanded range must lie wholly inside ONE published
   Conventional row (so unevidenced, spanning, no-map, pool or FD
   placements all reject, review R3a/R3b); ranges must not overlap
   each other, the UEFI pool (HOB list/heap/tail stack) or the FD. */
STATIC
EFI_STATUS
YudiValidatePayloadRanges (
  IN PARM_MEMORY_REGION_DESCRIPTOR_EX  Table,
  IN DeviceMemoryAddHob                Mem,
  IN UINT64                            PoolBase,
  IN UINT64                            PoolSize
  )
{
  UINTN  I;
  if (!YudiParsePayloadRanges (gYudiEntryArg0, mYudiPayload)) {
    return EFI_INVALID_PARAMETER;
  }
  for (I = 0; I < 2; I++) {
    PARM_MEMORY_REGION_DESCRIPTOR_EX  Desc = Table;
    BOOLEAN                           Contained = FALSE;
    mYudiPayload[I][0] &= ~(UINT64)0xFFF;
    if (mYudiPayload[I][1] > ~(UINT64)0 - 0xFFF) {
      return EFI_INVALID_PARAMETER;
    }
    mYudiPayload[I][1] = (mYudiPayload[I][1] + 0xFFF) & ~(UINT64)0xFFF;
    if (YudiRangesOverlap (mYudiPayload[I][0], mYudiPayload[I][1],
                           PoolBase, PoolBase + PoolSize) ||
        YudiRangesOverlap (mYudiPayload[I][0], mYudiPayload[I][1],
                           gYudiFdBase, gYudiFdBase + gYudiFdSize)) {
      return EFI_INVALID_PARAMETER;
    }
    while (Desc->Length != 0) {
      if (YudiPublishedConventional (Desc, Mem) &&
          (mYudiPayload[I][0] >= Desc->Address) &&
          (mYudiPayload[I][1] <= Desc->Address + Desc->Length)) {
        Contained = TRUE;
      }
      Desc++;
    }
    if (!Contained) {
      return EFI_INVALID_PARAMETER;
    }
  }
  if (YudiRangesOverlap (mYudiPayload[0][0], mYudiPayload[0][1],
                         mYudiPayload[1][0], mYudiPayload[1][1])) {
    return EFI_INVALID_PARAMETER;
  }
  if (mYudiPayload[1][0] < mYudiPayload[0][0]) {
    UINT64  T0 = mYudiPayload[0][0], T1 = mYudiPayload[0][1];
    mYudiPayload[0][0] = mYudiPayload[1][0];
    mYudiPayload[0][1] = mYudiPayload[1][1];
    mYudiPayload[1][0] = T0; mYudiPayload[1][1] = T1;
  }
  return EFI_SUCCESS;
}

VOID BuildMemoryTypeInformationHob(VOID);


STATIC
VOID InitMmu(IN ARM_MEMORY_REGION_DESCRIPTOR *MemoryTable)
{

  VOID *        TranslationTableBase;
  UINTN         TranslationTableSize;
  RETURN_STATUS Status;

  // Note: Because we called PeiServicesInstallPeiMemory() before
  // to call InitMmu() the MMU Page Table resides in
  // RAM (even at the top of DRAM as it is the first permanent memory
  // allocation)
  Status = ArmConfigureMmu(
      MemoryTable, &TranslationTableBase, &TranslationTableSize);

  if (EFI_ERROR(Status)) {
    DEBUG((EFI_D_ERROR, "Error: Failed to enable MMU: %r\n", Status));
  }
}

STATIC
VOID AddHob(PARM_MEMORY_REGION_DESCRIPTOR_EX Desc)
{
  BuildResourceDescriptorHob(
      Desc->ResourceType, Desc->ResourceAttribute, Desc->Address, Desc->Length);

  if (Desc->ResourceType == EFI_RESOURCE_SYSTEM_MEMORY ||
      Desc->MemoryType == EfiRuntimeServicesData)
  {
    BuildMemoryAllocationHob(Desc->Address, Desc->Length, Desc->MemoryType);
  }
}

/* Publish one row, carving validated payload ranges out of published
   Conventional rows as reserved memory so the DXE allocator can never
   reuse the FDT or initrd. The MMU table keeps the original row. */
STATIC
VOID
YudiAddHobCarved (
  IN PARM_MEMORY_REGION_DESCRIPTOR_EX  Desc,
  IN DeviceMemoryAddHob                Mem
  )
{
  UINT64  Cursor;
  UINTN   I;
  if (!YudiPublishedConventional (Desc, Mem)) {
    AddHob (Desc);
    return;
  }
  Cursor = Desc->Address;
  for (I = 0; I < 2; I++) {
    if ((mYudiPayload[I][0] >= Desc->Address) &&
        (mYudiPayload[I][1] <= Desc->Address + Desc->Length)) {
      ARM_MEMORY_REGION_DESCRIPTOR_EX  Part = *Desc;
      if (mYudiPayload[I][0] > Cursor) {
        Part.Address = Cursor;
        Part.Length  = mYudiPayload[I][0] - Cursor;
        AddHob (&Part);
      }
      Part = *Desc;
      Part.Address    = mYudiPayload[I][0];
      Part.Length     = mYudiPayload[I][1] - mYudiPayload[I][0];
      Part.MemoryType = EfiReservedMemoryType;
      AddHob (&Part);
      Cursor = mYudiPayload[I][1];
    }
  }
  if (Cursor < Desc->Address + Desc->Length) {
    ARM_MEMORY_REGION_DESCRIPTOR_EX  Part = *Desc;
    Part.Address = Cursor;
    Part.Length  = Desc->Address + Desc->Length - Cursor;
    AddHob (&Part);
  }
}

/*++

Routine Description:



Arguments:

  FileHandle  - Handle of the file being invoked.
  PeiServices - Describes the list of possible PEI Services.

Returns:

  Status -  EFI_SUCCESS if the boot mode could be set

--*/
EFI_STATUS
EFIAPI
MemoryPeim(IN EFI_PHYSICAL_ADDRESS UefiMemoryBase, IN UINT64 UefiMemorySize)
{

  PARM_MEMORY_REGION_DESCRIPTOR_EX MemoryDescriptorEx =
      GetPlatformMemoryMap();
  ARM_MEMORY_REGION_DESCRIPTOR
        MemoryDescriptor[MAX_ARM_MEMORY_REGION_DESCRIPTOR_COUNT];
  UINTN Index = 0;
  UINTN Node = 0;
  UINTN MemoryBase = 0;
  UINTN MemorySize = 0;
  UINTN MemoryTotal = 0;
  DeviceMemoryAddHob Mem = Mem4G;
  UINT8 MemGB = 4;
  fdt *Fdt;

  // Validate the raw entry value as an FDT (and its /chosen initrd)
  // before any existing parser dereferences it.
  if (!YudiParsePayloadRanges (gYudiEntryArg0, mYudiPayload)) {
    return EFI_INVALID_PARAMETER;
  }
  Fdt = GetFdt();
  if (Fdt == NULL) {
    return EFI_INVALID_PARAMETER;
  }

  while (fdt_get_memory(Fdt, (int)Node, (uint64_t*)&MemoryBase, (uint64_t*)&MemorySize)) {
    MemoryTotal += MemorySize;
    DEBUG((
      EFI_D_INFO,
      "FDT Memory %-2d: 0x%016llx - 0x%016llx (0x%016llx)\n",
      Node, MemoryBase, (MemoryBase + MemorySize), MemorySize
    ));
    Node++;
  }

  // Memory   Min    Max   Config
  SIZE_MB_IN (3072,  4608, 4);
  SIZE_MB_IN (5120,  6656, 6);
  SIZE_MB_IN (7168,  8704, 8);
  SIZE_MB_IN (9216, 10752, 10);
  SIZE_MB_IN (11520, 12488, 12);

  DEBUG((EFI_D_INFO, "FDT Memory Total: 0x%016lx (%d GiB)\n", MemoryTotal, MemoryTotal / SIZE_GB));
  DEBUG((EFI_D_INFO, "Select Config: %d GiB\n", MemGB));

  // (3) Before any Conventional row is published: validate and stage
  // the FDT/initrd carve. Failure is explicit - PrePi stops, no entry
  // HOB, no DXE (a driver returning EFI_SUCCESS is not a handoff).
  {
    EFI_STATUS  YudiStatus = YudiValidatePayloadRanges (
                               MemoryDescriptorEx, Mem,
                               UefiMemoryBase, UefiMemorySize);
    if (EFI_ERROR (YudiStatus)) {
      return YudiStatus;
    }
  }

  // Run through each memory descriptor
  while (MemoryDescriptorEx->Length != 0) {
    if (MemoryDescriptorEx->MemoryType == EfiConventionalMemory)
      MemoryTotal += MemoryDescriptorEx->Length;
    switch (MemoryDescriptorEx->HobOption) {
    case Mem4G:
    case Mem6G:
    case Mem8G:
    case Mem10G:
    case Mem12G:
      if (MemoryDescriptorEx->HobOption != Mem) {
        MemoryDescriptorEx++;
        continue;
      }
      // fallthrough
    case AddMem:
    case AddDev:
    case HobOnlyNoCacheSetting:
      YudiAddHobCarved(MemoryDescriptorEx, Mem);
      break;
    case NoHob:
    default:
      goto update;
    }

    if (MemoryDescriptorEx->HobOption == HobOnlyNoCacheSetting) {
      MemoryDescriptorEx++;
      continue;
    }

  update:
    ASSERT(Index < MAX_ARM_MEMORY_REGION_DESCRIPTOR_COUNT);

    MemoryDescriptor[Index].PhysicalBase = MemoryDescriptorEx->Address;
    MemoryDescriptor[Index].VirtualBase  = MemoryDescriptorEx->Address;
    MemoryDescriptor[Index].Length       = MemoryDescriptorEx->Length;
    MemoryDescriptor[Index].Attributes   = MemoryDescriptorEx->ArmAttributes;

    Index++;
    MemoryDescriptorEx++;
  }

  // Last one (terminator)
  ASSERT(Index < MAX_ARM_MEMORY_REGION_DESCRIPTOR_COUNT);
  MemoryDescriptor[Index].PhysicalBase = 0;
  MemoryDescriptor[Index].VirtualBase  = 0;
  MemoryDescriptor[Index].Length       = 0;
  MemoryDescriptor[Index].Attributes   = 0;

  // Build Memory Allocation Hob
  DEBUG((EFI_D_INFO, "\nConfigure MMU In \n"));
  InitMmu(MemoryDescriptor);
  DEBUG((EFI_D_INFO, "Configure MMU Out \n"));

  if (FeaturePcdGet(PcdPrePiProduceMemoryTypeInformationHob)) {
    // Optional feature that helps prevent EFI memory map fragmentation.
    BuildMemoryTypeInformationHob();
  }

  return EFI_SUCCESS;
}