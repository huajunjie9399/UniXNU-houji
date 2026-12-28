#!/usr/bin/env python3
"""让固件编译已打设备补丁的 DarwinBoot，并保留小米 14 的内存和 Wi-Fi 交接。"""
import argparse
import shutil
from pathlib import Path


def replace_once(path, before, after):
    """重复构建可复用工作树，源文件有意外变化则中止。"""
    text = path.read_text(encoding="utf-8")
    if text.count(after) == 1:
        return
    if text.count(before) != 1:
        raise SystemExit(f"Unexpected loader source: {path} ({before[:48]})")
    path.write_text(text.replace(before, after), encoding="utf-8", newline="\n")


def prepare(uefi, unixnu):
    board = uefi / "Platforms/Xiaomi/houjiPkg"
    bundled = uefi / "UniXNUPkg/Driver/DarwinBoot"
    loader = unixnu / "drivers/DarwinBoot/DarwinBootPkg/Driver"
    driver = loader / "DarwinBoot.c"
    code = driver.read_text(encoding="utf-8")
    for marker in (
        '"com.apple.kernel"',
        '((U32 (Data + Header + 8) & 0x00ffffff) != (U32 (Data + 8) & 0x00ffffff))',
        '" mpss-page=',
    ):
        if marker not in code:
            raise SystemExit(f"Missing houji DarwinBoot patch: {marker}")

    # 两份驱动的 FILE_GUID 相同。DSC 和 FDF 必须同时指向唯一的新版 INF。
    for path in (board / "houji.dsc", board / "Include/DXE.inc"):
        replace_once(path, "UniXNUPkg/Driver/DarwinBoot/DarwinBoot.inf",
                     "DarwinBootPkg/Driver/DarwinBoot.inf")

    for name in ("HoujiWifiAdtHandoff.h", "GpuPowerAdt.h", "WifiPcieReport.h"):
        shutil.copyfile(bundled / name, loader / name)
    replace_once(driver, '#include "LoaderInputs.h"',
                 '#include "LoaderInputs.h"\n#include <Protocol/Cpu.h>\n#include "HoujiWifiAdtHandoff.h"')
    copy_tree = "  CopyMem ((VOID *)(UINTN)TreeAddress, Tree, TreeSize);"
    replace_once(driver, copy_tree, copy_tree +
                 "\n  (VOID)HoujiWifiBindAdt ((VOID *)(UINTN)TreeAddress, TreeSize);")

    # 新增高位内存可能尚未进入 CPU 页表。只映射成功分配的窗口，不能覆盖保留区。
    replace_once(loader / "DarwinBoot.inf", "[Protocols]",
                 "[Protocols]\n  gEfiCpuArchProtocolGuid ## CONSUMES")
    zero = "  ZeroMem ((VOID *)(UINTN)Address, (UINTN)Used);"
    replace_once(driver, zero, """  {
    EFI_CPU_ARCH_PROTOCOL *Cpu = NULL;
    Status = gBS->LocateProtocol (&gEfiCpuArchProtocolGuid, NULL, (VOID **)&Cpu);
    if (EFI_ERROR (Status)) { goto Fail; }
    Status = Cpu->SetMemoryAttributes (Cpu, Address, Allocated, EFI_MEMORY_WB);
    if (EFI_ERROR (Status)) { goto Fail; }
  }
""" + zero)
    print("[OK] houji DarwinBoot: arm64e fileset, MPSS, CPU memory map, Wi-Fi ADT")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--uefi", type=Path, required=True)
    parser.add_argument("--unixnu", type=Path, required=True)
    args = parser.parse_args()
    prepare(args.uefi, args.unixnu)
