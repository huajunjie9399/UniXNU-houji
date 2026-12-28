#!/usr/bin/env python3
"""给 houji 固件补齐 ClockBSP / UFS 映射，并使用板级存储时钟配置。"""
import argparse
import hashlib
import re
import struct
from pathlib import Path


def require(ok, message):
    if not ok:
        raise SystemExit(message)


def prepare_map(board):
    # 采用板级探测器声明的整个父窗口，不能只映射 Linux DTB 的子设备。
    probe = (board / "Drivers/HoujiGpuPowerDxe/HoujiStorageProbe.c").read_text(encoding="utf-8")
    clock = probe.split("STATIC CONST CLOCK_BANK mClockBanks[] = {", 1)[1].split("};", 1)[0]
    ufs = probe.split("CONST CLOCK_BANK Ufs =", 1)[1].split(";", 1)[0]
    pattern = r'\{L"(\w+)",\s*(0x[\da-fA-F]+),\s*(0x[\da-fA-F]+)\}'
    banks = re.findall(pattern, clock + ufs)
    require(len(banks) == 9, "Unexpected houji clock/storage bank list")
    path = board / "Library/MemoryMapLib/MemoryMapLib.c"
    text = path.read_text(encoding="utf-8")
    regions = re.findall(r'^\s*\{"(\w+)",\s*(0x[\da-fA-F]+),\s*(0x[\da-fA-F]+),([^\n]+)', text, re.M)
    ranges = [(int(a, 16), int(a, 16) + int(n, 16), attrs) for _, a, n, attrs in regions]
    require(60 < len(regions) < 128, "Unexpected memory descriptor count")
    added = []
    for name, start, length in banks:
        base, size = int(start, 16), int(length, 16)
        end = base + size
        require(0 < base < end <= 0x80000000 and (base | size) % 4096 == 0, f"Bad bank {name}")
        overlap = [(a, b, props) for a, b, props in ranges if a < end and base < b]
        if overlap:
            a, b, props = overlap[0]
            require(len(overlap) == 1 and a <= base and b >= end
                    and all(x in props for x in ("AddDev", "MMAP_IO", "NS_DEVICE")),
                    f"Conflicting memory map for {name}")
            continue
        attrs = "AddDev, MMAP_IO, UNCACHEABLE, MmIO, NS_DEVICE"
        added.append(f'  {{"{name}", 0x{base:08X}, 0x{size:08X}, {attrs}}},\n')
        ranges.append((base, end, attrs))
    require(len(ranges) < 128, "Too many houji memory descriptors")
    if added:
        anchor = '  {"IPC_ROUTER_TOP",'
        require(text.count(anchor) == 1, "Unexpected houji memory map")
        path.write_text(text.replace(anchor, "".join(added) + anchor), encoding="utf-8", newline="\n")
    print(f"[OK] houji: checked {len(banks)} ClockBSP/UFS windows, added {len(added)}")


def prepare_dispatch(uefi, board):
    # 仅使用与该项目的 ClockStoragePolicy 匹配的原厂镜像，保留原始 PE 与重定位表。
    driver = uefi / "Binaries/houji/QcomPkg/Drivers/ClockDxe/ClockDxe.efi"
    data = driver.read_bytes()
    require(hashlib.sha256(data).hexdigest() == "f498e08bf978b36af750a3958c83b788d39f786069d31d6483d4df66d4ce69ba",
            "Unrecognized ClockDxe")
    require(struct.unpack_from("<QI", data, 0x2BC50) == (0x2BB98, 2)
            and struct.unpack_from("<QQ", data, 0x2BB98) == (0x343F8, 0x34480),
            "Unexpected ClockBSP table")
    policy = (board / "Drivers/HoujiGpuPowerDxe/ClockStoragePolicy.h").read_text(encoding="ascii")
    require(hashlib.sha256(policy.encode()).hexdigest() == "07011cd79304179b989e44e160f21576ded52ee2fd6d2bed21fcb2b4c498deeb",
            "Check the upstream ClockStoragePolicy revision")
    patch = uefi / "Resources/MuPatches/Houji-MuBasecore.patch"
    raw = patch.read_bytes()
    if b"[HOUJI CLOCK] ready" in raw:
        return
    # 复用上游固件已有的分发器补丁。构建工具在编译结束后反向应用同一补丁。
    # 原始补丁的 hunk 头用 LF，Mu 源文件的上下文和新增行用 CRLF。
    def plus(source):
        return b"".join(b"+" + line.encode("ascii") + b"\r\n" for line in source.splitlines())

    # 固件卷 GUID 确定目标，加载后再由板级函数核对已重定位的数据指针。
    helper = plus(policy + r"""
STATIC CONST EFI_GUID mHoujiClockGuid = {
  0x4DB5DEA6, 0x5302, 0x4D1A, { 0x8A, 0x82, 0x67, 0x7A, 0x68, 0x3B, 0x0D, 0x29 }
};

STATIC BOOLEAN
PrepareHoujiClock (EFI_HANDLE Handle)
{
  EFI_LOADED_IMAGE_PROTOCOL *Image = NULL;
  EFI_STATUS Status = CoreHandleProtocol (Handle, &gEfiLoadedImageProtocolGuid, (VOID **)&Image);
  if (EFI_ERROR (Status) || Image == NULL || Image->ImageDataType != EfiBootServicesData ||
      !ClockStoragePolicy (Image->ImageBase, (UINTN)Image->ImageSize, TRUE)) {
    DEBUG ((DEBUG_ERROR, "[HOUJI CLOCK] unexpected profile, stopping clock dispatch\n"));
    return FALSE;
  }
  DEBUG ((DEBUG_ERROR, "[HOUJI CLOCK] ready, storage profile\n"));
  return TRUE;
}

""")
    prefix = plus("""        if (CompareGuid (&DriverEntry->FileName, &mHoujiClockGuid) &&
            !PrepareHoujiClock (DriverEntry->ImageHandle)) {
          Status = EFI_INCOMPATIBLE_VERSION;
        } else {""")
    suffix = plus(r"""        }
        if (CompareGuid (&DriverEntry->FileName, &mHoujiClockGuid)) {
          DEBUG ((DEBUG_ERROR, "[HOUJI CLOCK] return %r\n", Status));
        }""")
    line = b"         Status = CoreStartImage (DriverEntry->ImageHandle, NULL, NULL);\r\n"
    anchor = b"+// Keep only the storage-path"
    start = raw.index(b"diff --git a/MdeModulePkg/Core/Dxe/Dispatcher/Dispatcher.c")
    end = raw.index(b"diff --git ", start + 1)
    delta = raw[start:end]
    require(delta.count(line) == 1 and delta.count(anchor) == 1, "Unexpected houji dispatcher")
    delta = delta.replace(anchor, helper + anchor).replace(line, prefix + line + suffix)
    # 仅调整分发器补丁的目标行号和长度，其他板级补丁保持原样。
    offset = helper.count(b"\n")
    for source, dest, size, shift, extra in (
        ("61,6", 61, 34, 0, offset),
        ("452,7", 480, 9, offset, 0),
        ("466,6", 496, 9, offset, 0),
        ("517,7", 550, 28, offset, (prefix + suffix).count(b"\n")),
    ):
        old = f"@@ -{source} +{dest},{size} @@".encode()
        new = f"@@ -{source} +{dest + shift},{size + extra} @@".encode()
        require(delta.count(old) == 1, "Unexpected Mu patch revision")
        delta = delta.replace(old, new)
    patch.write_bytes(raw[:start] + delta + raw[end:])
    print("[OK] houji: clock storage profile and dispatch diagnostics")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--uefi", type=Path, required=True)
    root = parser.parse_args().uefi
    pkg = root / "Platforms/Xiaomi/houjiPkg"
    prepare_map(pkg)
    prepare_dispatch(root, pkg)
