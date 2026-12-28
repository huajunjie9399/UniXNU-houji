#!/usr/bin/env python3
"""从已校验的原厂 GPU 固件为 houji UEFI 生成本地专用的 GpuZapAssets.h。"""
import argparse
import hashlib
import json
import struct
import zlib
from pathlib import Path


SCRIPTS = Path(__file__).resolve().parent
FIRMWARE = SCRIPTS.parent / ".cache/firmware/gpu/gen70900_zap.mbn"
DRIVER = Path("Platforms/Xiaomi/houjiPkg/Drivers/HoujiGpuPowerDxe")


def extract(data):
    # 与 drivers/NativeUfs/battery/QcomMdt.c 一致，首个程序头描述 ELF 头和程序头表。
    if len(data) < 64 or data[:4] != b"\x7fELF" or data[4] not in (1, 2) or data[5] != 1:
        raise ValueError("ZAP 固件不是小端 ELF")
    elf64 = data[4] == 2
    offset, = struct.unpack_from("<Q" if elf64 else "<I", data, 32 if elf64 else 28)
    stride, count = struct.unpack_from("<HH", data, 54 if elf64 else 42)
    end = offset + count * stride
    if not count or stride != (56 if elf64 else 32) or end > len(data):
        raise ValueError("ZAP 程序头表无效")

    hashes, segments = [], []
    for pos in range(offset, end, stride):
        if elf64:
            kind, flags, start, _, _, size, memsize, _ = struct.unpack_from("<II6Q", data, pos)
        else:
            kind, start, _, _, size, memsize, flags, _ = struct.unpack_from("<8I", data, pos)
        if pos == offset:
            header_size = size
        if size and start + size > len(data):
            raise ValueError("ZAP 段超出文件范围")
        if (flags >> 24) & 7 == 2:
            hashes.append(data[start:start + size])
        elif kind == 1 and size and memsize:
            segments.append(data[start:start + size])
    if header_size < end or len(hashes) != 1 or len(segments) != 1:
        raise ValueError("ZAP 固件布局与 houji 不匹配")

    # 保留原始字节。元数据由 ELF 头、程序头表和原厂签名哈希段依次组成。
    return data[:header_size] + hashes[0], segments[0]


def array(name, data, size, crc):
    # 这里的长度和 CRC32 与 UEFI 的 GpuZapLoad.h 中的检查相同。
    if len(data) != size or zlib.crc32(data) != crc:
        raise ValueError(f"{name} 长度或 CRC32 与 GpuZapLoad.h 不符")
    lines = [f"static const uint8_t {name}[] = {{"]
    for pos in range(0, size, 16):
        lines.append("    " + ", ".join(f"0x{b:02x}" for b in data[pos:pos + 16]) + ",")
    return "\n".join([*lines, "};", ""])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--uefi", type=Path, required=True, help="uefi-houji 工作目录")
    driver = parser.parse_args().uefi / DRIVER
    if not (driver / "GpuZapLoad.h").is_file():
        parser.error(f"找不到 {driver / 'GpuZapLoad.h'}")
    manifest = json.loads((SCRIPTS / "data/houji-adreno-inputs.json").read_text(encoding="utf-8"))
    pin = manifest["firmware"]["files"][FIRMWARE.name]
    data = FIRMWARE.read_bytes()
    if len(data) != pin["bytes"] or hashlib.sha256(data).hexdigest() != pin["sha256"]:
        parser.error(f"{FIRMWARE.name} 长度或 SHA-256 与原厂固件记录不符")
    metadata, segment = extract(data)
    header = "/* Generated from stock firmware. Do not commit or redistribute. */\n#pragma once\n#include <stdint.h>\n"
    header += array("mHoujiZapMetadata", metadata, 4044, 0xc73aee66)
    header += array("mHoujiZapSegment", segment, 1072, 0xef6cc69b)
    (driver / "GpuZapAssets.h").write_text(header, encoding="ascii")
    print("[OK] GpuZapAssets.h (SHA-256, metadata CRC32, segment CRC32)")


if __name__ == "__main__":
    main()
