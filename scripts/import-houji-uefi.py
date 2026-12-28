#!/usr/bin/env python3
"""从小米 14 原厂 uefi.elf 导入 houji.dsc 启用的文件，仅用于本地构建。"""
import argparse
import gzip
import hashlib
import re
import struct
import uuid
from pathlib import Path

DEVICE = Path(__file__).resolve().parents[1]
INPUT = DEVICE / ".cache/firmware/houji/porting-inputs/uefi.img"
# board.toml 固定的 OS3.0.307.0.WNCCNXM 包内 images/uefi.elf 的摘要。
SHA256 = "a1458e59e6bcaddb8f2317d3cec08608cedf70983871690767cc1f6885d1330d"
GZIP_GUID = uuid.UUID("1d301fe9-be79-4353-91c2-d23bc959ae0c")


def require(ok, message):
    if not ok:
        raise SystemExit(message)


def files(volume):
    """此版本使用标准 24 字节 FFS 文件头，文件按 8 字节对齐。"""
    size, signature, _, offset = struct.unpack_from("<Q4sIH", volume, 32)
    require(signature == b"_FVH" and 56 <= offset <= size <= len(volume), "Invalid firmware volume")
    while offset + 24 <= size:
        header = volume[offset:offset+24]
        if header == b"\xff" * 24:
            return
        length = int.from_bytes(header[20:23], "little")
        require(24 <= length < 0xffffff and offset + length <= size, "Invalid FFS file")
        yield uuid.UUID(bytes_le=header[:16]), header[18], volume[offset+24:offset+length]
        offset += (length + 7) & ~7


def sections(body):
    """FFS 内部各段按 4 字节对齐，返回不含段头的原始内容。"""
    offset = 0
    while offset + 4 <= len(body):
        length = int.from_bytes(body[offset:offset+3], "little")
        require(4 <= length < 0xffffff and offset + length <= len(body), "Invalid EFI section")
        yield body[offset+3], body[offset+4:offset+length]
        offset += (length + 3) & ~3


def stock_files(image):
    require(hashlib.sha256(image).hexdigest() == SHA256, "Wrong stock uefi.elf SHA-256")
    # 已固定摘要的 ELF 在 0x1000 处包含外层 FV，内有两个 gzip 压缩的子卷。
    for _, kind, body in files(image[0x1000:]):
        if kind != 0x0b:
            continue
        guided = dict(sections(body))[0x02]
        guid = uuid.UUID(bytes_le=guided[:16])
        start, = struct.unpack_from("<H", guided, 16)
        require(guid == GZIP_GUID and start == 24, "Unexpected guided section")
        nested = dict(sections(gzip.decompress(guided[start-4:])))[0x17]
        for guid, kind, body in files(nested):
            if kind in (0x02, 0x07):
                fields = dict(sections(body))
                name = fields.get(0x15, b"").decode("utf-16-le").rstrip("\0")
                yield name, guid, fields


def write_driver(folder, name, guid, fields):
    # 保留原厂 GUID、PE32 和实际的依赖表达式，交由 Silicium 的 BINARY 规则打包。
    require(fields[0x10].startswith(b"MZ"), f"Missing PE32 for {name}")
    folder.mkdir(parents=True, exist_ok=True)
    inf = [
        "[Defines]", "  INF_VERSION = 0x0001001B", f"  BASE_NAME = {name}",
        f"  FILE_GUID = {str(guid).upper()}", "  MODULE_TYPE = DXE_DRIVER",
        "  VERSION_STRING = 1.0", "", "[Binaries.AARCH64]",
    ]
    for kind, label, suffix in ((0x10, "PE32", "efi"), (0x13, "DXE_DEPEX", "depex")):
        if kind in fields:
            filename = f"{name}.{suffix}"
            (folder / filename).write_bytes(fields[kind])
            inf.append(f"  {label}|{filename}|*")
    (folder / f"{name}.inf").write_text("\n".join(inf) + "\n", encoding="ascii")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--uefi", type=Path, required=True)
    parser.add_argument("--image", type=Path, default=INPUT)
    args = parser.parse_args()
    pkg = args.uefi / "Platforms/Xiaomi/houjiPkg"
    dxe = (pkg / "Include/DXE.inc").read_text(encoding="utf-8")
    raw = (pkg / "Include/RAW.inc").read_text(encoding="utf-8")
    # 锁定版本中自定义显示驱动已关闭。忽略注释中的 INF 和显示面板 XML。
    drivers = set(re.findall(r"(?m)^\s*INF\s+Binaries/houji/QcomPkg/Drivers/(\w+)/\1\.inf\b", dxe))
    configs = set(re.findall(r"(?m)^\s*SECTION RAW\s*=\s*Binaries/houji/RawFiles/(\w+\.cfg)\b", raw))
    require(len(drivers) == 29 and len(configs) == 3, "Unexpected houji DXE/RAW selection")
    wanted = drivers | configs
    sources = {}
    for name, guid, fields in stock_files(args.image.read_bytes()):
        if name in wanted:
            require(name not in sources, f"Duplicate stock file: {name}")
            sources[name] = guid, fields
    require(wanted == sources.keys(), f"Missing stock files: {sorted(wanted - sources.keys())}")
    root = args.uefi / "Binaries/houji"
    for name in sorted(drivers):
        write_driver(root / "QcomPkg/Drivers" / name, name, *sources[name])
    (root / "RawFiles").mkdir(parents=True, exist_ok=True)
    for name in sorted(configs):
        guid, fields = sources[name]
        require(str(guid).upper() in raw and fields[0x19], f"Incorrect stock config: {name}")
        (root / "RawFiles" / name).write_bytes(fields[0x19])
    print(f"[OK] Stock UEFI SHA-256 verified, {len(drivers)} DXE drivers, {len(configs)} configuration files")


if __name__ == "__main__":
    main()
