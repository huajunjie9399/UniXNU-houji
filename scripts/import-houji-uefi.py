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
# 原厂用 APRIORI 强制排序，Mu 的 APRIORI 只包含核心驱动。厂商卷中
# TRUE/END 表示可立即调度，在这里必须显式等待协议。按原厂协议表、
# 板级 HoujiGpuPowerDxe/OemServices.inc 和 Houji-MuBasecore.patch 核对。
DAL = uuid.UUID("ae37b942-457f-4c91-a196-d9669fd347a3")
NPA = uuid.UUID("79d6c870-725e-489e-a0a1-27e7a5d0cb35")
CLOCK = uuid.UUID("241afae6-885f-4f6c-a7ea-c28eab79c3e5")
SHM_BRIDGE = uuid.UUID("9c1eb71f-dd6c-4ed5-9f6a-5cc0ca789f16")
SCM = uuid.UUID("77ed108d-8524-4b8b-9d2e-34987aecb9c1")
CHIP_INFO = uuid.UUID("b0760469-970c-487a-a4b5-28db7b45cef1")
CMD_DB = uuid.UUID("1c34f691-d33d-4e14-b8f8-32c6c029e95b")
PWR_UTILS = uuid.UUID("3c50e0f7-7d40-4a86-9067-11a2372bfc3d")
RPMH = uuid.UUID("e1d0b573-f29f-495d-9352-ca0dd42a0a74")
VCS = uuid.UUID("5b844124-1f5a-4e10-9992-daf11cbef386")
SMEM = uuid.UUID("f4e5c7d0-d239-47cb-aacd-7f66ef763238")
# 原厂 APRIORI 的索引 17 至 19 按 IPCC、Smp2p、SSR 调度。后两项的
# TRUE/END 会使其在依赖 DAL 的 IPCCDxe 之前运行。此处使用协议 GUID。
IPCC = uuid.UUID("52858ad7-8b16-4137-9c64-dfe04d942e80")
SMP2P = uuid.UUID("fe8e7e5f-5bc9-45a2-8686-f22c12aff2a3")
POWER_BASE = (DAL, CHIP_INFO, CMD_DB)
# 电源和时钟驱动的原厂表达式只包含前三项，原厂 APRIORI 保证了其余顺序。
POWER_EXTRA = {
    "VcsDxe": (NPA, PWR_UTILS, RPMH),
    "ClockDxe": (NPA, PWR_UTILS, RPMH, VCS),
    "ICBDxe": (NPA, RPMH, CLOCK),
}
# 这两个模块原来没有 DEPEX 段。两者均等待 ShmBridgeDxeLA，后者
# 仍按 EDK II 的默认规则等到架构协议全部就绪后才会发布 SHM_BRIDGE。
AFTER_SHM = {
    "ScmDxeCompat": (CHIP_INFO, SHM_BRIDGE),
    "TzDxeLA": (SHM_BRIDGE, SCM),
}
REQUIRED_PROTOCOLS = {
    "ULogDxe": (DAL,),
    "Smp2pDxe": (IPCC,),
    "SSRDxe": (SMP2P, SMEM),
    "NpaDxe": (DAL,),
    **{name: POWER_BASE + extra for name, extra in POWER_EXTRA.items()},
    **AFTER_SHM,
    "PILProxyDxe": (NPA, CHIP_INFO),
    "DDRInfoDxe": (NPA, CLOCK),
}
UFS_FILE_GUID = uuid.UUID("0d35cd8e-97ea-4f9a-96af-0f0d89f76567")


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


def protocol_depex(protocols):
    """生成 DXE 依赖的后缀表达式，逐个 PUSH、AND，最后 END。"""
    return b"".join(b"\x02" + guid.bytes_le + (b"\x03" if i else b"")
                    for i, guid in enumerate(protocols)) + b"\x08"


def write_driver(folder, name, guid, fields):
    # 保留原厂 GUID 和 PE32，交由 Silicium 的 BINARY 规则打包。
    require(fields[0x10].startswith(b"MZ"), f"Missing PE32 for {name}")
    if name in REQUIRED_PROTOCOLS:
        protocols = REQUIRED_PROTOCOLS[name]
        if name in POWER_EXTRA:
            # 原厂用三个 PUSH 后接两个 AND，与逐个 AND 的结果一致。
            expected = b"".join(b"\x02" + p.bytes_le for p in POWER_BASE) + b"\x03\x03\x08"
        else:
            expected = None if name in AFTER_SHM else b"\x06\x08"
            require(all(p.bytes_le in fields[0x10] for p in protocols), f"Missing protocol in {name}")
        require(fields.get(0x13) == expected,
                f"Review {name} prerequisites before changing the firmware pin")
        fields = {**fields, 0x13: protocol_depex(protocols)}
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
    dxe_path = pkg / "Include/DXE.inc"
    dxe = dxe_path.read_text(encoding="utf-8")
    raw = (pkg / "Include/RAW.inc").read_text(encoding="utf-8")
    # RAM 启动从 HoujiInitrdDxe 的只读 FAT 加载全部文件。原厂 UFSDxe
    # 在休眠状态 02/04/02 下会直接断言。由内核 NativeUfs 接手并唤醒设备。
    entry = "  INF Binaries/houji/QcomPkg/Drivers/UFSDxe/UFSDxe.inf"
    comment = "  # RAM boot: NativeUfs owns the UFS controller after handoff."
    require(dxe.splitlines().count(entry) + dxe.splitlines().count(comment) == 1
            and "INF houjiPkg/Drivers/HoujiInitrdDxe/HoujiInitrdDxe.inf" in dxe,
            "Unexpected houji storage configuration")
    selected = dxe.replace(entry, comment)
    # 锁定版本中自定义显示驱动已关闭。忽略注释中的 INF 和显示面板 XML。
    drivers = set(re.findall(r"(?m)^\s*INF\s+Binaries/houji/QcomPkg/Drivers/(\w+)/\1\.inf\b", selected))
    configs = set(re.findall(r"(?m)^\s*SECTION RAW\s*=\s*Binaries/houji/RawFiles/(\w+\.cfg)\b", raw))
    require(len(drivers) == 28 and "UFSDxe" not in drivers and len(configs) == 3,
            "Unexpected houji DXE/RAW selection")
    wanted = drivers | configs
    sources = {}
    for name, guid, fields in stock_files(args.image.read_bytes()):
        if name in wanted:
            require(name not in sources, f"Duplicate stock file: {name}")
            sources[name] = guid, fields
    require(wanted == sources.keys(), f"Missing stock files: {sorted(wanted - sources.keys())}")
    bridge = sources["ShmBridgeDxeLA"][1]
    require(0x13 not in bridge and SHM_BRIDGE.bytes_le in bridge[0x10],
            "Review the architectural prerequisites of ShmBridgeDxeLA")
    root = args.uefi / "Binaries/houji"
    for name in sorted(drivers):
        write_driver(root / "QcomPkg/Drivers" / name, name, *sources[name])
    (root / "RawFiles").mkdir(parents=True, exist_ok=True)
    for name in sorted(configs):
        guid, fields = sources[name]
        require(str(guid).upper() in raw and fields[0x19], f"Incorrect stock config: {name}")
        (root / "RawFiles" / name).write_bytes(fields[0x19])
    if selected != dxe:
        dxe_path.write_text(selected, encoding="utf-8", newline="\n")
    print(f"[OK] Stock UEFI SHA-256 verified, {len(drivers)} DXE drivers, {len(configs)} configuration files")


if __name__ == "__main__":
    main()
