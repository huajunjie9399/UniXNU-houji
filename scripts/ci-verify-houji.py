#!/usr/bin/env python3
"""校验 houji 22G100 首次安装镜像，只把文件大小及校验和写入构建摘要。"""
import hashlib
import json
import lzma
import os
import runpy
import struct
import subprocess
import sys
import tomllib
import uuid
import zlib
from pathlib import Path


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def require(condition, message):
    if not condition:
        raise SystemExit(message)


def verify_firmware(kernel):
    """检查最终镜像内的驱动，防止两个同 GUID 的 DarwinBoot 被混用。"""
    ffs = runpy.run_path(str(Path(__file__).with_name("import-houji-uefi.py")))
    unzip = zlib.decompressobj(wbits=31)
    raw = unzip.decompress(kernel, 4 * 1024 * 1024)
    require(unzip.eof and unzip.unused_data.startswith(b"\xd0\x0d\xfe\xed")
            and len(raw) == 352 + 0x300000, "Invalid houji BootShim, UEFI or DTB")
    # 外层固件卷里只有一个 LZMA 压缩的子卷。只检查指定驱动自己的段。
    outer = list(ffs["files"](raw[352:]))
    # 早期页表由 SEC 的 MemoryMapLib 创建。只在厂商驱动中找到名称不能证明已映射。
    sec = [body for _, kind, body in outer if kind == 0x03]
    require(len(sec) == 1, "Missing or duplicate houji SEC")
    for name, base, size in (
        ("CLK_CTL", 0x00100000, 0x200000), ("GFX", 0x03D00000, 0x100000),
        ("IRIS", 0x0AA00000, 0x200000), ("TITAN_SS", 0x0AC00000, 0x200000),
        ("PCIE_RSCC", 0x01D00000, 0x15000), ("UFS_MEM_UFS_2LANE_G5_REGS", 0x01D80000, 0x40000),
    ):
        record = struct.pack("<32sQQ", name.encode("ascii"), base, size)
        require(record in sec[0], f"Missing SEC mapping for {name}")
    volumes = [body for _, kind, body in outer if kind == 0x0b]
    require(len(volumes) == 1, "Unexpected houji firmware volumes")
    sections = ffs["sections"]
    guided = dict(sections(volumes[0]))[0x02]
    require(guided[:16] == uuid.UUID("ee4e5898-3914-4259-9d6e-dc7bd79403cf").bytes_le
            and int.from_bytes(guided[16:18], "little") == 24, "Unexpected firmware compression")
    packed = lzma.decompress(guided[20:], format=lzma.FORMAT_ALONE, memlimit=64 * 1024 * 1024)
    volume = dict(sections(packed))[0x17]
    drivers = {}
    cores = []
    for guid, kind, body in ffs["files"](volume):
        require(guid != ffs["UFS_FILE_GUID"], "Unexpected stock UFSDxe in RAM boot image")
        if kind == 0x05:
            cores.append(dict(sections(body))[0x10])
        if kind != 0x07:
            continue
        fields = dict(sections(body))
        name = fields.get(0x15, b"").decode("utf-16-le").rstrip("\0")
        if name in ffs["REQUIRED_PROTOCOLS"] or name in ("DarwinBoot", "HoujiInitrdDxe"):
            require(name not in drivers, f"Duplicate UEFI driver {name} ({guid})")
            drivers[name] = fields
    require(len(cores) == 1, "Missing or duplicate DXE core")
    if b"DEBUG_CLANGPDB" in cores[0]:
        require(b"[HOUJI CLOCK] ready" in cores[0] and b"[HOUJI CLOCK] return" in cores[0],
                "Missing houji clock profile in debug firmware")
    require(drivers.keys() == set(ffs["REQUIRED_PROTOCOLS"]) | {"DarwinBoot", "HoujiInitrdDxe"},
            "Missing required houji UEFI driver")
    darwin = drivers["DarwinBoot"][0x10]
    require(all(key in darwin for key in (b"com.apple.kernel", b" mpss-page=", b"houji-wifi-pcie")),
            "Wrong DarwinBoot in boot.img, expected houji arm64e fileset support")
    # 固件包的 ULogDxe 曾在 DALSys 之前运行，导致 DALModEnv.c:115 断言。
    for name, protocols in ffs["REQUIRED_PROTOCOLS"].items():
        expected = ffs["protocol_depex"](protocols)
        require(drivers[name].get(0x13) == expected, f"Incorrect {name} dependencies in boot.img")


def verify_boot_menu(path, line):
    require([arg for arg in line.split() if arg.startswith("native-ufs-root=")] == ["native-ufs-root=1"],
            "RAM boot requires XNU NativeUfs for the root partition")
    # 直接读最终 Android v0 镜像里的 FAT 卷，避免只验证中间目录而漏掉打包错误。
    with path.open("rb") as image:
        kernel, _, ramdisk, _, second, _, _, page, version = struct.unpack_from("<9I", image.read(44), 8)
        require(version == 0 and page == 2048 and second == 0, "Unexpected houji boot header")
        image.seek(page)
        verify_firmware(image.read(kernel))
    offset = page + (kernel + page - 1) // page * page
    require(offset + ramdisk == path.stat().st_size, "Invalid payload extent")
    raw = subprocess.check_output(
        ["mcopy", "-i", f"{path}@@{offset}", "::/EFI/UniXNU/unixnu.toml", "-"],
        env={**os.environ, "MTOOLS_SKIP_CHECK": "1"},
    )
    menu = tomllib.loads(raw.decode("utf-8"))
    require(menu.get("ui", {}).get("title") == "houji keys-observer v1"
            and menu["boot"]["timeout"] > 0, "Missing houji key reader or boot timeout")
    entries = menu["entry"]
    ids = [e["id"] for e in entries]
    require(menu["boot"]["default"] == "xnu" and ids == ["xnu", "install", "reset", "shutdown"],
            "Wrong default or missing install menu")
    normal, install = entries[:2]
    for entry in (normal, install):
        require(entry["type"] == "xnu" and entry["path"] == "Payloads/kernel.macho"
                and entry["initrd"] == "Payloads/scratch-data.img" and entry["args"] == line,
                "Boot menu and manifest disagree")
    # 日常启动不得重置 Data。安装项只允许在二次确认后追加一次重置参数。
    require("data-reset" not in line and "sheng-data-persist=2" in line.split()
            and not any(k.startswith("confirm") for k in normal), "Unsafe normal boot")
    choices = install.get("confirm_titles")
    require(install.get("confirm", "").strip()
            and isinstance(choices, list) and len(choices) == 1 and choices[0].strip()
            and install.get("confirm_args") == ["data-reset=1"]
            and len((line + " data-reset=1").encode("ascii")) <= 1000, "Unsafe install menu")


def verify(target, out, partition):
    device = Path(__file__).resolve().parents[1]
    profile = "ios-18.6.2-22G100"
    if target == "userdata":
        path = out / "userdata/userdata-root.img"
        report = out / "userdata/userdata-root.json"
        data = json.loads(report.read_text())
        pins = tomllib.loads((device / "profiles/os" / profile / "profile.toml").read_text())["root"]
        require([w["name"] for w in data["windows"]] == ["OS", "SystemOS"], "Missing OS or SystemOS")
        for window in data["windows"]:
            key = window["name"].lower() + "_image_sha256"
            require(window["sha256"] == pins[key], f"Wrong {window['name']} digest")
        # 上游通用报告建议写入 Android userdata，移除不适用的刷写提示。
        data.pop("flash_command", None)
        report.write_text(json.dumps(data, indent=2) + "\n")
        magic = b"SHNGROOT"
        size, digest = data["image_bytes"], data["image_sha256"]
    elif target == "boot":
        path = out / "boot/boot.img"
        data = json.loads((out / "package.manifest.json").read_text())
        require(data["device"] == "houji" and data["os_profile"] == profile, "Wrong device or OS")
        roots = [a for a in data["kernel_command_line"].split() if a.startswith("houji-root-partition=")]
        require(partition in ("ios18", "unixnu") and roots == ["houji-root-partition=" + partition],
                "Wrong root partition")
        require(sha256(out / "runtime/data.dbr") == data["runtime"]["inputs"]["data_ramdisk"],
                "Data seed does not match the manifest")
        magic = b"ANDROID!"
        record = data["outputs"]["boot.img"]
        size, digest = record["bytes"], record["sha256"]
    else:
        raise SystemExit("Choose boot or userdata")
    with path.open("rb") as image:
        require(image.read(8) == magic, f"Invalid {path.name} header")
    require(path.stat().st_size == size and sha256(path) == digest, f"Invalid {path.name} size or digest")
    if target == "boot":
        verify_boot_menu(path, data["kernel_command_line"])
    return f"Verified `{path.name}` · {size:,} bytes · SHA-256 `{digest}`"


if __name__ == "__main__":
    line = verify(sys.argv[1], Path(sys.argv[2]), sys.argv[3])
    print(line)
    if "GITHUB_STEP_SUMMARY" in os.environ:
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as summary:
            print(line, file=summary)
