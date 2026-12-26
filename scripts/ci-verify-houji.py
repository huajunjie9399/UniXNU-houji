#!/usr/bin/env python3
"""校验 houji 22G100 首次安装镜像，只把文件大小及校验和写入构建摘要。"""
import hashlib
import json
import os
import sys
import tomllib
from pathlib import Path


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def require(condition, message):
    if not condition:
        raise SystemExit(message)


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
    return f"Verified `{path.name}` · {size:,} bytes · SHA-256 `{digest}`"


if __name__ == "__main__":
    line = verify(sys.argv[1], Path(sys.argv[2]), sys.argv[3])
    print(line)
    if "GITHUB_STEP_SUMMARY" in os.environ:
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as summary:
            print(line, file=summary)
