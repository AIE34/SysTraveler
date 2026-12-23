"""按需下载本地模型、镜像与工具，并提供受控的驱动加载与包管理器安装引导。"""
import hashlib
import os
from pathlib import Path
import re
import shutil
import ssl
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
from urllib.parse import urlsplit

DEBIAN_SHA512 = ("ce0eeee7b51fdcdbed1e5116668c1fee27e528767bdf488e5f115a67b225e5df"
                 "d0afca1d456aaa9408ceb6b8527521ff7b6b5d62fdbe6f8c5faaf8df56a96292")

CATEGORIES = (
    ("model", "本地模型（GGUF）"),
    ("image", "系统与实验镜像"),
    ("tool", "虚拟启动工具"),
    ("driver", "驱动与固件"),
)

# 与 catalog/sources.json 的 components 保持一致。仅固定了官方/实测摘要的条目允许直接下载。
COMPONENTS = (
    dict(
        id="qwen2.5-1.5b-q4_k_m",
        category="model",
        name="Qwen2.5-1.5B-Instruct (Q4_K_M GGUF)",
        purpose="轻量本地选路与语义分类（本项目唯一已实测本地模型）",
        filename="qwen2.5-1.5b-instruct-q4_k_m.gguf",
        size_bytes=1117320736,
        url="https://huggingface.co/Qwen/Qwen2.5-1.5B-Instruct-GGUF/resolve/main/qwen2.5-1.5b-instruct-q4_k_m.gguf",
        sha256="6a1a2eb6d15622bf3c96857206351ba97e1af16c30d7a74ee38970e434e9407e",
        license="Apache-2.0（Qwen 官方）",
        mode="download",
        guide="国内也可使用魔搭获取：modelscope download --model Qwen/Qwen2.5-1.5B-Instruct-GGUF qwen2.5-1.5b-instruct-q4_k_m.gguf",
    ),
    dict(
        id="qwen3-1.7b-q4_k_m",
        category="model",
        name="Qwen3-1.7B (Q4_K_M GGUF)",
        purpose="轻量中文指令与分类（待实测）",
        license="Apache-2.0",
        mode="guide",
        guide="上游仓库：unsloth/Qwen3-1.7B-GGUF（暂未固定文件摘要，请下载并核对上游哈希后放入独立模型目录）。",
    ),
    dict(
        id="qwen3-4b-2507-q4_k_m",
        category="model",
        name="Qwen3-4B-Instruct-2507 (Q4_K_M GGUF)",
        purpose="中等算力推荐档（待实测）",
        license="Apache-2.0",
        mode="guide",
        guide="上游仓库：unsloth/Qwen3-4B-Instruct-2507-GGUF（暂未固定文件摘要，请下载并核对上游哈希后放入独立模型目录）。",
    ),
    dict(
        id="qwen2.5-3b-q4_k_m",
        category="model",
        name="Qwen2.5-3B-Instruct (Q4_K_M GGUF)",
        purpose="入门至中等算力备选（待实测）",
        license="按上游模型卡许可",
        mode="guide",
        guide="上游仓库：Qwen/Qwen2.5-3B-Instruct-GGUF 或对应社区量化仓库（请核对许可与校验值后再使用）。",
    ),
    dict(
        id="qwen2.5-7b-q4_k_m",
        category="model",
        name="Qwen2.5-7B-Instruct (Q4_K_M GGUF)",
        purpose="大内存或独显推荐档（待实测）",
        license="Apache-2.0",
        mode="guide",
        guide="上游仓库：Qwen/Qwen2.5-7B-Instruct-GGUF 或对应社区量化仓库（请核对显存/内存预算与校验值后再使用）。",
    ),
    dict(
        id="debian-13.6.0-amd64-netinst",
        category="image",
        name="Debian 13.6.0 amd64 netinst ISO",
        purpose="离线重装与空盘安装验证介质",
        filename="debian-13.6.0-amd64-netinst.iso",
        preferred_dir="/var/lib/syst/images",
        url="https://cdimage.debian.org/mirror/cdimage/archive/13.6.0/amd64/iso-cd/debian-13.6.0-amd64-netinst.iso",
        sha512=DEBIAN_SHA512,
        license="按 Debian 官方许可，未随项目分发",
        mode="download",
    ),
    dict(
        id="openeuler-lab-x86_64",
        category="image",
        name="openEuler 24.03 LTS SP3 x86_64 虚拟机镜像",
        purpose="VMware 救援机基础镜像，需另行转换",
        filename="openEuler-24.03-LTS-SP3-x86_64.qcow2.xz",
        url="https://repo.openeuler.org/openEuler-24.03-LTS-SP3/virtual_machine_img/x86_64/openEuler-24.03-LTS-SP3-x86_64.qcow2.xz",
        sha256="fff27c52fd7b9921d46c11215488737162a86e91819de2bf5a75743fabd1291f",
        license="各组件适用各自许可，未随项目分发",
        mode="download",
    ),
    dict(
        id="ubuntu-lab-amd64",
        category="image",
        name="Ubuntu 24.04.5 LTS amd64 测试镜像",
        purpose="VMware 离线定位测试，使用关机后的独立磁盘副本",
        filename="noble-server-cloudimg-amd64.ova",
        url="https://cloud-images.ubuntu.com/noble/20261215/noble-server-cloudimg-amd64.ova",
        sha256="e2e1e8fbd643499f3825a75a7626071cfe935c94ee2c695ca9949ec28a71cf12",
        license="各组件适用各自许可，未随项目分发",
        mode="download",
    ),
    dict(
        id="openeuler-qemu-dnf",
        category="tool",
        name="QEMU 虚拟启动组件（dnf 验签安装）",
        purpose="x86_64 隔离启动与修复复核，推荐由发行版包管理器自动解析依赖并验签",
        packages=("qemu", "qemu-img"),
        license="按发行版包内许可",
        mode="dnf",
    ),
    dict(
        id="openeuler-qemu",
        category="tool",
        name="qemu-8.2.0-58.oe2403sp3.x86_64.rpm",
        purpose="x86_64 虚拟启动主包（离线留档用）",
        filename="qemu-8.2.0-58.oe2403sp3.x86_64.rpm",
        url="https://repo.openeuler.org/openEuler-24.03-LTS-SP3/OS/x86_64/Packages/qemu-8.2.0-58.oe2403sp3.x86_64.rpm",
        sha256="f5e6bc0297aee6c3e10866252185697a54462fbaf897fcf333214c42e17a4e3e",
        license="按发行版包内许可，未随项目分发",
        mode="download",
    ),
    dict(
        id="openeuler-qemu-img",
        category="tool",
        name="qemu-img-8.2.0-58.oe2403sp3.x86_64.rpm",
        purpose="虚拟磁盘工具包（离线留档用）",
        filename="qemu-img-8.2.0-58.oe2403sp3.x86_64.rpm",
        url="https://repo.openeuler.org/openEuler-24.03-LTS-SP3/OS/x86_64/Packages/qemu-img-8.2.0-58.oe2403sp3.x86_64.rpm",
        sha256="553a539736238b4723d588ec4f8fcd89649913146c0a10c7e5d4f5d7154d415f",
        license="按发行版包内许可，未随项目分发",
        mode="download",
    ),
    dict(
        id="local-nic-probe",
        category="driver",
        name="检测并加载本机已有网卡驱动",
        purpose="扫描未绑定的 PCI/USB 网卡并使用系统已有内核模块绑定",
        license="随本机内核分发",
        mode="nic_driver",
    ),
    dict(
        id="openeuler-linux-firmware",
        category="driver",
        name="网卡与无线固件包 linux-firmware（dnf 验签安装）",
        purpose="仅物理机缺少 Wi-Fi/网卡固件时按需安装；VMware 虚拟环境无需安装",
        packages=("linux-firmware",),
        license="按发行版包内固件许可",
        mode="dnf",
    ),
    dict(
        id="gpu-driver-guide",
        category="driver",
        name="GPU 推理驱动说明（按本机硬件判断）",
        purpose="查看当前系统是否需要安装 GPU 计算驱动或 Vulkan 运行时",
        license="仅诊断说明，不自动安装闭源驱动",
        mode="gpu_guide",
    ),
)


class _HttpsOnlyRedirect(urllib.request.HTTPRedirectHandler):
    """只允许 HTTPS 之间跳转，阻止下载过程被降级到明文 HTTP 或本地文件协议。"""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not isinstance(newurl, str) or not newurl.startswith("https://"):
            raise ValueError("拒绝跳转到非 HTTPS 地址")
        if urlsplit(newurl).username is not None:
            raise ValueError("拒绝含凭据的跳转地址")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def expected_digest(item):
    """返回 (算法名, 预期十六进制摘要)。缺少合法摘要的条目禁止自动下载。"""
    for algo, length in (("sha512", 128), ("sha256", 64)):
        value = item.get(algo, "")
        if isinstance(value, str) and re.fullmatch(rf"[0-9a-f]{{{length}}}", value.lower()):
            return algo, value.lower()
    raise ValueError("该条目缺少已固定的校验摘要，禁止直接自动下载")


def verify_file(path, algo, expected):
    hasher = hashlib.new(algo)
    with path.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            hasher.update(chunk)
    return hasher.hexdigest() == expected


def default_dir(item):
    preferred = item.get("preferred_dir")
    if preferred and sys.platform == "linux" and os.geteuid() == 0:
        return Path(preferred)
    if sys.platform == "linux" and os.geteuid() == 0:
        return Path("/var/lib/syst/downloads") / item["category"]
    base = os.environ.get("XDG_DATA_HOME") or os.environ.get("LOCALAPPDATA")
    root = Path(base) if base and Path(base).is_absolute() else Path.home() / ".local/share"
    return root / "syst/downloads" / item["category"]


def validate_item(item):
    url = item.get("url", "")
    parsed = urlsplit(url)
    if (not isinstance(url, str) or not url.startswith("https://") or parsed.scheme != "https"
            or not parsed.hostname or parsed.username is not None):
        raise ValueError("下载地址必须为无凭据的 HTTPS 链接")
    filename = item.get("filename", "")
    if not re.fullmatch(r"[A-Za-z0-9._-]+", filename) or filename in (".", "..") or ".." in filename:
        raise ValueError("目标文件名不合法")
    algo, digest = expected_digest(item)
    return url, filename, algo, digest


def download_file(item, dest_dir, *, progress=None, opener=None):
    """流式下载到临时文件，校验摘要通过后才原子落盘，失败或中断立即清理。"""
    url, filename, algo, digest = validate_item(item)
    dest_dir = Path(dest_dir)
    dest_dir.mkdir(parents=True, exist_ok=True)
    target = dest_dir / filename
    if target.is_symlink():
        raise ValueError("目标路径为符号链接，已拒绝覆盖")
    if target.exists():
        if target.is_file() and verify_file(target, algo, digest):
            return "exists", target
        raise ValueError("目标文件已存在且校验不匹配，请先手动核对或移除")
    need = (item.get("size_bytes") or 0) + 64 * 1024 * 1024
    free = shutil.disk_usage(dest_dir).free
    if free < need:
        raise ValueError(f"磁盘空间不足（需要至少 {need/2**30:.2f} GiB，可用 {free/2**30:.2f} GiB）")
    if opener is None:
        context = ssl.create_default_context()
        opener = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=context), _HttpsOnlyRedirect()
        )
    req = urllib.request.Request(url, headers={"User-Agent": "SysTraveler-Downloader"})
    hasher = hashlib.new(algo)
    tmp_path = None
    try:
        with tempfile.NamedTemporaryFile(dir=dest_dir, prefix=".syst-", suffix=".part", delete=False) as tmp:
            tmp_path = Path(tmp.name)
            with opener.open(req, timeout=30) as resp:
                final_url = resp.geturl() if hasattr(resp, "geturl") else url
                if not str(final_url).startswith("https://"):
                    raise ValueError("响应地址非 HTTPS，已中止")
                total = item.get("size_bytes") or 0
                if not total:
                    header_len = resp.headers.get("Content-Length") if hasattr(resp, "headers") else None
                    if header_len and str(header_len).isdecimal():
                        total = int(header_len)
                done = 0
                while chunk := resp.read(1024 * 1024):
                    tmp.write(chunk)
                    hasher.update(chunk)
                    done += len(chunk)
                    if progress:
                        progress(done, total)
        if hasher.hexdigest() != digest:
            raise ValueError(f"{algo.upper()} 校验未通过，已删除临时文件")
        tmp_path.replace(target)
        tmp_path = None
        return "downloaded", target
    finally:
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)


def install_packages(packages):
    """调用发行版包管理器 dnf 验签安装，禁止关闭 GPG 检查或传入选项参数。"""
    if sys.platform != "linux" or not shutil.which("dnf"):
        print("  当前环境没有 dnf。请使用本机系统包管理器安装：" + " ".join(packages))
        return False
    for pkg in packages:
        if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._+-]{0,63}", pkg):
            raise ValueError("包名不合法")
    cmd = ["dnf", "install", "-y", *packages]
    if os.geteuid():
        cmd = ["/usr/bin/sudo", "--", *cmd]
    print("  将执行：" + " ".join(cmd))
    if input("  [1] 确认联网并验签安装   [0] 取消 > ").strip() != "1":
        return False
    code = subprocess.call(cmd)
    if code != 0:
        print("  包安装未完成，请检查网络、软件源和权限。")
        return False
    print("  安装完成。")
    return True


def show_gpu_guide():
    """根据当前硬件判断驱动需求，避免在虚拟显卡或纯脚本环境下误装闭源驱动。"""
    from host import sense
    info = sense()
    devices = info.get("gpu") or []
    print("  当前驱动判断：")
    if not devices:
        print("  - 未识别到显示设备。脚本模式、联网 API 或 CPU 推理无需额外显卡驱动。")
        return
    for g in devices:
        name = g.get("name") or g.get("vendor") or "显示设备"
        drv = g.get("driver") or "未绑定"
        if g.get("virtual"):
            print(f"  - {name}（驱动 {drv}）：VMware 虚拟环境不需要也不支持安装宿主机 NVIDIA/AMD 计算驱动。")
            print("    如需 GPU 跑本地小模型，请在宿主机运行适配器或将救援盘用于物理机。")
        elif g.get("vendor") == "NVIDIA":
            if g.get("driver") and g.get("vram_mib"):
                print(f"  - {name}（驱动 {drv}，约 {g['vram_mib']/1024:.1f} GiB 显存）：驱动已就绪。")
            else:
                print(f"  - {name}（驱动 {drv}）：物理 NVIDIA 显卡如需 GPU 推理，请按当前内核版本通过发行版仓库或官方安装器配置闭源驱动与 Vulkan/CUDA。")
        elif g.get("vendor") == "AMD":
            print(f"  - {name}（驱动 {drv}）：通常使用内核自带 amdgpu 与 Mesa Vulkan，仅在缺少固件时安装 linux-firmware。")
        else:
            print(f"  - {name}（驱动 {drv}）：一般无需额外计算驱动。")
    print("  提示：脚本模式与联网 API 模式均不需要 GPU 驱动。")


def _progress_printer(done, total):
    if total:
        pct = min(100, int(done * 100 / total))
        print(f"\r  下载进度 · {done/2**20:.1f} / {total/2**20:.1f} MiB ({pct}%)", end="", flush=True)
    else:
        print(f"\r  下载进度 · {done/2**20:.1f} MiB", end="", flush=True)


def handle_item(item, select):
    print(f"\n  {item['name']}")
    print("  用途 · " + item["purpose"])
    print("  许可 · " + item["license"])
    if item.get("guide"):
        print("  说明 · " + item["guide"])
    mode = item["mode"]
    if mode == "nic_driver":
        from net_menu import setup_driver
        setup_driver(select)
        return
    if mode == "gpu_guide":
        show_gpu_guide()
        return
    if mode == "dnf":
        install_packages(item["packages"])
        return
    if mode == "guide":
        print("  该项尚未固定官方校验摘要，暂不提供自动下载。")
        return
    dest = default_dir(item)
    algo, digest = expected_digest(item)
    size_hint = f"约 {item['size_bytes']/2**30:.2f} GiB" if item.get("size_bytes") else "以服务端为准"
    print(f"  大小 · {size_hint}   校验 · {algo.upper()} {digest[:16]}…")
    print(f"  默认保存 · {dest / item['filename']}")
    custom = input("  修改保存目录（直接回车使用默认路径）> ").strip()
    if custom:
        dest = Path(custom).expanduser()
    if input("  [1] 开始联网下载并校验   [0] 取消 > ").strip() != "1":
        return
    try:
        status, target = download_file(item, dest, progress=_progress_printer)
        print()
        if status == "exists":
            print("  文件已存在且校验通过 · " + str(target))
        else:
            print("  下载并校验通过 · " + str(target))
        if item["id"] == "debian-13.6.0-amd64-netinst" and target.parent != Path("/var/lib/syst/images"):
            print("  提示：Linux 安装功能默认读取 /var/lib/syst/images/debian-13.6.0-amd64-netinst.iso。")
    except (OSError, ValueError, urllib.error.URLError, KeyboardInterrupt) as exc:
        print("\n  下载未完成：" + (str(exc) or "已取消"))


def menu(select):
    """按类别浏览和获取可选依赖，默认不联网、不自动安装。"""
    while True:
        category = select("下载依赖（仅联网时按需获取）", [(label, key) for key, label in CATEGORIES])
        if not category:
            return
        while True:
            rows = [item for item in COMPONENTS if item["category"] == category]
            tag_map = {"download": "可下载校验", "dnf": "包管理器", "guide": "仅说明",
                       "nic_driver": "本机模块", "gpu_guide": "硬件说明"}
            picked = select(
                dict(CATEGORIES)[category],
                [(f"{item['name']}  [{tag_map[item['mode']]}]", item) for item in rows],
            )
            if not picked:
                break
            handle_item(picked, select)
