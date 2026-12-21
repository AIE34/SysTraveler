"""在锁定的测试盘或模拟系统上协调迁移与重装，共用镜像准备流程。"""
from datetime import datetime
import getpass
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

import installer
import labdisk as lab
import migrate
import simulation
from labdisk import require
from repair import audit, layout, locked_case, mounted, private_file, sync_directory
from snapshots import fingerprint, stamp


def profile(rows, root):
    return dict(uuid=root["uuid"], partuuid=root["partuuid"].lower(),
                partitions=sorted(r["partuuid"].lower() for r in rows))


def simulated(work, binding, disk, rows, root):
    """普通副本要匹配原分区，重装后的副本按新记录核验，二者的回写权限不同。"""
    require(disk.stat().st_size == binding["size"], "副本容量不匹配")
    marker = work / "installed.json"
    fresh = marker.exists()
    actual = profile(rows, root)
    if fresh:
        saved = json.loads(private_file(marker).read_text())
        require(saved == dict(source=binding["uuid"], system=actual), "新系统身份不符")
    else:
        require(actual == dict(uuid=binding["uuid"], partuuid=binding["partuuid"].lower(),
                               partitions=sorted(p.lower() for p in binding["partitions"])),
                "副本与原盘不匹配")
    return fresh


def inspect(binding, token):
    # 重装会生成新分区标识，不能沿用旧 Ubuntu 测试盘的授权。
    """只接受与用户选择和登记信息一致的设备；新装系统使用独立的分区标识记录。"""
    require(lab.registration() == binding, "登记信息已变化")
    record = lab.LAB / "installed.json"
    if record.exists():
        saved = json.loads(private_file(record).read_text())
        require(isinstance(saved, dict) and saved.get("source") == binding["uuid"]
                and isinstance(saved.get("system"), dict)
                and {"uuid", "partuuid", "partitions"} <= saved["system"].keys(), "安装记录不匹配")
        ids = saved["system"]
        updated = dict(binding, **{k: ids[k] for k in ("uuid", "partuuid", "partitions")})
        return lab.inspect_target(updated, token, installed=True)[0]
    return lab.inspect_target(binding, token)[0]


def record(folder, binding, rows, root):
    with tempfile.NamedTemporaryFile(mode="w", dir=folder, delete=False) as out:
        json.dump(dict(source=binding["uuid"], system=profile(rows, root)), out)
        out.flush()
        os.fsync(out.fileno())
    os.replace(out.name, folder / "installed.json")
    sync_directory(folder)


def selected(select, section, token):
    """先锁定登记盘，再提供每次挂载前都会复核设备的访问函数。"""
    require(sys.stdin.isatty(), "请在终端操作")
    require(section in ("transfer", "install") and token, "请重新选择系统")
    binding = lab.registration()
    with locked_case(lab.LAB):
        row = inspect(binding, token)

        def access(write):
            return lab.partition(inspect(binding, token), write)
        if section == "transfer":
            return transfer(select, lab.LAB, row["disk"], access, (binding, token))
        return reinstall(select, lab.LAB, binding, access, token)


def local_menu(select, work, binding, key):
    """限定到当前模拟目录，避免从副本菜单误入原盘维护路径。"""
    require(key in ("9", "10") and work == lab.LAB / "simulation", "无效的模拟系统操作")
    disk, rows, root = layout(work)
    simulated(work, binding, disk, rows, root)

    def access(write):
        return mounted(disk, root, write)
    if key == "9":
        return transfer(select, work, "模拟系统", access)
    return reinstall(select, work, binding, access)


def store():
    folder = migrate.STORE
    migrate.check_dir(folder.parent)
    folder.mkdir(exist_ok=True, mode=0o700)
    migrate.check_dir(folder)
    require(folder.stat().st_dev == folder.parent.stat().st_dev, "迁移包必须放在救援盘上")
    return folder


def bundles():
    from copies import choices
    return list(reversed(choices(store(), "index.json")))


def summary(index):
    print("  校验通过 · 用户文件", index["home_files"], "份 · 跳过", index["skipped"], "项")
    if not index["home_files"] and index.get("scope", "all") in ("all", "home"):
        print("  未包含用户文件，请检查是否有独立用户分区。")


def export(folder, access, scope="all"):
    dest = store() / datetime.now().strftime("transfer-%Y%m%d-%H%M%S-%f")
    with access(False) as path:
        index = migrate.export(path, dest, scope)
    summary(index)
    print("  保存位置", dest)
    checksum = (dest / "index.json").read_bytes()
    audit(folder, "migration-export", checksum, checksum)
    return dest


def import_data(folder, access, bundle, select, new=False):
    """将完整资料归档到新目录，按需另存一个用户的文件，随后只读重挂并核对内容。"""
    index = migrate.verify(bundle)
    checksum = (bundle / "index.json").read_bytes()
    user = None
    if new and index["home_files"]:
        users = sorted({name.split("/")[1] for name in index["files"] if name.startswith("home/")
                        and len(name.split("/")) >= 3})
        if users:
            user = select("选择要交给 traveler 的个人文件（0 仅归档）",
                          [(name, name) for name in users])
    audit(folder, "migration-import-begin", checksum, checksum)
    with access(True) as path:
        relative = migrate.restore(bundle, path)
        personal = migrate.personal(bundle, path, user) if user else None
    with access(False) as path:
        require(migrate.manifest(path / relative) == index["files"], "导入后校验失败")
        if personal:
            dest, expected = personal
            require(migrate.manifest(path / dest) == expected, "用户文件校验失败")
            print("  个人文件 /" + str(dest))
    audit(folder, "migration-import", checksum, checksum)
    print("  完整归档 /" + str(relative))


def backup(binding, token, folder):
    """从独占读取的目标创建整盘备份，返回写入前复核所需的原盘摘要。"""
    from workspace import clone
    row = inspect(binding, token)
    with simulation.open_target(row) as (fd, size):
        require(size == binding["size"], "容量已变化")
        path = folder / "original.raw"
        digest = clone(fd, size, path)
    sync_directory(folder.parent)
    print("  原盘备份", path, flush=True)
    return digest


def transfer(select, folder, label, access, original=None):
    with locked_case(store()):
        while True:
            action = select("数据迁移 · " + label, [("导出数据", "export"), ("导入数据", "import"),
                                                  ("校验迁移包", "verify")])
            if not action:
                return 0
            if action == "export":
                print("  用户文件和配置可能包含密钥，迁移包保存在救援盘，未加密。")
                scope = select("选择导出内容", [("全部支持的资料", "all"), ("用户文件", "home"),
                                                ("系统配置", "config"), ("软件与服务清单", "software")])
                if scope:
                    export(folder, access, scope)
                continue
            name = select("选择迁移包", bundles())
            if not name:
                continue
            bundle = store() / migrate.safe_name(name)
            summary(migrate.verify(bundle))
            if action == "verify":
                continue
            print("  导入到", label, "的新目录 /srv/syst-recovered-" + name)
            if original:
                if input("  输入 导入 " + label + " 确认，回车取消 > ").strip() != "导入 " + label:
                    continue
                backup(*original, Path(tempfile.mkdtemp(prefix="before-import-", dir=folder)))
            elif input("  [1] 导入   [0] 返回 > ").strip() != "1":
                continue
            import_data(folder, access, bundle, select, (folder / "installed.json").exists())


def commit_disk(binding, token, stage, original):
    """最终确认后比对备份和原盘，整盘回读一致才登记新系统。失败时保留备份。"""
    from workspace import read_disk, replace_bytes
    disk, rows, root = layout(stage)
    expected = fingerprint(disk)
    row = inspect(binding, token)
    print("  将清空", row["disk"], "的所有分区并安装 Debian。断电可能导致无法启动。")
    phrase = "重装 " + row["disk"]
    if input("  输入 " + phrase + " 确认，回车取消 > ").strip() != phrase:
        return 0
    print("  正在复核原盘和备份，请勿断电。", flush=True)
    require(fingerprint(private_file(stage / "original.raw")) == original, "备份校验失败")
    with simulation.open_target(row, write=True) as (fd, size):
        require(size == binding["size"] == disk.stat().st_size and
                read_disk(fd, size) == original, "原盘已变化，停止重装")
        require(inspect(binding, token)["device"] == row["device"], "设备已变化")
        print("  正在写入并回读整盘，请勿断电。", flush=True)
        audit(lab.LAB, "install-begin", original.encode(), expected.encode(), backup=stage.name)
        try:
            replace_bytes(fd, disk, size, expected)
            record(lab.LAB, binding, rows, root)
        except BaseException:
            print("  请勿启动原盘。备份位置", stage / "original.raw")
            raise
    audit(lab.LAB, "install-ok", original.encode(), expected.encode(), backup=stage.name)
    print("  整盘校验通过。请重启并验证新系统。")
    return 11


def build_system(select, stage, iso, password, size, bundle=None):
    """在临时盘上安装并验证启动。如导入资料，还要再次启动验证修改后的镜像。"""
    installer.install(iso, stage, password, size)
    uuid = installer.check_boot(stage)
    disk, rows, root = layout(stage)
    require(root["uuid"] == uuid and disk.stat().st_size == size, "新系统身份异常")
    with locked_case(store()):
        options = bundles()
        if bundle:
            options.sort(key=lambda pair: pair[1] != bundle.name)
        if options:
            name = select("导入到新系统（0 跳过）", options)
            if name:
                print("  仅写入新目录，旧配置不会自动启用。")
                import_data(stage, lambda write: mounted(disk, root, write),
                            store() / migrate.safe_name(name), select, new=True)
                require(installer.check_boot(stage) == uuid, "导入后启动验证失败")
    audit(stage, "verified", installer.SHA512.encode(), uuid.encode())
    return disk, rows, root


def reinstall(select, folder, binding, access, token=None):
    """根据入口区分登记盘与模拟目录。前者必须先备份整盘，后者只交换工作目录。"""
    require(sys.stdin.isatty(), "请在终端确认安装")
    real = token is not None
    size = binding["size"]
    if real:
        require(folder == lab.LAB, "重装目标不匹配")
        row = inspect(binding, token)
        label = row["disk"]
        require(subprocess.check_output(["blockdev", "--getss", label]).strip() == b"512",
                "仅支持 512 字节逻辑扇区")
    else:
        require(folder == lab.LAB / "simulation", "模拟系统目录不匹配")
        label = "模拟系统（原盘不变）"
        previous = stamp(private_file(folder / "disk.raw"))
    print(f"  系统重装 · {label} · {size / 2**30:g} GiB")
    print("  Debian 13.6 amd64 · 离线最小安装 · 自动分区")
    print("  将替换整盘，保留旧盘备份。" if real else "  原模拟系统和快照将保留在旧目录。")
    if input("  [1] 继续   [0] 返回 > ").strip() != "1":
        return 0
    images = lab.LAB.parent / "images"
    migrate.check_dir(images)
    iso = private_file(images / "debian-13.6.0-amd64-netinst.iso")
    installer.media(iso)
    print("  迁移包包含根分区内的用户文件和配置，可能含密钥，未加密。")
    print("  独立用户分区、链接和特殊文件需另行备份。")
    choice = input("  [1] 先导出数据   [2] 跳过   [0] 返回 > ").strip()
    if choice not in ("1", "2"):
        return 0
    bundle = None
    if choice == "1":
        with locked_case(store()):
            bundle = export(folder, access)
            index = migrate.verify(bundle)
            if (not index["home_files"] or index["skipped"]) and input(
                    "  部分资料可能未导出。[1] 仍然继续   [0] 取消 > ").strip() != "1":
                return 0
    password = getpass.getpass("  设置 traveler 密码（至少 12 个字符）> ")
    installer.validate_password(password)
    require(password == getpass.getpass("  再次输入密码 > "), "两次密码不一致")
    require(shutil.disk_usage(lab.LAB).free >= size + 2**30, "救援盘空间不足")
    stage = Path(tempfile.mkdtemp(prefix="preinstall-", dir=lab.LAB))
    print("  本次工作目录", stage, flush=True)
    if real:
        original = backup(binding, token, stage)
        require(shutil.disk_usage(stage).free >= size + 2**30, "已备份，剩余安装空间不足")
    disk, rows, root = build_system(select, stage, iso, password, size, bundle)
    if real:
        return commit_disk(binding, token, stage, original)
    record(stage, binding, rows, root)
    if (folder / ".temporary").exists():
        (stage / ".temporary").touch(mode=0o600)
    old = installer.activate(stage, folder, previous)
    print("  模拟系统已更新，旧系统保存在", old)
    return 0
