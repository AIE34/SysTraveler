"""scripts/vm_smoke.py 离线单元测试（仅使用独立临时目录与内存数据，不启动虚拟机）。"""
from __future__ import annotations

import hashlib
import importlib.util
import inspect
import io
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest
import zipfile

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = REPO_ROOT / "src"
SCRIPT_PATH = REPO_ROOT / "scripts" / "vm_smoke.py"


def _load_vm_smoke():
    spec = importlib.util.spec_from_file_location("syst_vm_smoke", SCRIPT_PATH)
    module = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(module)
    return module


def _extract_dir_filenames(iso_bytes: bytes, root_lba: int, *, joliet: bool) -> list[str]:
    sector = iso_bytes[root_lba * 2048 : (root_lba + 1) * 2048]
    names: list[str] = []
    pos = 0
    while pos < len(sector):
        rec_len = sector[pos]
        if rec_len == 0:
            break
        name_len = sector[pos + 32]
        raw_id = sector[pos + 33 : pos + 33 + name_len]
        if raw_id not in (b"\x00", b"\x01"):
            names.append(raw_id.decode("utf-16-be") if joliet else raw_id.decode("ascii"))
        pos += rec_len
    return names


def _extract_yaml_block(text: str, section_key: str) -> str:
    """提取 user-data 中指定节（bootcmd 或 early-commands）下的 YAML literal block 内容。"""
    lines = text.splitlines()
    in_section = False
    block_indent = None
    collected: list[str] = []
    for line in lines:
        if not in_section:
            if line.strip() == f"{section_key}:":
                in_section = True
            continue
        if block_indent is None:
            if line.strip() == "- |":
                block_indent = len(line) - len(line.lstrip()) + 2
            continue
        if line == "":
            collected.append("")
            continue
        current_indent = len(line) - len(line.lstrip())
        if current_indent < block_indent:
            break
        collected.append(line[block_indent:])
    return "\n".join(collected) + "\n"


class TestVmSmoke(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = _load_vm_smoke()

    def test_iso9660_pvd_and_joliet_volume_label_and_sizes(self) -> None:
        files = {
            "meta-data": b"instance-id: systraveler-vm-smoke-run-test-0001\n",
            "user-data": b"#cloud-config\n",
            "vendor-data": b"",
            "syst.pyz": b"PK\x03\x04dummy-zipapp",
            "smoke.py": b"print('ok')\n",
        }
        iso = self.mod.build_iso9660_cidata(files)
        self.assertEqual(len(iso) % 2048, 0)

        pvd = iso[16 * 2048 : 17 * 2048]
        svd = iso[17 * 2048 : 18 * 2048]
        term = iso[18 * 2048 : 19 * 2048]

        # PVD 校验
        self.assertEqual(pvd[0], 1)
        self.assertEqual(pvd[1:6], b"CD001")
        self.assertEqual(pvd[40:72].decode("ascii").rstrip(" "), "CIDATA")
        self.assertEqual(pvd[881], 1)

        # Joliet SVD 校验：卷标 UTF-16BE、转义序列 %/E、扇区长度严格 2048
        self.assertEqual(svd[0], 2)
        self.assertEqual(svd[1:6], b"CD001")
        self.assertEqual(svd[88:91], b"%/E")
        self.assertEqual(svd[40:72].decode("utf-16-be").rstrip(" "), "CIDATA")
        self.assertEqual(svd[881], 1)

        # 奇数长度 37 字节标识符填充后仍保持 2048 字节对齐
        total_sectors_le, total_sectors_be = struct.unpack("<I", svd[80:84])[0], struct.unpack(">I", svd[84:88])[0]
        self.assertEqual(total_sectors_le, total_sectors_be)
        self.assertEqual(total_sectors_le * 2048, len(iso))

        # 卷结束符校验
        self.assertEqual(term[0], 255)
        self.assertEqual(term[1:6], b"CD001")

        # Joliet 根目录必须保留精确小写与连字符文件名
        jol_root_lba = struct.unpack("<I", svd[158:162])[0]
        self.assertEqual(
            sorted(_extract_dir_filenames(iso, jol_root_lba, joliet=True)),
            sorted(files.keys()),
        )

    def test_user_data_yaml_block_and_no_invalid_shell_semicolons(self) -> None:
        run_id = "run-20261224T000000Z-abcd1234"
        user_data = self.mod.build_user_data(run_id)
        runner = self.mod.build_runner_shell_script(run_id)

        self.assertTrue(user_data.startswith("#cloud-config\n"))
        self.assertIn("bootcmd:\n", user_data)
        self.assertIn("autoinstall:\n", user_data)
        self.assertIn("early-commands:\n", user_data)

        # 绝不允许分号拼接生成无效 POSIX shell
        for bad_token in ("then;", "do;", "else;", "fi;", "done;"):
            self.assertNotIn(bad_token, user_data)
            self.assertNotIn(bad_token, runner)

        # 关键安全条件：等待 CIDATA、一次锁、校验 run-id、无盘检查、错误亦关机
        self.assertIn("/dev/disk/by-label/CIDATA", runner)
        self.assertIn("/run/syst-vm-smoke.lock", runner)
        self.assertIn(f"instance-id: systraveler-vm-smoke-{run_id}", runner)
        self.assertIn("/sys/block/*", runner)
        self.assertIn("poweroff -f", runner)
        self.assertIn("trap 'finish_poweroff 1'", runner)

        # bootcmd 与 early-commands 必须嵌入完全一致的脚本内容
        boot_script = _extract_yaml_block(user_data, "bootcmd")
        early_script = _extract_yaml_block(user_data, "early-commands")
        self.assertEqual(boot_script, runner)
        self.assertEqual(early_script, runner)

    def test_guest_smoke_script_compiles_and_has_isolation_guards(self) -> None:
        run_id = "run-20261224T000000Z-1234abcd"
        code = self.mod.build_guest_smoke_script(run_id)
        compile(code, "smoke.py", "exec")

        self.assertIn("check_diskless_vm", code)
        self.assertIn("DISALLOWED_DISK_PREFIXES", code)
        self.assertIn("loop_backing_deleted", code)
        self.assertIn("O_NOCTTY", code)
        self.assertIn("O_NONBLOCK", code)
        self.assertIn("stat.S_ISCHR", code)
        self.assertIn("os.umask(0o077)", code)
        self.assertIn('"type": "part"', code)
        # 串口必须使用 backslashreplace 编码，避免非 ASCII 变成问号
        self.assertIn('encode("ascii", errors="backslashreplace")', code)
        self.assertNotIn('encode("ascii", errors="replace")', code)

    def test_guest_c707_xfs_btrfs_lvm_enhancements(self) -> None:
        run_id = "run-20261224T000000Z-5678ef01"
        code = self.mod.build_guest_smoke_script(run_id)
        compile(code, "smoke.py", "exec")

        # C707-7420 vfat + blkid 实际取证 + C707-7421 ext4 根目录 + 备份/审批/回读
        self.assertIn('vol_id = "C7077420"', code)
        self.assertIn('expected_efi_uuid = "C707-7420"', code)
        self.assertIn('fault_efi_uuid = "C707-7421"', code)
        self.assertIn("read_blkid_uuid", code)
        self.assertIn("SYST-SYNTHETIC-EFI-TEST-FILE-NOT-BOOTABLE", code)
        self.assertIn("c707-root.ext4.raw", code)
        self.assertIn("backup_ok", code)
        self.assertIn("audit_ok", code)
        self.assertIn('return_value="0"', code)
        self.assertIn('return_value="1"', code)
        self.assertIn("repair-cancelled", code)
        self.assertIn("repair-verified", code)

        # XFS / Btrfs verify_direct_target、@ 子卷与写后只读重挂恢复
        self.assertIn("linuxfs.verify_direct_target(xfs_row", code)
        self.assertIn("linuxfs.verify_direct_target(btrfs_row", code)
        self.assertIn('"subvolume", "create"', code)
        self.assertIn("linuxfs.btrfs_mount_kwargs", code)
        self.assertIn("read_after_write", code)
        self.assertIn("read_restored", code)

        # 隔离单盘 loop LVM：严格 filter/global_filter、realpath、--config 合并与 finally 清理
        self.assertIn("lvm_isolated_single_loop", code)
        self.assertIn("global_filter", code)
        self.assertIn("use_devicesfile = 0", code)
        self.assertIn("obtain_device_list_from_udev = 0", code)
        self.assertIn("lv_real = os.path.realpath(lv_path)", code)
        self.assertIn("scoped_lvm_run", code)
        self.assertIn("merged_cfg", code)
        self.assertIn("read_dm_sysfs_state", code)
        self.assertIn("act_src=", code)
        self.assertIn("linuxfs.verify_direct_target(lv_row", code)
        self.assertIn('lvm_tools["lvremove"]', code)
        self.assertIn('lvm_tools["vgremove"]', code)
        self.assertIn('lvm_tools["pvremove"]', code)
        # 所有合成 os-release 必须含 NAME/PRETTY_NAME 以符合 host.release() 最小格式
        self.assertIn('PRETTY_NAME="Ubuntu 24.04.5 LTS"', code)
        self.assertNotIn("'ID=ubuntu\\\\nVERSION_CODENAME=noble\\\\n'", code)

    def test_vmx_uses_forward_slashes_and_disables_devices(self) -> None:
        vmx = self.mod.build_vmx_text(
            run_id="run-20261224T000000Z-deadbeef",
            ubuntu_iso=r"G:\ISO\03-Linux\ubuntu_24.04.5_live_server_amd64.iso",
            cidata_iso=r"C:\Work\.vm-smoke\run-test\cidata.iso",
            serial_log=r"C:\Work\.vm-smoke\run-test\serial.log",
            nvram_path=r"C:\Work\.vm-smoke\run-test\syst-smoke.nvram",
        )
        for key in ("sata0:0.fileName", "sata0:1.fileName", "serial0.fileName", "nvram"):
            matched = [line for line in vmx.splitlines() if line.startswith(f"{key} = ")]
            self.assertEqual(len(matched), 1)
            self.assertNotIn("\\", matched[0], f"{key} 不应包含反斜杠：{matched[0]}")
            self.assertIn("/", matched[0])

        self.assertIn('virtualHW.version = "20"', vmx)
        self.assertIn('uuid.action = "create"', vmx)
        self.assertIn('memsize = "4096"', vmx)
        self.assertIn('ethernet0.present = "FALSE"', vmx)
        self.assertIn('usb.present = "FALSE"', vmx)
        self.assertIn('sharedFolder.maxNum = "0"', vmx)
        self.assertIn('sata0:0.deviceType = "cdrom-image"', vmx)
        self.assertIn('sata0:1.deviceType = "cdrom-image"', vmx)
        self.assertNotIn("sata0:0.readOnly", vmx)
        self.assertNotIn("sata0:1.readOnly", vmx)
        for disk_key in ("scsi0:0", "nvme0:0", "ide0:0", "sata0:2"):
            self.assertNotIn(disk_key, vmx)

    def test_prepare_smoke_bundle_in_tempdir_and_refuses_overwrite(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / ".vm-smoke"
            rid = "run-20261224T000000Z-a1b2c3d4"
            manifest = self.mod.prepare_smoke_bundle(
                smoke_root=root,
                src_dir=SRC_DIR,
                run_id=rid,
            )
            run_dir = Path(manifest["run_dir"])
            self.assertTrue(run_dir.is_dir())
            self.assertTrue((run_dir / "cidata.iso").is_file())
            self.assertTrue((run_dir / "user-data").is_file())
            self.assertTrue((run_dir / "meta-data").is_file())
            self.assertTrue((run_dir / "smoke.py").is_file())
            self.assertTrue((run_dir / "manifest.json").is_file())
            self.assertTrue((run_dir / f"syst-smoke-{rid}.vmx").is_file())

            loaded = json.loads((run_dir / "manifest.json").read_text(encoding="utf-8"))
            iso_bytes = (run_dir / "cidata.iso").read_bytes()
            iso_sha = hashlib.sha256(iso_bytes).hexdigest()
            self.assertEqual(loaded["cidata_sha256"], iso_sha)
            self.assertIn("symlink_tests_zip_sha256", loaded)
            self.assertEqual(len(loaded["symlink_tests_zip_sha256"]), 64)

            # 确认 cidata.iso 的 Joliet 根目录包含 symlink-tests.zip 且仅含预期 6 个固定文件
            svd = iso_bytes[17 * 2048 : 18 * 2048]
            jol_root_lba = struct.unpack("<I", svd[158:162])[0]
            self.assertEqual(
                sorted(_extract_dir_filenames(iso_bytes, jol_root_lba, joliet=True)),
                sorted([
                    "meta-data",
                    "user-data",
                    "vendor-data",
                    "syst.pyz",
                    "smoke.py",
                    self.mod.SYMLINK_TEST_ZIP_NAME,
                ]),
            )

            # 同 run-id 不允许覆盖
            with self.assertRaises(FileExistsError):
                self.mod.prepare_smoke_bundle(smoke_root=root, src_dir=SRC_DIR, run_id=rid)

    def test_symlink_tests_zip_strict_whitelist_and_no_extra_files(self) -> None:
        raw = self.mod.build_symlink_tests_zip_bytes(REPO_ROOT)
        with zipfile.ZipFile(io.BytesIO(raw), "r") as zf:
            names = zf.namelist()
            self.assertEqual(names, list(self.mod.SYMLINK_TEST_WHITELIST))
            self.assertEqual(len(names), 2)
            for rel in self.mod.SYMLINK_TEST_WHITELIST:
                self.assertEqual(zf.read(rel), (REPO_ROOT / rel).read_bytes())

        # 验证缺少白名单文件时拒绝打包
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(FileNotFoundError):
                self.mod.build_symlink_tests_zip_bytes(Path(tmp))

    def test_guest_symlink_unittest_guards_and_skip_not_pass(self) -> None:
        run_id = "run-20261224T000000Z-cafe0001"
        code = self.mod.build_guest_smoke_script(run_id)
        compile(code, "smoke.py", "exec")
        runner = self.mod.build_runner_shell_script(run_id)

        # shell 包装脚本必须复制并传递独立固定名称 zip
        self.assertIn(f'$CIDATA_MNT/{self.mod.SYMLINK_TEST_ZIP_NAME}', runner)
        self.assertIn(f'/tmp/{self.mod.SYMLINK_TEST_ZIP_NAME}', runner)

        # 禁止任意解压，必须严格校验白名单与路径
        self.assertNotIn(".extractall(", code)
        self.assertNotIn(".extract(", code)
        self.assertIn("symlink_zip_whitelist_mismatch", code)
        self.assertIn("symlink_zip_entry_is_symlink", code)

        # 必须仅通过 unittest 精确加载并执行这 3 个测试方法
        for step_name, target_spec, method_name in self.mod.SYMLINK_TEST_TARGETS:
            self.assertIn(step_name, code)
            self.assertIn(target_spec, code)
            self.assertIn(method_name, code)
        self.assertIn("loadTestsFromName", code)
        self.assertIn("ut_data.get(\"skipped\", 0) > 0", code)
        self.assertIn("and not result.skipped", code)
        self.assertIn("tests_run=1 skipped=0 real_linux_symlink=1", code)

    def test_run_id_validation(self) -> None:
        for bad in ("../evil", "a", "bad id", "run/slash"):
            with self.assertRaises(ValueError):
                self.mod.build_runner_shell_script(bad)

    def test_guest_api_signatures_match_src(self) -> None:
        src_str = str(SRC_DIR)
        added = False
        if src_str not in sys.path:
            sys.path.insert(0, src_str)
            added = True
        try:
            import labdisk
            import linuxfs
            import repair
            import treatment

            self.assertIn("mode", inspect.signature(treatment.run).parameters)
            self.assertIn("selected", inspect.signature(treatment.run).parameters)
            self.assertEqual(list(inspect.signature(treatment.check_boot_media).parameters), ["row", "path"])
            self.assertIn("write", inspect.signature(labdisk.partition).parameters)
            self.assertIn("mount_parent", inspect.signature(labdisk.partition).parameters)
            self.assertIn("subvolid", inspect.signature(linuxfs.safe_mount).parameters)
            self.assertIn("mount_parent", inspect.signature(linuxfs.safe_mount).parameters)
            self.assertIn("device", inspect.signature(linuxfs.inspect_xfs).parameters)
            self.assertIn("device", inspect.signature(linuxfs.inspect_btrfs).parameters)
            self.assertIn("run_cmd", inspect.signature(linuxfs.verify_direct_target).parameters)
            self.assertIn("mount_parent", inspect.signature(linuxfs.verify_direct_target).parameters)
            self.assertEqual(list(inspect.signature(linuxfs.btrfs_mount_kwargs).parameters), ["subvol"])
            self.assertEqual(list(inspect.signature(repair.atomic).parameters), ["file", "before", "after"])
        finally:
            if added:
                sys.path.remove(src_str)


if __name__ == "__main__":
    unittest.main()
