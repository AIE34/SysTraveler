"""scripts/efi_coldboot.py 离线单元测试（仅在独立临时目录与内存中验证，不操作真实设备或启动虚拟机）。"""
from __future__ import annotations

import hashlib
import importlib.util
import inspect
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = REPO_ROOT / "src"
SCRIPT_PATH = REPO_ROOT / "scripts" / "efi_coldboot.py"


def _load_efi_coldboot():
    spec = importlib.util.spec_from_file_location("syst_efi_coldboot", SCRIPT_PATH)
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


class TestEfiColdboot(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = _load_efi_coldboot()

    def test_sentinel_offsets_avoid_gpt_and_partitions(self) -> None:
        disk_bytes = 512 * 1024 * 1024
        head_off, tail_off = self.mod.sentinel_offsets(disk_bytes)
        # 主 GPT 占用 LBA 0..33，首分区从 LBA 2048 开始
        self.assertGreater(head_off, 34 * 512)
        self.assertLess(head_off + self.mod.SENTINEL_BYTES, 2048 * 512)
        # 末分区在 total_sectors - 2048 结束，备份 GPT 占用最后 33 扇区
        self.assertGreater(tail_off, disk_bytes - 2048 * 512)
        self.assertLess(tail_off + self.mod.SENTINEL_BYTES, disk_bytes - 33 * 512)

    def test_sentinel_roundtrip_and_tamper_rejection(self) -> None:
        rid = "cb-20261224T000000Z-a1b2c3d4"
        serial = "SYST-CB-0123456789AB"
        disk_bytes = 4 * 1024 * 1024
        head_off, tail_off = self.mod.sentinel_offsets(disk_bytes)
        block = self.mod.build_sentinel_block(
            role="tail",
            run_id=rid,
            serial=serial,
            disk_size_bytes=disk_bytes,
            offset=tail_off,
            nonce="deadbeef",
        )
        self.assertEqual(len(block), 512)
        parsed = self.mod.parse_and_verify_sentinel(
            block,
            expected_role="tail",
            expected_run_id=rid,
            expected_serial=serial,
            expected_disk_bytes=disk_bytes,
            expected_offset=tail_off,
            expected_nonce="deadbeef",
        )
        self.assertEqual(parsed["run_id"], rid)
        self.assertEqual(parsed["serial"], serial)

        # 拒绝 run-id、序列号、角色、偏移、容量、nonce 不匹配
        with self.assertRaises(ValueError):
            self.mod.parse_and_verify_sentinel(
                block, expected_role="head", expected_run_id=rid,
                expected_serial=serial, expected_disk_bytes=disk_bytes, expected_offset=tail_off,
            )
        with self.assertRaises(ValueError):
            self.mod.parse_and_verify_sentinel(
                block, expected_role="tail", expected_run_id="cb-20261224T000000Z-00000000",
                expected_serial=serial, expected_disk_bytes=disk_bytes, expected_offset=tail_off,
            )
        with self.assertRaises(ValueError):
            self.mod.parse_and_verify_sentinel(
                block, expected_role="tail", expected_run_id=rid,
                expected_serial="SYST-CB-FFFFFFFFFFFF", expected_disk_bytes=disk_bytes, expected_offset=tail_off,
            )
        with self.assertRaises(ValueError):
            self.mod.parse_and_verify_sentinel(
                block, expected_role="tail", expected_run_id=rid,
                expected_serial=serial, expected_disk_bytes=disk_bytes, expected_offset=head_off,
            )
        with self.assertRaises(ValueError):
            self.mod.parse_and_verify_sentinel(
                block, expected_role="tail", expected_run_id=rid,
                expected_serial=serial, expected_disk_bytes=disk_bytes, expected_offset=tail_off,
                expected_nonce="wrong",
            )
        # 拒绝篡改 SHA-256
        tampered = bytearray(block)
        tampered[2] ^= 0x01
        with self.assertRaises((ValueError, json.JSONDecodeError)):
            self.mod.parse_and_verify_sentinel(
                bytes(tampered), expected_role="tail", expected_run_id=rid,
                expected_serial=serial, expected_disk_bytes=disk_bytes, expected_offset=tail_off,
            )

    def test_monolithic_flat_descriptor_and_path_validation(self) -> None:
        desc = self.mod.build_monolithic_flat_descriptor(
            flat_filename="efi-test-disk-flat.vmdk",
            disk_size_bytes=4 * 1024 * 1024,
            cid_hex="abcdef01",
        )
        self.assertIn('createType="monolithicFlat"', desc)
        self.assertIn('RW 8192 FLAT "efi-test-disk-flat.vmdk" 0', desc)
        self.assertIn("CID=abcdef01", desc)
        self.assertIn('ddb.virtualHWVersion = "20"', desc)

        for bad_name in ("../escape.vmdk", "sub/disk.vmdk", "C:\\disk.vmdk"):
            with self.assertRaises(ValueError):
                self.mod.build_monolithic_flat_descriptor(
                    flat_filename=bad_name, disk_size_bytes=4 * 1024 * 1024
                )

    def test_create_marked_flat_disk_and_refuse_overwrite(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            run_dir = Path(tmp)
            rid = "cb-20261224T000000Z-11223344"
            serial = "SYST-CB-AABBCCDDEEFF"
            info = self.mod.create_marked_flat_disk(
                run_dir=run_dir,
                run_id=rid,
                serial=serial,
                disk_size_mib=4,
            )
            flat_path = Path(str(info["flat"]))
            vmdk_path = Path(str(info["vmdk"]))
            self.assertTrue(flat_path.is_file())
            self.assertTrue(vmdk_path.is_file())
            self.assertEqual(flat_path.stat().st_size, 4 * 1024 * 1024)

            # 独立回读验证头尾双哨兵
            verified = self.mod.verify_marked_flat_disk(
                flat_path=flat_path,
                expected_run_id=rid,
                expected_serial=serial,
                expected_disk_bytes=4 * 1024 * 1024,
                expected_head_nonce=str(info["head_nonce"]),
                expected_tail_nonce=str(info["tail_nonce"]),
            )
            self.assertEqual(verified["head"]["role"], "head")
            self.assertEqual(verified["tail"]["role"], "tail")

            # 拒绝覆盖已存在文件
            with self.assertRaises(FileExistsError):
                self.mod.create_marked_flat_disk(
                    run_dir=run_dir,
                    run_id=rid,
                    serial=serial,
                    disk_size_mib=4,
                )

            # 破坏尾部哨兵后必须拒绝校验
            with flat_path.open("r+b") as fp:
                fp.seek(int(info["tail_offset"]))
                fp.write(b"\x00" * 512)
            with self.assertRaises(ValueError):
                self.mod.verify_marked_flat_disk(
                    flat_path=flat_path,
                    expected_run_id=rid,
                    expected_serial=serial,
                    expected_disk_bytes=4 * 1024 * 1024,
                )

    def test_four_stage_vmx_isolation_and_boot_order(self) -> None:
        rid = "cb-20261224T000000Z-55667788"
        vmdk = r"C:\Work\.vm-smoke\cb\efi-test-disk.vmdk"
        ubuntu_iso = r"G:\ISO\03-Linux\ubuntu_24.04.5_live_server_amd64.iso"

        for stage in ("factory", "rescue"):
            vmx = self.mod.build_stage_vmx_text(
                stage=stage,
                run_id=rid,
                vmdk_path=vmdk,
                serial_log=rf"C:\Work\.vm-smoke\cb\serial-{stage}.log",
                nvram_path=rf"C:\Work\.vm-smoke\cb\nvram-{stage}.nvram",
                ubuntu_iso=ubuntu_iso,
                cidata_iso=rf"C:\Work\.vm-smoke\cb\cidata-{stage}.iso",
            )
            self.assertIn('bios.bootOrder = "cdrom"', vmx)
            self.assertIn('sata0:0.deviceType = "cdrom-image"', vmx)
            self.assertIn('sata0:1.deviceType = "cdrom-image"', vmx)
            self.assertIn('sata0:2.deviceType = "disk"', vmx)
            self.assertIn('ethernet0.present = "FALSE"', vmx)
            self.assertIn('usb.present = "FALSE"', vmx)
            self.assertIn('sharedFolder.maxNum = "0"', vmx)
            for line in vmx.splitlines():
                if ".fileName = " in line or line.startswith("nvram = "):
                    self.assertNotIn("\\", line)

        for stage in ("broken", "repaired"):
            vmx = self.mod.build_stage_vmx_text(
                stage=stage,
                run_id=rid,
                vmdk_path=vmdk,
                serial_log=rf"C:\Work\.vm-smoke\cb\serial-{stage}.log",
                nvram_path=rf"C:\Work\.vm-smoke\cb\nvram-{stage}.nvram",
            )
            self.assertIn('bios.bootOrder = "hdd"', vmx)
            self.assertNotIn("sata0:0", vmx)
            self.assertNotIn("sata0:1", vmx)
            self.assertIn('sata0:2.deviceType = "disk"', vmx)
            self.assertIn('ethernet0.present = "FALSE"', vmx)
            self.assertIn('sharedFolder.maxNum = "0"', vmx)

    def test_guest_scripts_compile_and_enforce_guards_without_faking(self) -> None:
        rid = "cb-20261224T000000Z-99aabbcc"
        serial = "SYST-CB-112233445566"
        disk_bytes = 512 * 1024 * 1024
        head_off, tail_off = self.mod.sentinel_offsets(disk_bytes)

        factory_code = self.mod.build_factory_guest_script(
            run_id=rid, serial=serial, disk_size_bytes=disk_bytes,
            head_offset=head_off, tail_offset=tail_off,
            head_nonce="h1", tail_nonce="t1",
        )
        rescue_code = self.mod.build_rescue_guest_script(
            run_id=rid, serial=serial, disk_size_bytes=disk_bytes,
            head_offset=head_off, tail_offset=tail_off,
            head_nonce="h1", tail_nonce="t1",
        )
        compile(factory_code, "factory.py", "exec")
        compile(rescue_code, "rescue.py", "exec")

        for code in (factory_code, rescue_code):
            self.assertIn("verify_vmware_env", code)
            self.assertIn("verify_meta_run_id", code)
            self.assertIn("select_verified_unique_disk", code)
            self.assertIn("refuse_non_unique_disks", code)
            self.assertIn("refuse_size_mismatch", code)
            self.assertIn("verify_disk_sentinels", code)
            self.assertIn("os.umask(0o077)", code)

        # factory: 真实 EFI C707-7420、fstab 错 C707-7421、kmod/ldd/util-linux、真实 mount -a + findmnt + blkid
        self.assertIn("C7077420", factory_code)
        self.assertIn("C707-7420", factory_code)
        self.assertIn("C707-7421", factory_code)
        self.assertIn("modprobe", factory_code)
        self.assertIn("--show-depends", factory_code)
        self.assertIn("ldd", factory_code)
        self.assertIn("kmod", factory_code)
        self.assertIn("insmod", factory_code)
        self.assertIn("findfs", factory_code)
        self.assertIn("blkid -U", factory_code)
        self.assertIn("findmnt", factory_code)
        self.assertIn("switch_root", factory_code)
        self.assertIn("mount -a", factory_code)
        self.assertIn("poweroff_safe", factory_code)
        self.assertIn("coldboot-modules.list", factory_code)
        self.assertIn("SYST_COLDBOOT_REAL_MOUNT_VERIFIED", factory_code)
        self.assertNotIn(" login:", factory_code)
        self.assertNotIn("__GUARD_CODE__", factory_code)
        self.assertNotIn("__STAGE_REPR__", factory_code)
        # 确认 ESP 三处与根分区 GRUB 配置路径齐备
        self.assertIn('efi_mnt / "boot" / "grub" / "grub.cfg"', factory_code)
        self.assertIn('efi_mnt / "EFI" / "BOOT" / "grub.cfg"', factory_code)
        self.assertIn('efi_mnt / "EFI" / "ubuntu" / "grub.cfg"', factory_code)
        self.assertIn('root_mnt / "boot" / "grub" / "grub.cfg"', factory_code)

        # rescue: 真实调用 labdisk.direct_target/direct_repair（先取消再审批）并校验备份、审计与尾哨兵
        self.assertIn("geteuid", rescue_code)
        self.assertIn("import_service_deps", rescue_code)
        self.assertIn("labdisk.direct_target", rescue_code)
        self.assertIn("labdisk.direct_repair", rescue_code)
        self.assertIn("direct_repair_cancel", rescue_code)
        self.assertIn("direct_repair_apply", rescue_code)
        self.assertIn("verify_audit_events", rescue_code)
        self.assertIn("repair-cancelled", rescue_code)
        self.assertIn("repair-verified", rescue_code)
        self.assertIn("guard_and_tail_sentinel", rescue_code)
        self.assertNotIn("__GUARD_CODE__", rescue_code)
        self.assertNotIn("__RUN_ID_REPR__", rescue_code)

    def test_factory_cpio_ldd_grub_and_init_helpers(self) -> None:
        import gzip
        import os
        import stat

        rid = "cb-20261224T000000Z-1234abcd"
        serial = "SYST-CB-1234567890AB"
        disk_bytes = 512 * 1024 * 1024
        head_off, tail_off = self.mod.sentinel_offsets(disk_bytes)
        factory_code = self.mod.build_factory_guest_script(
            run_id=rid, serial=serial, disk_size_bytes=disk_bytes,
            head_offset=head_off, tail_offset=tail_off,
            head_nonce="h1", tail_nonce="t1",
        )
        ns: dict = {}
        exec(compile(factory_code, "factory.py", "exec"), ns)

        # 1. 验证 ldd 输出解析（含 libzstd、libblkid、libmount 与动态链接器）
        sample_ldd = "\n".join([
            "        linux-vdso.so.1 (0x00007ffc12345000)",
            "        libzstd.so.1 => /lib/x86_64-linux-gnu/libzstd.so.1 (0x00007f0000010000)",
            "        libblkid.so.1 => /lib/x86_64-linux-gnu/libblkid.so.1 (0x00007f0000020000)",
            "        libmount.so.1 => /lib/x86_64-linux-gnu/libmount.so.1 (0x00007f0000030000)",
            "        /lib64/ld-linux-x86-64.so.2 (0x00007f0000040000)",
            "        libmissing.so.9 => not found",
        ])
        parsed_libs = ns["_parse_ldd_paths"](sample_ldd)
        self.assertEqual(
            parsed_libs,
            [
                "/lib/x86_64-linux-gnu/libzstd.so.1",
                "/lib/x86_64-linux-gnu/libblkid.so.1",
                "/lib/x86_64-linux-gnu/libmount.so.1",
                "/lib64/ld-linux-x86-64.so.2",
            ],
        )

        # 2. 验证 GRUB 配置包含串口、panic 超时且无 quiet
        grub_cfg = ns["build_grub_cfg"]("11112222-3333-4444-5555-666677778888")
        self.assertIn("serial --unit=0 --speed=115200", grub_cfg)
        self.assertIn("console=ttyS0,115200", grub_cfg)
        self.assertIn("panic=5", grub_cfg)
        self.assertNotIn("quiet", grub_cfg)
        self.assertIn("11112222-3333-4444-5555-666677778888", grub_cfg)

        # 3. 验证 initramfs /init 与 root /sbin/init 脚本无残留占位符与虚假登录提示
        initrd_init = ns["build_initramfs_init"]("11112222-3333-4444-5555-666677778888")
        self.assertTrue(initrd_init.startswith("#!/bin/sh\n"))
        self.assertNotIn("__ROOT_UUID__", initrd_init)
        self.assertIn("11112222-3333-4444-5555-666677778888", initrd_init)
        self.assertIn("findfs", initrd_init)
        self.assertIn("blkid -U", initrd_init)
        self.assertIn("insmod", initrd_init)
        self.assertIn("switch_root", initrd_init)
        self.assertIn("poweroff_safe", initrd_init)

        root_init = ns["MINIMAL_ROOT_INIT"]
        self.assertTrue(root_init.startswith("#!/bin/sh\n"))
        self.assertIn("mount -a", root_init)
        self.assertIn("findmnt", root_init)
        self.assertIn("FINDMNT_LINE=$(findmnt -n -o SOURCE,FSTYPE,UUID /boot/efi 2>/dev/null)", root_init)
        self.assertNotIn("findmnt -n -o SOURCE,FSTYPE,UUID /boot/efi 2>/dev/null || true", root_init)
        self.assertIn('EXPECTED_EFI_UUID="C707-7420"', root_init)
        self.assertIn('"$EFI_UUID_UPPER" = "$EXPECTED_EFI_UUID_UPPER"', root_init)
        self.assertIn("blkid -s UUID -o value", root_init)
        self.assertIn("poweroff_safe", root_init)
        self.assertNotIn(" login:", root_init)

        # 3b. 验证 EFI 拷贝不使用 copy2（避免在 vfat 上调用 copystat）
        self.assertIn("shutil.copyfile", factory_code)
        self.assertIn("locate_live_iso_media", factory_code)
        self.assertIn("extract_efi_from_image", factory_code)
        self.assertIn("verify_cpio_newc_image", factory_code)
        self.assertIn("find_missing_core_modules", factory_code)

        # 4. 在独立临时目录验证 cpio newc + gzip 打包与逐条回读
        with tempfile.TemporaryDirectory() as tmp:
            staging = Path(tmp) / "staging"
            (staging / "lib" / "modules" / "6.8.0" / "kernel" / "drivers" / "ata").mkdir(parents=True)
            (staging / "sbin").mkdir(parents=True)
            init_file = staging / "init"
            init_file.write_text(initrd_init, encoding="utf-8", newline="\n")
            os.chmod(init_file, 0o755)
            mod_file = staging / "lib" / "modules" / "6.8.0" / "kernel" / "drivers" / "ata" / "ahci.ko.zst"
            mod_file.write_bytes(b"FAKE-ZST-KO-PAYLOAD")
            out_img = Path(tmp) / "initramfs-test.img"
            count, size_bytes = ns["build_cpio_newc_from_dir"](staging, out_img)
            self.assertGreater(count, 0)
            self.assertGreater(size_bytes, 0)

            raw_cpio = gzip.decompress(out_img.read_bytes())
            self.assertEqual(len(raw_cpio) % 512, 0)
            entries: dict[str, tuple[int, bytes]] = {}
            pos = 0
            while pos + 110 <= len(raw_cpio):
                magic = raw_cpio[pos : pos + 6]
                self.assertEqual(magic, b"070701")
                mode = int(raw_cpio[pos + 14 : pos + 22], 16)
                filesize = int(raw_cpio[pos + 54 : pos + 62], 16)
                namesize = int(raw_cpio[pos + 94 : pos + 102], 16)
                pos += 110
                name = raw_cpio[pos : pos + namesize - 1].decode("utf-8")
                pos += namesize
                pos += (4 - (pos % 4)) % 4
                data = raw_cpio[pos : pos + filesize]
                pos += filesize
                pos += (4 - (pos % 4)) % 4
                if name == "TRAILER!!!":
                    break
                entries[name] = (mode, data)

            self.assertIn("init", entries)
            self.assertEqual(entries["init"][0] & 0o111, 0o111)
            self.assertTrue(stat.S_ISREG(entries["init"][0]))
            self.assertIn("lib/modules/6.8.0/kernel/drivers/ata/ahci.ko.zst", entries)
            self.assertEqual(
                entries["lib/modules/6.8.0/kernel/drivers/ata/ahci.ko.zst"][1],
                b"FAKE-ZST-KO-PAYLOAD",
            )

    def test_factory_ci_iso_lookup_copyfile_modules_and_cpio_verify(self) -> None:
        from types import SimpleNamespace
        from unittest.mock import patch

        rid = "cb-20261224T000000Z-5678abcd"
        serial = "SYST-CB-ABCDEF012345"
        disk_bytes = 512 * 1024 * 1024
        head_off, tail_off = self.mod.sentinel_offsets(disk_bytes)
        factory_code = self.mod.build_factory_guest_script(
            run_id=rid, serial=serial, disk_size_bytes=disk_bytes,
            head_offset=head_off, tail_offset=tail_off,
            head_nonce="h1", tail_nonce="t1",
        )
        ns: dict = {}
        exec(compile(factory_code, "factory.py", "exec"), ns)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            # 1. 小写 EFI/boot/bootx64.efi 与 efi/ubuntu/grubx64.efi 逐级不区分大小写查找
            iso_lower = root / "iso_lower"
            (iso_lower / "EFI" / "boot").mkdir(parents=True)
            (iso_lower / "EFI" / "boot" / "bootx64.efi").write_bytes(b"SHIM-X64")
            (iso_lower / "EFI" / "boot" / "grubx64.efi").write_bytes(b"GRUB-X64")
            (iso_lower / "efi" / "ubuntu").mkdir(parents=True)
            (iso_lower / "efi" / "ubuntu" / "grub.cfg").write_text("dummy\n", encoding="utf-8")
            (iso_lower / "casper").mkdir(parents=True)
            (iso_lower / "casper" / "vmlinuz").write_bytes(b"KERNEL")

            self.assertEqual(
                ns["find_path_ci"](iso_lower, "EFI", "BOOT", "BOOTX64.EFI"),
                iso_lower / "EFI" / "boot" / "bootx64.efi",
            )
            info = ns["locate_live_iso_media"](
                candidates=(root / "missing", iso_lower),
                mounts_path=str(root / "no-mounts"),
                allow_sr_mount=False,
            )
            self.assertEqual(info["mount"], iso_lower)
            self.assertEqual(info["efi_boot_dir"], iso_lower / "EFI" / "boot")
            self.assertIsNone(info["temp_mount"])

            # 2. copy_efi_tree 仅调用 copyfile，绝不调用 copy2/copystat
            dst_efi = root / "dst_efi"
            with patch("shutil.copy2", side_effect=AssertionError("不得在 vfat 上调用 copy2")):
                copied = ns["copy_efi_tree"](iso_lower, info["efi_boot_dir"], dst_efi)
            self.assertEqual(copied, ["bootx64.efi", "grubx64.efi"])
            self.assertEqual((dst_efi / "bootx64.efi").read_bytes(), b"SHIM-X64")

            # 3. /proc/mounts iso9660 解析（含空格八进制转义）
            mounts_file = root / "proc_mounts"
            iso_space = root / "iso space"
            (iso_space / "efi" / "boot").mkdir(parents=True)
            (iso_space / "efi" / "boot" / "bootx64.efi").write_bytes(b"SHIM2")
            (iso_space / "casper").mkdir(parents=True)
            (iso_space / "casper" / "vmlinuz").write_bytes(b"K2")
            escaped_path = iso_space.as_posix().replace(" ", r"\040")
            mounts_file.write_text(
                f"/dev/sr0 {escaped_path} iso9660 ro,relatime 0 0\n",
                encoding="utf-8",
            )
            parsed_mounts = ns["parse_proc_mounts_iso9660"](str(mounts_file))
            self.assertEqual(parsed_mounts, [iso_space])
            info_mnt = ns["locate_live_iso_media"](
                candidates=(root / "missing",),
                mounts_path=str(mounts_file),
                allow_sr_mount=False,
            )
            self.assertEqual(info_mnt["mount"], iso_space)

            # 4. EFI 分区镜像兜底识别与 extract_efi_from_image 只读挂载/卸载清理
            iso_img = root / "iso_img"
            (iso_img / "boot" / "grub").mkdir(parents=True)
            (iso_img / "boot" / "grub" / "efi.img").write_bytes(b"FAKE-FAT")
            (iso_img / "casper").mkdir(parents=True)
            (iso_img / "casper" / "vmlinuz").write_bytes(b"K3")
            info_img = ns["locate_live_iso_media"](
                candidates=(iso_img,),
                mounts_path=str(root / "no-mounts"),
                allow_sr_mount=False,
            )
            self.assertIsNone(info_img["efi_boot_dir"])
            self.assertEqual(info_img["efi_img"], iso_img / "boot" / "grub" / "efi.img")

            recorded_cmds: list[list[str]] = []

            def fake_run(cmd, **_kw):
                recorded_cmds.append(list(cmd))
                if cmd[0] == "mount":
                    mnt = Path(cmd[-1])
                    (mnt / "EFI" / "boot").mkdir(parents=True, exist_ok=True)
                    (mnt / "EFI" / "boot" / "bootx64.efi").write_bytes(b"IMG-SHIM")
                return SimpleNamespace(returncode=0, stdout="", stderr="")

            ib, iu = ns["extract_efi_from_image"](
                info_img["efi_img"],
                root / "out_boot",
                root / "out_ubuntu",
                run_fn=fake_run,
                tmp_dir=str(root),
            )
            self.assertEqual(ib, ["bootx64.efi"])
            self.assertEqual(iu, [])
            self.assertEqual(recorded_cmds[0][:3], ["mount", "-t", "vfat"])
            self.assertEqual(recorded_cmds[-1][0], "umount")

            # 5. 定位失败时显式输出诊断信息
            emitted_diags: list[str] = []
            with self.assertRaises(RuntimeError) as ctx:
                ns["locate_live_iso_media"](
                    candidates=(root / "nope",),
                    mounts_path=str(root / "no-mounts"),
                    allow_sr_mount=False,
                    diag_fn=emitted_diags.append,
                )
            self.assertIn("live_iso_boot_media_not_found:", str(ctx.exception))
            self.assertTrue(emitted_diags)
            self.assertIn("nope", emitted_diags[0])

            # 6. 内核模块缺失核对与 cpio 归档损坏核对
            self.assertEqual(
                ns["find_missing_core_modules"](
                    ["/lib/modules/6.8.0/kernel/drivers/ata/ahci.ko.zst",
                     "/lib/modules/6.8.0/kernel/fs/ext4/ext4.ko.zst"],
                    ["kernel/drivers/scsi/sd_mod.ko"],
                ),
                ["vfat"],
            )
            self.assertEqual(
                ns["find_missing_core_modules"](
                    ["/lib/modules/6.8.0/kernel/drivers/ata/ahci.ko.zst",
                     "/lib/modules/6.8.0/kernel/fs/ext4/ext4.ko.zst",
                     "/lib/modules/6.8.0/kernel/fs/fat/vfat.ko.xz"],
                    ["kernel/drivers/scsi/sd_mod.ko"],
                ),
                [],
            )

            staging = root / "cpio_stage"
            (staging / "bin").mkdir(parents=True)
            (staging / "etc").mkdir(parents=True)
            (staging / "init").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            (staging / "bin" / "busybox").write_bytes(b"BB")
            (staging / "etc" / "coldboot-modules.list").write_text("", encoding="utf-8")
            good_img = root / "good.img"
            ns["build_cpio_newc_from_dir"](staging, good_img)
            cnt, raw_len = ns["verify_cpio_newc_image"](good_img)
            self.assertGreaterEqual(cnt, 3)
            self.assertEqual(raw_len % 512, 0)

            bad_img = root / "bad.img"
            bad_img.write_bytes(b"NOT-GZIP")
            with self.assertRaises(RuntimeError) as bad_ctx:
                ns["verify_cpio_newc_image"](bad_img)
            self.assertIn("initramfs_gzip_corrupt", str(bad_ctx.exception))

    def test_stage_runner_shell_has_timeout_and_guards(self) -> None:
        rid = "cb-20261224T000000Z-55aa66bb"
        for stage, script in (("factory", "factory.py"), ("rescue", "rescue.py")):
            shell = self.mod.build_stage_runner_shell(stage, rid, script)
            self.assertIn("timeout 300 python3", shell)
            self.assertIn(f"SYST_CB_EARLY_BEGIN stage={stage} run={rid}", shell)
            self.assertIn(f"SYST_CB_EARLY_DONE stage={stage}", shell)
            self.assertIn("finish_poweroff", shell)
            self.assertIn("run_id_mismatch", shell)

    def test_prepare_coldboot_bundle_in_tempdir_and_refuses_overwrite(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / ".vm-smoke"
            rid = "cb-20261224T000000Z-deadbeef"
            manifest = self.mod.prepare_coldboot_bundle(
                smoke_root=root,
                src_dir=SRC_DIR,
                run_id=rid,
                disk_size_mib=4,
            )
            run_dir = Path(str(manifest["run_dir"]))
            self.assertTrue(run_dir.is_dir())
            self.assertTrue((run_dir / "efi-test-disk.vmdk").is_file())
            self.assertTrue((run_dir / "efi-test-disk-flat.vmdk").is_file())
            self.assertTrue((run_dir / "manifest.json").is_file())

            stages = manifest["stages"]
            assert isinstance(stages, dict)
            self.assertEqual(tuple(stages.keys()), self.mod.STAGE_ORDER)
            for stage in self.mod.STAGE_ORDER:
                self.assertTrue(Path(stages[stage]["vmx"]).is_file())

            # 核验 CIDATA ISO 内 Joliet 文件名
            for stage, expected_files in (
                ("factory", ["factory.py", "meta-data", "user-data", "vendor-data"]),
                ("rescue", ["meta-data", "rescue.py", "syst.pyz", "user-data", "vendor-data"]),
            ):
                iso_path = Path(stages[stage]["cidata_iso"])
                iso_bytes = iso_path.read_bytes()
                self.assertEqual(
                    hashlib.sha256(iso_bytes).hexdigest(),
                    stages[stage]["cidata_sha256"],
                )
                svd = iso_bytes[17 * 2048 : 18 * 2048]
                jol_root_lba = struct.unpack("<I", svd[158:162])[0]
                self.assertEqual(
                    sorted(_extract_dir_filenames(iso_bytes, jol_root_lba, joliet=True)),
                    expected_files,
                )

            # 同 run-id 拒绝覆盖
            with self.assertRaises(FileExistsError):
                self.mod.prepare_coldboot_bundle(
                    smoke_root=root, src_dir=SRC_DIR, run_id=rid, disk_size_mib=4
                )

    def test_validation_and_default_cli_no_side_effects(self) -> None:
        for bad_id in ("../evil", "x", "bad id", "a/b"):
            with self.assertRaises(ValueError):
                self.mod.validate_run_id(bad_id)
        for bad_sn in ("SYST-CB-123", "other-0123456789AB", "SYST-CB-zzzzzzzzzzzz"):
            with self.assertRaises(ValueError):
                self.mod.validate_disk_serial(bad_sn)
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                self.mod.create_marked_flat_disk(
                    run_dir=Path(tmp),
                    run_id="cb-20261224T000000Z-12345678",
                    serial="SYST-CB-0123456789AB",
                    disk_size_mib=1,
                )
        self.assertEqual(self.mod.main([]), 0)

    def test_rescue_api_signatures_match_src(self) -> None:
        src_str = str(SRC_DIR)
        added = False
        if src_str not in sys.path:
            sys.path.insert(0, src_str)
            added = True
        try:
            import labdisk
            import simulation
            import storage
            import treatment

            self.assertIn("guided", inspect.signature(labdisk.direct_repair).parameters)
            self.assertEqual(list(inspect.signature(labdisk.direct_target).parameters), ["token"])
            self.assertEqual(list(inspect.signature(simulation.identity).parameters), ["row"])
            self.assertIn("tree", inspect.signature(storage.discover).parameters)
            self.assertEqual(list(inspect.signature(storage.inventory).parameters), [])
            self.assertIn("confirm_path", inspect.signature(treatment.confirm).parameters)
        finally:
            if added:
                sys.path.remove(src_str)


if __name__ == "__main__":
    unittest.main()
