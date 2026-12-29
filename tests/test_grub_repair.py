"""repair.grub（/boot/grub/grub.cfg root=UUID= 失配修复）隔离单元测试。"""
from __future__ import annotations

from contextlib import nullcontext
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

SRC = Path(__file__).resolve().parents[1] / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

import offline
import remedies
import repair
import treatment
from skills import REGISTRY
from skills.operations import RepairTarget

ROOT_UUID = "04ffff67-53d1-4620-acfa-97d1455e0811"
OTHER_UUID = "11111111-2222-3333-4444-555555555555"
BAD_UUID = "99999999-8888-7777-6666-555555555555"
BAD_UUID_2 = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"


def _make_root(tmp: Path, grub_text: str, *, fstab: str | None = None,
               kernel: str | None = "vmlinuz-6.8.0-generic",
               kernel_bytes: bytes = b"KERNEL") -> tuple[dict, list[dict]]:
    (tmp / "etc").mkdir(parents=True, exist_ok=True)
    (tmp / "boot" / "grub").mkdir(parents=True, exist_ok=True)
    if fstab is None:
        fstab = f"UUID={ROOT_UUID} / ext4 defaults 0 1\n"
    (tmp / "etc" / "fstab").write_text(fstab, encoding="utf-8", newline="\n")
    if kernel is not None:
        (tmp / "boot" / kernel).write_bytes(kernel_bytes)
    (tmp / "boot" / "grub" / "grub.cfg").write_bytes(grub_text.encode("utf-8"))
    root = {
        "path": "/dev/nvme0n1p2",
        "uuid": ROOT_UUID,
        "partuuid": "part-root",
        "fs": "ext4",
        "protected": False,
    }
    rows = [
        root,
        {
            "path": "/dev/nvme0n1p3",
            "uuid": OTHER_UUID,
            "partuuid": "part-other",
            "fs": "ext4",
            "protected": False,
        },
    ]
    return root, rows


def _grub_doc(*entries: str) -> str:
    return "\n".join([
        "set timeout=0",
        "set default=0",
        *entries,
        "",
    ])


class TestGrubRepair(unittest.TestCase):
    def test_single_and_multi_entry_minimal_fix_preserves_other_os(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            cfg = _grub_doc(
                'menuentry "Ubuntu" {',
                f"  search --no-floppy --fs-uuid --set=root {ROOT_UUID} # comment {BAD_UUID_2}",
                f"  linux /boot/vmlinuz-6.8.0-generic root=UUID={BAD_UUID} ro quiet splash",
                "  initrd /boot/initrd.img-6.8.0-generic",
                "}",
                'menuentry "Ubuntu Recovery" {',
                f"  linux /boot/vmlinuz-6.8.0-generic root=UUID={BAD_UUID} ro recovery nomodeset",
                "}",
                'menuentry "Ubuntu OK" {',
                f"  linux /boot/vmlinuz-6.8.0-generic root=UUID={ROOT_UUID} ro",
                "}",
                'menuentry "Other Linux" {',
                f"  linux /boot/vmlinuz-6.8.0-generic root=UUID={OTHER_UUID} ro",
                "}",
                f"# linux /boot/vmlinuz-6.8.0-generic root=UUID={BAD_UUID_2} ro",
            )
            root, rows = _make_root(base, cfg)
            with patch("repair.private_file", side_effect=lambda p: p):
                item = treatment.evaluate(remedies.INDEX["grub"], base, rows, root, None)
            self.assertIsInstance(item, treatment.Proposal)
            assert item is not None
            fixed = item.after.decode("utf-8")
            self.assertNotIn(f"root=UUID={BAD_UUID}", fixed)
            self.assertIn(f"root=UUID={OTHER_UUID}", fixed)
            self.assertIn(f"# linux /boot/vmlinuz-6.8.0-generic root=UUID={BAD_UUID_2} ro", fixed)
            self.assertIn(f"# comment {BAD_UUID_2}", fixed)
            self.assertEqual(fixed.count(f"root=UUID={ROOT_UUID}"), 3)
            # 对修复后的文本复查必须明确返回 False（无需再改）
            (base / "boot" / "grub" / "grub.cfg").write_bytes(item.after)
            with patch("repair.private_file", side_effect=lambda p: p):
                self.assertIs(treatment.evaluate(remedies.INDEX["grub"], base, rows, root, None), False)

    def test_preserves_crlf_line_endings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            cfg = (
                f"search --no-floppy --fs-uuid --set=root {ROOT_UUID}\r\n"
                f"linux /boot/vmlinuz-6.8.0-generic root=UUID={BAD_UUID} ro\r\n"
            )
            root, rows = _make_root(base, cfg)
            with patch("repair.private_file", side_effect=lambda p: p):
                status, _, after = repair.inspect_grub(cfg.encode("utf-8"), base, rows, root)
            self.assertEqual(status, "fix")
            assert after is not None
            self.assertIn(b"\r\n", after)
            self.assertEqual(
                after.decode("utf-8"),
                f"search --no-floppy --fs-uuid --set=root {ROOT_UUID}\r\n"
                f"linux /boot/vmlinuz-6.8.0-generic root=UUID={ROOT_UUID} ro\r\n",
            )

    def test_rejects_separate_boot_missing_kernel_and_ambiguous_cases(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            # 1) 独立 /boot 分区：拒绝修改根分区内 shadow grub.cfg
            d1 = Path(tmp) / "sep_boot"
            cfg_bad = _grub_doc(
                f"search --no-floppy --fs-uuid --set=root {ROOT_UUID}",
                f"linux /boot/vmlinuz-6.8.0-generic root=UUID={BAD_UUID} ro",
            )
            root, rows = _make_root(
                d1, cfg_bad,
                fstab=f"UUID={ROOT_UUID} / ext4 defaults 0 1\nUUID={OTHER_UUID} /boot ext4 defaults 0 2\n",
            )
            with patch("repair.private_file", side_effect=lambda p: p):
                status, _, out = repair.inspect_grub(cfg_bad.encode("utf-8"), d1, rows, root)
            self.assertEqual(status, "separate_boot")
            self.assertIsNone(out)

            # 2) 内核文件缺失或为空
            d2 = Path(tmp) / "no_kernel"
            root2, rows2 = _make_root(d2, cfg_bad, kernel=None)
            with patch("repair.private_file", side_effect=lambda p: p):
                status, _, out = repair.inspect_grub(cfg_bad.encode("utf-8"), d2, rows2, root2)
            self.assertEqual(status, "missing_kernel")
            self.assertIsNone(out)

            # 3) 多个不同未知 root=UUID
            d3 = Path(tmp) / "multi_bad"
            cfg_multi = _grub_doc(
                f"linux /boot/vmlinuz-6.8.0-generic root=UUID={BAD_UUID} ro",
                f"linux /boot/vmlinuz-6.8.0-generic root=UUID={BAD_UUID_2} ro",
            )
            root3, rows3 = _make_root(d3, cfg_multi)
            with patch("repair.private_file", side_effect=lambda p: p):
                status, _, out = repair.inspect_grub(cfg_multi.encode("utf-8"), d3, rows3, root3)
            self.assertEqual(status, "ambiguous")
            self.assertIsNone(out)

            # 4) search --fs-uuid 同样指向未知 UUID
            d4 = Path(tmp) / "bad_search"
            cfg_search = _grub_doc(
                f"search --no-floppy --fs-uuid --set=root {BAD_UUID}",
                f"linux /boot/vmlinuz-6.8.0-generic root=UUID={BAD_UUID} ro",
            )
            root4, rows4 = _make_root(d4, cfg_search)
            with patch("repair.private_file", side_effect=lambda p: p):
                status, _, out = repair.inspect_grub(cfg_search.encode("utf-8"), d4, rows4, root4)
            self.assertEqual(status, "ambiguous")
            self.assertIsNone(out)

            # 5) 动态变量或非 UUID 引用不猜测
            d5 = Path(tmp) / "dynamic"
            cfg_dyn = _grub_doc("linux /boot/vmlinuz-6.8.0-generic root=$root_dev ro")
            root5, rows5 = _make_root(d5, cfg_dyn)
            with patch("repair.private_file", side_effect=lambda p: p):
                status, _, out = repair.inspect_grub(cfg_dyn.encode("utf-8"), d5, rows5, root5)
            self.assertEqual(status, "no_root_uuid")
            self.assertIsNone(out)

            # 6) 受保护根分区 / NUL 字节 / 超大体积拒绝
            protected_root = dict(root, protected=True)
            self.assertEqual(repair.inspect_grub(cfg_bad.encode("utf-8"), d1, rows, protected_root)[0], "invalid_root")
            self.assertEqual(repair.inspect_grub(b"linux\x00", d3, rows3, root3)[0], "read_error")
            self.assertEqual(repair.inspect_grub(b"a" * (262144 + 1), d3, rows3, root3)[0], "read_error")

    def test_hidden_or_dynamic_root_alternatives_block_replacement(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            for extra in ('"root=UUID=other"', "$kernelopts", 'root="UUID=other"', "-- init",
                          "\nlinux /boot/vmlinuz-6.8.0-generic root=$rootdev"):
                with self.subTest(extra=extra):
                    cfg = _grub_doc(f"linux /boot/vmlinuz-6.8.0-generic root=UUID={BAD_UUID} {extra}")
                    root, rows = _make_root(folder, cfg)
                    with patch("repair.private_file", side_effect=lambda p: p):
                        status, _, replacement = repair.inspect_grub(cfg.encode(), folder, rows, root)
                    self.assertEqual(status, "ambiguous")
                    self.assertIsNone(replacement)
                    self.assertEqual((folder / "boot/grub/grub.cfg").read_bytes(), cfg.encode())

    def test_require_trusted_unshadowed_grub_path(self):
        cfg = _grub_doc(f"linux /boot/vmlinuz-6.8.0-generic root=UUID={BAD_UUID} ro")
        good = f"UUID={ROOT_UUID} / ext4 defaults 0 1\n".encode()
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            root, rows = _make_root(base, cfg)
            fstab = base / "etc/fstab"
            with patch("repair.private_file", side_effect=lambda p: p):
                for target in ("/boot/", "//boot", "/./boot", "/boot/grub", "/boot/grub/grub.cfg"):
                    with self.subTest(target=target):
                        fstab.write_bytes(good + f"LABEL=other {target} ext4 noauto 0 0\n".encode())
                        status, _, out = repair.inspect_grub(cfg.encode(), base, rows, root)
                        self.assertEqual(status, "separate_boot")
                        self.assertIsNone(out)
                for invalid in (b"", b"# no root\n", b"\xff", good + b"\x00", good * 2,
                                good.replace(b"defaults", b"nofail"), good + b"bad\n",
                                good.replace(ROOT_UUID.encode(), OTHER_UUID.encode()),
                                good + b"LABEL=other /b\\157ot ext4 defaults\n", b"#" * 65537):
                    fstab.write_bytes(invalid)
                    status, _, out = repair.inspect_grub(cfg.encode(), base, rows, root)
                    self.assertEqual(status, "read_error")
                    self.assertIsNone(out)
                fstab.unlink()
                self.assertIsNone(treatment.evaluate(remedies.INDEX["grub"], base, rows, root, None))
                fstab.write_bytes(good)
            with patch("repair.private_file", side_effect=ValueError("untrusted")):
                self.assertEqual(repair.inspect_grub(cfg.encode(), base, rows, root)[0], "read_error")

    def test_mount_appearing_during_approval_stops_before_write(self):
        cfg = _grub_doc(f"linux /boot/vmlinuz-6.8.0-generic root=UUID={BAD_UUID} ro")
        with tempfile.TemporaryDirectory() as tmp, patch("repair.private_file", side_effect=lambda p: p):
            base = Path(tmp)
            root, rows = _make_root(base, cfg)
            item = treatment.evaluate(remedies.INDEX["grub"], base, rows, root, None)
            self.assertIsInstance(item, treatment.Proposal)
            def approve(_):
                with (base / "etc/fstab").open("a") as out:
                    out.write("LABEL=separate /boot/ ext4 defaults 0 2\n")
                return True
            with patch("treatment.persist") as persist, self.assertRaisesRegex(ValueError, "证据已变化"):
                treatment.execute(base, item, rows, root, lambda rw: nullcontext(base),
                                  None, approve, lambda: None)
            persist.assert_not_called()
            self.assertEqual((base / "boot/grub/grub.cfg").read_bytes(), cfg.encode())

    def test_cancel_apply_backup_audit_and_rollback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp) / "root"
            folder = Path(tmp) / "audit"
            folder.mkdir()
            cfg = _grub_doc(
                f"search --no-floppy --fs-uuid --set=root {ROOT_UUID}",
                f"linux /boot/vmlinuz-6.8.0-generic root=UUID={BAD_UUID} ro",
            )
            root, rows = _make_root(base, cfg)
            grub_file = base / "boot" / "grub" / "grub.cfg"
            before = grub_file.read_bytes()
            before_sha = hashlib.sha256(before).hexdigest()

            with patch("repair.private_file", side_effect=lambda p: p), \
                    patch("treatment.private_file", side_effect=lambda p: p), \
                    patch("treatment.sync_directory"):
                item = treatment.evaluate(remedies.INDEX["grub"], base, rows, root, None)
                assert isinstance(item, treatment.Proposal)
                # 取消：文件不变，写入 repair-cancelled
                ok_cancel = treatment.execute(
                    folder, item, rows, root, lambda rw: nullcontext(base),
                    None, lambda _: False, lambda: None,
                )
                self.assertFalse(ok_cancel)
                self.assertEqual(grub_file.read_bytes(), before)

                # 批准写入：原子替换、生成备份与 repair-verified
                with patch("treatment.atomic", side_effect=lambda f, old, new: f.write_bytes(new)):
                    ok_apply = treatment.execute(
                        folder, item, rows, root, lambda rw: nullcontext(base),
                        None, lambda _: True, lambda: None,
                    )
                self.assertTrue(ok_apply)
                self.assertIn(f"root=UUID={ROOT_UUID}", grub_file.read_text(encoding="utf-8"))
                self.assertEqual((folder / f"{before_sha}.before").read_bytes(), before)
                events = [json.loads(line)["action"] for line in (folder / "audit.jsonl").read_text(encoding="utf-8").splitlines()]
                self.assertIn("repair-cancelled", events)
                self.assertIn("repair-verified", events)

                # 复查失败回退：恢复写前字节并记录 repair-restored
                grub_file.write_bytes(before)
                with patch("treatment.atomic", side_effect=lambda f, old, new: f.write_bytes(new)), \
                        patch("treatment.evaluate", side_effect=[item, None]), \
                        self.assertRaisesRegex(ValueError, "已恢复"):
                    treatment.execute(
                        folder, item, rows, root, lambda rw: nullcontext(base),
                        None, lambda _: True, lambda: None,
                    )
                self.assertEqual(grub_file.read_bytes(), before)
                events2 = [json.loads(line)["action"] for line in (folder / "audit.jsonl").read_text(encoding="utf-8").splitlines()]
                self.assertIn("repair-restored", events2)

    def test_registry_offline_candidate_and_migration_exclusion(self) -> None:
        catalog = {op["id"]: op for op in REGISTRY.catalog()}
        self.assertIn("repair.grub", catalog)
        op = catalog["repair.grub"]
        self.assertFalse(op["read_only"])
        self.assertNotIn("host", op["modes"])
        self.assertEqual(op["actions"], ["repair"])

        # remedies.inspect 不应把 grub 当成文本规则调用 propose()
        self.assertEqual(remedies.inspect(lambda path: "linux /boot/vmlinuz root=UUID=" + BAD_UUID), [])

        # offline._finish_assess 发现 boot.grub root_match=False 时应推荐 repair.grub
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            cfg = _grub_doc(
                f"search --no-floppy --fs-uuid --set=root {ROOT_UUID}",
                f"linux /boot/vmlinuz-6.8.0-generic root=UUID={BAD_UUID} ro",
                "initrd /boot/initrd.img-6.8.0-generic",
            )
            root, rows = _make_root(base, cfg)
            (base / "boot" / "initrd.img-6.8.0-generic").write_bytes(b"INITRD")
            report = offline.new_report("offline", str(base), "Ubuntu")
            fake_artifacts = {
                "source": str(base / "boot"),
                "config": "grub/grub.cfg",
                "files": {"vmlinuz-6.8.0-generic": 6, "initrd.img-6.8.0-generic": 6},
                "text": cfg,
                "root": {"uuid": ROOT_UUID, "partuuid": "part-root", "label": "", "partlabel": ""},
            }
            with patch("offline.artifacts", return_value=fake_artifacts), \
                    patch("offline.journal_history", side_effect=ValueError("no journal")):
                offline._finish_assess(
                    report, root, rows,
                    lambda name: (base / name).read_text(encoding="utf-8") if (base / name).is_file() else None,
                    None, lambda p, n: None,
                )
            self.assertIn("repair.grub", report["repair_candidates"])

        # 确认 repair.grub 目标不匹配被拦截
        p = treatment.Proposal("grub", b"x", b"y", ())
        ctx = RepairTarget("direct", Path("."), [], {}, None, None, None, False, p)
        with self.assertRaises(ValueError):
            REGISTRY.invoke("repair.boot", "direct", context=ctx)


if __name__ == "__main__":
    unittest.main()
