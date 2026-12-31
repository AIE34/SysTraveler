"""新增日志证据码的误报边界、仿真作用域和旧入口回归。只用合成日志与本地报告。"""
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from casebook import CARDS
from evidence import KNOWN, SIMULATION_ONLY, SIGNALS as EVIDENCE_SIGNALS, normalize
from retrieval import explain
from skills import REGISTRY
from symptoms import SIGNALS as PATTERNS, log_signals

CHECKED = "2026-12-22T10:00:00+08:00"
HISTORY_TIME = "2026-12-20T08:00:00+08:00"


def signals(*lines):
    return log_signals(list(lines))


def explain_report(report):
    """本地检索不读取个人卡库，避免测试触碰用户目录。"""
    with patch("library.changes", return_value={}):
        return explain(report)


def check_report(*, kernel=(), failed=(), unit_lines=()):
    """按 check 入口的真实结构生成报告：host.kernel 的 dmesg 与失败单元日志。"""
    facts = {"kernel": {"lines": len(kernel), "signals": signals(*kernel)}}
    unit_details = []
    if failed:
        facts["units"] = list(failed)
        facts["unit_details"] = [
            {"unit": unit, "journal": {"lines": len(unit_lines), "signals": signals(*unit_lines)}}
            for unit in failed
        ]
        unit_details = facts["unit_details"]
    return dict(mode="check", checked=CHECKED, target_os={"id": "ubuntu", "version": "24.04"},
                skills=REGISTRY.run("check", **facts), extra_checks=[],
                unit_details=unit_details, history=[])


def history_report(*lines, system="ubuntu"):
    labels = []
    for line in lines:
        labels.extend(signals(line))
    return dict(mode="offline", checked=CHECKED, target_os={"id": system, "version": "24.04"},
                skills=[], history=[dict(signal=label, device="", last=HISTORY_TIME, count=1)
                                    for label in labels])


def simulation_report(*lines, stage="已进入 systemd"):
    labels = []
    for line in lines:
        labels.extend(signals(line))
    return dict(mode="simulation", silent_seconds=1, skills=REGISTRY.run("simulation", stage=stage),
                serial_signals=sorted(labels))


def option_ids(result):
    return {option["id"] for option in result["options"]}


class FalsePositiveBoundaries(unittest.TestCase):
    def test_driver_taint_and_display_noise_are_not_gpu_fault(self):
        lines = [
            "nvidia: module license 'NVIDIA' taints kernel.",
            "nvidia: loading out-of-tree module taints kernel.",
            "nvidia: module verification failed: signature and/or required key missing - tainting kernel",
            "lightdm[123]: Error getting user list from org.freedesktop.Accounts: GDBus.Error",
            "gdm.service: Failed with result 'exit-code'.",
        ]
        self.assertNotIn("显卡驱动或显示异常", signals(*lines))
        self.assertNotIn("hardware.gpu", option_ids(explain_report(check_report(kernel=lines))))

    def test_real_driver_failures_still_match_gpu(self):
        for line in ("nvidia 0000:01:00.0: probe of 0000:01:00.0 failed with error -1",
                     "i915 0000:00:02.0: [drm] *ERROR* GT0: GUC: request failed"):
            with self.subTest(line=line):
                self.assertIn("显卡驱动或显示异常", signals(line))
        result = explain_report(check_report(kernel=(
            "nvidia 0000:01:00.0: probe of 0000:01:00.0 failed with error -1",)))
        gpu = next(option for option in result["options"] if option["id"] == "hardware.gpu")
        self.assertTrue(gpu["current"])
        self.assertEqual(gpu["confidence"], "低")

    def test_benign_unknown_kernel_parameters_are_not_cmdline_fault(self):
        benign = 'Unknown kernel command line parameters "BOOT_IMAGE=/boot/vmlinuz-6.12.0", will be passed to user space.'
        self.assertNotIn("内核启动参数异常", signals(benign))
        self.assertNotIn("boot.cmdline", option_ids(explain_report(history_report(benign))))
        for line in ("Disabling rootwait; root= is invalid.",
                     "Failed to parse kernel command line, ignoring: Invalid argument"):
            with self.subTest(line=line):
                self.assertIn("内核启动参数异常", signals(line))
        result = explain_report(check_report(kernel=("Disabling rootwait; root= is invalid.",)))
        self.assertIn("boot.cmdline", option_ids(result))

    def test_clock_debug_and_build_warning_are_not_clock_jump(self):
        lines = ["Time has been changed",
                 "make: warning: Clock skew detected. Your build may be incomplete."]
        self.assertNotIn("系统时间大幅跳变", PATTERNS)
        self.assertNotIn("系统时间大幅跳变", signals(*lines))
        result = explain_report(check_report(failed=["build.service"], unit_lines=lines))
        self.assertNotIn("clock.jump", option_ids(result))

    def test_sysctl_name_is_not_blocked_task(self):
        line = "Failed to apply sysctl 'kernel.hung_task_timeout_secs': Read-only file system"
        self.assertNotIn("任务长期不可中断阻塞", signals(line))
        result = explain_report(check_report(failed=["systemd-sysctl.service"], unit_lines=(line,)))
        self.assertNotIn("kernel.dstate", option_ids(result))

        real = "INFO: task nginx:1234 blocked for more than 122 seconds."
        self.assertIn("任务长期不可中断阻塞", signals(real))
        result = explain_report(check_report(kernel=(real,)))
        self.assertIn("kernel.dstate", option_ids(result))

    def test_failed_login_is_not_pam_configuration_fault(self):
        failed = ("pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 "
                  "tty=ssh ruser= rhost=192.0.2.10 user=alice")
        self.assertNotIn("PAM 认证异常", signals(failed))
        result = explain_report(check_report(failed=["gdm.service"], unit_lines=(failed,)))
        self.assertNotIn("auth.pam", option_ids(result))

        for line in ("unable to dlopen(/lib/security/pam_missing.so): cannot open shared object file",
                     "adding faulty module: /lib/security/pam_missing.so"):
            with self.subTest(line=line):
                self.assertIn("PAM 认证异常", signals(line))
        result = explain_report(history_report(
            "unable to dlopen(/lib/security/pam_missing.so): cannot open shared object file"))
        self.assertIn("auth.pam", option_ids(result))

    def test_external_dns_failure_is_not_hosts_mapping_fault(self):
        external = "unable to resolve host address 'example.com'"
        self.assertNotIn("本机解析映射缺失", signals(external))
        self.assertNotIn("config.hosts", option_ids(explain_report(history_report(external))))

        local = "sudo: unable to resolve host myhost: Name or service not known"
        self.assertIn("本机解析映射缺失", signals(local))
        self.assertIn("config.hosts", option_ids(explain_report(history_report(local))))

    def test_unassigned_bind_address_is_not_socket_exhaustion(self):
        bind = "bind() to 192.168.1.10:80 failed (99: Cannot assign requested address)"
        self.assertNotIn("端口或连接队列耗尽", signals(bind))
        result = explain_report(check_report(failed=["web.service"], unit_lines=(bind,)))
        self.assertNotIn("network.sockets", option_ids(result))

        connect = "connect() failed (99: Cannot assign requested address) while connecting to upstream"
        self.assertIn("端口或连接队列耗尽", signals(connect))
        result = explain_report(check_report(failed=["web.service"], unit_lines=(connect,)))
        self.assertIn("network.sockets", option_ids(result))

    def test_generic_mount_error_is_not_mount_option_fault(self):
        generic = ("wrong fs type, bad option, bad superblock on /dev/sdb1, "
                   "missing codepage or helper program, or other error.")
        self.assertNotIn("挂载选项不兼容", signals(generic))
        result = explain_report(check_report(failed=["mnt-data.mount"], unit_lines=(generic,)))
        self.assertNotIn("disk.mount_opts", option_ids(result))

        good = 'EXT4-fs (sda1): Unrecognized mount option "foo" or missing value'
        self.assertIn("挂载选项不兼容", signals(good))
        self.assertIn("disk.mount_opts", option_ids(explain_report(history_report(good))))

    def test_firewall_noise_and_removed_unverified_rules_stay_manual(self):
        removed = {"防火墙拦截", "系统时间大幅跳变", "内存回收颠簸", "静态解析配置失效",
                   "NVMe 控制器模式异常", "模拟环境软件仿真超时"}
        self.assertFalse(removed & set(PATTERNS))
        lines = [
            "WARNING: COMMAND_FAILED: '/usr/sbin/iptables -w10 -D FORWARD -i docker0 -o docker0 -j DROP' failed: iptables: Bad rule",
            "[UFW BLOCK] IN=eth0 OUT= MAC=aa:bb SRC=203.0.113.9 DST=10.0.0.5 LEN=60 PROTO=TCP SPT=54321 DPT=23",
            "snapd[800]: loop device /dev/loop3 is busy",
            "Signed-By: /usr/share/keyrings/foo.gpg",
            "sealert -a /var/log/audit/audit.log",
            "watchdog: BUG: soft lockup - CPU#0 stuck for 22s! [qemu-system-x86:1234]",
            "qemu-system-x86_64: tcg: timeout waiting for guest",
        ]
        found = signals(*lines)
        self.assertFalse(removed & set(found))
        result = explain_report(check_report(failed=["firewalld.service"], unit_lines=(lines[0],)))
        self.assertNotIn("network.firewall", option_ids(result))

    def test_sshd_selinux_and_autorelabel_boundaries(self):
        deprecated = "/etc/ssh/sshd_config line 24: Deprecated option UsePrivilegeSeparation"
        self.assertNotIn("SSH 配置异常", signals(deprecated))
        self.assertNotIn("config.ssh", option_ids(explain_report(history_report(deprecated))))
        for line in ("/etc/ssh/sshd_config line 12: Bad configuration option: Foo",
                     "bad configuration option: PermitRootLoginx",
                     "sshd: terminating, 1 bad configuration options"):
            with self.subTest(line=line):
                self.assertIn("SSH 配置异常", signals(line))
        self.assertIn("config.ssh", option_ids(explain_report(history_report(
            "/etc/ssh/sshd_config line 12: Bad configuration option: Foo"))))

        self.assertNotIn("SELinux 上下文异常", signals("Starting SELinux autorelabel..."))
        self.assertNotIn("euler.selinux", option_ids(explain_report(
            history_report("Starting SELinux autorelabel...", system="openeuler"))))
        failure = "selinux-autorelabel.service: Failed with result 'exit-code'."
        self.assertIn("SELinux 上下文异常", signals(failure))
        self.assertIn("euler.selinux", option_ids(explain_report(
            history_report(failure, system="openeuler"))))

        self.assertNotIn("强制访问控制拦截", signals("sealert -a /var/log/audit/audit.log"))
        self.assertNotIn("强制访问控制拦截", signals("SELinux: avc: 0 userspace events"))
        self.assertIn("强制访问控制拦截", signals(
            'audit: type=1400 audit(1.2:3): apparmor="DENIED" operation="open" profile="unconfined" name="/etc/shadow"'))
        self.assertIn("强制访问控制拦截", signals("SELinux: access denied for /var/log/foo"))

    def test_sudoers_ip_and_timer_forms(self):
        for line in ("/etc/sudoers: syntax error near line 12",
                     "parse error in /etc/sudoers near line 12",
                     ">>> /etc/sudoers: syntax error near line 12 <<<",
                     "sudo: /etc/sudoers: syntax error near line 12"):
            with self.subTest(line=line):
                self.assertIn("sudoers 语法异常", signals(line))
        self.assertNotIn("sudoers 语法异常",
                         signals("sudo: alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/bin/ls"))

        dad = "eth0: IPv6 duplicate address 2001:db8::1 used by aa:bb:cc:dd:ee:ff detected!"
        self.assertIn("IP 地址冲突", signals(dad))
        self.assertNotIn("IP 地址冲突", signals("No duplicate address detected"))

        cron = "cron.service: Failed with result 'exit-code'."
        self.assertIn("定时任务执行异常", signals(cron))
        self.assertNotIn("定时任务执行异常", signals("pam_unix(cron:session): session opened for user root"))
        self.assertIn("service.timer", option_ids(explain_report(history_report(cron))))

    def test_tmpfs_pids_crypttab_rpm_apt_snap_nm_and_grub_forms(self):
        tmpfs = "cp: error writing '/tmp/x': No space left on device"
        self.assertIn("内存临时目录写满", signals(tmpfs))
        self.assertNotIn("内存临时目录写满", signals("cp: error writing '/var/x': No space left on device"))

        self.assertIn("进程或线程数超限", signals("pthread_create failed: Resource temporarily unavailable"))
        self.assertNotIn("进程或线程数超限", signals("pthread_create failed: Cannot allocate memory"))

        self.assertIn("加密卷映射配置异常", signals("Failed to parse /etc/crypttab"))
        self.assertNotIn("加密卷映射配置异常",
                         signals("systemd-cryptsetup@cryptswap.service: Failed with result 'exit-code'."))

        self.assertIn("RPM 数据库异常", signals("error: rpmdb: BDB0113 Thread/process 1234/140 failed"))
        self.assertNotIn("APT 密钥异常", signals("Signed-By: /usr/share/keyrings/foo.gpg"))
        self.assertIn("APT 密钥异常", signals("W: GPG error: NO_PUBKEY 871920D1991BC93C"))
        self.assertIn("Snap 挂载异常", signals("snap-core-123.mount: Failed with result 'exit-code'."))
        self.assertNotIn("Snap 挂载异常", signals("snapd[800]: loop device /dev/loop3 is busy"))
        self.assertIn("NetworkManager 配置冲突",
                      signals("Error: Connection activation failed: No suitable device found for this connection"))
        self.assertNotIn("NetworkManager 配置冲突",
                         signals("NetworkManager[700]: <warn> device (eth0): connection failed"))
        self.assertIn("GRUB 环境块异常", signals("error: invalid environment block."))


class SimulationScope(unittest.TestCase):
    def test_old_and_new_guest_cards_work_in_simulation(self):
        cases = [
            ("guest.controller", ("waiting for device /dev/vda",)),
            ("guest.firmware", ("No bootable device",)),
            ("guest.network", ("systemd-networkd-wait-online.service: Failed with result 'exit-code'.",)),
            ("guest.network", ("Timeout occurred while waiting for network connectivity.",)),
            ("guest.network", ("NetworkManager-wait-online.service: Failed with result 'exit-code'.",)),
            ("guest.display", ("gdm.service: Failed with result 'exit-code'.",)),
            ("guest.display", ("Failed to start gdm.service.",)),
            ("guest.display", ("(EE) no screens found(EE)",)),
            ("guest.serial", ()),
        ]
        for key, lines in cases:
            with self.subTest(key=key, lines=lines):
                report = simulation_report(*lines)
                if key == "guest.serial":
                    report["silent_seconds"] = 61
                self.assertIn(key, option_ids(explain_report(report)))
        self.assertFalse(explain_report(dict(mode="simulation", silent_seconds=59))["options"])

    def test_old_stage_mapping_still_reaches_common_cards(self):
        result = explain_report(dict(mode="simulation",
                                     skills=REGISTRY.run("simulation", stage="内核崩溃"),
                                     history=[{"signal": "存储 I/O 错误"}]))
        self.assertEqual([option["id"] for option in result["options"]], ["boot.panic"])
        self.assertEqual(result["options"][0]["confidence"], "待核实")

    def test_simulation_codes_never_leak_into_non_simulation_evidence(self):
        old = ("waiting for device /dev/vda", "No bootable device",
               "systemd-networkd-wait-online.service: Failed with result 'exit-code'.",
               "gdm.service: Failed with result 'exit-code'.")
        for report in (
            history_report(*old),
            check_report(kernel=old),
            check_report(failed=["gdm.service"], unit_lines=(old[3],)),
        ):
            pack = normalize(report)
            for record in pack["records"]:
                self.assertFalse(set(record["codes"]) & SIMULATION_ONLY, record)
        # 用旧版标签伪造历史记录时同样丢弃，避免旧报告把原机证据改成模拟结论。
        legacy = dict(mode="offline", checked=CHECKED, target_os={"id": "ubuntu", "version": "24.04"},
                      skills=[], history=[dict(signal="模拟环境网络隔离等待", last=HISTORY_TIME),
                                          dict(signal="模拟环境显示服务退出", last=HISTORY_TIME)])
        self.assertFalse([record for record in normalize(legacy)["records"] if record["codes"]])
        self.assertNotIn("guest.network", option_ids(explain_report(history_report(
            "systemd-networkd-wait-online.service: Failed with result 'exit-code'."))))
        self.assertNotIn("guest.display", option_ids(explain_report(history_report(
            "gdm.service: Failed with result 'exit-code'."))))
        self.assertNotIn("hardware.gpu", option_ids(explain_report(history_report(
            "nvidia: module license 'NVIDIA' taints kernel."))))

    def test_unverified_simulation_slow_signal_stays_manual(self):
        report = simulation_report(
            "watchdog: BUG: soft lockup - CPU#0 stuck for 22s! [qemu-system-x86:1234]",
            "Timed out waiting for network-online.target start job.")
        self.assertNotIn("guest.timeout", option_ids(explain_report(report)))
        self.assertNotIn("模拟环境软件仿真超时", set(PATTERNS))


class Contracts(unittest.TestCase):
    def test_simulation_only_codes_match_guest_cards(self):
        guest = {code for card in CARDS if card.key.startswith("guest.") for code in card.signals}
        self.assertEqual(guest, set(SIMULATION_ONLY))
        self.assertLessEqual(set(SIMULATION_ONLY), KNOWN)

    def test_patterns_have_evidence_mapping_and_format_is_unchanged(self):
        self.assertLessEqual(set(PATTERNS), set(EVIDENCE_SIGNALS))
        self.assertLessEqual(set(EVIDENCE_SIGNALS.values()), KNOWN)
        pack = normalize(check_report(kernel=(
            "nvidia 0000:01:00.0: probe of 0000:01:00.0 failed with error -1",)))
        self.assertEqual(pack["schema"], "syst.evidence/1")
        self.assertTrue(pack["records"])
        for record in pack["records"]:
            self.assertEqual(set(record), {"ref", "source", "status", "codes", "scope", "time"})
            self.assertEqual(set(record["codes"]) - KNOWN, set())

    def test_storage_timeout_requires_an_event(self):
        label = "设备超时或重置"
        for line in ("Kernel command line: nvme_core.io_timeout=30",
                     "nvme0: io_timeout=60", "nvme list --timeout 1000",
                     "nvme0: timeout set to 60", "nvme0 initialized; DNS timeout"):
            self.assertNotIn(label, signals(line), line)
        for line in ("nvme nvme0: I/O 23 QID 2 timeout, aborting",
                     "nvme1: resetting controller", "nvme0n1: request timed out",
                     "ata2: hard resetting link"):
            self.assertIn(label, signals(line), line)

    def test_dhcp_wait_limit_is_not_a_failed_lease(self):
        for line in ("dhcp4 (eth0): activation: beginning transaction (timeout in 45 seconds)",
                     "ipv4.dhcp-timeout: 45", "DHCP timeout=30", "DHCP timeout set to 90",
                     "DHCPv6 lease acquired; DNS timeout"):
            self.assertNotIn("动态地址分配超时", signals(line), line)
        for line in ("DHCP timeout", "dhcp4 (eth0): request timed out",
                     "DHCPv6: no lease", "dhclient: timed out", "No DHCPOFFERS received."):
            self.assertIn("动态地址分配超时", signals(line), line)

    def test_existing_log_routes_are_preserved(self):
        flags = log_signals(["nvme0: I/O timeout", "watchdog: soft lockup", "oom-kill: x"])
        self.assertEqual(len(flags), 3)
        routes = {
            "no BIOS Boot Partition": "传统引导分区缺失",
            "Failed to open BOOTAA64.EFI": "ARM 启动文件缺失",
            "invalid module format": "模块版本冲突",
            "Unit foo.service is masked": "服务单元被屏蔽",
            "/etc/systemd/system/foo.service.d/a.conf:2: Unknown key": "服务覆盖配置无效",
            "initramfs unpacking failed": "启动镜像加载异常",
            "Could not resolve host: secret.example": "网络解析异常",
            "DHCP timeout": "动态地址分配超时",
            "packet too big mtu 1280": "路径报文过大",
            "dpkg was interrupted": "包配置中断",
            "nf_conntrack: table full": "连接跟踪表已满",
        }
        for line, expected in routes.items():
            with self.subTest(line=line):
                self.assertIn(expected, signals(line))


if __name__ == "__main__":
    unittest.main()


class BlockRequestTests(unittest.TestCase):
    def test_block_error_kinds_remain_separate(self):
        for status, key in (("critical medium", "disk.medium"), ("recoverable transport", "disk.io"),
                            ("critical space allocation", "disk.allocation")):
            for op in ("0x0:(READ)", "0x1:(WRITE)"):
                line = f"kernel: {status} error, dev secret-unit, sector 543210 op {op} flags 0x700 phys_seg 3 prio class 0"
                result = explain_report(history_report(line))
                self.assertEqual(option_ids(result), {key})
                self.assertEqual(result["options"][0]["confidence"], "待核实")
                self.assertNotIn("secret-unit", str(result))
                self.assertNotIn("543210", str(result))

    def test_block_messages_require_request_context(self):
        for line in ("critical medium error", "critical medium error, dev sda, sector 100",
                     "recoverable transport error, dev dm-0, sector x op 0x0:(READ) flags 0x0",
                     "critical space allocation error, dev sda, sector 2 op 0x3:(DISCARD) flags 0x1",
                     "critical target error, dev sda, sector 2 op 0x1:(WRITE) flags 0x0"):
            self.assertFalse(signals(line), line)


class ServiceEnvironmentTests(unittest.TestCase):
    def test_service_exit_or_specific_environment_read_error(self):
        prefix = "systemd[1]: private-app.service: "
        event = prefix + "Main process exited, code=exited, status="
        load = prefix + "Failed to load environment files: "
        for line in (event + "200/CHDIR", event + "203/EXEC", event.replace("Main", "Control") + "203/EXEC",
                     load + "No such file or directory", load + "Not a directory", load + "Permission denied"):
            self.assertIn("服务环境或程序缺失", signals(line))
            result = explain_report(history_report(line))
            self.assertIn("service.env", option_ids(result))
            self.assertFalse(any(item["current"] for item in result["options"]))
            self.assertNotIn("private-app", str(result))
            for system in ("windows", "macos"):
                self.assertNotIn("service.env", option_ids(explain_report(history_report(line, system=system))))
        for line in ("status=203/EXEC", event + "200/EXEC", event + "203/EXECUTOR", event + "200/CHDIR fixed",
                     event.replace("exited", "killed") + "200/CHDIR", event.replace(".service", ".timer") + "203/EXEC",
                     "Failed to load environment files: Permission denied", load + "No such file or directory resolved"):
            self.assertNotIn("服务环境或程序缺失", signals(line))


class ServiceStreamTests(unittest.TestCase):
    def test_shutdown_and_plain_start_failure_are_not_disk_or_dependency_evidence(self):
        line = "[\x1b[0;1;31mFAILED\x1b[0m] Failed to start lab-out.service - lab out."
        self.assertEqual(signals(line), {"服务未能启动": 1})
        self.assertEqual(option_ids(explain_report(history_report(line))), {"service.failed"})
        self.assertIn("单元依赖失败", signals("Dependency failed for lab-out.service."))
        self.assertFalse(signals("Remounting '/' read-only with options ''."))
        self.assertIn("只读重挂载", signals("EXT4-fs (vda1): Remounting filesystem read-only"))
        self.assertIn("只读重挂载", signals("open: Read-only file system"))

    def test_stream_status_requires_a_matching_service_exit(self):
        prefix = "systemd[1]: private-app.service: Main process exited, code=exited, status="
        for pair in ("208/STDIN", "209/STDOUT", "222/STDERR"):
            event = prefix + pair
            for line in (event, event.replace("Main", "Control")):
                self.assertEqual(signals(line), {"服务标准流设置失败": 1})
                report = explain_report(history_report(line))
                self.assertEqual(option_ids(report), {"service.stdio"})
                self.assertFalse(report["options"][0]["current"])
                self.assertNotIn("private-app", str(report))
                for system in ("windows", "macos"):
                    self.assertFalse(option_ids(explain_report(history_report(line, system=system))))
            for noise in ("status=" + pair, event + " resolved", event + "2", prefix + "209/STDERR",
                          prefix + "222/STDIN", prefix + "208/STDOUT", event.replace(".service", ".timer"),
                          event.replace("code=exited", "code=killed"), "StandardError=journal"):
                self.assertNotIn("服务标准流设置失败", signals(noise))


class ServiceNamespaceTests(unittest.TestCase):
    def test_only_service_exit_evidence_is_routed(self):
        prefix = "systemd[1]: private-app.service: Main process exited, code=exited, status="
        event = prefix + "226/NAMESPACE"
        for line in (event, event.replace("Main", "Control")):
            self.assertEqual(signals(line), {"服务命名空间设置失败": 1})
            report = explain_report(history_report(line))
            self.assertEqual(option_ids(report), {"service.namespace"})
            self.assertFalse(report["options"][0]["current"])
            self.assertNotIn("private-app", str(report))
            for system in ("windows", "macos"):
                self.assertFalse(option_ids(explain_report(history_report(line, system=system))))
        for noise in ("status=226/NAMESPACE", event + " resolved", event + "2",
                      prefix + "225/NAMESPACE", prefix + "226/USER",
                      event.replace(".service", ".timer"), event.replace("code=exited", "code=killed")):
            self.assertNotIn("服务命名空间设置失败", signals(noise))


class ServiceIdentityTests(unittest.TestCase):
    def test_unit_identity_exit_codes_remain_historical(self):
        for process, status in (("Main", "217/USER"), ("Control", "216/GROUP")):
            line = f"systemd[1]: private-unit.service: {process} process exited, code=exited, status={status}"
            self.assertEqual(signals(line), {"服务用户或组设置失败": 1})
            result = explain_report(history_report(line))
            self.assertEqual(option_ids(result), {"service.identity"})
            self.assertNotIn("private-unit", str(result))
            row = result["options"][0]
            self.assertFalse(row["current"])
            self.assertEqual(row["confidence"], "待核实")
            self.assertFalse(option_ids(explain_report(history_report(line, system="windows"))))

    def test_identity_noise_and_other_exit_reasons(self):
        line = "app.service: Main process exited, code=exited, status="
        for suffix in ("217/GROUP", "216/USER", "217/USER2", "217/USER resolved", "217", "203/EXEC"):
            self.assertNotIn("服务用户或组设置失败", signals(line + suffix))
        for example in ("status=217/USER", line.replace(".service", ".timer") + "216/GROUP",
                        line.replace("code=exited", "code=killed") + "217/USER"):
            self.assertNotIn("服务用户或组设置失败", signals(example))


class PackageManagerDiagnostics(unittest.TestCase):
    def test_only_matching_distribution_gets_historical_card(self):
        cases = (
            ("alpine", "apk.index", "WARNING: updating https://example.invalid/main/x86_64/APKINDEX.tar.gz: UNTRUSTED signature"),
            ("alpine", "apk.index", "WARNING: opening from cache /cache/APKINDEX.34ab89ef.tar.gz: BAD signature"),
            ("archlinux", "pacman.lock", "error: failed to init transaction (unable to lock database)"),
            ("opensuse-leap", "zypp.lock", "System management is locked by the application with pid 9876 (PackageKit)."),
        )
        for system, key, line in cases:
            with self.subTest(key=key, system=system):
                result = explain_report(history_report(line, system=system))
                self.assertEqual(option_ids(result), {key})
                option = result["options"][0]
                self.assertFalse(option["current"])
                self.assertEqual(option["confidence"], "待核实")
                self.assertNotIn("example.invalid", str(result))
                for other in ("ubuntu", "windows", ""):
                    self.assertNotIn(key, option_ids(explain_report(history_report(line, system=other))))

    def test_package_noise(self):
        lines = (
            "fetch https://example.invalid/main/x86_64/APKINDEX.tar.gz",
            "WARNING: updating https://example.invalid/pkg.apk: UNTRUSTED signature",
            "WARNING: updating https://example.invalid/APKINDEX.tar.gz: temporary error",
            "pacman: found /var/lib/pacman/db.lck",
            "error: failed to init transaction (invalid architecture)",
            "unable to lock database", "PackageKit is running",
            "System management is locked by the application with pid 0 (test).",
            "System management is locked by the application with pid 10 (test). Resolved.",
        )
        for line in lines:
            self.assertFalse({"APK 索引签名异常", "pacman 事务锁冲突", "libzypp 事务锁冲突"} & set(signals(line)))


class BootDependencyTests(unittest.TestCase):
    def test_mount_uuid_requires_exact_path_and_complete_identifier(self):
        efi = "mount: /boot/efi: can't find UUID=C707-7421."
        boot = "mount: /boot: can't find UUID=33333333-3333-4333-8333-333333333333."
        for line in (efi, boot):
            self.assertIn("启动挂载找不到 UUID", signals(line))
            report = explain_report(history_report(line))
            self.assertIn("boot.mount", option_ids(report))
            self.assertFalse(any(row["current"] for row in report["options"]))
            for system in ("windows", "darwin"):
                self.assertNotIn("boot.mount", option_ids(explain_report(history_report(line, system=system))))
        for line in ("echo " + efi, efi[:-2] + ".", efi + " resolved", boot[:-3] + ".",
                     efi.replace("UUID", "PARTUUID"), efi.replace("/boot/efi", "/data"),
                     boot.replace("/boot", "/BOOT"), boot.replace("/boot", "/boot/old")):
            self.assertNotIn("启动挂载找不到 UUID", signals(line), line)

    def test_serial_and_journal_identify_mount_dependency(self):
        plain = "Dependency failed for boot.mount - /boot."
        colored = ("\x1b[K[\x1b[0;1;38:5:185mDEPEND\x1b[0m] Dependency failed for "
                   "\x1b[0;1;39mboot.mount\x1b[0m - /boot.")
        efi = "systemd[1]: Dependency failed for boot-efi.mount - /boot/efi."
        for line in (plain, colored, efi):
            report = explain_report(history_report(line))
            self.assertIn("boot.mount", option_ids(report))
            self.assertFalse(any(row["current"] for row in report["options"]))
            self.assertIn("boot.mount", option_ids(explain_report(simulation_report(line))))
            for system in ("windows", "darwin"):
                self.assertNotIn("boot.mount", option_ids(explain_report(history_report(line, system=system))))

    def test_unrelated_units_and_conflicting_paths_do_not_match(self):
        for line in ("Dependency failed for boot.mount - /boot/efi.",
                     "Dependency failed for boot-efi.mount - /boot.",
                     "Dependency failed for boot.mount - /boot/old.",
                     "Dependency failed for local-fs.target - Local File Systems.",
                     "Mounted boot.mount - /boot.", "Timed out waiting for device",
                     "echo Dependency failed for boot.mount - /boot.",
                     "Dependency failed for boot.mount - /boot. resolved"):
            self.assertNotIn("启动分区挂载依赖失败", signals(line), line)
