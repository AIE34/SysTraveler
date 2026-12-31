# syst 使用手册 · 3.x

[环境与运行方式](#系统设置) · [新增工具入口](#30-新增入口) · [选择系统](#选择系统) · [状态评估](#状态评估) · [专项诊断](#专项诊断) · [模拟启动](#模拟启动) · [修复](#独立副本修复) · [迁移与重装](#数据迁移与系统重装) · [空盘安装](#空盘安装)

## 通用包与离线检查

从 [Actions](https://github.com/AIE34/SysTraveler/actions/workflows/portable.yml) 选择对应提交，下载 `SysTraveler-portable`，核对内部 ZIP 的 SHA-256 后解压。需要 Python 3.11 或以上。以下示例以已安装的 `syst` 为例。直接运行通用包时，在 Windows 上将开头的 `syst` 换成 `py -3 -X utf8 syst`，在 Linux 和 macOS 上换成 `python3 -X utf8 syst`。

| 任务 | 命令 | 如何理解结果 |
|---|---|---|
| 确认版本 | `syst --version` | 核对[最新标签](https://github.com/AIE34/SysTraveler/tags)，旧包见[对照表](versions.md) |
| 查看主机和目标 | `syst capabilities --brief` | 自动候选仅供参考。块设备枚举失败或超时时，用 `--target` 指定已挂载目录，清单外设备仍被拒绝 |
| 查看 Linux 引导证据 | `syst capabilities --target /mnt/linux --json` | `unknown` 表示证据不足，`clear` 只说明静态核对通过 |
| 查看 Windows 启动文件 | `syst boot-files /mnt/windows --efi /mnt/esp` | EFI 目录可省略。只检查文件大小，不修改 BCD |
| 查看 macOS 目录 | `syst boot-files /Volumes/System --json` | 只核对系统标识、内核和 launchd，不自动挂载 APFS。自检报告的 boot_files 字段也可查看这些线索 |
| 检查 AI 配置 | `syst settings --status --json` | 分开报告向量与对话密钥是否存在，不联网验证，也不输出密钥 |

缺少依赖时，先看主机架构。现有隔离启动需要 x86_64 Linux。检查 QEMU、qemu-img 和 setpriv 时，请在救援机上核对工具，UEFI 还需 OVMF_CODE 和 OVMF_VARS 模板。缺少虚拟机工具时仍可检查已挂载的目录。自检不会自动安装软件。

从 v3.2.13 起，Windows 的 `loader` 仍汇总两种加载器，另列 `winload_efi` 和 `winload_exe`。macOS 的 `kernel` 仍汇总两种内核文件，另列 `kernel_file` 和 `kernel_collection`。某个文件为空时请核对目标实际使用的路径，不应仅凭另一文件非空就判定启动正常。

将示例路径换成已挂载目录或副本。`boot-files` 返回 `empty` 表示空文件，`unconfirmed` 可能由权限或目录布局引起，`present` 只表示文件非空。缺少 SystemVersion.plist 时仍列出发现的 macOS 内核或 launchd，单凭这些文件不确认系统。若同时发现 Windows 标识，结果为 `ambiguous`，请重新核对根目录。个人知识卡操作见[管理本地诊断卡](#管理本地诊断卡)。

## 命令速查

[构建并安装 syst](../src/README.md)。依赖 Python 3.11 和 util-linux。扫描未挂载的 ext 分区还需要 e2fsprogs 的 `debugfs` 及设备读取权限。

```sh
syst               # 自动拉起后台监测，Q 只退出界面
syst --lang en     # 切换终端显示语言：auto / zh / en / ascii（不改 JSON 与路径）
syst settings      # 网络和知识检索设置
syst start         # 也可单独启动后台监测
syst host          # 主机详情
syst scan          # 即时扫描
syst check         # 当前 Linux 快速初筛
syst diagnose      # 启动耗时和失败单元详查
syst capabilities --json                 # 跨发行版与六维度能力只读自检
syst mount-plan                          # 离线挂载引用规划器（输出 syst.mount_plan/1）
syst install --help # 独立副本安装与重装
syst migrate --help # 数据导出与恢复
syst skills        # 查看检测与操作清单
syst observe       # 本机采样 180 秒，每 15 秒一次
syst --json        # 结构化结果
syst status        # 服务状态
syst restart       # 重启
syst stop          # 停止后台监测
```

## 3.0 新增入口

> 以下为 `v3.0.0` 新增与调整的命令行与交互入口（默认只读或演练模式）。

### 终端多语言与纯 ASCII 降级（`--lang`）

- 支持 `syst --lang auto|zh|en|ascii` 或环境变量 `SYST_LANG`；交互界面可在 **`[3] 系统设置` → `9 语言 / Language`** 中随时切换。
- `auto` 在 Linux 虚拟控制台（`ttyN`/`console`）、非 UTF-8 编码或缺少 CJK 字体提示时保守降级为纯 ASCII 英文；ASCII 模式下自动禁用 ANSI 色彩。
- 仅作用于人类可读终端输出，**绝不修改机器 JSON、文件日志、命令、路径或确认令牌**；动态非 ASCII 片段采用可逆 `\uXXXX` / `\UXXXXXXXX` 转义。

### 能力自检与跨发行版矩阵（`syst capabilities`）

- 交互界面可在 **`[3] 系统设置` → `8 能力自检`** 运行只读自检（专业模式选盘后仍保留带 `--target` 的快捷 `[C]` 入口）。支持：`--json`、`--target <PATH>`、`--distro <ID>`、`--rescue-root <DIR>`。
- 输出六维度能力模型（定位/读取/诊断/注入/可修复前提/实测状态）、17 个发行版的探测矩阵与离线 `boot_health` 引导配对诊断，严格隔离目标证据与救援机证据，且**绝不报告授权**。

### Alpine 离线目录

使用 `syst capabilities --target /mnt/alpine --json`，先确认 `platform.distro_id` 为 `alpine`，再检查包管理、网络和引导证据。APK、ifupdown、mkinitfs 和 GRUB 按实际路径探测。对 `vmlinuz-lts` 与 `initramfs-lts`、`vmlinuz-virt` 与 `initramfs-virt` 分别配对。使用其他引导方式或未挂载独立 boot 分区时，缺少 GRUB 配置只表示证据不足。仅用合成目录验证，未开放 Alpine 专用写入。

路径参考 [Alpine APK 手册](https://docs.alpinelinux.org/user-handbook/latest/Working/apk.html) 和 [mkinitfs 文件清单](https://pkgs.alpinelinux.org/contents?arch=x86&branch=edge&name=mkinitfs&repo=main)。

### Windows 适配说明

- Windows 通用包支持只读自检与个人卡管理。Linux 救援端可识别 Windows 分区，Windows 和 macOS 目标均未开放写入修复。
- 隔离故障实验统一复用现有专业模式独立副本与 QEMU 模拟工作区，不再维护重复的独立沙箱原型。

### 离线挂载引用规划器（`syst mount-plan` / `src/mount_plan.py`）

- 已接入主命令子命令 `syst mount-plan [--input FILE]`（亦可独立运行 `python3 src/mount_plan.py [--input FILE]`）。
- 省略 `--input` 时运行内置只读演示样例并输出 `syst.mount_plan/1` JSON；仅在同盘唯一分区且具备可信独立绑定证据（`trusted: true`）时生成最小 `fstab` 修改方案，缺证或冲突一律拒绝。

### 跨发行版自动回归矩阵（`scripts/compat_matrix.py`）

- 支持 `python3 -B scripts/compat_matrix.py --output compat-report.json` 运行临时合成样本，或通过 `--manifest` + `--dry-run` 校验用户提供的只读镜像清单；输出 `syst.compat.matrix/2`，模拟样本（`tables.synthetic`）与真实镜像（`tables.image_qemu`）双表严格分离。

### 多文件系统边界与配套验证脚本

- **XFS / Btrfs / 单盘线性 LVM（`src/linuxfs.py`）**：只读发现并强制禁回放挂载（`ext*: noload`、`xfs: norecovery`、`btrfs: nologreplay`、`nodev,nosuid,noexec`）；扫描阶段禁止激活 LVM 或写入，多设备 Btrfs、多根子卷、脏日志与跨盘 LVM 拒绝直接写入。
- **本地可复现构建与验收**：`python -B scripts/package_local.py --build --verify --json` 生成固定时间戳单文件 `zipapp` 并执行 7 项校验（清单、源码字节一致性、ZIP 规范、版本、ASCII 帮助、`mount-plan` JSON 契约、Markdown 相对链接）。
- **UEFI 冷启动与 Live 冒烟准备**：`scripts/efi_coldboot.py --prepare` 与 `scripts/vm_smoke.py --prepare` 仅生成隔离测试材料与指引，不自动调用 `vmrun` 或修改真实磁盘。

openEuler 上，交互入口先检查服务状态。已有权限时直接启动，否则按提示授权。单独运行扫描命令不会启动服务。服务每 60 秒检查一次设备，手动刷新立即重扫。启动基线及变化写入 `/var/log/syst/events.log`，单文件 1 MiB，保留 3 份轮转备份。默认不开机自启。服务未运行或无连接权限时，只按当前用户权限扫描。

## 系统设置

在交互终端运行 `syst`，主菜单固定为 **1 用户模式**、**2 专业模式**、**3 系统设置** 和 **0 退出**（能力自检与语言切换已收归系统设置）。也可直接运行 `syst settings`。非交互输入默认展示主机和扫描结果。

- 默认关闭 AI，直接进入脚本模式。开启 AI 并选择 **本地 RAG + 小模型** 时，会先执行硬件检测（架构、线程、AVX 指令集、可用内存、真实显存/虚拟显卡、磁盘余量）并展示 `Q4_K_M` 分档推荐。选择后仅访问已配置的回环地址（默认 `http://127.0.0.1:8080/v1/chat/completions`），并通过合成问题试推理。未部署可参考[适配器说明](../scripts/README.md)。
- 选择 **联网 RAG + 商业模型** 时，可在设置中分别选择语言模型和向量模型提供商（内置百炼、DeepSeek、硅基流动、智谱预设或自定义 OpenAI 兼容 HTTPS 地址）。进入用户或专业模式时会再次确认是否允许联网，随后检查两个端点的 TLS。发送内置卡片、脱敏观测和选路所需的摘要，口述原文另行授权。
- 服务未就绪或拒绝联网时，可本次改用脚本模式继续或返回系统设置。脚本模式不检索也不请求模型。

系统设置包含：**1 AI 功能与部署方式**、**2 语言模型配置**、**3 向量模型配置**、**4 硬件检测与本地模型推荐**、**5 网络与 Wi-Fi**、**6 下载依赖（模型 / 镜像 / 驱动）**、**7 知识库**、**8 能力自检**、**9 语言 / Language**。

- **语言模型配置** 支持云端预设/自定义 HTTPS 地址（以 `/chat/completions` 结尾）、模型 ID、隐藏密钥及本地回环服务地址/模型 ID。切换云端接口会自动清除已保存的旧密钥，且不与向量接口密钥混用。
- **向量模型配置** 支持云端预设/自定义 HTTPS 地址（以 `/embeddings` 结尾）、模型 ID、维度、隐藏密钥及可选本地向量回环地址（留空使用 BM25 全文检索）。
- **下载依赖** 按本地模型（GGUF）、系统与实验镜像、虚拟启动工具、驱动与固件分类。仅固定了官方/实测摘要（SHA-256 / SHA-512）的条目提供直接 HTTPS 下载校验，未固定摘要的模型仅提供上游获取说明；RPM 工具与 `linux-firmware` 推荐通过 `dnf` 验签安装；驱动页区分 VMware 虚拟显卡与物理 GPU，并复用本机网卡模块加载。

**检测并加载网卡驱动** 扫描未绑定的 PCI 网卡和有匹配网络模块的 USB 接口。按编号选择并确认后使用系统已有模块，复核绑定结果，不卸载已有驱动。缺少内核模块或固件时需要另行安装。

没有默认出口时，在网络页选择自动配置。程序复核空闲有线接口或已保存的无线连接，确认后由 NetworkManager 激活。

网络管理依赖 NetworkManager 和 `nmcli`。有线恢复会尝试启用空闲网卡，无线可开启无线电、按编号选择网络并按提示输入密码。操作需确认，系统可能保存连接。界面不主动断开已有连接。VMware 通常只提供虚拟有线网卡，Wi-Fi 在宿主机选择。

单条命令 `check` 和 `assess` 兼容旧的个人检索偏好，初始值为本地。`--online` 单次启用向量检索，`--baseline` 跳过检索。`search` 仅显式加 `--online` 才发送查询。

## 选择系统

后续命令中的 `ROOT_UUID` 指已核对的目标根分区 UUID。运行前请设置该变量，或直接使用目标根分区的实际路径。

专业模式下，黄色文字标出当前系统盘，绿色文字标出目标系统盘。整盘只有一个系统时可直接选整盘编号，多个系统时选根分区编号。系统标识不代表可启动。

输入编号后按 1 确认并锁定目标，M 手选路径，S 指定搜索目录，R 刷新，Q 退出。默认不联网，`syst host --check-tls 主机名` 可测试指定主机的 TLS 443 握手。

```sh
syst scan --search /mnt/vms
syst --target /mnt/windows
syst --target '/mnt/vms/Test VM/test.vmx'
```

Linux 支持未挂载的 ext2/3/4、XFS、Btrfs（含 `@` 子卷）与单盘线性已激活 LVM，以及已只读挂载的 ext 和 XFS。Windows 目录按内核和引导文件或 SYSTEM 配置标识判断。未挂载的 NTFS 需要可选工具 `ntfsls`，单凭分区格式无法判断系统。当前系统盘保持保护，支持实时采样和静态检查。标识冲突的设备仅可查看。专业模式下可选择待验空盘。

默认搜索常用虚拟机目录。可手选 VMX、VBox、VMDK、QCOW2、VDI、VHD(X) 或 RAW。文件定位不验证内部系统、快照完整性或启动状态。

VMware 客机只显示自身可见的设备。Windows 宿主机可在仓库目录用 `python -I src host` 查看显示适配器，`python -I src scan` 定位宿主卷和 VMware 配置。显示适配器清单不代表推理能力。

## 状态评估

`syst check` 按风险、线索、证据不足、已核对排序。先看失败服务、内核日志、网络与挂载状态，再结合约 1 秒的进程和整盘 I/O 快照判断。未启用在线检索时不主动联网，不输出进程参数或原始日志。用 `syst check --json` 查看 CPU 和驻留内存各前五名、各盘计数差分结果及失败单元详情。

本机采样页每次查看会重新初筛，前台 observe 在采样结束时附带快照。离线检查读取目标配置与文本日志，虚拟启动只从本次串口记录提取异常线索。

挂载空间或 inode 使用率达到 95% 时提示风险。Linux PSI 的 some avg10 达到 10% 时提示等待线索。阈值用于初筛，缺失指标单独列出。

每种模式自动运行适用的检测 Skill。`syst skills --json` 列出适用模式、证据来源、风险及确认方式。评估报告中的 `skills` 区分风险、线索、证据不足和已核对。挂载引用无匹配时先核对原机磁盘是否齐全。

```sh
syst observe --duration 180 --interval 15 --json > live.json
syst assess --target /dev/disk/by-uuid/"${ROOT_UUID:?请先设置根分区 UUID}"
syst assess --target /mnt/offline-root --json > offline.json
syst assess --target /mnt/offline-root --baseline --json > baseline.json
```

专业模式下按 4 查看详情，可核对案例编号、配置行和历史线索。目录检查缺少分区清单时只提示补采。JSON 的 `knowledge` 字段包含匹配状态和案例列表。`no_match` 表示没有适用案例，`unavailable` 表示检索失败，两者都不能证明系统正常。检索不会追加修复操作。

`--baseline` 适用于 `assess` 和 `check`，跳过案例检索并省略 `knowledge`。两次运行会重新采集，做对照时应保存一次脚本结果，再对同一份数据调用 `knowledge.enrich`。

专业模式选定系统后，按 1–3 选择诊断方式。按 4 进入故障修复。按 5 打开更多工具查看主机信息，本地或联网方式还可管理知识库。符合条件的离线测试盘还会显示救援报告、数据迁移、系统重装和故障实验。

实时和离线诊断先显示风险、线索和证据缺口。进入结果页后，按 1 复查、4 查看详情。Linux 下还可按 2 深入探测或按 3 修复故障。

- 1 实时诊断，仅当前系统可用。每 15 秒一次，内存中保留最近 30 分钟，最多 120 个样本。服务运行时退出界面仍继续，停止或重启服务会清空。未连接服务时仅在本页采样。
- 2 离线诊断，其他 Linux 系统推荐。每次查看都会复核目标并重读证据。当前 Linux 系统也可选，只读配置和日志。
- 3 模拟启动，已登记的 Ubuntu 测试盘可进入工作副本。其他符合条件的离线 Linux 系统仅支持临时采样。

虚拟启动目前使用 x86_64 BIOS、VirtIO、1 核和 1 GiB 内存。需要 QEMU、qemu-img、setpriv、至少 1.5 GiB 可用内存及救援根分区 3 GiB 空闲。无 KVM 时尝试 TCG。无网卡，不能复现网络依赖。只在可信实验盘上使用。

优先显示模拟系统内部指标，未收到数据时单独标明虚拟机进程开销。未配置串口时可能无法判定进度。模拟结果不能证明原机可启动。

`syst observe` 仍是独立的前台定时采样。虚拟机中采样只反映当前客机。

Linux 采样增加每个区间的 OOM 终止、换入换出页数和主缺页增量。CPU 使用相邻计数差，Linux 分列 I/O 等待和虚拟化偷取时间。内存使用率按总量减可用量估算。首末差按首个样本和最后一个样本计算，百分比指标以百分点表示。CPU 或内存达到 90%、I/O 等待达到 20% 时提示高值，连续至少两个区间且累计约 30 秒时提示持续偏高。这些是初始提示阈值，不能单独确定根因。

离线检查读取未挂载 ext 的状态、空闲块和 inode，按当前可见设备核对 fstab。目录模式跳过容量与设备匹配。检查 syslog、messages、kern.log、boot.log 的末尾 64 KiB，ext 单文件超过 8 MiB 时跳过。另查未压缩的 .1 日志。尝试用救援机 journalctl 读取不超过 8 MiB 的 system.journal，版本不兼容时保留缺口。暂不解析压缩轮转日志和 Windows 事件。不同日志可能重复收录同一事件。原机磁盘缺席、日志缺失和时间偏差都会影响判断，启动能力保留为未知。

## 证据与时间线

专业模式在诊断结果页按 **5 证据与时间线**。本机检查显示硬件概况、资源、分区与失败服务，实时采样另列峰值和最新值。离线检查仅汇总目标盘证据。每条关联都有待核实的假设、支持记录和下一步。界面按组显示最近 20 条，完整数据见 JSON。

```sh
syst check --json
syst assess --target /mnt/offline-root --json
```

`knowledge.overview` 存放汇总。时间线按 UTC 排序，缺年份、时区或可靠时间的记录放在 `undated`。采样时间代表观测时刻，历史分组时间代表最后一次记录。引用如 `/skills/0/evidence/1` 从同份 JSON 的根节点开始，数组下标从 0 开始。

## 描述问题与只读补查

专业模式在本地或联网方式下按 **7 联合诊断** 补充描述，可回车跳过。按 **6 故障候选** 选卡，按 **2** 补查。脚本模式按 **2 深入探测** 手选检查项。

```bash
syst check --symptom "电脑越来越慢，风扇一直转"
syst assess --target /mnt/ubuntu --symptom "输入网址打不开但是IP能访问" --json
syst probes probe.offline_config
```

例如 `syst assess --target /dev/目标根分区 --symptom "网络正常，但数据库连不上" --router rules --json`。系统从本轮发现的服务里优先检查数据库，未发现相关服务时不会凭口述构造目标。支持远程登录、网站、数据库、打印、容器、时间同步、域名解析、网络连接、文件共享、图形登录、邮件和定时任务。非标准服务名可能无法匹配。

离线结果中的 `correlations` 给出相关检查的引用。已读部分没有闭环也不能排除其他故障。分句能识别部分明确否定，复杂转述仍需人工核实。

口述和补答默认只在本地处理。命令行参数可能留在终端历史中，请勿输入敏感内容。JSON 中的 `spoken_card` 是匹配方向，`investigation` 是本地检查结果，使用 `--router` 或 `--agent` 后看 `agent`。单独搜索卡片不会执行探针。

部分卡片关联只读探针。配额、Windows 和 macOS 等人工排查卡没有自动探针。16 项探针按场景、已有目标及参数过滤，缺少进程号、单元名等条件时不猜测。模拟启动只核对会话报告，模拟工作盘按离线范围检查。设备补查要求新版后台服务，升级后可执行 `syst restart`。修复只接受本轮脚本独立识别的方案，仍需确认。

## AI 联合诊断

描述问题时说清哪一步失败、换种方式能否成功。例如“收藏夹里的链接都说找不到主机，但同事发来的数字地址能打开”。联网方式下，专业模式 **7** 会询问是否允许所选联网模型读取本次描述和补答，回车默认拒绝。本地方式不发送原文到云端。没有匹配卡时仍可补答。手选卡片和明确的告警都会影响检查顺序。

命令行仅在明确加上 `--share-symptom` 时，才会把最多 1000 字符的口述原文附在联网选路请求里。多次选路可能重复发送。不要输入账号、密钥或内部地址。程序不把原文写入 JSON 报告或最终解释请求。口述只能调整检查次序，不能授权修复。

```sh
syst assess --target /mnt/ubuntu --router cloud --symptom "首页报错，后端本机能打开" --share-symptom --json
```

### 检查途中追问

使用本地或联网方式时，用户模式和专业模式 **7**，会在需要时追问。除开头的口述和补答外，每轮最多追加一个问题。模型可以主动要求澄清。发现同一服务依赖多个功能，现象容易混淆或缺少区分信息时，程序也可能提问。

例如登录失败时，选择“从另一台电脑连接过来时进不去”或“在这台电脑上输入密码后进不了桌面”。只需选择看到的现象。回车、0 或输入结束会按原计划继续。回答可以改变检查顺序，不能当作故障证据或写入许可。

单条命令默认不等待输入。加 `--ask` 开启追问，适用于 `check` 和 `assess` 的联网或本地模型选路。问题写入标准错误，数字从标准输入读取，便于单独保存 JSON。选择编号在本地处理，后续诊断仍会使用已选检查的脱敏观测。`--ask` 不会开启口述原文共享。

```sh
syst assess --target /mnt/ubuntu --router cloud --symptom "登录不进去" --ask --json
```

JSON 中 `agent.decisions` 的 `clarification` 记录触发来源，`model` 为模型主动请求，`overlap` 为相近现象，`no_context` 为缺少线索，空值表示未追问。`model_choice` 是暂定编号，`answered` 表示是否有效补答。回答后 `source` 为 `user`，`choice` 是实际检查编号。

专业模式会提示模型改选了哪一项。JSON 的 `agent.decisions` 中，`rule_choice` 和 `choice` 是同轮候选编号，`source` 表示实际决策者，`used_description` 表示这次模型选择收到了口述。改选本身不能证明判断正确。

每一步的 `remaining` 是选择前剩余的检查次数，`reason` 说明选路依据。

| 值 | 含义 |
|---|---|
| `single` | 仅剩一个合适选项 |
| `clarified` | 根据本次补答选择 |
| `signal` / `symptom` | 异常码或描述只匹配一项 |
| `indistinguishable` / `no_context` | 选项脱敏后相同，或同一上游的分支缺少可区分的线索 |
| `order` / `model` / `fallback` | 规则排序、模型选择或调用失败后沿用规则 |

例如收件箱无法同步，发现邮件、数据库和文件共享三条启动依赖时，先核对邮件相关的依赖。是否存在启动顺序环仍由读取的主文件决定。

联网推理支持任意兼容 OpenAI `/chat/completions` 的 HTTPS 服务，可在系统设置中选择提供商预设（百炼、DeepSeek、硅基流动、智谱）或自定义地址。默认预设为百炼北京区 `qwen-plus`，仅未设置自定义语言模型接口和自定义向量接口时共用 `DASHSCOPE_API_KEY`。

| 入口 | 行为 |
|---|---|
| 用户模式 → 选择系统 | 本地和联网方式自动进入联合诊断，脚本直接显示检查结果 |
| 专业模式 → 诊断结果 → 7 | 单次分析当前目标的实时或离线证据 |
| 模拟系统 → 12 | 使用本地全文检索和本次模型分析工作盘静态证据，联网发送前再次确认 |
| `syst check --agent --json` | 只读分析本机 |
| `syst assess --target /dev/目标根分区 --agent --json` | 只读分析离线系统，先通过 `syst` 或 `syst start` 启动只读服务 |

命令行的 `check` 和 `assess` 均支持 `--router rules`（规则）、`--router local`（本地模型）和 `--router cloud`（等同于 `--agent`）。前两种仅在本地检索和汇总证据，不能同时指定 `--online` 或 `--agent`。

本地模型需在运行 syst 的系统内启动。将 [适配器](../scripts/local_router.mjs) 和兼容的 GGUF 模型放在仓库外同一目录。以下示例使用 Node.js 24、Vulkan 和 Qwen2.5-1.5B-Instruct Q4_K_M。

```sh
npm install node-llama-cpp@3.22.4
node local_router.mjs qwen.gguf
```

保持服务运行，另开终端执行 `syst check --router local --json`。服务仅监听 127.0.0.1 的 8080 端口。也可在此地址提供兼容的 `/v1/models` 与 `/v1/chat/completions`，用 `SYST_LOCAL_MODEL` 指定模型名。

每次最多补查五项，沿依赖连续读取也逐项计数。优先追查直接依赖，再考虑口述线索和初筛异常。若只有一项检查符合功能类别或异常码，先查这一项。候选在脱敏后完全相同，或同一上游的分支没有额外线索可供比较时，沿用规则顺序。两种线索相互矛盾时仍可由模型比较。已核实启动顺序环、候选查完或次数用尽就停止。联网模型最后汇总一次，合计最多请求六次，可能产生费用。总预算 120 秒，等待分支补答的时间不计入预算，已发出的请求可能晚于预算结束。模型不可用或编号无效时按规则继续。最终解释校验失败时只展示本地结果。JSON 的 `agent.decisions` 记录选择，`agent.fallback` 标记回退。

本机可查启动状态、失败服务、资源占用进程、网络与时钟。离线盘和模拟工作盘可查目标配置与静态服务依赖，不能查询救援机上的同名服务来推断目标状态。静态冲突无法证明运行时故障。专业模式会显示补查过程，JSON 的 `agent.probes` 保留本地目标和观测，成功时 `agent.rounds` 记录模型调用次数。若还有未检查的候选服务，结果页会提示数量，JSON 的 `agent.pending_units` 记录本轮剩余候选数，不含尚未发现的服务。每条探针记录的 `round` 是发起补查的调度轮次，`automatic` 表示由本地沿依赖继续检查。

联网联合诊断会发送筛选后的数值指标、故障码、相对时间、证据缺口和冲突、适用内置知识卡摘要。补查会追加受限的计数、状态、关联编号、预设服务类别及其与口述的匹配标记。服务名、进程号、原始配置、日志、设备路径、个人卡和主机名留在本地。初筛时间线最多取 96 条观测。单独使用 `--online` 只选择向量检索，`--baseline` 跳过知识和模型。

**如何读懂反证**　专业模式按原因列出支持、反证和待查项。比如甲等乙、乙等丙，继续查到丙等甲，便有证据支持三者互相等待。如果丙只等网络，这条链没有闭环，其他依赖和实际启动情况仍待核实。主文件核对与模型推测分别显示，未读到文件不会当成正常。

模型最多列出四个假设，另附本地核对结果。JSON 的 `agent.hypotheses` 包含来源、判断、支持与反证的报告路径和待查项，`agent.probes[].compare` 记录补查时考虑的原因。修复项缺少假设支持或相关证据有争议时，整套计划暂停。

**整体置信度** 表示对本轮解释的支持程度，尚未校准为概率。仅有历史记录、补查结果未知或未引用任何已补查证据时降为低。出现冲突、证据缺口或截断时最高为中。低置信度、模型不可用、无效引用和未知动作均不会执行修复。JSON 的 `agent.evidence` 引用原报告内的位置，`agent.skills` 列出建议顺序。

交互修复支持已登记的离线测试盘、模拟工作盘，以及**未登记的通用离线 Linux `ext4`/`XFS`/`Btrfs` 根分区或单盘线性已激活 LV**（`direct` 模式，不再限制主板厂商）。通用真机修复按身份令牌复核目标并保存文件级备份至 `/var/lib/syst/repairs/<根 UUID>/`，专业模式写入前须输入精确分区路径确认；注入、撤销注入和整盘覆盖仍限已登记的测试盘。先核对目标和本地生成的修改方案，确认后逐项备份、写入并重挂复查。失败时停止后续步骤，对已写入但复查失败的当前项尝试恢复，之前已通过的步骤保留。配置通过不保证系统已启动或服务已恢复。

## 故障知识库

### 核对离线文件架构

窄屏可先运行 `syst boot-files /mnt/windows --efi /mnt/esp --brief` 或 `syst boot-files /Volumes/SystemCopy --brief`。简报优先提示归属不明和空文件，按需叠加文件头检查。若已识别的系统中有空的 Windows 加载器或 macOS 内核、内核集合、launchd，简报和详情会给出相应的只读查卡命令。Windows EFI 空文件或 BCD 异常优先。没有提示不代表启动文件齐全。去掉 `--brief` 核对未确认项，脚本请单独使用 `--json`。

`syst boot-files /mnt/windows --efi /mnt/esp --architecture --json` 在 `architectures.system` 和 `architectures.efi` 逐文件列出架构。仅在明确指定 `--architecture` 时才读取文件头，默认仍只检查文件状态。每个固定路径最多读取 4096 字节，链接、多重硬链接、头部截断及未知类型均不推断架构。不会加载目标程序，不能据此确认签名、兼容性或启动成功。

可移动介质的零字节标准引导文件在 `removable_checks` 中标为 `empty`，保留路径，`machine` 为空。缺失或不可访问的文件不会被推断为空。非空标准文件按 [UEFI 2.10 §3.5.1.1](https://uefi.org/sites/default/files/resources/UEFI_Spec_2_10_Aug29.pdf#page=170) 核对。可同时放置 x86、x64、IA64、ARM、AArch64、RISC-V 和 LoongArch 文件。查看 `removable_checks` 中的 `status`，`match` 表示机器码符合文件名，`mismatch` 表示已识别的机器码不符，`unconfirmed` 表示头部无法识别。请先核对介质来源，勿直接重命名。

`--architecture` 在 Windows 只核对内核、加载器、微软 EFI 启动管理器和可移动介质标准启动文件的 [PE/COFF Machine 字段](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)。同时核对 PE32 或 PE32+ 位宽、可选头长度、数据目录数量及节表是否落在文件范围内。不解析节正文，不读取 BCD 或注册表内容。相同 EFI 分区可能有多个架构的启动文件，需结合原机固件与启动路径核对，不能按救援机的 CPU 推断。

macOS 只查看内核、内核集合与 launchd 的 [Mach-O 头](https://github.com/apple-oss-distributions/xnu/blob/main/EXTERNAL_HEADERS/mach-o/loader.h)或[通用二进制切片表](https://github.com/apple-oss-distributions/cctools/blob/main/include/mach-o/fat.h)。例如 `aarch64+x86_64` 表示文件声明包含两类架构，不能据此确定原机型号。单架构头核对加载命令数量、总长度和文件边界。通用文件最多核对 32 个切片的范围、对齐、CPU 与子类型组合和保留字段，不读取切片正文。

### macOS 版本文件

`syst boot-files /Volumes/SystemCopy --macos-version --json` 从系统目录的 `System/Library/CoreServices/SystemVersion.plist` 读取版本声明。只接受小于 4096 字节的平面字符串字典。UTF-8 XML 可带标准 Apple plist 声明。二进制 `bplist00` 仅核对最多 64 对 ASCII 或 UTF-16BE 字符串，不递归解析。不读取外部资源。嵌套对象、重复键、自定义实体、异常值或读取失败时，`macos_version.status` 为 `unconfirmed`。结果为 `reported` 时可查看 `version` 和可选的 `build`。请另行核对系统卷归属，版本文件本身不能确认 APFS 卷组、系统签名或启动状态。

### Windows BCD 文件头

`syst boot-files /mnt/windows-copy --efi /mnt/esp-copy --bcd-header --json` 只在明确要求时读取 EFI 副本中 `EFI/Microsoft/Boot/BCD` 的前 512 字节，检查 REGF 标识、头部校验、写入序号、根偏移的 8 字节对齐、含非空名称的最小单元空间（88 字节）和声明的数据长度。不会输出内嵌文件名。先独立确认系统卷和 EFI 分区的归属。

| bcd_header | 如何处理 |
| --- | --- |
| consistent_header | 已查字段一致，启动项内容及其指向仍需单独核实 |
| sequence_mismatch | 可能有未完成写入，保留 BCD 和同目录事务日志，勿单独替换 |
| truncated、checksum_mismatch、unexpected_signature、unexpected_layout | 对照原始采集大小、路径和独立备份，核实副本是否完整 |
| unconfirmed | 检查访问权限、文件类型和格式版本 |

仅返回首个异常。该检查不确认文件一定是 BCD，不证明损坏原因，也不回放日志或更改卷。

### Windows 和 macOS 启动文件排查

`syst boot-files` 只读取目录样本。看到 Windows 加载器、EFI 文件、macOS 版本标识或内核集合线索后，可以限定系统手动查卡。系统标识混杂时先确认目录归属。

```sh
syst search --system windows BCD
syst search --system windows winload.efi
syst search --system windows sequence_mismatch
syst search --system macos "Mac 开机出现禁止标志"
syst search --system macos "闪烁问号文件夹"
syst search --system macos APFS
syst search --system macos BootKernelExtensions.kc
syst search --system macos --plan mac.volume
```

这些卡片没有执行入口。Windows 目录探测不解析 BCD 启动项，macOS 目录探测不检查 APFS 卷组完整性。需要原生恢复时先保存独立备份、核对权限并制定回滚方案，参阅 [Microsoft 启动修复](https://support.microsoft.com/en-gb/windows/experience/startup-boot/startup-repair) 和 [Apple 按机型进入 macOS 恢复](https://support.apple.com/en-us/102518)。

### 预览个人脚本清单

在自己的工作目录创建独立清单。模板只写入新文件，不覆盖现有文件。

```sh
syst scripts template scripts.json
syst scripts preview scripts.json
syst scripts preview scripts.json --json
```

将自己的 `check_boot.py` 放在清单旁，或修改模板中的 `file`。文件名只用英文字母、数字、下划线或短横线，扩展名为 `.py`、`.sh`、`.ps1` 或声明式规则 `.syst`。每项填写唯一的 `user.` 开头的小写编号、用途 `purpose`、权限声明 `read` 或 `write`，保留 `enabled: false`。清单最多 128 项、128 KiB。文件名忽略大小写查重。

预览仅检查清单与文件状态。缺失和空文件分别标注为 `missing`、`empty`，`present` 仅表示非空。权限由作者声明，不能据此判断脚本安全。预览不会读取脚本内容、注册或执行脚本，也不会把脚本随个人卡导入导出。

### 登记禁用的脚本清单

在支持 POSIX 属主和防链接检查的系统上，可以登记一份禁用清单。Windows 暂只提供模板和预览。先在自己的私有目录创建清单与脚本，检查脚本来源和实际代码，再执行以下步骤。

1. 运行 `syst scripts register scripts.json` 核对来源、用途、权限和每个文件的 SHA-256。该命令读取文件计算摘要，不保存登记。追加 `--json` 可读取 `digest`。对 `.syst` 还会按比较时相同的 8192 字节上限和字段白名单校验，在 `rules` 中按编号显示系统和预期值。任一规则无效则整批拒绝，不生成确认摘要。
2. 确认后再次运行 `syst scripts register scripts.json --confirm <上一步的摘要>`，将占位符替换为核实过的摘要。目录、清单条目或脚本内容发生变化时需要重新核对。
3. 登记只保存来源、条目和摘要，不复制代码，不授予执行权限。登记文件与个人卡数据库同目录，名为 `registered-scripts.json`，权限为 0600。已有文件时整批拒绝覆盖。

仅接受当前用户拥有、其他用户不可写的普通文件与所在目录，路径不得经过链接。脚本必须非空、不超过 1 MiB，只有一个硬链接，声明 `read` 且保持禁用。任何一项不合格都会阻止整批登记。登记不证明脚本安全，诊断、查卡及启动程序都不会执行它。

登记和核对多项脚本时，程序在读取最后一项后再检查目录权限、清单与各文件身份。核对期间替换文件或改变权限会使本次操作停止，请检查来源并重新预览。登记不会锁定源目录，也不授予执行权限。

读取登记输入、规则和报告时会复核文件身份、长度、修改时间、权限与链接数。检测到变化时请先停止相关编辑并重新预览。撤销前也会复核登记文件，请在私有目录中操作，避免并发更新。

#### 查看与撤销登记

- `syst scripts status` 只读取登记元数据，不访问原脚本。指定 `syst scripts status scripts.json` 后，才核对这份清单及当前脚本摘要。文件缺失或权限异常会报错。
- `syst scripts unregister` 预览要撤销的记录。确认后追加 `--confirm <撤销确认码>`，只移除登记文件，保留清单与脚本。登记摘要不能代替撤销确认码。
- 两个命令都支持 `--json`。自动化读取时，先检查 `registered`，指定清单后再检查 `matches`。摘要一致也不代表授权执行。

### 管理本地诊断卡

可用 UTF-8 JSON 在不同机器间交换个人卡。先生成模板，编辑其中的标题、表现、反例和检查建议，再预览导入。

```sh
syst cards template my-card.json
syst cards import my-card.json
syst cards import my-card.json --apply --expect-sha256 <预览显示的摘要>
syst cards export my-backup.json
```

预览会打印可追加的参数。核对内容后，把示例中的占位符替换为预览摘要。核对覆盖整个文件，连换行变化也会阻止写入。原有 `--apply` 仍可单用，此时按当前文件导入。导入请选择普通文件，不接受符号链接或重解析点。摘要不能证明来源可信。

每次生成模板都会分配新编号。保留编号便于检查重复。已有编号会阻止整批写入，导出也不会覆盖已有文件。文件上限为 4 MiB。导出只含新增的个人卡，不含内置卡修改、隐藏记录、设置或密钥。分享前请检查自己填写的文本。默认 `code` 为 `null`，只供手动检索。卡片不执行脚本。

运行 `syst cards`，或用系统设置中的 **7 知识库**。不需要提前挂载目标盘。

| 入口 | 操作 |
|---|---|
| 1 浏览和编辑 | 选择卡片查看内容、适用平台和证据码，按 1 编辑或 2 删除 |
| 2 查找卡片 | 输入编号或关键词，再选择匹配项 |
| 3 添加卡片 | 填写标题、典型表现、排除条件、下一步，选择适用范围与已有证据码 |
| 4 恢复内置卡 | 取消隐藏或丢弃本地修改，恢复随程序发布的版本 |

查卡时 `macos / darwin / osx`、`windows / win32 / win64`、`arch / archlinux` 分别视为相同系统。架构可另填 `aarch64 / arm64`、`x86_64 / amd64 / x86-64` 或 `loongarch64 / loong64`。openSUSE Leap 与 Tumbleweed 仍分别匹配。个人卡不扩大内置证据的适用范围。例如未限制系统、关联 `pacman_lock` 的个人卡可以手动查询，但 Ubuntu 报告即使混有 pacman 错误也不会自动推荐它。

个人卡默认可选仅手动检索，关联证据后可作为待核实候选。删除个人卡须确认且不能撤销。内置卡只允许改写说明或隐藏，底层检测规则和修复指引保持独立。个人卡无法注册命令或修复操作。

数据位于当前用户的 `$XDG_CONFIG_HOME/syst/cards.sqlite3`，默认使用 `~/.config/syst/cards.sqlite3` 或 Windows 的 `%APPDATA%/syst/cards.sqlite3`。本地修改和新卡只参与本地全文检索，不上传卡片内容。手工输入的在线查询会发送给所选服务。


本地或联网方式下，专业模式进入实时或离线诊断结果页，按 **6 故障候选**，选择编号查看证据和排除条件。模拟启动单独展示串口线索。

```sh
syst search "磁盘还有空间却不能创建文件"
syst search "开机等待设备后进入紧急模式" --online --json
syst assess --target /mnt/offline-root --online --json
syst check --baseline --json
```

### 读懂排查提示

例如 `syst search "网络显示已连接但网站打不开" --mode check` 会提示先区分地址访问失败和域名解析失败。选 `offline` 时只能参考离线服务依赖，不能用救援机的网络代替目标系统；选 `simulation` 或 `local_static` 时不推荐这两类探针。

内置卡均有口述示例、建议补问和排查顺序。`search --json` 的候选中，`user_phrases` 是用于检索的内置示例，`questions` 是建议补问，`route` 说明不同情况下一步查什么，`probes` 是按场景筛选的只读探针编号。未指定场景时可跨场景浏览。空列表表示没有对应的补查建议，不代表故障已经排除。

这些提示只供阅读，不会自动发问、请求模型或启动工具。实际补查仍要求本轮目标和参数合法。口述搜索结果一律待核实，不能作为修复依据。新建或改写的个人卡不携带这些内置提示，恢复原版后可重新查看。

### 筛选案例和查看指引

```sh
syst search "软件源" --system ubuntu --release 24.04 --arch x86_64 --mode offline
syst search --plan config.updates --system ubuntu --release 24.04 --mode offline
syst search "设备树加载失败" --arch aarch64
syst search "网卡接收错误" --mode check
syst search "串口无输出" --mode simulation
```

`--system` 和 `--release` 使用目标系统 os-release 的 ID 和 VERSION_ID。`--arch` 支持 x86_64 与 aarch64，也接受 amd64 与 arm64。检测场景包括本机快照 check、实时采样 live、本机静态 local_static、离线 offline 和模拟启动 simulation。

手动搜索省略筛选项时可浏览跨平台资料。自动诊断和指引查询缺少必要的平台信息时会跳过专属条目。离线盘未声明架构时不会借用救援机的架构。ARM64 资料仅供参考，未验证 ARM64 救援环境。

专业模式选中候选后按 **1 查看修复指引**。命令行可用 `--plan` 加案例编号，平台专属指引须同时提供相关筛选项。指引仅供阅读，关联能力仍受原有目标和审批限制。JSON 中 `auto` 表示有证据码可关联，不能据此判断可以自动修复。

### 在线检索

支持任意兼容 OpenAI `/embeddings` 的 HTTPS 向量服务。默认预设为[百炼北京区接口](https://help.aliyun.com/zh/model-studio/embedding-interfaces-compatible-with-openai/)（`text-embedding-v4`、1024 维，可用 `SYST_BAILIAN_WORKSPACE` 指定业务空间）。在系统设置打开 **3 向量模型配置**，可选择提供商预设，或按 API 填入兼容 OpenAI 的 HTTPS 完整地址（以 `/embeddings` 结尾）、设置模型 ID 和实际返回维度。切换接口会清除保存的密钥并切回本地检索。

密钥隐藏输入，输入 `-` 清除。设置保存在 `$XDG_CONFIG_HOME/syst/settings.json`，Linux 默认路径为 `~/.config/syst/settings.json`，权限 0600。密钥未加密，请勿共享配置文件或带密钥的救援盘镜像。仅内置百炼接口在未保存密钥时读取 `DASHSCOPE_API_KEY`。测试通过后返回主菜单选择用户或专业模式。

向量请求按量计费。查询向量每次在线计算，案例向量跨进程复用。首次仅发送当前适用的卡片，之后只补算新增、变化或损坏的卡片。

本地缓存位于 `$XDG_CACHE_HOME/syst/vectors`，Linux 默认使用 `~/.cache/syst/vectors`，Windows 可用 `%LOCALAPPDATA%/syst/vectors`。可将 `SYST_VECTOR_CACHE` 设置为可写的绝对目录，或设为 `off` 禁用持久化。只读环境仍能请求在线向量。清理缓存不会删除知识库，下次使用时会重建。

服务地址、模型、维度、预处理版本或 `SYST_VECTOR_REVISION` 不同时使用独立目录。如果供应商在同名模型下更换了向量空间，请更新修订标识。旧文件不会参与新查询，也不会自动清理。可以为不同救援环境指定各自的缓存目录。

- `search --online` 发送手写的查询原文，请勿输入敏感信息。没有现场证据时所有结果都标为待核实。
- `check`、`assess` 和交互诊断的在线查询只发送匹配的内置标题，不发送原始日志、路径、主机名称或分区标识。标题仍会反映故障类型。
- `knowledge.backend` 为 `bm25-fallback` 表示向量不可用，已切回全文检索。`none` 表示没有适用的检索特征。
- `knowledge.options` 最多给出五个方向。相关度只用于排序。历史日志与模拟记录保留引用，同名来源也不能提升当前风险等级。区分数据块和 inode 不足需本轮对应指标。置信度是证据等级，没有经过概率校准，不能当成修复成功率。原始报告及 `knowledge.evidence` 仅供本地核对，外发前应脱敏。

### 新增线索的范围

内置案例按适用范围关联证据入口，具体可见性取决于系统、场景、采样时间和权限。线索不会自动触发写入。

- 本机检查对比两次网卡错误计数，检查全局文件表、僵尸进程和已删除但仍被打开的文件。最多抽查 2048 个进程和 4096 个文件描述符，只提示占用至少 1 MiB 的已删除普通文件。
- 实时采样跟踪换页和处理器等待。同一进程连续四次驻留内存上升且累计增长至少 32 MiB 时提示复查。启动预热也可能满足条件。
- 离线检查结合挂载、引导引用和可读取日志。依赖日志的异常只有保留相应记录时才可发现。模拟启动从串口识别控制器与固件异常，运行满 60 秒仍无有效输出时提示核对串口。

## 专项诊断

结果页按 2 选择探测项目。服务、进程按编号选择，长列表用 11 和 12 翻页。离线服务清单包含历史记录及待核实的常用项。命令行支持 `--json`。

```sh
syst diagnose --unit dnf-makecache.service
syst diagnose --pid 1
syst diagnose --target /dev/disk/by-uuid/"${ROOT_UUID:?请先设置根分区 UUID}"
syst diagnose --target /mnt/offline-root --unit ssh.service
```

本机可查失败时间、直接依赖、日志及 PID 的 CPU、内存变化、线程和文件描述符。离线核对 GRUB、内核与 initrd 引用，或读取指定单元主文件中的依赖声明。目标程序不会运行。

登记盘注入和修复保留身份复核、备份与回读。只读整盘备份在同次开机内复用完整校验结果，文件身份、时间或大小变化后重新计算。模拟快照仅覆盖工作盘。

## 模拟启动

选定已登记的 Ubuntu 测试盘后按 **3 模拟启动**。

- **1 从原盘新建** 读取原盘当前状态，适合复现刚注入的故障。
- **2 读取副本** 用已保存的版本创建临时工作盘。此后修改不会覆盖存档。
- **3 管理副本** 选择副本后可改名或删除。删除须输入完整名称确认，旧版副本附带的快照也会删除。

**退出默认丢弃工作盘和本次快照。** 需要下次继续时，先按 **11 保存当前副本**，输入未占用的名称。保存包含工作盘与修复记录，不包含本次快照、客机内存或开机临时写入。旧版本已存在的工作盘会保留为带日期的副本。

以下按键仅适用于模拟系统。

| 按键 | 操作 |
|---|---|
| 1 / 2 | 查看后台采样结果 / 检测工作盘上的配置与日志 |
| 3 / 4 | 注入故障 / 修复故障 |
| 5 / 6 | 保存快照 / 回滚快照 |
| 7 / 8 | 备份并覆盖原盘 / 仅应用一项修复 |
| 9 / 10 | 数据迁移 / 系统重装 |
| 11 | 保存当前副本到救援机 |
| 12 | 联合诊断，仅本地和联网方式可用 |
| 13 | 模拟终端，进入待测 OS 交互串口（按 `Ctrl+]` 断开，退出后丢弃临时写入） |

在模拟系统内重装后，旧系统与快照保存在 `preinstall-*` 目录，新系统禁用 7 和 8。

采样结束后丢弃虚拟机本次启动的写入。注入和修复发生在临时工作盘上，按 5 和 6 可在本次会话中保存与回滚快照。覆盖会替换原盘全部分区和文件，仅限已登记的测试盘。原盘内容变化或仍有静态风险时停止。[存储与校验说明](design.md#310-存储与快照校验机制)

## 实时采样

进入模拟系统就开始准备客机并在后台启动，按 **1** 读取本轮结果，不重复开机。启动前配置风险与运行指标分别展示。首次启动需要准备临时盘，数据未就绪时会显示进度。修改工作盘前会停止客机，操作结束后从当前副本重新启动。退出模拟系统或 30 分钟无操作会停止客机并清理临时副本。每 15 秒一次，仅接收本次会话的数值字段。需要 systemd、串口和额外磁盘空间，客机数据仅作诊断线索。

## 独立副本修复

用 `syst repair --case 名称 --blind` 检查已准备的可信 GPT/ext4 副本。加 `--skill repair.logs` 可只看日志轮转方案。加 `--apply` 后仍需确认才能修改。模拟系统按 4 也使用此流程。定位故障不依赖注入记录或原始配置。当前只处理八类规则可明确识别的异常，修复前保存现场，复查配置后仍需验证启动和服务。

## 独立副本命令

已建立实验副本后，用 `syst repair --case demo` 查看失配行和分区清单。人工核对启动分区后再执行以下命令。先将 `BOOT_UUID` 设为该副本的启动分区 UUID。

```sh
syst repair --case demo --uuid "${BOOT_UUID:?请先设置启动分区 UUID}"
syst repair --case demo --uuid "${BOOT_UUID:?请先设置启动分区 UUID}" --apply
syst repair --case demo --verify
```

第一条只预览。写入前需输入副本名确认，程序会备份配置并回读核对。先用 `syst repair --case demo --rollback` 预览，再加 `--apply` 和副本名确认，仅恢复修复前的 fstab。回滚会重新引入原有挂载故障。恢复 `/boot` 或 `/boot/efi` 引用均须有修复完成记录，记录中的前后摘要须分别匹配备份和当前配置。只有开始记录、缺少旧审计或旧 UUID 发生变化时，会拒绝回滚。EFI 还要求唯一候选。不会回写固件或 EFI 文件，也不会启动虚拟机。模拟系统的快照与旧实验副本分开管理。副本准备、故障注入与验证条件见[实验环境说明](../lab/README.md)。

## 仅应用修复

在模拟工作区按 **8**，从已通过配置复查的项目中选择一项。仅在登记盘上重新推导相同修改，避免整盘覆盖。原盘内容发生变化时拒绝应用。

## 救援报告

用 `syst report --simulation` 查看模拟系统的近期操作。`--lab` 查看登记盘，`--case 名称` 查看独立副本。加 `--json` 输出结构化记录。

## 数据迁移与系统重装

| 专业模式 | 数据迁移 | 系统重装 | 操作目标 |
|---|---|---|---|
| 选盘后 | 5 更多工具 → 数据迁移 | 5 更多工具 → 系统重装 | 已登记的 VMware 测试盘 |
| 进入模拟系统后 | 9 | 10 | 当前工作副本，原盘不变 |

**数据迁移** 选 1 导出、2 导入、3 校验。可选全部资料、用户文件、配置或软件与服务清单。迁移包保存在救援盘 `/var/lib/syst/transfers`，未加密，可能含私钥。仅复制根分区内的普通文件，独立用户分区、链接和特殊文件需另行备份。

**系统重装** 按[介质清单](../catalog/README.md)准备 Debian 13.6 amd64 镜像。安装前可导出，安装后可选择迁移包导入。完整资料在新系统 `/srv/syst-recovered-包名`，可另选一个用户的文件放入 `/home/traveler/Recovered-包名`。不自动启用旧配置、恢复账号或重装旧软件。

**重装原盘会清空所有分区。** 程序先备份原盘，在空白镜像中离线安装、隔离试启动，最后要求输入目标盘名确认。写后核对整盘摘要，仍需重启验证。断电可能导致无法启动，备份需人工恢复。已有系统的重装仅限已登记的 VMware 测试盘。

选盘页按 **C** 或运行 `syst copies` 管理独立副本。原有 `syst install --case` 和 `syst migrate` 命令保留。

## 空盘安装

运行 `syst`，确认运行方式后选 **2 专业模式**，输入 **待验空盘** 的编号。按 1 检查整盘，再按 1 准备安装。可选导入已有迁移包。安装器在救援盘上生成镜像并试启动，通过后输入界面显示的安装确认词才会写盘。回车取消。

- 支持 x86_64、BIOS 启动、Debian 13.6 amd64 自动分区。按[介质清单](../catalog/README.md)准备离线 ISO。救援盘至少预留 9 GiB，较大的分区和迁移包可能需要更多空间。
- 目标须为至少 8 GiB、512 字节逻辑扇区的独立整盘。无分区仅表示待验，准备前与写入前均检查全盘。发现任何非零数据、设备变化或占用即停止。
- 安装会写入分区表和系统文件。校验通过后仍需从新盘启动验证。大盘检查较慢，写入时请勿拔盘或断电。

## 登记盘故障实验

在[已登记的 VMware 实验机](../lab/README.md)上选择 Ubuntu。按 **5 更多工具 → 故障实验 → 1** 选择故障，**1** 确认或 **0** 取消。按 **2** 离线诊断，再按 **4** 根据现场证据修复。若只想恢复实验前的配置，改选 **5 更多工具 → 故障实验 → 2 撤销注入**，仅在当前内容与记录一致时可用。

可选故障涉及启动挂载、主机名、键盘布局、软件源、时间同步、日志轮转和控制台编码。每次只注入一项。修复会重新检查配置。登记盘的启动故障另做隔离试启动。通用修复可能选用有效默认值，无法保证恢复个人偏好。

### 向量重排失败时

结果显示 `bm25-fallback` 时，整批结果只采用离线全文检索。向量接口必须为每条输入返回唯一的从零开始的整数索引，响应上限为 2,000,000 字节。缺项、非法分数或读取模型信息失败时都不保留部分向量排名。可用 `syst search --system windows BCD` 对照离线结果。

### 自定义报告规则

快速开始时选择一种系统，运行下列命令之一。最后的系统名决定规则适用的报告类型，目录名可以自定。

```sh
syst scripts template my-windows --rule windows
syst scripts template my-mac --rule macos
syst scripts template my-linux --rule linux
```

每条命令在新目录创建 `scripts.json` 与 `boot.syst`，已有目录会被拒绝。进入目录后编辑条件，再运行 `syst scripts preview scripts.json` 查看清单。示例编号为 `user.boot`。创建与预览不会登记或比较报告。Windows 可生成和预览示例，登记及比较仍限满足权限检查的 POSIX 环境。

在满足上述登记条件的 POSIX 私有目录中，可对已有 Windows 或 macOS 报告做一次只读比较。先用 `syst scripts template scripts.json` 创建清单，将模板中 `user.boot` 的文件名改为 `boot.syst`，保留只读、禁用设置。在同目录创建以下 UTF-8 文件 `boot.syst`，核对 Windows 内核非空且 EFI 加载器为空的组合。

```json
{"schema":"syst.check/1","system":"windows","all":{"kernel":"present","winload_efi":"empty"}}
```

```sh
syst boot-files /mnt/windows-copy --json > report.json
syst scripts register scripts.json
# 核对清单后，按提示使用登记摘要再次执行 register
syst scripts check scripts.json --id user.boot --report report.json
# 复核报告摘要与条件，再在上一条命令末尾追加 --confirm 和显示的 check- 确认码
```

报告须由当前用户持有且不超过 128 KiB。规则最多 8 KiB，`all` 中至少写一个条件，所有条件都相等才返回 `matched: true`。Windows 和 macOS 的文件状态仅限 `present`、`empty`、`unconfirmed`。未确认不等于文件缺失。比较前会按扫描时的条件复核系统归属，核对加载器或内核的汇总与明细是否一致。任一候选非空则汇总为非空，否则有空文件则汇总为空。检查仅验证报告内部一致性，不证明来源或内容真实。两个平台均可选 `kernel`，其他字段如下。

| system | 可用的其他字段 |
| --- | --- |
| windows | loader、system_hive、winload_efi、winload_exe |
| macos | version_plist、launchd、kernel_file、kernel_collection |

`--json` 预览输出 `confirmation`。确认码绑定登记摘要、规则编号和报告原始字节，相同输入可复用，不会自动执行。比较成功与否由 `matched` 表示，退出码 0 表示命令正常完成。报告可能过期或被编辑，结果只供参考。规则不能指定命令、路径或网络地址。程序不执行 Python、Shell 或 PowerShell 文件，也不更改目标或授予修复权限。

### 自检中的工具证据

查看 `syst capabilities --target /mnt/linux-copy --json` 的 `platform.evidence_scope`。只有 `offline_target` 代表离线目标的文件证据。发现候选分区但未读取其内容时为 `none`，救援环境的结果单列在 `host_platform`。读取目录副本时，包管理器、网络、GRUB 和 initramfs 的 `present_tools` 仅计非空普通文件。即使标为 `detected`，也未确认工具可执行或适用于修复。

### 启动文件恢复演练

`syst boot-lab` 只在内存中试验替换和回滚。请单独准备样本目录，勿指向系统卷。示例目录 `samples` 中只需以下两组文件中的一组，文件名区分大小写。

| 模式 | 异常副本 | 独立参考副本 |
| --- | --- | --- |
| bcd | `broken/BCD` 为空，或有 REGF 标识且截断、头部校验不符 | `reference/BCD` 长度恰为基块加声明的数据区长度，通过基块、HBIN 范围和单元边界检查，根偏移须落在已分配且有根标志的 NK 单元起点，名称长度非零且在单元内，未压缩名称长度须为偶数，单文件最多 4 MiB |
| macos-version | `broken/SystemVersion.plist` 为空 | `reference/SystemVersion.plist` 能提取版本声明，最多 4095 字节 |

从已验证的同一目标备份记录中取得参考文件的 SHA-256，替换示例占位符。临时计算陌生文件的摘要无法证明其来源。确认原始采集、备份和卷归属后运行预览。

```sh
syst boot-lab bcd samples --reference-sha256 <独立参考摘要> --json
syst boot-lab macos-version samples --reference-sha256 <独立参考摘要> --json
```

复核两份摘要、模式和异常后，在对应命令末尾追加 `--confirm <confirmation 的值>`。程序重新读取样本，确认码只适用于相同模式和相同文件内容。内存备份后替换、复查，即使验证失败也尝试回滚。成功时 `rolled_back` 为真，`restored_sha256` 与 `source_sha256` 相同。

演练只核对 BCD 副本的有限结构，核对根名称是否含空字符、未压缩名称是否为有效 UTF-16LE，不展示名称或解析启动对象，不能证明它属于目标系统。`boot-files --bcd-header` 仍只核对头部，不扫描数据区。

缺失、超限、链接、BCD 写入序号不同或非空的未知版本文件均拒绝演练。保留原始事务日志。程序不写回文件、不导出替换件、不回放日志，也不改变 BCD 启动项、系统签名或 APFS 卷组。演练成功仅说明内存操作可逆，不能验证真实启动恢复。

### 按发行版和架构查卡

```sh
syst search --system alpine APKINDEX.tar.gz
syst search --system arch pacman db.lck
syst search --system opensuse-tumbleweed zypper PackageKit
syst search --arch riscv64 BOOTRISCV64.EFI
syst search --arch loongarch64 BOOTLOONGARCH64.EFI
```

两张 EFI 卡供手动排查。使用 `syst probes probe.offline_logs --root /mnt/linux-copy --run --json` 可只读检查文本日志中的 APK 索引签名错误、pacman 事务锁和 libzypp 事务锁。探针返回历史线索，诊断卡另按目标发行版过滤。包事务锁要在原机核对持有者，不能凭副本中的文件删除锁。EFI 文件名须结合原机架构和启动路径判断。

在只支持 ASCII 的终端可运行 `syst --lang ascii boot-files --help`、`syst --lang ascii boot-lab --help` 或 `syst --lang ascii scripts --help`。语言选项放在子命令前。启动检查的 JSON 状态值在各语言下保持一致。

### 容器内无法获取设备清单

Linux 上创建本机套接字被拒绝时，扫描和离线评估会尝试用当前用户权限获取设备清单，不自动提权。若 `lsblk` 缺失、超时或无法读取设备信息，目标选择会停止。仅需查看目录副本的历史日志时，可使用 `syst probes probe.offline_logs --root /mnt/linux-copy --run --json`。该探针不挂载设备，也不替代完整的离线评估。

### GRUB 根参数核对

未读到主配置时，先确认实际引导器与独立启动分区。`boot_health.pairing.missing_grub_targets` 兼容保留两类引用，带 `file` 的来自 BLS 条目。仅 BLS 文件缺失时提示 `boot.review_bls_files`。只有已读取的 GRUB 主配置本身存在缺失引用或根标识冲突时，才建议人工核对是否需要重建。

`syst probes probe.offline_boot --root /mnt/linux-copy --run --json` 可查看根参数是否已核对。目录副本缺少设备清单时不能确认 UUID 归属。行尾注释中的旧参数不参与判断。重复的 `root=`、动态变量、复杂引号、转义及 `--` 后的参数都可能影响实际启动结果，请在原机核实生效条目。修复预览只处理能唯一定位的简单字面量，存在歧义时不生成替换内容。

### 服务命名空间设置失败

`syst probes probe.offline_logs --root /mnt/linux-copy --run --json` 可将 systemd 服务主进程或控制进程的 `status=226/NAMESPACE` 退出记录归为 `unit_namespace`。这是历史线索。用 `syst search --plan service.namespace` 查看路径、依赖挂载和容器限制的核对步骤。保留服务隔离策略。

### 服务运行身份失败

从离线副本运行 `syst probes probe.offline_logs --root /mnt/linux-copy --run --json`。systemd 服务主进程或控制进程以 `217/USER`、`216/GROUP` 退出时会记录 `unit_identity`。这是历史线索，无法单凭退出码判断账户不存在。用 `syst search --system debian "status=217/USER"` 查卡，或用 `syst search --plan service.identity` 查看人工核对步骤。请对照 [systemd.exec 的退出状态](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html#Process%20Exit%20Codes)，保留原服务权限。

### SUSE Linux Enterprise Server

`syst capabilities --target /mnt/sles-copy --json` 保留 `sles` 标识。参考 [SLES 12 SP1 系统标识样本](https://github.com/python-distro/distro/blob/32d4566aaa9cfb0fac45de4c27a2d1de1ce2c030/tests/resources/distros/sles12/etc/os-release)，其余为模拟路径测试。目录存在不能证明已导入签名密钥，openSUSE 的 EFI 目录也不能证明 SLES 使用了该引导器。查锁冲突可用 `syst search --system sles "zypper PackageKit"`。涉及 Btrfs 时先核对实际启动子卷和快照，不自动清理锁或重建启动文件。

### Amazon Linux 和 Oracle Linux

`syst capabilities --target /mnt/linux-copy --json` 分别保留 `amzn` 和 `ol` 标识。包管理器分组 `dnf-rpm` 也覆盖 YUM。请查看 `present_tools`，仅发现 YUM 不代表安装了 DNF。仅凭 EFI 目录无法判断固件采用的厂商启动项。查卡可用 `syst search --system ol "rpmdb open failed"` 或 `syst search --mode offline --system amzn "dracut initqueue timeout"`。

### Armbian 板级启动线索

[公开 NanoPi M4V2 样本](https://github.com/python-distro/distro/tree/32d4566aaa9cfb0fac45de4c27a2d1de1ce2c030/tests/resources/distros/armbian) 的基础系统标识为 Debian。对 Debian 或 Ubuntu 目录副本，若 `etc/armbian-release` 是非空普通文件，`syst capabilities --target /mnt/board-copy --json` 会另列 `boot_health.armbian_files`。其中只含固定路径的非空或空文件状态。没有列出的项可能是链接、独立分区或不可读文件。不会读取启动脚本或环境变量内容，也不根据该文件确认板型、架构或实际引导路径。先核对原板选择的介质与设备树，不套用基础系统的内核镜像或 GRUB 重建命令。

### Raspbian、Kali 和 Manjaro

`syst capabilities --target /mnt/linux-copy --json` 按 `os-release` 的实际 ID 选择规则。`raspbian`、`kali` 可核对 APT 与 dpkg，`manjaro` 可核对 pacman。均不套用 Ubuntu 软件源修复。单独缺少 GRUB 配置时不建议重建。

对于 `raspbian`，`boot_health.raspberry_pi_files` 分列 `boot` 与 `boot/firmware` 中发现的配置文件和内核镜像。只检查固定文件名及大小，不读取启动参数。请核对板型和[固件实际选择规则](https://www.raspberrypi.com/documentation/computers/config_txt.html#kernel)，不同目录的文件不能拼成一套启动证据。独立启动分区未挂载或跨设备时可能看不到文件。仅有 Debian 标识时不会按文件名猜测设备是树莓派。

目录自检读取配置文本时最多读取 128 KiB。若文件是多重硬链接、特殊文件，或读取前后发现文件被替换、大小或修改时间发生变化，会放弃这份内容。支持 `dir_fd` 与 `O_NOFOLLOW` 的平台会逐层打开目录。请使用稳定的只读副本，避免在采集期间同步或更新文件。


### Linux 目录报告规则

在满足登记条件的 POSIX 私有目录中，用 `syst capabilities --target /mnt/linux-copy --json > report.json` 导出离线副本报告。按[自定义报告规则](#自定义报告规则)的步骤登记并预览，示例规则如下。

```json
{"schema":"syst.check/1","system":"linux","all":{"distro":"alpine","package_manager":"partial","boot_health":"unknown"}}
```

| 字段 | 可比较的值 |
| --- | --- |
| distro | 矩阵中的发行版 ID，例如 alpine、debian、ol |
| package_manager、network、grub、initramfs | detected、partial、absent、unknown |
| boot_health | clear、risk、clue、unknown |

只接受目标目录、发行版与证据来源一致的只读自检报告。报告中的路径仅用于字符串核对，程序不会按报告路径打开文件。拒绝仅含救援机证据、混合来源、受保护目标和已授权的报告。结果不含主机信息或目标路径。报告可能被编辑，匹配不能授权修复。

### 比较离线日志证据码

在满足登记要求的 POSIX 私有目录运行以下命令。模板默认比较 `block_medium`。如需其他条件，先编辑 `boot.syst`，再登记。

```sh
syst scripts template history-check --rule linux-logs
cd history-check
syst probes probe.offline_logs --root /mnt/linux-copy --run --json > report.json
syst scripts register scripts.json
# 核对来源和条件，重新运行上一条命令并追加 --confirm 和登记摘要
syst scripts check scripts.json --id user.boot --report report.json
# 核对报告摘要后，重新运行上一条命令并追加 --confirm 和本次 check- 确认码
```

`system` 使用 `linux-logs`。`all` 可选以下证据码，预期值仅接受 `observed`。所有指定证据码均出现才匹配。

| 类别 | 证据码 |
| --- | --- |
| 存储 | block_medium、block_transport、block_alloc、io_error、reset、fs_error |
| 启动挂载 | boot_dependency、boot_uuid |
| 服务 | unit_identity、unit_namespace、unit_stdio、env_missing |
| 软件包 | apk_signature、pacman_lock、zypp_lock、dpkg、dnf |

只比较已导出的历史汇总，不回读源路径。缺少可读日志、明细截断、来源或计数矛盾时拒绝比较。`not_observed` 仅表示已读取的日志未出现该码。多项命中不代表它们在同一时刻或同一设备发生。报告不能证明故障仍然存在，匹配也不授权操作。

### 启动分区依赖失败

当 systemd 报告 `Dependency failed for boot.mount - /boot.` 或对应的 `boot-efi.mount - /boot/efi` 时，用以下命令分别查看诊断卡和处理指引。

```sh
syst search "启动分区挂载依赖失败" --system debian --mode offline
syst search --plan boot.mount --system debian
```

`probe.offline_logs` 只把这类记录标为历史线索。个人规则可用 `{"schema":"syst.check/1","system":"linux-logs","all":{"boot_dependency":"observed"}}` 对照导出的报告。先核实原机磁盘、解锁状态和更早的设备超时记录，再核对完整 UUID。截断的串口设备名不能作为改写依据。

### GRUB 根分区引用修复前提

`repair.grub` 只处理能确认属于根文件系统的 `/boot/grub/grub.cfg`。目标 fstab 必须可安全读取，具有唯一且匹配目标的必需根挂载。遇到独立 /boot、/boot/grub 或配置文件挂载，先核对实际引导分区。配置缺失、路径含无法判定的转义或挂载点不规范时，只做人工复核。

### 修复前检查 EFI 候选分区

修正 Linux `/boot/efi` 的 UUID 之前，程序在只读挂载的候选分区查找 EFI 应用。每个文件最多读取前 4096 字节，检查 PE 头声明、可执行标志、子系统和标准文件名对应的机器码。节表须在读取范围内，非空节的文件范围不能超出文件，入口须落在唯一的可执行节且对应实际文件数据。仅查看架构时不要求这些修复条件。单目录最多 1024 项，从 EFI 目录起最多检查六层、合计 4096 项。无法取得合格证据时停止该项修复，请在副本上核对文件是否完整以及分区归属。通过检查也不能证明签名、来源、固件兼容性或可启动性。程序不会运行这些文件或写入 EFI 分区。

检查 macOS 版本时，XML 的 `plist` 根元素仅接受无属性或 `version="1.0"`，内部 `dict` 不接受额外属性。不支持的版本或属性会显示为未确认，也不会被用作内存演练的参考文件。请保留原始副本核对来源。

`mount: /boot/efi: can't find UUID=C707-7421.` 表示当时挂载工具没有找到所列卷。独立报错行中的 `/boot` 和 `/boot/efi` 支持完整的 FAT 卷号或常见的 36 字符 UUID。个人规则可检查 `boot_uuid` 是否为 `observed`。先确认磁盘连接和解锁状态，核对当前副本中的分区与 fstab，不能仅凭历史报错改写引用。

单独粘贴上述启动挂载报错或 systemd 启动分区依赖报错时，未指定架构时，内置卡聚焦 `boot.mount`，不根据路径推测处理器、交换分区或磁盘阵列。个人卡继续按原有规则匹配。要查板级引导文件，请直接搜索文件名，例如 `syst search BOOTAA64.EFI --arch arm64`。

终端不足 76 列时，查卡和处理指引自动使用无色短标题并按显示宽度换行。复制给脚本时请使用 `--json`，该输出不随终端宽度改变。

`search --local` 使用本机回环接口，失败时显示“本机向量不可用”并回退全文检索。判断检索结果时请看实际返回的后端，`bm25-fallback` 表示本次没有使用向量分数。回退不会改用云端。

当 GRUB 配置只解析到一个带版本内核和紧随其后的一个非空普通镜像（`initrd.gz`、`initrd.img`、`initrd` 或 `initramfs.img`），缺少同版本文件名时请人工核对镜像来源和内核版本。程序不会仅据此建议重建，也不会把这个镜像计为版本匹配。配置截断、动态路径、额外启动项或 BLS 配置不适用这条判断。

### 本机向量模型核对

配置 `local_embed_model` 后，查询和卡片批次的响应若带 `model`，其值必须和配置一致。名称不符时本次检索降级到全文检索，旧版本未做此核对的指定模型缓存会重新生成。服务使用别名时请核实它返回的名称。留空仍允许使用服务默认值。服务省略该字段时不能校验实际模型，此检查也无法证明模型身份。

### 个人 Linux 规则的输入检查

`capabilities --target` 导出的 JSON 中，启动状态必须与配对明细、证据缺口一致。缺少已配对内核无法判定正常。版本或执行标记异常时 `scripts check` 拒绝使用该报告，请重新只读采集。字段一致性检查无法确认报告来源，报告不能授予写入权限。

### 如何看实验副本的启动报告

`syst repair --case demo --verify` 在临时写层上测试传统 BIOS 启动。即使分区表里有 ESP，测试通过也只表示取得串口登录提示和预期的 /boot 挂载证据。UEFI 需要单独验证。新报告仅在该测试明确记录 bios 时显示固件范围。历史记录缺少此字段时保留原文。

### 同时看到两个启动挂载错误

如果日志同时出现 `boot.mount` 和 `boot-efi.mount` 依赖失败，先查 `/boot` 的设备和 fstab。父挂载失败会影响下层，即使 ESP 正常。复制这两条错误到 `syst search` 即可查卡。仅凭挂载路径无法判断 CPU 架构。如需查固件架构，请一并提供引导文件名。

### 托管系统文件头检查

Portable checks 在 GitHub 托管的 Windows 和 macOS 上使用临时目录，取固定系统文件的至多 4096 字节前缀并保留文件长度。打包版 `boot-files --architecture --macos-version --json` 只扫描临时样本。Windows 核对内核和 EFI 加载器，macOS 对照版本声明和 launchd。损坏副本须返回未确认。测试不上传系统文件，不涉及注册表、用户目录、挂载、写盘修复或启动验证。

### 托管环境的内存演练

仅在 GitHub 托管的 Portable checks 上，Windows 使用 `bcdedit /createstore` 在新建临时目录生成空存储，macOS 读取限长版本声明。演练输入为同一临时目录下的两份独立文件，BCD 故障样本仅保留 512 字节，版本故障样本为空。`syst boot-lab` 的替换和回滚限定在内存。若 BCD 有声明区域之外的预留字节，必须拒绝并记录，不裁剪参考文件。没有读取在用的 BCD，也没有修改启动项、验证系统启动或写回系统卷。

### 服务自行选择默认模型时

`local_embed_model` 留空时，同一次检索的查询和卡片响应必须都省略 `model` 或声明相同的模型名。服务切换默认模型后，重新建立对应的卡片缓存。没有名称时不复用磁盘向量缓存。名称不一致时回退到全文检索，服务返回的名字不会用于改变请求参数。

### 目录有两套完整内核时

`capabilities --target` 还会比较相邻 GRUB 指令和同一 BLS 启动项中的版本名。若 6.1 内核引用 6.2 镜像，即使两套文件都在，也会列出冲突并保留未确认状态。微码不参与版本比较。此项不读取镜像内容，不运行引导脚本，也不自动重建。

## 修复证据对比

先用 [QEMU 实验脚本](../lab/qemu-fstab.md) 取得一个实验目录。把脚本首行 `Private test workspace` 后的目录作为参数。命令以当前用户只读运行，不启动虚拟机，不挂载镜像，不执行修复。

```sh
syst repair-report compare /path/to/syst-fstab.example
syst repair-report compare /path/to/syst-fstab.example --json
```

[RISC-V 最小客机](../lab/qemu-fstab.md) 的报告使用 `riscv64`。检查离线目录时，`capabilities --target` 和实验副本修复只把名称匹配 `vmlinux-<版本>-riscv64`、Image v0.2 魔数和长度合理、且 EFI 应用头符合 RISC-V 64 位的文件纳入这类候选。文件头不能证明签名有效或整机可启动。

按顺序看修复前、修复操作、修复后、回滚操作、回滚后。实验故意回滚到原故障，`rollback_consistent=true` 表示还原的 fstab 与备份逐字节相同且原故障再次出现。此时最终副本仍有故障。只有 `recovered=true` 才表示修复后那一次目标引导已观察到预期挂载。Debian 场景还要求串口登录提示，未测试认证。

| 总结果 | 含义 |
|---|---|
| `verified` | 同案标识、清单、配置变化、审计、启动和回滚证据均符合预期，退出码为 0 |
| `failed` | 观察到修复后故障仍在，或回滚后仍成功挂载 |
| `inconclusive` | 记录不完整、未绑定或缺少关键证据，未知结论用 JSON 的 null 表示 |
| `rejected` | 目录不安全、案例或摘要冲突，或配置与审计不一致 |

非 verified 的退出码为 1。请保留原始目录并核对采集过程。不要手工拼接不同运行的日志。v3.8 的旧目录可用 `--profile debian-parent-efi` 等原实验名称查看阶段现象，缺少同案标记时不能取得 verified。

输出仅含枚举、布尔值和固定挂载点，不回显目录、设备 UUID、用户、案例编号、原始日志或摘要。输入只取五份日志、三份配置、备份、审计和摘要清单，每份最多 128 KiB。链接、特殊文件和超限输入不作为证据。清单可检测混用和内容变化，不能认证采集人或防止整套记录被伪造。结果不授权写入，也不证明实体机可启动。

### 批量核对个人规则

在[已登记清单](#自定义报告规则)所在的私有目录内，先导出一份只读报告。以下命令要求支持登记权限核对的 POSIX 环境。

```sh
syst scripts check-all scripts.json --report report.json
```

首次只列出适用的规则编号、预期条件和跳过项数量。核对整组内容后，在命令末尾追加 `--confirm` 和预览给出的完整确认码。加 `--json` 可取得每条规则的 `expected`、`actual`、`matched` 以及整组 `matched_count`。命令成功表示完成比较，是否符合条件请查看各项结果。

同一批只能使用一份报告。Windows 和 macOS 使用 `boot-files --json`，Linux 目录使用 `capabilities --target` 的 JSON，历史报告使用 `probe.offline_logs`。历史未命中不能排除当前故障。清单中的原生脚本只参与文件摘要核对，从不加载或执行。单条规则与整组确认码不可互换。报告、规则或登记内容变化后，旧确认码失效。

如果 Linux 报告宣称内核和镜像配对正常，检查还会核对非空文件、配对表及版本化内核的模块证据。冲突时请重新导出报告。比较不会重新打开报告中的目标路径，也不授予修复权限。

### 核对同一系统目录的架构

`syst boot-files ROOT --architecture --brief` 在 Windows 目录对照 ntoskrnl.exe 与 winload.efi、winload.exe，在 macOS 目录对照内核或内核集合与 launchd。如果两侧都识别出已知架构、没有共同项，就列出文件名和各自的架构。可先核对副本是否来自同一安装，再查看提示的故障卡。通用 Mach-O 只需有一个共同切片。

`--json` 的 `architecture_conflicts` 只列出能确认的差异。没有差异记录时，仍可能缺文件、格式未知或存在多系统目录。另挂的 EFI 分区、救援机 CPU 均不参与对照。此检查不能判断实际启动路径、文件签名或系统是否可启动，也不会替换任何文件。

### 服务标准流错误

`syst probes probe.offline_logs --root /mnt/linux-copy --run --json` 把 systemd 服务进程退出记录中的 `208/STDIN`、`209/STDOUT`、`222/STDERR` 归到历史线索 `unit_stdio`。可在 linux-logs 规则里核对该字段。普通服务启动失败单列为 `unit_start`，只有明确的依赖失败才列为 `dependency`。

用 `syst search --plan service.stdio` 查看排查步骤。请从同一次启动的首条报错确认是否有 Failed at step，再核对输入、输出或错误输出对应的路径、设备和挂载顺序。程序自身也可能返回相同退出码，不能据此关闭日志或放宽访问权限。

### FAT32 实验卷演练

`syst boot-lab bcd-esp DIR --reference-sha256 SHA256 --json` 在内存中核对一个独立 FAT32 镜像里的 EFI/Microsoft/Boot/BCD。只演练基块校验字段损坏、其余字节与同一来源参考文件完全一致的情况。使用实验前另存的参考 BCD 摘要。不要使用真实 ESP、设备、用户文件或整个系统盘。

在仓库根目录用 Debian 13 的 dosfstools 4.2 和 mtools 创建合成案例。以下脚本在新临时目录生成 64 MiB 文件，无需挂载。示例 BCD 只有格式测试所需的结构。

```sh
(
set -eu
umask 077
d=$(mktemp -d)
mkdir "$d/reference" "$d/broken"
PYTHONPATH=src:tests python3 -B - "$d" <<'PY'
import sys
from pathlib import Path
from test_boot_lab import BootLabTests
root = Path(sys.argv[1])
data = bytearray(BootLabTests.hive())
(root / "reference/BCD").write_bytes(data)
data[508] ^= 1
(root / "BCD").write_bytes(data)
PY
cd "$d"
sha256sum reference/BCD
mkfs.fat -F 32 -s 1 -n SYSTLAB -C broken/esp.img 65536
mmd -i broken/esp.img ::/EFI ::/EFI/Microsoft ::/EFI/Microsoft/Boot
mcopy -i broken/esp.img BCD ::/EFI/Microsoft/Boot/BCD
printf 'DIR=%s\n' "$d"
)
```

首次只预览。核对 `source_sha256`（整卷）、`reference_sha256`（参考 BCD）以及 `change` 后，追加 `--confirm` 和原样确认码。程序逐项核对布局、两份 FAT、固定目录项和连续簇链。内存中保留原卷，仅替换四字节校验字段，重新读取并验证，再回滚并逐字节比较整卷。`after_image_sha256` 为演练中间态，`restored_sha256` 应与原卷一致。

仅接受上述生成器的固定布局。不同格式化参数、额外文件、链不连续、文件内容另有差异或参考摘要不匹配都会拒绝。此功能不分析 BCD 的启动对象，不写盘，不验证 Windows 能否启动。

单独搜索 `status=209/STDOUT` 或粘贴完整的 systemd 服务进程退出行时，内置卡只显示与该状态对应的类别。适用于 208/STDIN、209/STDOUT、222/STDERR、216/GROUP、217/USER 和 226/NAMESPACE。多个状态或附带描述时保持综合检索。个人卡仍按原有资格参与本地检索。搜索命中只提供建议。

### 核对 U-Boot 的 extlinux 菜单

使用 `syst capabilities --target DIR --brief` 查看提示，改用 `--json` 后查看 `boot_health.extlinux.entries`。按 `line` 回到目标副本中 `boot/extlinux/extlinux.conf` 对应的 LABEL。普通和救援项分别核对，`declared_default` 只表示配置声明。

检查限于 32 KiB、32 个启动项以内的菜单，以及直接指向启动目录文件的字面路径。空文件或明确版本冲突标为 review。动态路径、无法核实的文件、重复标签和外部引用保留为 unconfirmed。即使版本名相同也需人工核对实际启动分区、板型和设备树。程序不会解析启动参数、执行目标脚本或建议重建 GRUB。

### 从离线日志报告查卡

先导出已挂载 Linux 副本的日志摘要。将输出保存为新的 JSON 文件，保留原始报告。

```sh
syst probes probe.offline_logs --root /mnt/linux-copy --run --json > offline-logs.json
syst search --report offline-logs.json --system debian
syst search --report offline-logs.json --system debian --json
```

第二步可在断开目标后运行。省略 `--system` 时不会推断发行版。只支持完整的 `probe.offline_logs` 报告，最大 128 KiB，拒绝链接、截断、重复字段或明细与汇总不一致的输入。检查只能核对报告内部一致性，不能证明文件来源。

结果列出命中的历史证据码、卡片编号和复核入口。比如 `unit_stdio` 对应 `syst search --plan service.stdio`。启用的个人卡可按已有证据码参与本地匹配。报告里的摘要、路径和原文不参与检索。只查本机知识库，不能同时指定 `--online` 或 `--local`。无命中不排除故障，有命中也不能证明问题仍然存在。程序不会重读目标、运行脚本或授权写盘。

`repair-report compare` 也识别 [ARM64 U-Boot 实验](../lab/qemu-fstab.md#arm64-u-boot-与-extlinux)。菜单配置与串口加载证据分别核对。仅出现 ARM64 标记、缺失盘内加载记录或内核和 initrd 版本不同，均不能确认本次启动。

### HFS 实验分区

`syst boot-lab macos-hfs DIR --reference-sha256 SHA256 --json` 只接受专门生成的单文件 HFS+ 实验分区。用 Debian 13、xorriso 1.5.6 和 Python 3 在新目录内创建样本。脚本不需要挂载或管理员权限。

```sh
(
set -eu
umask 077
d=$(mktemp -d)
cd "$d"
mkdir -p broken reference tree/System/Library/CoreServices
python3 -B - <<'PY'
from pathlib import Path
import plistlib
data = plistlib.dumps(dict(ProductVersion="15.2", ProductBuildVersion="24C101"))
Path("reference/SystemVersion.plist").write_bytes(data)
Path("tree/System/Library/CoreServices/SystemVersion.plist").write_bytes(bytes(len(data)))
PY
sha256sum reference/SystemVersion.plist
xorriso -as mkisofs -hfsplus -V SYSTLAB -o lab.iso tree
python3 -B - <<'PY'
from pathlib import Path
import struct
raw = Path("lab.iso").read_bytes()
parts = []
for i in range(1, 17):
    row = raw[512*i:512*i+512]
    if row[:2] == b"PM" and row[48:80].rstrip(b"\0") == b"Apple_HFS":
        parts.append(struct.unpack_from(">II", row, 8))
start, length = parts.pop()
assert not parts and length == 40
Path("broken/version.hfs").write_bytes(raw[start*512:(start+length)*512])
PY
printf 'DIR=%s\n' "$d"
)
```

首次显示预览。核对整卷摘要和预先记录的参考文件摘要后，在命令末尾追加 `--confirm` 和完整确认码。仅接受实验布局中的 System/Library/CoreServices/SystemVersion.plist 全部清零且长度与参考文件相同，最大 2048 字节。程序检查主备卷头、目录记录、路径和文件分配位置，确认后在内存内替换并重新解析版本声明，最后逐字节核对整卷回滚。源分区文件保持原样。

这是固定 20 KiB 布局的格式演练。不要使用实际系统卷、设备或整个 ISO。此检查不能确认系统版本来源、系统完整性或可启动性，不支持 APFS、FileVault 或签名系统卷。

### 从报告生成个人规则

用已有的 `boot-files`、Linux 目录 `capabilities --target` 或 `probe.offline_logs` JSON 生成规则。先查看能用的字段和报告摘要，再挑选希望下次比较的项目。下面以 Windows 目录报告为例。

```sh
syst scripts derive --report report.json
syst scripts derive my-check --report report.json --field kernel --field winload_efi
syst scripts preview my-check/scripts.json
```

第一步只读，不写文件。第二步在新目录生成 `boot.syst` 和 `scripts.json`，已有目录不会被覆盖。两次都读取当前报告，请核对摘要是否一致。只保留选中的枚举值，忽略目录名、原始日志及报告中的任意文本。历史日志只能选取确实命中的受支持证据码。匹配表示条件相同，不能证明当前状态健康。

生成后可自行编辑。默认禁用，不登记、不执行，也不授权修复。需要使用时再按[自定义报告规则](#自定义报告规则)在受支持的 POSIX 环境中预览并确认登记，随后用 `scripts check-all` 对照新报告。

### 从 Windows 或 macOS 启动文件报告查卡

```sh
syst boot-files /mnt/windows-copy --efi /mnt/esp-copy --bcd-header --architecture --json > win.json
syst search --report win.json
syst boot-files /mnt/macos-copy --architecture --json > mac.json
syst search --report mac.json --json
```

只读取本地 JSON，原目录可以离线。可用 `--system windows` 或 `--system macos` 核对系统归属。不会调用个人脚本、模型或网络。按记录的异常查内置卡，结果的 `scope=snapshot`，仅供复核。

| 已观察到的线索 | 复核卡 |
| --- | --- |
| BCD 头部写入序号不一致 | win.sequence |
| BCD 头部其他结构异常，BCD 或 Windows 启动管理器为空 | win.bcd |
| Windows 加载器为空或与内核架构冲突 | win.loader |
| macOS 内核、内核集合或 launchd 为空，或内核与 launchd 没有共同架构 | mac.kernel |

同卷架构冲突按逐文件记录重新计算。未确认、未扫描、单独的版本声明或一致的文件头不触发推荐。空列表不表示可启动。报告归属不明或证据冲突时，重新采集同一时间点的副本。报告内容无法证明副本来源，执行任何恢复操作前仍须验证备份和取得批准。

### 服务无法进入工作目录或执行程序

- `syst search --system debian status=200/CHDIR` 查 WorkingDirectory、目录访问权限与依赖挂载。
- `syst search --system debian status=203/EXEC` 查对应的启动命令、程序文件、脚本解释器与执行权限。
- 对明确的环境文件读取错误，核对 EnvironmentFile 路径、访问权限和挂载。不要粘贴变量值。用 `syst search --plan service.env` 查看备份、隔离复测和回滚指引。

离线探针只按完整服务主进程或控制进程退出行，或带明确原因的环境文件读取失败行生成历史码 `env_missing`。单独的退出码可用来查卡。旧报告保留采集时的匹配结果，需用新版重新探测才能应用更严格的规则。退出码不能单独证明文件缺失。

### 从离线日志起草个人卡

有一份离线日志报告时，可以从已观察到的证据码开始。发行版由你指定，请核对样本来源。以下文件来自下节的两个探针命令。

    syst cards draft --report example.json --system debian
    syst cards draft --report example.json --system debian --against control.json --code env_missing --output my-card.json

第一行只在终端预览。第二行只新建 JSON 文件。可省略 --code 生成全部适用草稿，省略 --against 时不会过滤反例。一个证据码可能对应多张内置卡，每个适用组合生成一张带新编号的个人卡。反例中也出现的码一律跳过，没有适用组合时拒绝写入。

草稿只使用内置文案、指定的发行版和通过校验的证据码，不带服务名或原始日志。调整标题、典型表现、排除条件和下一步检查，删掉不需要的卡。先用 cards test 试验，再用 cards import 预览并核对摘要。报告只代表历史，正反例差异不能证明故障原因。此流程不访问个人库或模型，不会导入或执行脚本。

### 导入前试验个人卡

从两个独立的 Linux 副本各采集一份离线日志报告。正例应含你希望卡片识别的故障，反例可选用症状相似、原因不同的记录。

```sh
syst probes probe.offline_logs --root /mnt/example --run --json > example.json
syst probes probe.offline_logs --root /mnt/control --run --json > control.json
syst cards test my-card.json --report example.json --against control.json --system debian
```

这一步只读取卡片文件和报告。跳过反例时省略 `--against control.json`。例如个人卡设置 `"mode":"offline","system":"debian","code":"env_missing"`，正例中有完整 203/EXEC 退出行，反例只有标准输出设置失败，预期结果为 `matched`。用 `--json` 获取每张卡的编号、证据码、状态和文件摘要。试验不访问个人卡数据库，不导入，不联网，不显示卡片正文或日志。

| 状态 | 如何理解 |
| --- | --- |
| matched | 仅正例命中，或只提供了命中的正例 |
| both / control_only | 反例也命中，或只有反例命中。请检查样本与证据码 |
| not_observed | 未观察到该证据，不能据此排除故障 |
| manual | 未绑定证据码，只能手动检索 |
| out_of_scope | 场景不符，或系统、版本、架构缺失或不匹配 |
| unsupported_code | 内置规则不允许这个证据码用于当前场景或平台 |

发行版由用户提供。离线报告不证明版本和架构，因此限定这些字段的卡不会自动命中。试验只核对证据与范围，不评估文案、排序或已安装卡片的编号冲突。退出码 0 表示完成试验。决定导入时，另行执行 `syst cards import my-card.json` 预览并核对摘要。

### GPT 单分区演练

在上文 FAT32 实验卷基础上，用 util-linux 2.41.5 建立带保护 MBR、主备 GPT 和一个 EFI 分区的实验盘。只在新建的私有临时目录中运行。将 DIR 设为上文脚本输出的绝对路径，不能是设备路径。

```sh
(
set -eu
umask 077
cd "$DIR"
work=$(mktemp -d)
mkdir "$work/broken" "$work/reference"
cp reference/BCD "$work/reference/BCD"
disk="$work/broken/disk.img"
truncate -s 66M "$disk"
printf 'label: gpt\nstart=2048, size=131072, type=U, name="SYSTLAB"\n' |
    sfdisk --no-reread --no-tell-kernel "$disk"
dd if=broken/esp.img of="$disk" bs=1M seek=1 conv=notrunc status=none
sfdisk --verify "$disk"
printf 'LAB=%s\n' "$work"
sha256sum "$work/reference/BCD"
)
```

使用 `syst boot-lab bcd-gpt LAB --reference-sha256 SHA256 --json`，将 LAB 和 SHA256 换成输出值。核对整盘摘要、参考摘要和变更范围后追加 `--confirm` 及预览确认码。实验只接受上述固定布局，核对两份头和分区表的 CRC、表项一致性、保留区与 FAT32 目录。仅在内存修正 BCD 校验字段并还原，复核整个 66 MiB 镜像。不能用于原盘、一般多分区磁盘或恢复启动项，不代表 Windows 已可启动。

### Apple 分区表与混合镜像

上文 HFS+ 实验里的 `lab.iso` 可直接作为输入，不必手动提取分区。在新建的样本目录中将该文件放到 `broken/lab.iso`，参考文件仍为 `reference/SystemVersion.plist`。执行以下预览。

```sh
syst boot-lab macos-hybrid DIR --reference-sha256 SHA256 --json
```

核对来源及两个摘要后，追加 `--confirm` 和确认码。只接受 xorriso 1.5.6 示例的 192 块固定布局。检查 Apple 分区表、ISO 9660 两种字节序的路径表、目录项、Rock Ridge 名称及 HFS+ 目录。两个视图中的目标须同长且共享第 39 块（从零开始），原内容全零。演练只在内存中替换并回滚，比较整个镜像的摘要。格式不同或出现额外目录项会被拒绝。未校验签名、APFS、系统卷组或启动能力。

### 分享离线简报

复核或交接问题时，可将报告整理成一页能离线打开和打印的 HTML。先不带输出参数查看终端预览。

```sh
syst report brief
syst report brief events.json --system debian
syst report brief win.json --html windows-review.html
syst report brief mac.json --json
syst report brief /path/to/syst-fstab.example --cycle --html mount-lab.html
```

直接输入 syst report brief，或在 syst cards 中选择「复核离线报告」。选择 JSON 文件或 QEMU 实验目录，输入完整路径（含空格时也不用加引号）。按序号查看证据和排除条件，回车退出。仅选择「另存为 HTML」并输入新路径时才写文件，保存的是这次预览的全部线索。若原报告变化，请重新打开。要按发行版筛选日志，请用上面的 --system 参数。

- 输入为 probe.offline_logs 或 boot-files 生成的 JSON。只按经过校验的状态和证据码列出适用的内置卡、反例和人工复核指引，不加载个人卡、模型或原始目录。与 search --report 的检索排序和个人结果可能不同。
- 传入 --cycle 时需要完整实验目录，重新核对原始证据。拒绝摘要冲突和混合案例。证据不完整时可显示未确认，不能用手写的对比结果替代实验记录。
- 默认不写文件。--html 只新建 .html，不覆盖文件或经过链接目录。页面不含脚本、外部资源、原始日志、案例编号或用户目录。仍会列出系统类型、证据码和复核建议，分享前请检查。
- --json 的结构为 syst.review/1。简报不代表当前故障或修复批准。旧的 report --case、--lab 和 --simulation 权限要求不变。
