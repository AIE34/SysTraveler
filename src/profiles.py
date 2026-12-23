"""启动环境感知、硬件分级与本地模型推荐。配置不保存本轮联网授权，不在预检发送主机证据。"""
from contextlib import contextmanager
import http.client
import json
import os
import shutil
from urllib.parse import urlsplit

from preferences import DEFAULT as PREF_DEFAULT, is_loopback_http, key_for, llm_endpoint, llm_key_for, load, provider_label, LLM_PRESETS

LABELS = {"rules":"脚本模式", "local":"本地 RAG + 小模型", "cloud":"联网 RAG + 商业模型"}
# 经验预算基于 Q4_K_M 量化与受限上下文；仅标注 verified 的条目在本项目完成实测。
LOCAL_MODEL_CATALOG = (
    dict(id="qwen3-0.6b-q4_k_m", name="Qwen3-0.6B (Q4_K_M)", size_gb=0.5, ram_gb=2.0, vram_gb=1.5,
         verified=False, note="极轻量意图分类，适合低内存设备"),
    dict(id="qwen2.5-1.5b-q4_k_m", name="Qwen2.5-1.5B-Instruct (Q4_K_M)", size_gb=1.04, ram_gb=3.0, vram_gb=2.0,
         verified=True, note="轻量选路与语义分类，已在本项目 Vulkan 环境实测"),
    dict(id="qwen3-1.7b-q4_k_m", name="Qwen3-1.7B (Q4_K_M)", size_gb=1.2, ram_gb=3.5, vram_gb=2.5,
         verified=False, note="轻量中文指令与分类，需在本机实测"),
    dict(id="qwen2.5-3b-q4_k_m", name="Qwen2.5-3B-Instruct (Q4_K_M)", size_gb=2.0, ram_gb=5.0, vram_gb=3.5,
         verified=False, note="中等轻量诊断选路，需在本机实测"),
    dict(id="qwen3-4b-2507-q4_k_m", name="Qwen3-4B-Instruct-2507 (Q4_K_M)", size_gb=2.5, ram_gb=6.5, vram_gb=4.5,
         verified=False, note="指令遵循与结构化输出更均衡，需在本机实测"),
    dict(id="qwen2.5-7b-q4_k_m", name="Qwen2.5-7B-Instruct (Q4_K_M)", size_gb=4.7, ram_gb=10.0, vram_gb=6.5,
         verified=False, note="适合大内存或中高端独显机器，需在本机实测"),
)
# 主界面为单一前台会话，后台采样线程也必须遵守同一个网络边界。
active = None


@contextmanager
def session(mode):
    global active
    if mode not in LABELS:
        raise ValueError("未知诊断方式")
    previous,active = active,mode
    try:
        yield
    finally:
        active = previous


def configured_mode(cfg=None):
    merged = {**PREF_DEFAULT, **(load() if cfg is None else cfg)}
    if not merged.get("ai_enabled"):
        return "rules"
    return "cloud" if merged.get("ai_deploy") == "cloud" else "local"


def retrieval_mode(default):
    """交互模式覆盖旧的个人检索偏好；独立命令保持原先的显式实验接口。"""
    return {"rules":"off","local":"local","cloud":"online"}.get(active,default)


def _local_endpoints(cfg=None):
    merged = {**PREF_DEFAULT, **(load() if cfg is None else cfg)}
    url = merged["local_url"]
    if not is_loopback_http(url, "/chat/completions"):
        return None, None, None, None
    parsed = urlsplit(url)
    models_path = parsed.path[:-len("/chat/completions")] + "/models"
    model_id = os.getenv("SYST_LOCAL_MODEL") or merged["local_model"] or "local"
    return parsed.hostname, parsed.port or 80, models_path, model_id


def local_ready(cfg=None):
    """只访问已配置的本机回环模型清单，拒绝空清单和非回环地址，不加载权重。"""
    host, port, models_path, model_id = _local_endpoints(cfg)
    if not host:
        return False
    conn = http.client.HTTPConnection(host, port, timeout=1)
    try:
        conn.request("GET", models_path)
        reply = conn.getresponse()
        if reply.status!=200:
            return False
        models = json.loads(reply.read(65536)).get("data",[])
        return any(isinstance(m,dict) and m.get("id")==model_id for m in models)
    except (OSError,ValueError,TypeError,AttributeError,http.client.HTTPException):
        return False
    finally:
        conn.close()


def recommend_local_models(info, free_bytes=None):
    """根据 CPU 指令集、可用内存与真实显卡显存推荐本地模型档位，估算值明确标示。"""
    arch = info.get("architecture", "未知")
    mem_avail = info.get("memory", {}).get("MemAvailable")
    ram_gb = mem_avail / 2**30 if mem_avail is not None else 0.0
    flags = set(info.get("features") or ())
    devices = info.get("gpu") or []
    real_gpus = [g for g in devices if not g.get("virtual") and "VMware" not in (g.get("name") or "")]
    best_vram = max((g.get("vram_mib", 0) / 1024 for g in real_gpus if g.get("driver")), default=0.0)
    has_unloaded_gpu = any(g.get("vendor") in ("NVIDIA", "AMD") and not g.get("driver") for g in real_gpus)
    virtual_only = bool(devices) and not real_gpus
    free_gb = free_bytes / 2**30 if free_bytes is not None else None
    notes = []
    if arch not in ("x86_64", "AMD64"):
        notes.append(f"当前架构为 {arch}，本地 GGUF 适配仅在 x86_64 验证。")
    elif "avx2" not in flags and best_vram < 2.0:
        notes.append("未检测到 AVX2 指令集，CPU 推理速度可能较慢。")
    if virtual_only:
        notes.append("仅检测到虚拟显卡，无法直接使用宿主机 GPU 加速；虚拟机内推理按 CPU/内存估算。")
    if has_unloaded_gpu:
        notes.append("检测到未绑定驱动的物理显卡；如需 GPU 推理，请通过发行版仓库安装匹配驱动。")
    notes.append("内存/显存要求为 Q4_K_M 量化经验估算，目前仅 Qwen2.5-1.5B-Instruct 完成本项目实测。")

    rows = []
    recommended = ""
    for item in LOCAL_MODEL_CATALOG:
        gpu_fit = best_vram >= item["vram_gb"]
        ram_fit = ram_gb >= item["ram_gb"]
        disk_fit = free_gb is None or free_gb >= item["size_gb"] + 0.5
        if not disk_fit:
            fit = "空间不足"
        elif gpu_fit:
            fit = "GPU 可运行"
        elif ram_fit:
            fit = "CPU/内存可运行"
        else:
            fit = "资源偏紧"
        rows.append(dict(item, fit=fit))
    # 推荐档位优先考虑已实测且资源充裕的模型；显存或内存更高时推荐更均衡的 4B/7B 档。
    if arch not in ("x86_64", "AMD64") or (ram_gb < 2.0 and best_vram < 1.5):
        tier = "建议保持脚本模式（资源不足或未验证架构）"
    elif best_vram >= 6.5 or ram_gb >= 12.0:
        tier = "较高算力 · 可选 4B—7B 量化模型"
        recommended = "qwen3-4b-2507-q4_k_m"
    elif best_vram >= 4.5 or ram_gb >= 8.0:
        tier = "中等算力 · 推荐 3B—4B 量化模型"
        recommended = "qwen3-4b-2507-q4_k_m"
    elif best_vram >= 3.5 or ram_gb >= 5.5:
        tier = "入门算力 · 推荐 1.5B—3B 量化模型"
        recommended = "qwen2.5-1.5b-q4_k_m"
    elif ram_gb >= 3.0 or best_vram >= 2.0:
        tier = "轻量算力 · 推荐 1.5B 量化模型"
        recommended = "qwen2.5-1.5b-q4_k_m"
    else:
        tier = "极轻量算力 · 可试 0.6B 或保持脚本模式"
        recommended = "qwen3-0.6b-q4_k_m"
    if free_gb is not None and recommended:
        rec_item = next(x for x in LOCAL_MODEL_CATALOG if x["id"] == recommended)
        if free_gb < rec_item["size_gb"] + 0.5:
            notes.append(f"当前下载目录可用空间约 {free_gb:.1f} GiB，不足以存放推荐模型。")
    return dict(tier=tier, recommended_id=recommended, models=rows, notes=notes,
                ram_gb=ram_gb, vram_gb=best_vram, free_gb=free_gb)


def _gpu_summary(info):
    devices = info.get("gpu", [])
    parts = []
    for g in devices:
        label = g.get("name") or g.get("vendor") or "显示设备"
        extra = g["driver"] if g.get("driver") else "驱动未知"
        if g.get("vram_mib"):
            extra += f" · {g['vram_mib'] / 1024:.1f} GiB 显存"
        parts.append(f"{label} / {extra}")
    return ", ".join(parts) or "未识别，可继续使用 CPU"


def inspect(info,failed=None):
    """默认路由只用于初筛；确认联网后另验所选语言模型与向量端点的 TLS。"""
    cfg = {**PREF_DEFAULT, **load()}
    net = info.get("network",{})
    routes = net.get("default_routes",[])
    mem = info.get("memory",{}).get("MemAvailable")
    ram = f"{mem/2**30:.1f} GiB 可用" if mem is not None else "可用量未知"
    tools = [t for t in ("lsblk","debugfs","findmnt") if not shutil.which(t)]
    lines = [
        ("处理器",f"{info.get('architecture','未知')} · {info.get('threads') or '?'} 线程 · 内存 {ram}"),
        ("指令集"," / ".join(info.get("features") or ()) or "未检测到 AVX"),
        ("显示设备",_gpu_summary(info)),
        ("磁盘工具","缺少 "+"、".join(tools) if tools else "就绪 · lsblk / debugfs / findmnt"),
        ("网络","默认路由 "+"、".join(routes) if routes else "未发现默认路由"),
    ]
    local = local_ready(cfg)
    llm_url, llm_model, _ = llm_endpoint(cfg)
    llm_key = bool(llm_key_for(cfg))
    embed_key = bool(key_for(cfg))
    llm_name = provider_label(cfg["llm_url"], LLM_PRESETS)
    reason = ("请检查配置文件权限" if cfg.get("invalid") else "请先配置网络" if not routes
              else f"请配置语言模型密钥（{llm_name}）" if not llm_key
              else "请配置向量模型密钥" if not embed_key else "")
    lock = dict(rules="",local="" if local else f"未检测到本机模型服务（{cfg['local_url']}）",cloud=reason)
    lock.update(failed or {})
    best = next(m for m in ("local","cloud","rules") if not lock[m])
    return lines,lock,best


def verify(mode, *, cfg=None):
    """明确选择后才做额外测试。合成的本机选路不读取个人文件或云端密钥。"""
    merged = {**PREF_DEFAULT, **(load() if cfg is None else cfg)}
    if mode=="local":
        from dispatch import local,ERRORS
        try:
            payload = dict(tools=[dict(id=1,role="打印"),dict(id=2,role="邮件")],
                           facts=[],remaining=1,narrative="打印机不出纸")
            reply = local(payload) if cfg is None else local(payload, cfg=merged)
            if isinstance(reply,dict) and type(reply.get("probe")) is int and reply["probe"] in (1,2):
                return True
        except ERRORS:
            pass
        print("  本机模型未能返回有效编号。请检查服务地址、模型名称、内存和推理服务。")
        return False
    if mode=="cloud":
        from host import check_tls
        from embedding import endpoint
        try:
            llm_url, _, _ = llm_endpoint(merged)
            llm_parsed = urlsplit(llm_url)
            vector = merged["url"] or endpoint()
            vec_parsed = urlsplit(vector if "://" in vector else "https://"+vector)
            targets = [(llm_parsed.hostname, llm_parsed.port or 443),
                       (vec_parsed.hostname, vec_parsed.port or 443)]
            for name,port in dict.fromkeys(targets):
                if not name or "握手成功" not in check_tls(name,port):
                    print("  无法连接服务，请检查网络、时间和接口设置。")
                    return False
        except (ValueError,OSError):
            print("  服务地址无效或暂时不可达。")
            return False
    return True


def _model_disk_target():
    """检查实际模型下载目录所在分区的余量，避免在 tmpfs 或任意工作目录下误报空间。"""
    from pathlib import Path
    from downloads import default_dir
    target = default_dir({"category": "model"})
    probe = target
    while not probe.exists() and probe != probe.parent:
        probe = probe.parent
    return target, probe


def render_hardware(info, field, *, free_bytes=None):
    """在系统设置中展示硬件检测、驱动提示与分档本地模型推荐。"""
    disk_label = "当前工作目录"
    if free_bytes is None:
        try:
            target, probe = _model_disk_target()
            free_bytes = shutil.disk_usage(probe).free
            disk_label = str(target)
        except OSError:
            free_bytes = None
    lines, lock, best = inspect(info)
    for name, value in lines:
        field(name, value)
    if free_bytes is not None:
        field("磁盘余量", f"{free_bytes/2**30:.1f} GiB 可用（{disk_label}）")
    rec = recommend_local_models(info, free_bytes=free_bytes)
    print()
    field("性能评估", rec["tier"])
    print("  推荐本地模型（Q4_K_M 经验估算）：")
    for row in rec["models"]:
        mark = "★ 推荐" if row["id"] == rec["recommended_id"] else "     "
        vtag = "已实测" if row["verified"] else "待实测"
        print(f"    {mark} {row['name']} · 约 {row['size_gb']:.2f} GB · {row['fit']} · {vtag}")
        print(f"           {row['note']}")
    for note in rec["notes"]:
        print("  提示 · " + note)
    print()
    for mode, name in LABELS.items():
        status = "未就绪 · " + lock[mode] if lock[mode] else "当前推荐" if mode == best else "可选"
        print(f"  {name} · {status}")
    return rec


def render(info,field,*,selectable=True,failed=None):
    lines,lock,best = inspect(info,failed)
    for name,value in lines:
        field(name,value)
    print()
    for i,(mode,name) in enumerate(LABELS.items(),1):
        status = "未就绪 · "+lock[mode] if lock[mode] else "推荐" if mode==best else "可选"
        prefix = f"[{i}]  " if selectable else ""
        print(f"  {prefix}{name}    {status}")
    if best=="local":
        print("  本机已提供模型，诊断资料可留在本机。")
    elif best=="cloud":
        print("  已配置网络和密钥。选择后检查连接，计费与鉴权以实际请求为准。")
    else:
        print("  无需网络和模型，可以直接检查与修复。")
    mem = info.get("memory",{}).get("MemAvailable")
    if "local" not in (failed or {}) and lock["local"] and info.get("architecture") in ("x86_64","AMD64") and mem and mem>=3*2**30:
        print("  可尝试部署量化小模型。启动服务后重新检查，以试运行为准。")
    return lock
