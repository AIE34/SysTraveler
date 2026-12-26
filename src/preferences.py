"""当前用户的 AI、模型提供商、检索、能力自检与语言设置。密钥与接口绑定，切换服务时不复用旧凭据。"""
from getpass import getpass, GetPassWarning
import warnings
import json
import os
from pathlib import Path
import re
import stat
import tempfile
from urllib.parse import urlsplit

BAILIAN_LLM_URL = "https://dashscope.aliyuncs.com/compatible-mode/v1/chat/completions"
DEFAULT_LOCAL_LLM_URL = "http://127.0.0.1:8080/v1/chat/completions"
LOOPBACK_HOSTS = ("127.0.0.1", "localhost", "::1")

LLM_PRESETS = (
    ("bailian", "阿里云百炼（北京）", "", "qwen-plus"),
    ("deepseek", "DeepSeek", "https://api.deepseek.com/chat/completions", "deepseek-chat"),
    ("siliconflow", "硅基流动 SiliconFlow", "https://api.siliconflow.cn/v1/chat/completions", "Qwen/Qwen2.5-7B-Instruct"),
    ("zhipu", "智谱 GLM", "https://open.bigmodel.cn/api/paas/v4/chat/completions", "glm-4-flash"),
    ("custom", "自定义 OpenAI 兼容 HTTPS 接口", "", ""),
)

EMBED_PRESETS = (
    ("bailian", "阿里云百炼（北京）", "", "text-embedding-v4", 1024),
    ("siliconflow", "硅基流动 SiliconFlow", "https://api.siliconflow.cn/v1/embeddings", "BAAI/bge-m3", 1024),
    ("zhipu", "智谱 GLM", "https://open.bigmodel.cn/api/paas/v4/embeddings", "embedding-3", 1024),
    ("custom", "自定义 OpenAI 兼容 HTTPS 接口", "", "", 1024),
)

DEFAULT = dict(
    mode="local",
    url="",
    model="text-embedding-v4",
    dim=1024,
    key="",
    joint=False,
    ai_enabled=False,
    ai_deploy="local",
    llm_url="",
    llm_model="qwen-plus",
    llm_key="",
    local_url=DEFAULT_LOCAL_LLM_URL,
    local_model="local",
    local_embed_url="",
    local_embed_model="",
    local_embed_dim=1024,
)


def location():
    """返回当前用户的私有配置文件路径（与知识库同目录的 settings.json）。"""
    from library import location as cards
    return cards().with_name("settings.json")


def is_https_endpoint(value, suffix):
    """校验云端兼容接口地址：仅允许无凭据、无查询串的 HTTPS 地址。"""
    if not isinstance(value, str) or not value:
        return False
    url = urlsplit(value)
    try:
        port = url.port
    except ValueError:
        return False
    return bool(
        value.startswith("https://") and url.scheme == "https" and url.hostname
        and url.username is None and not url.fragment and not url.query
        and url.path.endswith(suffix) and value.isascii() and value.isprintable()
        and " " not in value and port != 0
    )


def is_loopback_http(value, suffix):
    """本地推理与本地向量仅允许回环地址，防止本地模式意外外发数据。"""
    if not isinstance(value, str) or not value:
        return False
    url = urlsplit(value)
    try:
        port = url.port
    except ValueError:
        return False
    return bool(
        value.startswith("http://") and url.scheme == "http"
        and url.hostname in LOOPBACK_HOSTS and url.username is None
        and not url.fragment and not url.query and url.path.endswith(suffix)
        and value.isascii() and value.isprintable() and " " not in value
        and port != 0
    )


def validate(cfg):
    """强校验 AI 开关、模型名、云端 HTTPS 与本地回环端点约束，防止配置越界或外发。"""
    if type(cfg["joint"]) is not bool or type(cfg["ai_enabled"]) is not bool:
        raise ValueError("AI 开关设置无效")
    if cfg["ai_deploy"] not in ("local", "cloud"):
        raise ValueError("AI 部署方式无效")
    if cfg["mode"] not in ("off", "local", "online"):
        raise ValueError("无效检索模式")
    if not isinstance(cfg["model"], str) or not isinstance(cfg["llm_model"], str):
        raise ValueError("模型名称格式错误")
    if not re.fullmatch(r"[A-Za-z0-9_./:-]{1,128}", cfg["model"]) or type(cfg["dim"]) is not int or not 1 <= cfg["dim"] <= 8192:
        raise ValueError("向量模型或维度无效")
    if not re.fullmatch(r"[A-Za-z0-9_./:-]{1,128}", cfg["llm_model"]):
        raise ValueError("语言模型名称无效")
    if not isinstance(cfg["local_model"], str) or not re.fullmatch(r"[A-Za-z0-9_./:-]{1,128}", cfg["local_model"]):
        raise ValueError("本地语言模型名称无效")
    if not isinstance(cfg["url"], str) or not isinstance(cfg["llm_url"], str):
        raise ValueError("接口地址格式错误")
    if cfg["url"] and not is_https_endpoint(cfg["url"], "/embeddings"):
        raise ValueError("请填写 HTTPS 向量接口地址，以 /embeddings 结尾")
    if cfg["llm_url"] and not is_https_endpoint(cfg["llm_url"], "/chat/completions"):
        raise ValueError("请填写 HTTPS 语言模型接口地址，以 /chat/completions 结尾")
    if not is_loopback_http(cfg["local_url"], "/chat/completions"):
        raise ValueError("本地语言模型仅支持 http://127.0.0.1 或 localhost 回环地址，以 /chat/completions 结尾")
    if cfg["local_embed_url"] and not is_loopback_http(cfg["local_embed_url"], "/embeddings"):
        raise ValueError("本地向量接口仅支持回环地址，以 /embeddings 结尾")
    if not isinstance(cfg["local_embed_model"], str) or (
            cfg["local_embed_model"] and not re.fullmatch(r"[A-Za-z0-9_./:-]{1,128}", cfg["local_embed_model"])):
        raise ValueError("本地向量模型名称无效")
    if type(cfg["local_embed_dim"]) is not int or not 1 <= cfg["local_embed_dim"] <= 8192:
        raise ValueError("本地向量维度无效")
    if not isinstance(cfg["key"], str) or not re.fullmatch(r"[!-~]{0,1024}", cfg["key"]):
        raise ValueError("向量密钥含无效字符")
    if not isinstance(cfg["llm_key"], str) or not re.fullmatch(r"[!-~]{0,1024}", cfg["llm_key"]):
        raise ValueError("语言模型密钥含无效字符")
    return cfg


def load():
    """安全加载私有设置文件；权限过宽、非普通文件、超限或损坏时关闭自动检索并标记 invalid。"""
    path = location()
    try:
        info = path.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_size > 16384 or
                os.name == "posix" and (info.st_uid != os.geteuid() or info.st_mode & 0o077)):
            raise ValueError("设置文件权限异常")
        return validate({**DEFAULT, **json.loads(path.read_text(encoding="utf8"))})
    except FileNotFoundError:
        return DEFAULT.copy()
    except (TypeError, OSError, ValueError, AttributeError):
        return dict(DEFAULT, mode="off", invalid=True)


def save(cfg):
    """校验后以同目录临时文件原子写入 0600 私有目录，避免半写入损坏配置。"""
    validate(cfg)
    path = location()
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile("w", dir=path.parent, encoding="utf8", delete=False) as f:
        tmp = Path(f.name)
        json.dump({k: cfg[k] for k in DEFAULT}, f)
    try:
        tmp.replace(path)
    finally:
        tmp.unlink(missing_ok=True)


def key_for(cfg):
    """返回向量接口密钥；自定义向量端点绝不回退读取内置环境变量 DASHSCOPE_API_KEY。"""
    return cfg["key"] or ("" if cfg["url"] else os.getenv("DASHSCOPE_API_KEY", ""))


def llm_key_for(cfg):
    """语言模型密钥严格绑定端点；自定义向量接口的密钥绝不复用给内置百炼。"""
    merged = {**DEFAULT, **cfg}
    if merged["llm_url"]:
        return merged["llm_key"]
    return merged["llm_key"] or (os.getenv("DASHSCOPE_API_KEY", "") if merged["url"] else key_for(merged))


def llm_endpoint(cfg=None):
    """解析当前云端语言模型端点 URL、模型名及是否属于百炼兼容域名（决定专有参数开关）。"""
    merged = {**DEFAULT, **(load() if cfg is None else cfg)}
    url = merged["llm_url"] or BAILIAN_LLM_URL
    parsed = urlsplit(url)
    host = (parsed.hostname or "").lower()
    is_bailian = (not merged["llm_url"]) or host == "dashscope.aliyuncs.com" or host.endswith(".aliyuncs.com")
    return url, merged["llm_model"] or "qwen-plus", is_bailian


def configured_mode(cfg=None):
    """将设置映射为会话运行方式。关闭 AI 时始终为纯脚本模式。"""
    merged = {**DEFAULT, **(load() if cfg is None else cfg)}
    if not merged.get("ai_enabled"):
        return "rules"
    return "cloud" if merged.get("ai_deploy") == "cloud" else "local"


def ai_status(cfg=None):
    """只报告配置是否存在，不能据此判断网络、配额或凭据有效性。"""
    cfg = load() if cfg is None else cfg
    return {
        "schema": "syst.ai_status/1",
        "valid_config": not cfg.get("invalid", False),
        "router": configured_mode(cfg),
        "retrieval": cfg["mode"],
        "local_embedding_configured": bool(cfg["local_embed_url"]),
        "cloud_embedding": {"provider": "custom" if cfg["url"] else "bailian",
                            "key_present": bool(key_for(cfg).strip())},
        "cloud_llm": {"provider": "custom" if cfg["llm_url"] else "bailian",
                      "key_present": bool(llm_key_for(cfg).strip())},
        "connection_tested": False,
    }


def show_status(as_json=False):
    report = ai_status()
    if as_json:
        print(json.dumps(report, ensure_ascii=True, indent=2))
        return 0
    print("AI 配置自检 · 未联网，未验证密钥或服务可用性")
    if not report["valid_config"]:
        print("配置无效或权限异常，已回退到安全默认设置。")
    modes = {"rules": "仅规则", "local": "本地", "cloud": "云端", "off": "关闭", "online": "联网"}
    print("模型选路  " + modes[report["router"]])
    print("自动检索  " + modes[report["retrieval"]])
    print("本地向量  " + ("已配置" if report["local_embedding_configured"] else "未配置，可用离线全文检索"))
    for name, label in (("cloud_embedding", "云端向量"), ("cloud_llm", "云端对话")):
        service = report[name]
        provider = "百炼" if service["provider"] == "bailian" else "指定接口"
        print(label, provider, "已配置密钥" if service["key_present"] else "未配置密钥")
    return 0


def provider_label(url, presets):
    """根据预设列表映射提供商显示名；自定义地址仅展示主机名以隐藏路径细节。"""
    if not url:
        return presets[0][1]
    for _, label, preset_url, *_ in presets:
        if preset_url and preset_url == url:
            return label
    return urlsplit(url).hostname or url


def _ask_secret(prompt):
    """无安全终端时禁止 getpass 回退到明文输入。"""
    with warnings.catch_warnings():
        warnings.simplefilter("error", GetPassWarning)
        return getpass(prompt).strip()


def _configure_ai(select, cfg):
    from host import sense
    from profiles import render_hardware
    choice = select("AI 功能与部署方式", [
        ("关闭 AI（纯脚本模式，零模型、零外发）", "rules"),
        ("本地 RAG + 小模型（先检测硬件性能并推荐模型）", "local"),
        ("联网 RAG + 商业模型（自选云端接口与密钥）", "cloud"),
    ])
    if not choice:
        return False
    if choice == "rules":
        cfg["ai_enabled"] = False
        print("  已设为脚本模式。仅使用确定性检测、手动探针与受控修复。")
        return True
    if choice == "local":
        render_hardware(sense(), lambda k, v: print(f"  {k} · {v}"))
        cfg["ai_enabled"] = True
        cfg["ai_deploy"] = "local"
        print("  已设为本地 RAG + 小模型。请确认本机模型服务地址与模型名，或前往“下载依赖”获取权重。")
        return True
    cfg["ai_enabled"] = True
    cfg["ai_deploy"] = "cloud"
    print("  已设为联网 RAG + 商业模型。请分别核对语言模型和向量模型配置，进入诊断时会再次确认联网。")
    return True


def _configure_llm(select, cfg):
    while True:
        deploy = cfg["ai_deploy"]
        items = [
            ("云端提供商预设 · " + provider_label(cfg["llm_url"], LLM_PRESETS), "preset"),
            ("云端接口地址 · " + (cfg["llm_url"] or BAILIAN_LLM_URL), "url"),
            ("云端模型名称 · " + cfg["llm_model"], "model"),
            ("云端 API 密钥 · " + ("已配置" if llm_key_for(cfg) else "未配置"), "key"),
            ("本地服务地址 · " + cfg["local_url"], "local_url"),
            ("本地模型名称 · " + cfg["local_model"], "local_model"),
            ("测试云端连接（发送一条示例，可能计费）", "test_cloud"),
            ("测试本地模型（仅访问回环地址）", "test_local"),
        ]
        if deploy == "local":
            items = items[4:6] + [items[7]] + items[:4] + [items[6]]
        action = select("语言模型配置", items)
        if not action:
            return
        try:
            if action == "preset":
                picked = select("选择语言模型提供商", [(f"{label}" + (f" ({model})" if model else ""), pid) for pid, label, _, model in LLM_PRESETS])
                if not picked:
                    continue
                _, _, preset_url, preset_model = next(p for p in LLM_PRESETS if p[0] == picked)
                if picked == "custom":
                    preset_url = input("  完整 HTTPS 地址（以 /chat/completions 结尾，回车取消）> ").strip()
                    if not preset_url:
                        continue
                    preset_model = input(f"  模型 ID（当前 {cfg['llm_model']}）> ").strip() or cfg["llm_model"]
                if preset_url != cfg["llm_url"]:
                    cfg["llm_key"] = ""
                    print("  切换语言模型接口会清除已保存的旧密钥。")
                cfg["llm_url"] = preset_url
                if preset_model:
                    cfg["llm_model"] = preset_model
            elif action == "url":
                url = input("  完整 HTTPS 地址（输入 1 恢复百炼，回车取消）> ").strip()
                if not url:
                    continue
                url = "" if url == "1" else url
                if url != cfg["llm_url"]:
                    cfg["llm_key"] = ""
                    if not url:
                        cfg["llm_model"] = DEFAULT["llm_model"]
                    print("  切换语言模型接口会清除已保存的旧密钥。")
                cfg["llm_url"] = url
            elif action == "model":
                cfg["llm_model"] = input(f"  模型 ID（当前 {cfg['llm_model']}）> ").strip() or cfg["llm_model"]
            elif action == "key":
                secret = _ask_secret("  语言模型密钥（隐藏输入，输入 - 清除，回车取消）> ")
                if not secret:
                    continue
                cfg["llm_key"] = "" if secret == "-" else secret
                print("  密钥以明文存入个人私有文件，请妥善保管救援盘。")
            elif action == "local_url":
                url = input(f"  本地回环地址（默认 {DEFAULT_LOCAL_LLM_URL}，输入 1 恢复默认，回车取消）> ").strip()
                if not url:
                    continue
                cfg["local_url"] = DEFAULT_LOCAL_LLM_URL if url == "1" else url
            elif action == "local_model":
                cfg["local_model"] = input(f"  本地模型 ID（当前 {cfg['local_model']}）> ").strip() or cfg["local_model"]
            elif action == "test_cloud":
                from agent import probe_llm
                try:
                    probe_llm(cfg)
                    print("  语言模型接口响应正常。")
                except Exception as exc:
                    print("  语言模型连接失败：" + str(exc))
                continue
            elif action == "test_local":
                from profiles import verify
                if verify("local", cfg=cfg):
                    print("  本地模型试推理通过。")
                continue
            validate(cfg)
            if input("  [1] 保存   [0] 取消 > ").strip() == "1":
                save(cfg)
                cfg = load()
        except (ValueError, OSError, GetPassWarning) as exc:
            print("  设置未完成：" + str(exc))


def _run_capabilities(target_path=None):
    """在系统设置或兼容入口中安全执行跨发行版能力只读自检。"""
    import i18n
    try:
        from capabilities import main as capabilities_main
        argv = ["--target", target_path] if target_path else []
        capabilities_main(argv)
    except SystemExit:
        return
    except (OSError, ValueError, RuntimeError, ImportError) as exc:
        print("  " + i18n.tr("操作未完成") + i18n.sep() + i18n.format_error(exc))


def configure_language(select):
    """在不改动主菜单编号的前提下切换终端显示语言（auto/zh/en/ascii）。"""
    import i18n
    choices = [
        (i18n.tr("自动检测（Linux tty/非 UTF-8 保守使用 ASCII）"), "auto"),
        (i18n.tr("中文"), "zh"),
        (i18n.tr("英文"), "en"),
        (i18n.tr("纯 ASCII 英文"), "ascii"),
    ]
    selected = select("语言设置", choices)
    if selected:
        resolved = i18n.set_mode(selected)
        print("  " + i18n.tr("语言已切换") + i18n.sep() + i18n.mode_label(resolved))
    return selected


def configure(select):
    """系统设置交互主菜单：统一收归 AI、模型、硬件、网络、下载、知识库、能力自检与语言切换。"""
    import i18n
    from embedding import probe, probe_local
    from library import manage
    from net_menu import menu
    from downloads import menu as downloads_menu
    advanced = False
    while True:
        cfg = load()
        if cfg.get("invalid"):
            print("  设置内容或权限异常，已暂停自动检索。重新保存将覆盖旧配置。")
        if advanced:
            action = select("向量模型与检索服务", [
                ("提供商预设 · " + provider_label(cfg["url"], EMBED_PRESETS), "preset"),
                ("API · " + (cfg["url"] or "阿里云百炼（北京）"), "api"),
                ("模型 · " + cfg["model"] + " / " + str(cfg["dim"]) + " 维", "model"),
                ("密钥 · " + ("已配置" if key_for(cfg) else "未配置"), "key"),
                ("本地向量接口 · " + (cfg["local_embed_url"] or "未配置（使用 BM25 全文检索）"), "local_embed"),
                ("测试云端向量连接（发送一条示例，可能计费）", "test"),
                ("测试本地向量连接（仅访问回环地址）", "test_local"),
            ])
            if not action:
                advanced = False
                continue
        else:
            mode_text = ("已关闭（脚本模式）" if not cfg["ai_enabled"] else
                         "本地 RAG + 小模型" if cfg["ai_deploy"] == "local" else "联网 RAG + 商业模型")
            llm_text = (cfg["local_model"] if cfg["ai_deploy"] == "local" else
                        provider_label(cfg["llm_url"], LLM_PRESETS) + " · " + cfg["llm_model"])
            action = select("系统设置", [
                ("AI 功能与部署方式 · " + mode_text, "ai"),
                ("语言模型配置 · " + llm_text, "llm"),
                ("向量模型配置 · " + cfg["model"], "service"),
                ("硬件检测与本地模型推荐", "hardware"),
                ("网络与 Wi-Fi", "network"),
                ("下载依赖（模型 / 镜像 / 驱动）", "downloads"),
                ("知识库", "cards"),
                ("能力自检", "capabilities"),
                (i18n.tr("语言 / Language") + i18n.sep() + i18n.mode_label(), "language"),
            ])
            if not action:
                return 0
            if action == "service":
                advanced = True
                continue
            if action == "llm":
                _configure_llm(select, cfg)
                continue
            if action == "capabilities":
                _run_capabilities()
                continue
            if action == "language":
                configure_language(select)
                continue
        try:
            if action == "ai":
                if not _configure_ai(select, cfg):
                    continue
            elif action == "hardware":
                from host import sense
                from profiles import render_hardware
                render_hardware(sense(), lambda k, v: print(f"  {k} · {v}"))
                continue
            elif action == "downloads":
                downloads_menu(select)
                continue
            elif action == "cards":
                manage(select)
                continue
            elif action == "network":
                menu(select)
                continue
            elif action == "test":
                try:
                    probe()
                    print("  向量接口响应正常，维度匹配。")
                except Exception:
                    print("  连接失败，请检查网络、时间、密钥、模型和维度。")
                continue
            elif action == "test_local":
                if not cfg["local_embed_url"]:
                    print("  未配置本地向量接口，当前本地模式使用 BM25 全文检索。")
                    continue
                try:
                    probe_local(cfg)
                    print("  本地向量接口响应正常，维度匹配。")
                except Exception:
                    print("  本地向量连接失败，请检查回环地址、模型和维度。")
                continue
            elif action == "preset":
                picked = select("选择向量模型提供商", [(f"{label}" + (f" ({model} / {dim}维)" if model else ""), pid) for pid, label, _, model, dim in EMBED_PRESETS])
                if not picked:
                    continue
                _, _, preset_url, preset_model, preset_dim = next(p for p in EMBED_PRESETS if p[0] == picked)
                if picked == "custom":
                    preset_url = input("  完整 HTTPS 向量地址（以 /embeddings 结尾，回车取消）> ").strip()
                    if not preset_url:
                        continue
                    preset_model = input(f"  模型 ID（当前 {cfg['model']}）> ").strip() or cfg["model"]
                    preset_dim = int(input(f"  向量维度（当前 {cfg['dim']}）> ").strip() or cfg["dim"])
                if preset_url != cfg["url"]:
                    cfg.update(url=preset_url, key="", mode="local")
                    print("  切换接口会清除已保存的旧密钥。")
                else:
                    cfg["url"] = preset_url
                if preset_model:
                    cfg["model"] = preset_model
                cfg["dim"] = preset_dim
            elif action == "api":
                url = input("  完整 HTTPS 向量地址，输入 1 恢复百炼，回车取消 > ").strip()
                if not url:
                    continue
                url = "" if url == "1" else url
                if url != cfg["url"]:
                    cfg.update(url=url, key="", mode="local")
                    if not url:
                        cfg.update(model=DEFAULT["model"], dim=DEFAULT["dim"])
                    print("  切换接口会清除已保存的旧密钥。")
            elif action == "model":
                cfg["model"] = input("  模型 ID > ").strip() or cfg["model"]
                cfg["dim"] = int(input("  向量维度 > ") or cfg["dim"])
            elif action == "local_embed":
                url = input("  本地向量回环地址（以 /embeddings 结尾，输入 - 清空回退 BM25，回车取消）> ").strip()
                if not url:
                    continue
                if url == "-":
                    cfg.update(local_embed_url="", local_embed_model="")
                else:
                    cfg["local_embed_url"] = url
                    cfg["local_embed_model"] = input(f"  本地向量模型 ID（当前 {cfg['local_embed_model'] or 'local-embed'}）> ").strip() or cfg["local_embed_model"] or "local-embed"
                    cfg["local_embed_dim"] = int(input(f"  本地向量维度（当前 {cfg['local_embed_dim']}）> ").strip() or cfg["local_embed_dim"])
            elif action == "key":
                secret = _ask_secret("  新密钥（隐藏输入，输入 - 清除，回车取消）> ")
                if not secret:
                    continue
                cfg["key"] = "" if secret == "-" else secret
                print("  密钥以明文存入个人私有文件，请妥善保管救援盘。")
            validate(cfg)
            if input("  [1] 保存   [0] 取消 > ").strip() == "1":
                save(cfg)
        except (ValueError, OSError, GetPassWarning):
            print("  设置未完成，请检查输入和目录权限。")
