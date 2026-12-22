"""当前用户的检索设置。密钥和端点绑定，变更服务时不复用上一家的凭据。"""
from getpass import getpass, GetPassWarning
import warnings
import json
import os
from pathlib import Path
import re
import stat
import tempfile
from urllib.parse import urlsplit

DEFAULT = dict(mode="local", url="", model="text-embedding-v4", dim=1024, key="", joint=False)


def location():
    from library import location as cards
    return cards().with_name("settings.json")


def validate(cfg):
    if type(cfg["joint"]) is not bool:
        raise ValueError("联合诊断设置无效")
    if cfg["mode"] not in ("off", "local", "online"):
        raise ValueError("无效检索模式")
    if not re.fullmatch(r"[A-Za-z0-9_./:-]{1,128}", cfg["model"]) or not 1 <= cfg["dim"] <= 8192:
        raise ValueError("模型或向量维度无效")
    if not isinstance(cfg["url"], str) or type(cfg["dim"]) is not int:
        raise ValueError("接口或维度格式错误")
    if cfg["url"]:
        url = urlsplit(cfg["url"])
        if (not cfg["url"].startswith("https://") or url.scheme != "https" or not url.hostname or url.username is not None or url.fragment
                or url.query or not url.path.endswith("/embeddings") or not cfg["url"].isascii()
                or not cfg["url"].isprintable() or " " in cfg["url"] or url.port == 0):
            raise ValueError("请填写 HTTPS 接口地址，以 /embeddings 结尾")
    if not re.fullmatch(r"[!-~]{0,1024}", cfg["key"]):
        raise ValueError("密钥含无效字符")
    return cfg


def load():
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
    return cfg["key"] or ("" if cfg["url"] else os.getenv("DASHSCOPE_API_KEY", ""))


def configure(select):
    from embedding import probe
    from library import manage
    from net_menu import menu
    advanced = False
    while True:
        cfg = load()
        status = {"off": "关闭", "local": "本地全文", "online": "在线向量 + 本地全文"}[cfg["mode"]]
        if cfg.get("invalid"):
            print("  设置内容或权限异常，已暂停自动检索。重新保存将覆盖旧配置。")
        if advanced:
            action = select("向量服务", [
                ("API · " + (cfg["url"] or "阿里云百炼（北京）"), "api"),
                ("模型 · " + cfg["model"] + " / " + str(cfg["dim"]) + " 维", "model"),
                ("密钥 · " + ("已配置" if key_for(cfg) else "未配置"), "key"),
                ("测试连接（发送一条示例，可能计费）", "test")])
            if not action:
                advanced = False
                continue
        else:
            action = select("系统设置", [
                ("网络与 Wi-Fi", "network"), ("RAG 检索 · " + status, "rag"),
                ("向量服务 · " + cfg["model"], "service"), ("知识库", "cards"),
                ("用户模式 AI 联合诊断 · " + ("百炼" if cfg["joint"] else "关闭"), "joint")])
            if not action:
                return 0
            if action == "service":
                advanced = True
                continue
        try:
            if action == "joint":
                cfg["joint"] = not cfg["joint"]
                if cfg["joint"]:
                    print("  用户模式每次检查可自动只读补查五次，最多请求六轮模型，将脱敏指标、故障码、时间关系与内置卡片发送至百炼，可能计费。")
                    if cfg["mode"] == "off":
                        print("  请先启用本地或在线 RAG。")
                        continue
                else:
                    print("  将关闭自动联合诊断。")
            if action == "cards":
                manage(select)
                continue
            if action == "network":
                menu(select)
                continue
            if action == "test":
                try:
                    probe()
                    print("  向量接口响应正常，维度匹配。")
                except Exception:
                    print("  连接失败，请检查网络、时间、密钥、模型和维度。")
                continue
            if action == "rag":
                value = select("自动检索", [("关闭", "off"), ("仅本地", "local"),
                        ("在线优先 · 上传内置标题与卡片，按量计费", "online")])
                if not value:
                    continue
                cfg["mode"] = value
                if value == "off":
                    cfg["joint"] = False
            if action == "api":
                url = input("  完整 HTTPS 向量地址，输入 1 恢复百炼，回车取消 > ").strip()
                if not url:
                    continue
                url = "" if url == "1" else url
                if url != cfg["url"]:
                    cfg.update(url=url, key="", mode="local")
                    if not url:
                        cfg.update(model=DEFAULT["model"], dim=DEFAULT["dim"])
                    print("  切换接口会清除已保存的旧密钥并切回本地检索。")
            if action == "model":
                cfg["model"] = input("  模型 ID > ").strip() or cfg["model"]
                cfg["dim"] = int(input("  向量维度 > ") or cfg["dim"])
            if action == "key":
                # 无安全终端时禁止 getpass 回退到明文输入。
                with warnings.catch_warnings():
                    warnings.simplefilter("error", GetPassWarning)
                    secret = getpass("  新密钥（隐藏输入，输入 - 清除，回车取消）> ").strip()
                if not secret:
                    continue
                cfg["key"] = "" if secret == "-" else secret
                print("  密钥以明文存入个人私有文件，请妥善保管救援盘。")
            validate(cfg)
            if input("  [1] 保存   [0] 取消 > ").strip() == "1":
                save(cfg)
        except (ValueError, OSError, GetPassWarning):
            print("  设置未完成，请检查输入和目录权限。")
