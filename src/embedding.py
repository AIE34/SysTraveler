"""OpenAI 兼容向量接口（默认预设阿里云百炼）。按个人设置或单次授权联网，密钥不进入参数、日志或索引。"""
from pathlib import Path
from contextvars import ContextVar
from urllib.parse import urlsplit
import preferences
import hashlib
import struct
import tempfile
import http.client
import json
import math
import os
import re
import time

MODEL = "text-embedding-v4"
DIM = 1024
_active = ContextVar("embedding_settings", default=None)


def profile():
    return _active.get() or dict(preferences.DEFAULT, model=MODEL, dim=DIM)


def model_name():
    return preferences.load()["model"]


def normalize(values):
    """只接受维度一致的有限实数向量，拒绝零向量。"""
    if len(values) != profile()["dim"] or not all(type(x) in (float, int) and math.isfinite(x) for x in values):
        raise ValueError("invalid vector")
    length = math.hypot(*values)
    if not length or not math.isfinite(length):
        raise ValueError("invalid norm")
    return tuple(x / length for x in values)


def request(batch, host, timeout):
    cfg = profile()
    local_http = host.startswith("http://") and preferences.is_loopback_http(host, "/embeddings")
    key = "" if local_http else preferences.key_for(cfg)
    if not local_http and not key:
        raise RuntimeError("missing key")
    url = urlsplit(host if host.startswith(("https://", "http://")) else "https://" + host + "/compatible-mode/v1/embeddings")
    if local_http:
        conn = http.client.HTTPConnection(url.hostname, port=url.port or 80, timeout=timeout)
    else:
        conn = http.client.HTTPSConnection(url.hostname, port=url.port, timeout=timeout)
    try:
        payload = dict(model=cfg["model"], input=batch, encoding_format="float")
        if not cfg["url"] and not local_http:
            payload["dimensions"] = cfg["dim"]
        body = json.dumps(payload)
        headers = {"Content-Type": "application/json"}
        if key:
            headers["Authorization"] = "Bearer " + key
        conn.request("POST", url.path, body=body, headers=headers)
        response = conn.getresponse()
        if response.status != 200:
            raise RuntimeError("HTTP " + str(response.status))
        raw = response.read(2_000_001)
        if len(raw) > 2_000_000:
            raise ValueError("response too large")
        data = json.loads(raw)
        # 仅在明确指定本机模型时核对声明，留空仍允许服务使用默认模型。
        check_model = bool(cfg.get("local_embed_model")) if local_http else not cfg["url"]
        if check_model and data.get("model", cfg["model"]) != cfg["model"]:
            raise ValueError("model mismatch")
        if local_http and not check_model:
            # 本次检索独占 local_cfg。仅用服务声明区分缓存，不回显或转发该值。
            declared = data.get("model")
            if "model" in data and (not isinstance(declared, str) or not declared.strip() or len(declared) > 256):
                raise ValueError("invalid default model")
            if cfg.setdefault("_response_model", declared) != declared:
                raise ValueError("model mismatch")
        rows = data["data"]
        if not isinstance(rows, list) or len(rows) != len(batch) or any(
            not isinstance(row, dict) or type(row.get("index")) is not int for row in rows
        ):
            raise ValueError("invalid batch")
        rows.sort(key=lambda row: row["index"])
        if [r["index"] for r in rows] != list(range(len(batch))):
            raise ValueError("index mismatch")
        return [normalize(r["embedding"]) for r in rows]
    finally:
        conn.close()


def endpoint():
    if profile()["url"]:
        return profile()["url"]
    workspace = os.getenv("SYST_BAILIAN_WORKSPACE", "")
    if not workspace:
        return "dashscope.aliyuncs.com"
    if not re.fullmatch(r"[a-zA-Z0-9-]{1,63}", workspace):
        raise ValueError("invalid workspace")
    return workspace + ".cn-beijing.maas.aliyuncs.com"


def cache_root():
    """只缓存公开诊断卡，目录不可用时仍可在内存中完成请求。"""
    setting = os.environ.get("SYST_VECTOR_CACHE")
    if setting == "off":
        return None
    if setting:
        root = Path(setting)
        return root if root.is_absolute() else None
    base = os.environ.get("XDG_CACHE_HOME") or os.environ.get("LOCALAPPDATA")
    return (Path(base) if base and Path(base).is_absolute() else Path.home() / ".cache") / "syst" / "vectors"


def cached(path):
    """长度或校验不一致视为缺失，只重建该条。"""
    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_size != profile()["dim"]*4 + 32:
            return None
        with path.open("rb") as stream:
            data = stream.read(profile()["dim"]*4 + 33)
        raw = data[32:]
        if hashlib.sha256(path.name.encode() + raw).digest() == data[:32]:
            return normalize(struct.unpack(f"<{profile()['dim']}f", raw))
    except (OSError, ValueError, struct.error):
        pass
    return None


def persist(path, row):
    """每条独立原子替换，避免中断或并发时读到半个向量。"""
    if len(row) != profile()["dim"]:
        return
    tmp = None
    try:
        raw = struct.pack(f"<{profile()['dim']}f", *row)
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
            tmp = Path(stream.name)
            stream.write(hashlib.sha256(path.name.encode() + raw).digest() + raw)
        tmp.replace(path)
    except OSError:
        if tmp:
            try:
                tmp.unlink(missing_ok=True)
            except OSError:
                pass


def index(texts, host):
    """按服务、模型修订、维度、预处理和文本寻址。删除或过滤的卡片不会参与检索。"""
    try:
        root = cache_root()
    except RuntimeError:
        root = None
    # 旧本机缓存可能来自名称不一致的响应，明确指定模型后不再复用。
    schema = "local-model-v2" if host.startswith("http://") and profile().get("local_embed_model") else "card-v1"
    if host.startswith("http://") and not profile().get("local_embed_model"):
        declared = profile().get("_response_model")
        if not declared:
            root = None
        schema = ["local-default-v1", declared]
    namespace = json.dumps([host, profile()["model"], os.getenv("SYST_VECTOR_REVISION", "1"), profile()["dim"], schema])
    folder = root / hashlib.sha256(namespace.encode()).hexdigest() if root else None
    paths = {t: folder / hashlib.sha256(t.encode()).hexdigest() if folder else None for t in texts}
    found = {t: cached(p) if p else None for t, p in paths.items()}
    missing = [t for t in paths if found[t] is None]
    end = time.monotonic() + 30
    for i in range(0, len(missing), 10):
        remaining = end - time.monotonic()
        if remaining <= 0:
            raise TimeoutError()
        batch = missing[i:i+10]
        for text, row in zip(batch, request(batch, host, min(10, remaining)), strict=True):
            found[text] = row
            if paths[text]:
                persist(paths[text], row)
    return tuple(found[t] for t in texts)


def probe():
    token = _active.set(preferences.load())
    try:
        return request(["Linux disk space"], endpoint(), 10)
    finally:
        _active.reset(token)


def probe_local(cfg=None):
    merged = {**preferences.DEFAULT, **(preferences.load() if cfg is None else cfg)}
    if not preferences.is_loopback_http(merged["local_embed_url"], "/embeddings"):
        raise ValueError("本地向量接口无效")
    local_cfg = dict(merged, url=merged["local_embed_url"],
                     model=merged["local_embed_model"] or "local-embed",
                     dim=merged["local_embed_dim"], key="")
    token = _active.set(local_cfg)
    try:
        return request(["Linux disk space"], local_cfg["url"], 10)
    finally:
        _active.reset(token)


def similarity_local(query, texts, cfg=None):
    """仅向回环地址请求本地向量服务，复用独立于云端的缓存命名空间。"""
    merged = {**preferences.DEFAULT, **(preferences.load() if cfg is None else cfg)}
    if not preferences.is_loopback_http(merged["local_embed_url"], "/embeddings"):
        raise ValueError("本地向量接口无效")
    local_cfg = dict(merged, url=merged["local_embed_url"],
                     model=merged["local_embed_model"] or "local-embed",
                     dim=merged["local_embed_dim"], key="")
    token = _active.set(local_cfg)
    try:
        host = local_cfg["url"]
        vector, = request([query], host, 10)
        return [sum(a*b for a, b in zip(vector, row)) for row in index(tuple(texts), host)]
    finally:
        _active.reset(token)


def similarity(query, texts):
    """一次检索固定接口和凭据，避免并发修改配置导致密钥或向量空间串用。"""
    token = _active.set(preferences.load())
    try:
        host = endpoint()
        vector, = request([query], host, 10)
        return [sum(a*b for a, b in zip(vector, row)) for row in index(tuple(texts), host)]
    finally:
        _active.reset(token)
