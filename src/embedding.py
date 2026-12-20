"""百炼在线向量接口。仅显式选择时联网，密钥不进入参数、日志或索引。"""
from functools import lru_cache
import http.client
import json
import math
import os
import re
import time

MODEL = "text-embedding-v4"
DIM = 1024


def normalize(values):
    """只接受维度一致的有限实数向量，拒绝零向量。"""
    if len(values) != DIM or not all(type(x) in (float, int) and math.isfinite(x) for x in values):
        raise ValueError("invalid vector")
    length = math.hypot(*values)
    if not length or not math.isfinite(length):
        raise ValueError("invalid norm")
    return tuple(x / length for x in values)


def request(batch, host, timeout):
    key = os.environ.get("DASHSCOPE_API_KEY")
    if not key:
        raise RuntimeError("missing key")
    conn = http.client.HTTPSConnection(host, timeout=timeout)
    try:
        body = json.dumps(dict(model=MODEL, dimensions=DIM, input=batch, encoding_format="float"))
        conn.request("POST", "/compatible-mode/v1/embeddings", body=body,
                     headers={"Authorization": "Bearer " + key, "Content-Type": "application/json"})
        response = conn.getresponse()
        if response.status != 200:
            raise RuntimeError("HTTP " + str(response.status))
        data = json.loads(response.read(2_000_000))
        if data.get("model", MODEL) != MODEL:
            raise ValueError("model mismatch")
        rows = sorted(data["data"], key=lambda row: row["index"])
        if [r["index"] for r in rows] != list(range(len(batch))):
            raise ValueError("index mismatch")
        return [normalize(r["embedding"]) for r in rows]
    finally:
        conn.close()


def endpoint():
    workspace = os.getenv("SYST_BAILIAN_WORKSPACE", "")
    if not workspace:
        return "dashscope.aliyuncs.com"
    if not re.fullmatch(r"[a-zA-Z0-9-]{1,63}", workspace):
        raise ValueError("invalid workspace")
    return workspace + ".cn-beijing.maas.aliyuncs.com"


@lru_cache(maxsize=2)
def index(texts, host):
    """只在当前进程缓存公开案例。查询和现场数据不写入缓存。"""
    end = time.monotonic() + 30
    result = []
    for i in range(0, len(texts), 10):
        remaining = end - time.monotonic()
        if remaining <= 0:
            raise TimeoutError()
        result.extend(request(texts[i:i+10], host, min(10, remaining)))
    return tuple(result)


def similarity(query, texts):
    host = endpoint()
    vector, = request([query], host, 10)
    return [sum(a*b for a, b in zip(vector, row)) for row in index(tuple(texts), host)]
