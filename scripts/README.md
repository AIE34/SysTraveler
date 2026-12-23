# 本地模型适配器

[local_router.mjs](local_router.mjs) 只在 `127.0.0.1:8080` 提供模型清单和候选编号选择。模型负责在多项检查间排序，脚本生成结论。客户端与服务必须处于同一网络环境，VMware 客机不能通过自己的回环地址使用宿主机服务。

将适配器和已核对来源的 Qwen2.5-1.5B-Instruct Q4_K_M 权重放入仓库外的独立目录。参考环境为 Node.js 24、Vulkan 和预编译后端。首次安装依赖需要联网，启动后推理留在本机。

```sh
npm install node-llama-cpp@3.22.4
node local_router.mjs qwen.gguf
```

另开终端运行 `syst`，按 5 刷新，按 2 试推理。兼容服务需通过 `GET /v1/models` 返回名称为 `local` 的模型，支持 `POST /v1/chat/completions` 的 JSON 输出。自定义名称时为两端配置相同的 `SYST_LOCAL_MODEL`。服务停止后可返回首页选择脚本。

独立命令和参数见[使用手册](../doc/usage.md#ai-联合诊断)。
