// 仅用于隔离合成盲测。通过标准输入接收脱敏消息，每次请求使用全新会话。
import {getLlama, LlamaChatSession} from "node-llama-cpp";
import readline from "node:readline";

const llama = await getLlama({gpu:"vulkan", build:"never"});
const model = await llama.loadModel({modelPath:process.argv[2]});
const context = await model.createContext({contextSize:8192});
const grammar = await llama.getGrammarFor("json");
console.log(JSON.stringify({ready:true,gpu:llama.gpu}));
for await (const line of readline.createInterface({input:process.stdin})) {
    const [system,user] = JSON.parse(line);
    const seq = context.getSequence();
    const session = new LlamaChatSession({contextSequence:seq,systemPrompt:system.content});
    try {
        const output = await session.prompt(user.content,{grammar,temperature:0,maxTokens:1500});
        console.log(JSON.stringify(JSON.parse(output)));
    } catch {
        console.log("{}");
    } finally {
        session.dispose();
        seq.dispose();
    }
}
await context.dispose();
await model.dispose();
await llama.dispose();
