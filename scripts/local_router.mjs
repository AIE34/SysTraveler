// 本地只读选路适配器。只在回环地址接收 syst 的两条消息，不读取云端凭据。
import http from "node:http";
import {getLlama, LlamaChatSession} from "node-llama-cpp";
const llama = await getLlama({gpu:"vulkan",build:"never"});
const model = await llama.loadModel({modelPath:process.argv[2]});
const context = await model.createContext({contextSize:8192});
let busy = false;
const server = http.createServer(async(req,res)=>{
    if(req.method==="GET" && req.url==="/v1/models" && !req.headers.origin) {
        res.setHeader("Content-Type","application/json");
        res.end(JSON.stringify({data:[{id:process.env.SYST_LOCAL_MODEL || "local"}]}));
        return;
    }
    if(req.method!=="POST" || req.url!=="/v1/chat/completions" || req.headers.origin) {
        res.writeHead(404).end();
        return;
    }
    if(busy) {res.writeHead(503).end();return;}
    busy = true;
    let seq,session;
    try {
        let data = "";
        req.setEncoding("utf8");
        for await (const chunk of req) {
            data += chunk;
            if(data.length>131072) throw Error();
        }
        const [system,user] = JSON.parse(data).messages;
        const payload = JSON.parse(user.content);
        const ids = payload.tools.map(t=>t.id);
        if(!ids.length || !ids.every(n=>Number.isSafeInteger(n) && n>0)) throw Error();
        const properties = {probe:{enum:ids}};
        if(payload.can_clarify===true) properties.clarify = {type:"boolean"};
        const grammar = await llama.createGrammarForJsonSchema({
            type:"object",properties,required:Object.keys(properties),additionalProperties:false
        });
        seq = context.getSequence();
        session = new LlamaChatSession({contextSequence:seq,systemPrompt:system.content});
        const content = await session.prompt(user.content,{grammar,temperature:0,maxTokens:40});
        res.setHeader("Content-Type","application/json");
        res.end(JSON.stringify({choices:[{message:{content}}]}));
    } catch {
        res.writeHead(400).end();
    } finally {
        session?.dispose();
        seq?.dispose();
        busy = false;
    }
});
server.listen(8080,"127.0.0.1",()=>console.log("ready",llama.gpu));
