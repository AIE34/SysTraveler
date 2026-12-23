"""用两例原始漏检复测完整 CLI。模拟补答单列，不当作模型独立命中。"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
from semantic_gain import transfer
from semantic_cli import measure,variants


def cases():
    for label,case in (("login",list(transfer())[7]),("address",list(variants())[9])):
        # 这两道固定案例的第三项分别为异机登录、自动分配地址。先记录跳过，再模拟用户选择。
        for action,answer in (("off",None),("skip",""),("answer","3")):
            yield label,case,action,answer
    from semantic_gain import fixture
    files,target = fixture(["cups","mariadb","ssh"],0,8341,True)
    yield "ambiguous",("control",files,"有时候用不了，不知道具体在哪一步出错",target),"skip",""
    yield "specific",("control",files,"点了出纸，任务队列越来越长，机器一张也没出来",target),"skip",""


def run(binary,mode,row):
    label,case,action,answer = row
    result = measure(binary,mode,case,answer)
    return dict(result,case=label,action=action)


if __name__=="__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("binary")
    parser.add_argument("mode",choices=["local","cloud","masked"])
    args = parser.parse_args()
    with ThreadPoolExecutor(max_workers=1 if args.mode=="local" else 3) as pool:
        for result in pool.map(lambda row:run(args.binary,args.mode,row),cases()):
            print(json.dumps(result),flush=True)
