"""在临时目录比较同一失效挂载引用的检查耗时，只读取本机设备清单。"""
from pathlib import Path
from statistics import median
import json
import os
import subprocess
import sys
import tempfile
import time
import uuid


def run(program):
    with tempfile.TemporaryDirectory() as tmp:
        etc = Path(tmp)/"etc"
        etc.mkdir()
        (etc/"os-release").write_text('NAME="Ubuntu"\nID=ubuntu\nVERSION_ID="24.04"\n')
        (etc/"hostname").write_text("sample\n")
        table = etc/"fstab"
        table.write_text(f"UUID={uuid.uuid4()} /boot ext4 defaults 0 2\n")
        base = [program,"assess","--target",tmp,"--json"]
        env = dict(PATH=os.environ["PATH"],HOME=tmp,LANG="C.UTF-8",XDG_CONFIG_HOME=tmp)
        commands = {"findmnt":["findmnt","--verify","--tab-file",str(table)],
                    "script":base+["--baseline"],"local-search":base}
        samples = {name:[] for name in commands}
        for i in range(11):
            for name,cmd in commands.items():
                start = time.perf_counter()
                call = subprocess.run(cmd,capture_output=True,text=True,env=env,timeout=30)
                elapsed = (time.perf_counter()-start)*1000
                if name=="findmnt":
                    if "/boot" not in call.stdout+call.stderr:
                        raise RuntimeError("未得到预期挂载提示")
                    if not i:
                        print(call.returncode,call.stdout,call.stderr)
                else:
                    call.check_returncode()
                    report = json.loads(call.stdout)
                    checks = report["mount_checks"]
                    if not checks or checks[0]["mount"]!="/boot" or checks[0]["status"]!="unknown":
                        raise RuntimeError(checks)
                    if not i:
                        print(name,checks[0]["status"],checks[0]["issue"],report.get("knowledge",{}).get("backend"))
                if i:
                    samples[name].append(elapsed)
        for name,values in samples.items():
            print(name,"ms (min/median/max)",*(round(x,1) for x in (min(values),median(values),max(values))))


if __name__=="__main__":
    run(sys.argv[1] if len(sys.argv)>1 else "syst")
