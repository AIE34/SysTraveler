"""Linux-only smoke test for a running zipapp across atomic upgrades."""
from pathlib import Path
import subprocess
import sys
import tempfile
import zipfile


def application(source, dest, version):
    # The copies subcommand deliberately pauses before importing a module.
    with zipfile.ZipFile(source) as src, zipfile.ZipFile(dest, "x") as out:
        for item in src.namelist():
            if item != "copies.py":
                out.writestr(item, src.read(item))
        out.writestr("copies.py", """
def main(select):
    print("ready", flush=True)
    input()
    import late_module
    print(late_module.version)
""")
        out.writestr("late_module.py", "version = " + repr(version))


def exercise(source):
    with tempfile.TemporaryDirectory() as tmp:
        active, update = Path(tmp) / "syst", Path(tmp) / "next"
        application(source, active, "old")
        application(source, update, "new")
        cmd = [sys.executable, "-I", str(active), "copies"]
        with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as job:
            if job.stdout.readline().strip() != "ready":
                raise RuntimeError("startup failed")
            update.replace(active)
            result, _ = job.communicate("\n", timeout=15)
            if job.returncode or result.strip() != "old":
                raise RuntimeError("running job did not retain its original package")
        if subprocess.check_output(cmd, input="\n", text=True).splitlines() != ["ready", "new"]:
            raise RuntimeError("new process did not see the update")
        print("PASS running process retained old code, next process loaded new code")


if __name__ == "__main__":
    exercise(sys.argv[1])
