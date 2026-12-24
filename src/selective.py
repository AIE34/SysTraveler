"""在登记盘上重算单项修复方案，不直接把模拟系统的文件复制到原盘。"""
from reports import history
from remedies import INDEX
from repair import digest, mounted
from skills import REGISTRY
from skills.operations import RepairTarget
from treatment import check_boot_media, evaluate


def eligible(folder, simulated, original, rows, root, kernel):
    """对照最近的成功记录，要求副本现状及原盘重算的修改前后摘要均与记录一致。"""
    found = {}
    for event in reversed(history(folder)):
        skill = event.get("skill", "")
        key = skill.removeprefix("repair.")
        if event["action"] != "repair-verified" or key not in INDEX or key in found:
            continue
        rule = INDEX[key]
        try:
            if digest(rule.file(simulated).read_bytes()) != event["after"]:
                continue
            proposal = evaluate(rule, original, rows, root, kernel)
            if (proposal and digest(proposal.before) == event["before"]
                    and digest(proposal.after) == event["after"]):
                found[key] = proposal
        except (ValueError, OSError, KeyError):
            continue
    return list(found.values())


def apply_one(ctx):
    """用户选定方案后再次核对原盘、工作副本和备份，启动配置修复后追加试启动。"""
    import labdisk as lab
    root, _, rows = lab.inspect_target(ctx.binding, ctx.token)

    def kernel(row):
        with lab.partition(row) as path:
            return check_boot_media(row, path)

    with mounted(ctx.disk, ctx.root) as simulated, lab.partition(root) as original:
        plans = eligible(ctx.folder, simulated, original, rows, root, kernel)
    if not plans:
        print("  没有与原盘匹配的已验证修复。")
        return
    print("  应用到原盘 ·", root["path"])
    for i, p in enumerate(plans, 1):
        print(f"  [{i}] {INDEX[p.key].label}")
    key = input("  选择一项，0 返回 > ").strip()
    if key not in {str(i + 1) for i in range(len(plans))}:
        return
    plan = plans[int(key)-1]

    def recheck():
        again, _, group = lab.inspect_target(ctx.binding, ctx.token)
        lab.require(again["device"] == root["device"] and
                    [(r["device"], r["uuid"]) for r in rows] ==
                    [(r["device"], r["uuid"]) for r in group], "原盘已变化")
        with mounted(ctx.disk, ctx.root) as path:
            lab.require(INDEX[plan.key].file(path).read_bytes() == plan.after, "副本已变化")
        lab.verified_backup(ctx.binding, again)

    target = RepairTarget("registered", lab.LAB, rows, root,
                          lambda write: lab.partition(root, write), kernel, recheck, False, plan)
    if REGISTRY.invoke("repair." + plan.key, "registered", context=target):
        if plan.key in ("boot", "grub"):
            lab.verify(root, lab.current(root))
        else:
            print("  配置已写入并回读复查通过；实际效果仍需启动验证。")
    else:
        print("  已取消，未做更改。")
