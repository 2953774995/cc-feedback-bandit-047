#!/usr/bin/env python3
"""验收探针：Python 源码安全基线批量体检（6 条契约）。样本源码现场生成，纯离线。"""
import sys, time
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
RESULTS = []

def probe(name):
    def deco(fn):
        try:
            fn()
        except AssertionError as exc:
            RESULTS.append((name, False, str(exc) or "断言失败"))
        except Exception as exc:
            RESULTS.append((name, False, f"{type(exc).__name__}: {exc}"))
        else:
            RESULTS.append((name, True, ""))
        return fn
    return deco

def api():
    from bandit.audit import scan_sources
    return scan_sources

CLEAN = "import json\n\ndef dumps(obj):\n    return json.dumps(obj, sort_keys=True)\n"
WEAK_HASH = "import hashlib\n\ndef digest(data):\n    return hashlib.md5(data).hexdigest()\n"
SHELL = "import os\n\ndef run(cmd):\n    return os.system('ls ' + cmd)\n"
EVAL = "def calc(expr):\n    return eval(expr)\n"
PICKLE = "import pickle\n\ndef load(blob):\n    return pickle.loads(blob)\n"

def src(text, name="sample.py"):
    return {"path": name, "content": text}

@probe("P01 批量入口与干净源码")
def p01():
    fn = api(); out = fn([src(CLEAN)], profile="baseline")
    assert hasattr(out, "items") and hasattr(out, "stats"), "需返回 items 与 stats"
    item = out.items[0]
    for f in ("index", "path", "ok", "reason", "severity", "issues"):
        assert f in item, f"item 缺字段 {f}"
    assert item["ok"] and item["reason"] == "ok", f"干净源码应 ok，实际 {item['reason']} {item['issues']}"
    assert item["severity"] == "none" and item["issues"] == [], item

@probe("P02 弱哈希")
def p02():
    fn = api(); item = fn([src(WEAK_HASH)]).items[0]
    assert item["reason"] == "weak_hash", f"应为 weak_hash，实际 {item['reason']}"
    assert any(i.startswith("B324") for i in item["issues"]), f"应带 B324 检查项：{item['issues']}"
    assert item["severity"] in ("medium", "high"), f"弱哈希严重度偏低：{item['severity']}"

@probe("P03 命令执行")
def p03():
    fn = api(); out = fn([src(SHELL), src(EVAL)])
    assert out.items[0]["reason"] == "shell_injection", f"应为 shell_injection，实际 {out.items[0]['reason']}"
    assert any(i.startswith("B605") for i in out.items[0]["issues"]), out.items[0]["issues"]
    assert out.items[1]["reason"] == "eval_exec", f"应为 eval_exec，实际 {out.items[1]['reason']}"
    assert any(i.startswith("B307") for i in out.items[1]["issues"]), out.items[1]["issues"]

@probe("P04 反序列化")
def p04():
    fn = api(); item = fn([src(PICKLE)]).items[0]
    assert item["reason"] == "deserialize", f"应为 deserialize，实际 {item['reason']}"
    assert any(i.startswith("B301") for i in item["issues"]), item["issues"]

@probe("P05 汇总与坏输入隔离")
def p05():
    fn = api(); out = fn([src(WEAK_HASH), src(SHELL), src(CLEAN), src("def broken(:\n", "bad.py")])
    st = out.stats
    assert st["ok"] == 1 and st["bad"] == 3, f"ok/bad 不对：{st}"
    assert st["by_reason"].get("weak_hash") == 1 and st["by_reason"].get("shell_injection") == 1, st["by_reason"]
    assert st.keys() >= {"ok", "bad", "by_reason", "by_severity"}
    assert st["by_severity"].get("high", 0) >= 1, st["by_severity"]
    assert out.items[3]["ok"] is False and out.items[3]["issues"], "语法坏文件也应留痕"

@probe("P06 空输入与批量性能")
def p06():
    fn = api()
    empty = fn([]); assert empty.items == [] and empty.stats["ok"] == 0, "空输入应返回空结构"
    batch = [src(CLEAN, f"f{i}.py") for i in range(40)] + [src(WEAK_HASH, f"h{i}.py") for i in range(10)]
    t0 = time.perf_counter(); out = fn(batch); cost = time.perf_counter() - t0
    assert len(out.items) == 50 and cost < 5.0, f"50 份耗时 {cost:.2f}s 超过 5s"
    assert out.stats["bad"] == 10, out.stats

def main():
    print("=" * 60); print("验收探针：Python 源码安全基线批量体检（6 条契约）"); print("=" * 60)
    passed = sum(1 for _, ok, _ in RESULTS if ok)
    for name, ok, detail in RESULTS:
        print(f"PASS  {name}" if ok else f"FAIL  {name}\n      {detail}")
    print("-" * 60); print(f"探针结果：{passed}/{len(RESULTS)} 通过")
    return 0 if passed == len(RESULTS) else 1

if __name__ == "__main__":
    sys.exit(main())
