#!/usr/bin/env python3
"""
把 SukiSU 的 /sys/module/kernelsu 指纹从内核里抹掉。

用法（在内核源码树根目录执行）：
    python3 apply-sys-module-hide.py .

它会自己找到 KSU 的两个文件，不管 KSU 放在 drivers/kernelsu、
KernelSU/kernel 还是别的子目录，都靠内容特征定位，不靠路径。
重复执行安全：已经改过的会跳过。

改两处：
  1) <ksu>/manager/apk_sign.c
     把 ksu_debug_manager_appid 的 module_param_cb perm 改成 0。
     builtin 模块只要有一个 param perm != 0，param_sysfs_builtin()
     就会在 /sys/module 下给它建目录 —— 这是 builtin 形态下目录的来源。
  2) <ksu>/core/init.c
     加一个 late_initcall，把 /sys/module/kernelsu 这个 kobject 摘掉。
     只摘自己这一项，不影响别的模块。
"""

import os
import re
import sys
import pathlib

SKIP_DIRS = {".git", ".repo", "out", "build", "__pycache__", ".cache", "node_modules"}

HIDE_BLOCK = r'''
/*
 * 抹掉 /sys/module 里的指纹（/sys/module/kernelsu 及其 parameters/）。
 *
 * 两个来源都要堵：
 *   1) LKM 形态：模块加载后本来就有 /sys/module/<name>；
 *   2) builtin 形态：只要有一个 module_param 的 perm != 0，param_sysfs_builtin()
 *      就会替它在 /sys/module 下建目录。
 * 这里在 late_initcall 阶段把那个 kobject 摘掉，目录名与里面的文件都不再出现，
 * 只动我们自己这一项，别的模块不受影响。
 *
 * 注意：LKM 形态不能引用 module_kset（未导出），所以两条路径分开写。
 */
static int __init ksu_hide_module_sysfs(void)
{
#ifdef MODULE
    struct kobject *kobj = &THIS_MODULE->mkobj.kobj;

    if (!kobj->state_in_sysfs)
        return 0;

    kobject_del(kobj);
    pr_info("ksu: /sys/module/%s removed\n", THIS_MODULE->name);
#else
    struct kobject *pos, *n;
    extern struct kset *module_kset;

    if (!module_kset)
        return 0;

    list_for_each_entry_safe(pos, n, &module_kset->list, entry) {
        const char *name = kobject_name(pos);

        if (!name)
            continue;
        if (strcmp(name, "kernelsu") && strcmp(name, "KernelSU") && strcmp(name, "ksu"))
            continue;

        kobject_get(pos);
        kobject_del(pos);
        kobject_put(pos);
        pr_info("ksu: /sys/module/%s removed\n", name);
        break;
    }
#endif
    return 0;
}
late_initcall(ksu_hide_module_sysfs);

'''


def walk(root):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fn in filenames:
            yield pathlib.Path(dirpath) / fn


def read(p):
    try:
        return p.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def is_ksu_apk_sign(p):
    if p.name != "apk_sign.c":
        return False
    return "ksu_debug_manager_appid" in read(p)


INIT_ANCHORS = ("module_exit(kernelsu_exit);", "device_initcall(kernelsu_init);",
                "late_initcall(kernelsu_init);")


def is_ksu_init(p):
    if p.suffix != ".c":
        return False
    t = read(p)
    if "kernelsu_init" not in t:
        return False
    if not any(a in t for a in INIT_ANCHORS):
        return False
    # 只认定义 kernelsu_init 的那个文件，避免误伤调用点
    return "kernelsu_init(void)" in t or "kernelsu_init(void)\n" in t


def pick(cands, label):
    if not cands:
        return None
    if len(cands) > 1:
        print(f"[!] 找到 {len(cands)} 个可能的 KSU {label}，用第一个：")
        for c in cands:
            print("      ", c)
    return cands[0]


def patch_apk_sign(p):
    t = orig = read(p)
    # 只改 perm 参数，前面的 &ops / 变量名保持原样
    pat = re.compile(
        r"(module_param_cb\(\s*ksu_debug_manager_appid\s*,\s*[^,]+,\s*[^,]+,\s*)([^)]*)(\))"
    )
    m = pat.search(t)
    if not m:
        print(f"[-] {p}: 没找到 module_param_cb(ksu_debug_manager_appid...) —— 跳过")
        return False
    if m.group(2).strip() == "0":
        print(f"[=] {p}: perm 已经是 0，跳过")
        return False
    t = t[: m.start(2)] + "0" + t[m.end(2):]
    p.write_text(t, encoding="utf-8")
    print(f"[+] {p}: perm {m.group(2).strip()} -> 0")
    return True


def ensure_includes(t):
    need = ["linux/kernel.h", "linux/module.h", "linux/kobject.h",
            "linux/string.h", "linux/list.h", "linux/sysfs.h"]
    add = [h for h in need if f"#include <{h}>" not in t]
    if not add:
        return t
    lines = t.splitlines(keepends=True)
    last = 0
    for i, ln in enumerate(lines[:200]):
        if ln.strip().startswith("#include"):
            last = i
    ins = "".join(f"#include <{h}>\n" for h in add)
    lines.insert(last + 1, ins)
    return "".join(lines)


def patch_init(p):
    t = read(p)
    if "ksu_hide_module_sysfs" in t:
        print(f"[=] {p}: 已经有 ksu_hide_module_sysfs，跳过")
        return False
    anchor = next((a for a in INIT_ANCHORS if a in t), None)
    if anchor is None:
        print(f"[-] {p}: 没找到 init 锚点 —— 跳过")
        return False
    idx = t.rfind(anchor)
    t = ensure_includes(t)
    idx = t.rfind(anchor)
    t = t[:idx] + HIDE_BLOCK.lstrip("\n") + t[idx:]
    p.write_text(t, encoding="utf-8")
    print(f"[+] {p}: 已插入 late_initcall(ksu_hide_module_sysfs)")
    return True


def main():
    root = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else ".").resolve()
    if not (root / "Makefile").exists() and not (root / "Kbuild").exists():
        print(f"[!] {root} 看起来不像内核树根目录（没有 Makefile/Kbuild），继续尝试……")

    apk, ini = [], []
    for p in walk(root):
        if is_ksu_apk_sign(p):
            apk.append(p)
        elif is_ksu_init(p):
            ini.append(p)

    a = pick(apk, "apk_sign.c")
    i = pick(ini, "KSU init 文件")

    if not a or not i:
        print("[x] 没定位到 KSU 源码，可能树里还没合入 KernelSU。")
        print("    apk_sign.c:", a)
        print("    init 文件:", i)
        return 1

    print(f"[*] KSU 目录：{a.parent.parent}")
    changed = 0
    changed += patch_apk_sign(a)
    changed += patch_init(i)

    print(f"\n[*] 改动 {changed} 处。下一步：编译内核，产出 Image。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
