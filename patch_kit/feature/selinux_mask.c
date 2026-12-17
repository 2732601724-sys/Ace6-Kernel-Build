/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * selinux_mask: 让「非 root 进程」解析 su / ksu 域上下文时，得到与原生（无 su 域的
 * stock 策略）一致的 -EINVAL。
 *
 * 背景：KSU 会把 su / ksu 域注入策略，于是普通应用调用
 * security_context_to_sid("u:r:su:s0") 会成功，检测器据此判定「策略兼容异常」。
 * 这里用 kretprobe 把这类解析的结果改成 -EINVAL，只对 uid >= 10000 生效，
 * root / system 完全不受影响。
 */

#include <linux/kprobes.h>
#include <linux/cred.h>
#include <linux/version.h>
#include <linux/string.h>
#include <linux/errno.h>
#include <asm/ptrace.h>

#include "klog.h"
#include "include/arch.h"
#include "feature/selinux_mask.h"

#define KSU_SELINUX_MASK_MAXACTIVE 32

static bool ksu_selinux_mask_enabled __read_mostly = true;

static bool ctx_is_ksu_domain(const char *s, u32 len)
{
	if (!s || len < 7 || len > 64)
		return false;

	/* u:r:su:s0 / u:r:su:s0:c512,c768 / u:r:ksu:s0 ... */
	if (len >= 6 && !strncmp(s, "u:r:su", 6))
		return true;
	if (len >= 7 && !strncmp(s, "u:r:ksu", 7))
		return true;
	if (len >= 13 && !strncmp(s, "u:object_r:su", 13))
		return true;

	return false;
}

static int sct2sid_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	bool *mask = (bool *)ri->data;
	const char *scontext;
	u32 scontext_len;

	*mask = false;

	if (!ksu_selinux_mask_enabled)
		return 0;
	/* 只挡普通应用；root、system、ksud 一律放行 */
	if (current_uid().val < 10000)
		return 0;

	scontext = (const char *)PT_REGS_PARM1(regs);
	scontext_len = (u32)PT_REGS_PARM2(regs);

	if (ctx_is_ksu_domain(scontext, scontext_len))
		*mask = true;

	return 0;
}

static int sct2sid_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	bool *mask = (bool *)ri->data;

	if (*mask && (long)regs_return_value(regs) == 0) {
		pr_info_ratelimited("selinux_mask: masked ksu context lookup for uid %d\n",
				    current_uid().val);
		regs_set_return_value(regs, -EINVAL);
	}

	return 0;
}

static struct kretprobe sct2sid_krp = {
	.kp.symbol_name = "security_context_to_sid",
	.entry_handler = sct2sid_entry,
	.handler = sct2sid_ret,
	.data_size = sizeof(bool),
	.maxactive = KSU_SELINUX_MASK_MAXACTIVE,
};

int __init ksu_selinux_mask_init(void)
{
	int ret;

	ret = register_kretprobe(&sct2sid_krp);
	if (ret) {
		pr_err("selinux_mask: register kretprobe on security_context_to_sid failed: %d\n", ret);
		return ret;
	}

	pr_info("selinux_mask: kretprobe on security_context_to_sid installed\n");
	return 0;
}

void ksu_selinux_mask_exit(void)
{
	unregister_kretprobe(&sct2sid_krp);
}
