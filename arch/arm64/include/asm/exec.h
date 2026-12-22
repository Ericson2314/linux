/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Based on arch/arm/include/asm/exec.h
 *
 * Copyright (C) 2012 ARM Ltd.
 */
#ifndef __ASM_EXEC_H
#define __ASM_EXEC_H

#include <linux/sched.h>

struct mm_struct;
struct task_struct;
extern unsigned long arch_align_stack(struct mm_struct *mm,
				      struct task_struct *tsk,
				      unsigned long sp);

#endif	/* __ASM_EXEC_H */
