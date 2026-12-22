/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Copyright (C) 1999 Cort Dougan <cort@cs.nmt.edu>
 */
#ifndef _ASM_POWERPC_EXEC_H
#define _ASM_POWERPC_EXEC_H

struct mm_struct;
struct task_struct;
extern unsigned long arch_align_stack(struct mm_struct *mm,
				      struct task_struct *tsk,
				      unsigned long sp);

#endif /* _ASM_POWERPC_EXEC_H */
