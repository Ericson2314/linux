/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Copyright IBM Corp. 1999, 2009
 *
 * Author(s): Martin Schwidefsky <schwidefsky@de.ibm.com>
 */

#ifndef __ASM_EXEC_H
#define __ASM_EXEC_H

struct mm_struct;
struct task_struct;
extern unsigned long arch_align_stack(struct mm_struct *mm,
				      struct task_struct *tsk,
				      unsigned long sp);

#endif /* __ASM_EXEC_H */
