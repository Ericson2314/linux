/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _FS_ELF_EXECFD_H
#define _FS_ELF_EXECFD_H

#include <linux/binfmts.h>
#include <linux/elf.h>
#include <linux/mm.h>

/*
 * Fill in AT_EXECFD once begin_new_exec() has installed the descriptor, when
 * the tables were written before it.
 */
static inline int fill_execfd_auxv(struct linux_binprm *bprm, struct mm_struct *mm)
{
	elf_addr_t *auxv = (elf_addr_t *)mm->saved_auxv;
	int i;

	for (i = 0; auxv[i] != AT_NULL; i += 2) {
		if (auxv[i] != AT_EXECFD)
			continue;
		auxv[i + 1] = bprm->execfd;
		return exec_copy_to_mm(mm, bprm->auxv + (i + 1) * sizeof(*auxv),
				       &auxv[i + 1], sizeof(*auxv));
	}
	return 0;
}

#endif /* _FS_ELF_EXECFD_H */
