/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _ASM_GENERIC_FLAT_H
#define _ASM_GENERIC_FLAT_H

#include <linux/binfmts.h>
#include <linux/mm.h>

static inline int flat_get_addr_from_rp(struct mm_struct *mm, u32 __user *rp,
					u32 relval, u32 flags, u32 *addr)
{
	return access_remote_vm(mm, (unsigned long)rp, addr, 4,
				FOLL_FORCE) == 4 ? 0 : -EFAULT;
}

static inline int flat_put_addr_at_rp(struct mm_struct *mm, u32 __user *rp,
				      u32 addr, u32 rel)
{
	return exec_copy_to_mm(mm, (unsigned long)rp, &addr, 4);
}

#endif /* _ASM_GENERIC_FLAT_H */
