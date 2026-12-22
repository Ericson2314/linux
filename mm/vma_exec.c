// SPDX-License-Identifier: GPL-2.0-only

/*
 * Functions provided for exec functionality which however are
 * specifically VMA-only logic.
 */

/*
 * To allow for userland testing we place internal dependencies in
 * vma_internal.h and external VMA API declarations in vma.h.
 */
#include "vma_internal.h"
#include "vma.h"

/*
 * Create the stack of a new program in @mm, which is not in use yet, and whose
 * mmap_lock is held for writing. It is one page at @start, for expand_stack() to
 * expand from there.
 */
int create_stack_vma(struct mm_struct *mm, unsigned long start,
		     vm_flags_t vm_flags, struct vm_area_struct **vmap)
{
	vma_flags_t flags = legacy_to_vma_flags(vm_flags);
	struct vm_area_struct *vma;
	int err;

	vma = vm_area_alloc(mm);
	if (!vma)
		return -ENOMEM;

	/*
	 * Need to be called with mmap write lock
	 * held, to avoid race with ksmd.
	 */
	err = ksm_execve(mm);
	if (err)
		goto err_free;

	vma_set_anonymous(vma);
	vma->vm_start = start;
	vma->vm_end = start + PAGE_SIZE;
	if (pgtable_supports_soft_dirty())
		vma_flags_set(&flags, VMA_SOFTDIRTY_BIT);
	vma->flags = flags;
	vma->vm_page_prot = vma_get_page_prot(vma);

	err = insert_vm_struct(mm, vma);
	if (err)
		goto err;

	mm->stack_vm = 1;
	mm->total_vm++;
	*vmap = vma;
	return 0;

err:
	ksm_exit(mm);
err_free:
	*vmap = NULL;
	vm_area_free(vma);
	return err;
}
