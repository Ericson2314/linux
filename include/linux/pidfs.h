/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _LINUX_PID_FS_H
#define _LINUX_PID_FS_H

#include <linux/gfp_types.h>
#include <linux/pid.h>

struct coredump_params;
struct file;
struct pid;

/**
 * struct pidfs_future_file_ops - callbacks for a taskless pidfs file
 * @get_pid: Return the published, borrowed, non-NULL process identity, or an
 *	error pointer while the producer is still taskless. The producer must
 *	keep the returned pid alive for the future inode lifetime.
 * @is_terminal: Return true when a taskless producer can no longer publish a
 *	process. Optional; a producer without terminal failures may leave it NULL.
 * @release: Optionally release producer-owned data when the pidfs inode is
 *	evicted. If provided, this is called at most once.
 */
struct pidfs_future_file_ops {
	struct pid *(*get_pid)(void *data);
	bool (*is_terminal)(void *data);
	void (*release)(void *data);
};

struct file *pidfs_alloc_file(struct pid *pid, unsigned int flags);
struct file *pidfs_alloc_future_file(const char *name, void *data,
				     const struct pidfs_future_file_ops *ops,
				     unsigned int flags);
void *pidfs_future_file_data(const struct file *file,
			     const struct pidfs_future_file_ops *ops);
u64 pidfs_future_file_ino(const struct file *file);
int pidfs_future_file_set_pid(struct file *file, struct pid *pid);
void pidfs_future_file_publish_pid(struct file *file, struct pid *pid);
void pidfs_future_file_notify(struct file *file);
void pidfs_future_file_clear_pid(struct file *file, struct pid *pid);
void __init pidfs_init(void);
void pidfs_prepare_pid(struct pid *pid);
int pidfs_add_pid(struct pid *pid);
void pidfs_remove_pid(struct pid *pid);
void pidfs_exit(struct task_struct *tsk);
#ifdef CONFIG_COREDUMP
void pidfs_coredump(const struct coredump_params *cprm);
#endif
extern const struct dentry_operations pidfs_dentry_operations;
int pidfs_register_pid_gfp(struct pid *pid, gfp_t gfp);

/**
 * pidfs_register_pid - register a struct pid in pidfs
 * @pid: pid to pin
 *
 * Register a struct pid in pidfs.
 *
 * Return: On success zero, on error a negative error code is returned.
 */
static inline int pidfs_register_pid(struct pid *pid)
{
	return pidfs_register_pid_gfp(pid, GFP_KERNEL);
}

void pidfs_free_pid(struct pid *pid);
int __pidfs_register_pids(struct pid *const *pids, enum pid_type last);

/* Register the pids of an array declared with DECLARE_PIDS(). */
#define pidfs_register_pids(pids)	__pidfs_register_pids(pids, pids_last(pids))

#endif /* _LINUX_PID_FS_H */
