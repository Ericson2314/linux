// SPDX-License-Identifier: GPL-2.0-only
/*
 * Embryonic processes: pidfd_open(0, PIDFD_EMPTY) and pidfd_config().
 *
 * An embryonic process is a complete task that is not part of the system yet:
 * it has no pid, is on no list, and does not run. All there is of it is its
 * pidfd. It starts least privileged: no open files, root and working
 * directory on failfs, no mount namespace, and every other namespace unchosen,
 * so nothing is shared with the caller by default.
 *
 * Each pidfd_config() call changes the task itself, as if the process did it
 * to itself before running anything: privilege checks are against its
 * credentials, not the caller's. PIDFD_CONFIG_LOAD loads its program into a new
 * address space, so nothing of the caller's is copied or shared, and a program
 * that cannot be run is an error of that call. PIDFD_CONFIG_SET_ARGS gives it
 * its arguments, and has the LSMs check that it may be run with them.
 * PIDFD_CONFIG_START then publishes the task and wakes it, and it only has to
 * commit to the program.
 *
 * It gets its pid only then: a pid without a task would keep its pid namespace
 * from being torn down, and a visible task that never runs would keep the
 * system from freezing.
 */

#include <linux/binfmts.h>
#include <linux/capability.h>
#include <linux/cgroup.h>
#include <linux/cgroup_namespace.h>
#include <linux/cred.h>
#include <linux/fdtable.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/fs_struct.h>
#include <linux/init_task.h>
#include <linux/ipc_namespace.h>
#include <linux/mnt_namespace.h>
#include <linux/net.h>
#include <linux/nsfs.h>
#include <linux/nsproxy.h>
#include <linux/personality.h>
#include <linux/pid.h>
#include <linux/pid_namespace.h>
#include <linux/pidfs.h>
#include <linux/proc_fs.h>
#include <linux/proc_ns.h>
#include <linux/resource.h>
#include <linux/sched/signal.h>
#include <linux/sched/task.h>
#include <linux/seccomp.h>
#include <linux/security.h>
#include <linux/slab.h>
#include <linux/syscalls.h>
#include <linux/time_namespace.h>
#include <linux/user_namespace.h>
#include <linux/utsname.h>
#include <net/net_namespace.h>
#include <net/sock.h>
#include <uapi/linux/pidfd.h>

#include "internal.h"
#include "mount.h"

/* Namespaces that must be chosen before running; mount defaults to none. */
#define PIDFD_NS_REQUIRED						\
	(CLONE_NEWUSER | CLONE_NEWUTS | CLONE_NEWIPC | CLONE_NEWPID |	\
	 CLONE_NEWCGROUP | CLONE_NEWNET | CLONE_NEWTIME)
#define PIDFD_NS_ALL	(PIDFD_NS_REQUIRED | CLONE_NEWNS)

/* What is left for the process to do itself; it owns this once it runs. */
struct pidfd_embryo_exec {
	bool setsid;
	struct seccomp_filter *seccomp;
	struct linux_binprm *program;
};

struct pidfd_embryo {
	struct mutex lock;
	/* Only tasks sharing the creator's address space may use it. */
	struct mm_struct *mm;
	/* The process while embryonic, and what it will execute. */
	struct task_struct *task;
	struct pidfd_embryo_exec *exec;
	/* The process once it runs; read by pidfs. */
	struct pid *pid;

	u64 ns_chosen;
	/* The cgroup to start in, if not the caller's, and what that means. */
	struct file *cgroup;
	struct css_set *cset;
	/* The root was set, rather than left on failfs. */
	bool root_chosen;
	/* The root was set to a directory that needs no_new_privs. */
	bool root_needs_nnp;
};

static void embryo_exec_free(struct pidfd_embryo_exec *exec)
{
	if (!exec)
		return;
	if (exec->seccomp)
		seccomp_discard_filter(exec->seccomp);
	if (exec->program)
		exec_discard(exec->program);
	kfree(exec);
}

static struct pid *pidfd_embryo_get_pid(void *data)
{
	struct pidfd_embryo *e = data;
	struct pid *pid = smp_load_acquire(&e->pid);

	return pid ?: ERR_PTR(-ESRCH);
}

static void pidfd_embryo_release(void *data)
{
	struct pidfd_embryo *e = data;

	/* A loaded program refers to its task. */
	embryo_exec_free(e->exec);
	if (e->task)
		fork_free_embryo(e->task);
	if (e->cgroup) {
		cgroup_put_spawn_css_set(e->cset);
		fput(e->cgroup);
	}
	put_pid(e->pid);
	mmdrop(e->mm);
	kfree(e);
}

static const struct pidfs_future_file_ops pidfd_embryo_ops = {
	.get_pid	= pidfd_embryo_get_pid,
	.release	= pidfd_embryo_release,
};

/*
 * Loading a program depends on this part of the process, so it cannot change
 * under a loaded one.
 */
static int embryo_check_not_loaded(const struct pidfd_embryo *e)
{
	return e->exec->program ? -EBUSY : 0;
}

/* The embryo behind @file, if it is one. */
static struct pidfd_embryo *file_embryo(const struct file *file)
{
	return pidfs_future_file_data(file, &pidfd_embryo_ops);
}

/* Prepare the credentials of a fresh process: no thread or process keyring. */
static const struct cred *pidfd_embryo_cred(void)
{
	struct cred *new = prepare_creds();

	if (!new)
		return NULL;
#ifdef CONFIG_KEYS
	key_put(new->thread_keyring);
	new->thread_keyring = NULL;
	key_put(new->process_keyring);
	new->process_keyring = NULL;
#endif
	return new;
}

/* Root and working directory on failfs, and the default umask. */
static struct fs_struct *pidfd_embryo_fs(void)
{
	struct fs_struct *fs = copy_fs_struct(current->fs);
	struct path failfs;

	if (!fs)
		return NULL;
	failfs_get_root(&failfs);
	set_fs_root(fs, &failfs);
	set_fs_pwd(fs, &failfs);
	path_put(&failfs);
	fs->umask = 0022;
	return fs;
}

static void embryo_put_fs(struct fs_struct *fs)
{
	bool last;

	read_seqlock_excl(&fs->seq);
	last = !--fs->users;
	read_sequnlock_excl(&fs->seq);
	if (last)
		free_fs_struct(fs);
}

static int pidfd_embryo_child(void *data);

/* Build the task of an embryo, with nothing of the caller's but its creds. */
static struct task_struct *embryo_alloc_task(struct pidfd_embryo_exec *exec)
{
	struct kernel_clone_args args = {
		.fn		= pidfd_embryo_child,
		.fn_arg		= exec,
		.embryo		= 1,
	};
	struct task_struct *task = ERR_PTR(-ENOMEM);

	args.cred = pidfd_embryo_cred();
	if (!args.cred)
		return task;
	args.files = dup_fd(&init_files, NULL);
	if (IS_ERR(args.files)) {
		task = ERR_CAST(args.files);
		goto out_cred;
	}
	args.fs = pidfd_embryo_fs();
	if (!args.fs)
		goto out_files;
	args.nsproxy = nsproxy_alloc_empty();
	if (!args.nsproxy)
		goto out_fs;

	/* The task takes its own references, and then has the only ones. */
	task = fork_alloc_embryo(&args);

	put_nsproxy(args.nsproxy);
out_fs:
	embryo_put_fs(args.fs);
out_files:
	put_files_struct(args.files);
out_cred:
	put_cred(args.cred);
	return task;
}

int pidfd_embryo_create(unsigned int flags)
{
	struct pidfd_embryo *e;
	struct file *file;
	int fd;

	if (flags)
		return -EINVAL;
	/* The embryo is tied to the creator's address space. */
	if (!current->mm)
		return -EINVAL;

	e = kzalloc(sizeof(*e), GFP_KERNEL_ACCOUNT);
	if (!e)
		return -ENOMEM;
	mutex_init(&e->lock);
	mmgrab(current->mm);
	e->mm = current->mm;

	fd = -ENOMEM;
	e->exec = kzalloc(sizeof(*e->exec), GFP_KERNEL_ACCOUNT);
	if (!e->exec)
		goto err;
	e->task = embryo_alloc_task(e->exec);
	if (IS_ERR(e->task)) {
		fd = PTR_ERR(e->task);
		e->task = NULL;
		goto err;
	}

	file = pidfs_alloc_future_file("[pidfd_embryo]", e, &pidfd_embryo_ops,
				       O_RDWR);
	if (IS_ERR(file)) {
		fd = PTR_ERR(file);
		goto err;
	}
	/* From here on the file owns the embryo. */
	fd = get_unused_fd_flags(O_CLOEXEC);
	if (fd < 0) {
		fput(file);
		return fd;
	}
	fd_install(fd, file);
	return fd;
err:
	pidfd_embryo_release(e);
	return fd;
}

/* Whether the process-to-be could use @cap in its own user namespace. */
static bool embryo_capable(const struct pidfd_embryo *e, int cap)
{
	const struct cred *cred = e->task->real_cred;

	return security_capable(cred, cred->user_ns, cap, CAP_OPT_NONE) == 0;
}

/* Whether the holder of @cred could set ids arbitrarily. */
static bool cred_capable_setid(const struct cred *cred, int cap)
{
	return security_capable(cred, cred->user_ns, cap,
				CAP_OPT_INSETID) == 0;
}

static int embryo_set_fd(struct pidfd_embryo *e,
			 const struct pidfd_config_fd *arg)
{
	struct socket *sock;

	if (arg->flags & ~O_CLOEXEC || arg->__reserved)
		return -EINVAL;

	CLASS(fd_raw, f)(arg->fd);
	if (fd_empty(f))
		return -EBADF;
	/*
	 * The embryo holds the files installed in it until it runs or is
	 * released, so an embryo installed in itself, directly or queued on a
	 * unix socket, would never be released.
	 */
	if (file_embryo(fd_file(f)))
		return -EINVAL;
	sock = sock_from_file(fd_file(f));
	if (sock && sock->sk->sk_family == AF_UNIX)
		return -EINVAL;
	return replace_fd_in(e->task->files, arg->child_fd, fd_file(f), arg->flags);
}

static int embryo_set_root(struct pidfd_embryo *e,
			   const struct pidfd_config_dir *arg)
{
	struct path path, own;
	bool needs_nnp = false;
	int err;

	if (arg->__reserved)
		return -EINVAL;

	if (arg->dirfd == AT_FDCWD) {
		get_fs_root(current->fs, &path);
	} else {
		err = dirfd_to_path(arg->dirfd, &path);
		if (err)
			return err;
		/*
		 * Giving it the caller's own root needs no privilege. Any
		 * other root is a chroot, which needs CAP_SYS_CHROOT; or
		 * no_new_privs, so that no setuid program runs inside.
		 */
		get_fs_root(current->fs, &own);
		if (!path_equal(&path, &own) &&
		    !embryo_capable(e, CAP_SYS_CHROOT))
			needs_nnp = true;
		path_put(&own);
	}

	err = chroot_fs_struct(e->task->fs, &path);
	if (!err) {
		e->root_chosen = true;
		e->root_needs_nnp = needs_nnp;
	}
	path_put(&path);
	return err;
}

static int embryo_set_cwd(struct pidfd_embryo *e,
			  const struct pidfd_config_dir *arg)
{
	struct path path;
	int err;

	if (arg->__reserved)
		return -EINVAL;

	if (arg->dirfd == AT_FDCWD) {
		get_fs_pwd(current->fs, &path);
	} else {
		err = dirfd_to_path(arg->dirfd, &path);
		if (err)
			return err;
	}
	set_fs_pwd(e->task->fs, &path);
	path_put(&path);
	return 0;
}

static bool ns_type_valid(u64 type)
{
	return type && !(type & (type - 1)) && !(type & ~PIDFD_NS_ALL);
}

/* commit_creds() for the embryonic @task. */
static void embryo_commit_creds(struct task_struct *task, struct cred *new)
{
	const struct cred *old = task->real_cred;

	if (new->user_ns != old->user_ns)
		switch_cred_namespaces(old, new);
	inc_rlimit_ucounts(new->ucounts, UCOUNT_RLIMIT_NPROC, 1);
	/* As setresuid(): too many processes only makes starting it fail. */
	if (new->user != INIT_USER &&
	    is_rlimit_overlimit(new->ucounts, UCOUNT_RLIMIT_NPROC,
				task_rlimit(task, RLIMIT_NPROC)))
		task->flags |= PF_NPROC_EXCEEDED;
	else
		task->flags &= ~PF_NPROC_EXCEEDED;

	get_cred(new);
	rcu_assign_pointer(task->real_cred, new);
	rcu_assign_pointer(task->cred, new);

	dec_rlimit_ucounts(old->ucounts, UCOUNT_RLIMIT_NPROC, 1);
	put_cred_many(old, 2);
}

/* As unshare(CLONE_NEWUSER) in the new process. */
static int embryo_new_user_ns(struct pidfd_embryo *e)
{
	struct cred *new;
	int err;

	/* A loaded program has the credentials that it will have. */
	err = embryo_check_not_loaded(e);
	if (err)
		return err;

	new = prepare_creds_from(e->task->real_cred);
	if (!new)
		return -ENOMEM;
	err = create_user_ns(new);
	if (!err)
		err = set_cred_ucounts(new);
	if (err) {
		put_cred(new);
		return err;
	}
	embryo_commit_creds(e->task, new);
	return 0;
}

/* As setns() by the caller, but for the process. */
static int embryo_join_ns(struct pidfd_embryo *e,
			  const struct pidfd_config_ns *arg)
{
	struct task_struct *task = e->task;
	struct nsproxy old = *task->nsproxy;
	struct nsset nsset = {
		.flags		= arg->type,
		.nsproxy	= task->nsproxy,
		.fs		= task->fs,
		.cred		= task->real_cred,
		.embryo		= true,
	};
	struct ns_common *ns;
	int err;

	/* It could not be told what its capabilities are over. */
	if (arg->type == CLONE_NEWUSER)
		return -EINVAL;
	/* This changes its root. */
	if (arg->type == CLONE_NEWNS) {
		err = embryo_check_not_loaded(e);
		if (err)
			return err;
	}

	CLASS(fd, f)(arg->fd);
	if (fd_empty(f))
		return -EBADF;
	if (!proc_ns_file(fd_file(f)))
		return -EINVAL;
	ns = get_proc_ns(file_inode(fd_file(f)));
	if (ns->ns_type != arg->type)
		return -EINVAL;

	err = nsset_install(&nsset, ns);
	if (err)
		return err;
	if (arg->type == CLONE_NEWNS) {
		e->root_chosen = true;
		e->root_needs_nnp = false;
	}
	nsproxy_ns_active_get(task->nsproxy);
	nsproxy_ns_active_put(&old);
	e->ns_chosen |= arg->type;
	return 0;
}

static int embryo_set_ns(struct pidfd_embryo *e,
			 const struct pidfd_config_ns *arg)
{
	struct nsproxy *nsp, old;
	bool new;
	int err;

	if (!ns_type_valid(arg->type))
		return -EINVAL;
	if (arg->mode != PIDFD_NS_FD &&
	    (arg->fd || (arg->mode != PIDFD_NS_SHARE && arg->mode != PIDFD_NS_NEW)))
		return -EINVAL;
	if (e->ns_chosen & arg->type)
		return -EBUSY;
	if (arg->mode == PIDFD_NS_FD)
		return embryo_join_ns(e, arg);
	new = arg->mode == PIDFD_NS_NEW;

	/* A copy of the caller's mount tree is not supported yet. */
	if (arg->type == CLONE_NEWNS && new)
		return -EOPNOTSUPP;

	if (arg->type == CLONE_NEWUSER) {
		/* The credentials already hold the caller's. */
		err = new ? embryo_new_user_ns(e) : 0;
		if (err)
			return err;
	} else {
		if (new && !embryo_capable(e, CAP_SYS_ADMIN))
			return -EPERM;
		nsp = e->task->nsproxy;
		old = *nsp;
		if (arg->type == CLONE_NEWCGROUP && new && e->cgroup) {
			struct cgroup_namespace *ns;

			/* Rooted in the cgroup that the process will be in. */
			ns = copy_cgroup_ns(CLONE_NEWCGROUP,
					    e->task->real_cred->user_ns,
					    current->nsproxy->cgroup_ns,
					    e->cset);
			if (IS_ERR(ns))
				return PTR_ERR(ns);
			nsp->cgroup_ns = ns;
		} else {
			err = nsproxy_copy_ns(nsp, current->nsproxy, arg->type,
					      new ? arg->type : 0,
					      e->task->real_cred->user_ns,
					      NULL);
			if (err)
				return err;
		}
		/* The task's namespaces are in use: make the new one so too. */
		nsproxy_ns_active_get(nsp);
		nsproxy_ns_active_put(&old);
	}
	e->ns_chosen |= arg->type;
	return 0;
}

/* An fd for one of the embryo's namespaces, e.g. to set it up. */
/*
 * Where to put the process when it is started, as CLONE_INTO_CGROUP: until then
 * it is in no cgroup. The caller has to be allowed to do that, now and then.
 */
static int embryo_set_cgroup(struct pidfd_embryo *e,
			     const struct pidfd_config_cgroup *arg)
{
	struct file *file __free(fput) = NULL;
	struct css_set *cset;

	if (arg->__reserved)
		return -EINVAL;
	file = fget_raw(arg->fd);
	if (!file)
		return -EBADF;
	cset = cgroup_get_spawn_css_set(file);
	if (IS_ERR(cset))
		return PTR_ERR(cset);

	if (e->cgroup) {
		cgroup_put_spawn_css_set(e->cset);
		fput(e->cgroup);
	}
	e->cset = cset;
	e->cgroup = no_free_ptr(file);
	return 0;
}

/* As the caller writing to the uid_map or gid_map file of the process. */
static int embryo_set_id_map(struct pidfd_embryo *e,
			     const struct pidfd_config_id_map *arg)
{
	struct user_namespace *ns = e->task->real_cred->user_ns;
	struct pidfd_id_extent *uextents;
	struct uid_gid_extent *extents __free(kfree) = NULL;
	u32 i;
	int err;

	if (arg->type != PIDFD_ID_MAP_UID && arg->type != PIDFD_ID_MAP_GID)
		return -EINVAL;
	if (arg->flags & ~PIDFD_ID_MAP_DENY_SETGROUPS || arg->__reserved)
		return -EINVAL;
	if (arg->flags && arg->type != PIDFD_ID_MAP_GID)
		return -EINVAL;
	if (!arg->nr_extents || arg->nr_extents > UID_GID_MAP_MAX_EXTENTS)
		return -EINVAL;
	/* This is about the ids a loaded program was judged by. */
	err = embryo_check_not_loaded(e);
	if (err)
		return err;
	/* Only that of a new namespace, made by someone in the parent. */
	if (ns->parent != current_user_ns())
		return -EPERM;

	uextents = memdup_array_user(u64_to_user_ptr(arg->extents),
				     arg->nr_extents, sizeof(*uextents));
	if (IS_ERR(uextents))
		return PTR_ERR(uextents);
	extents = kcalloc(arg->nr_extents, sizeof(*extents), GFP_KERNEL);
	if (extents) {
		for (i = 0; i < arg->nr_extents; i++) {
			extents[i].first = uextents[i].first;
			extents[i].lower_first = uextents[i].lower_first;
			extents[i].count = uextents[i].count;
		}
	}
	kfree(uextents);
	if (!extents)
		return -ENOMEM;

	if (arg->flags & PIDFD_ID_MAP_DENY_SETGROUPS) {
		err = userns_set_setgroups(ns, false);
		if (err)
			return err;
	}
	return userns_set_id_map(ns, arg->type == PIDFD_ID_MAP_UID ?
				 CAP_SETUID : CAP_SETGID,
				 extents, arg->nr_extents);
}

static int embryo_get_ns_fd(struct pidfd_embryo *e,
			    const struct pidfd_config_ns *arg)
{
	struct user_namespace *user_ns = e->task->real_cred->user_ns;
	struct nsproxy *nsp = e->task->nsproxy;
	struct ns_common *ns = NULL;

	if (!ns_type_valid(arg->type) || arg->mode || arg->fd)
		return -EINVAL;

	switch (arg->type) {
	case CLONE_NEWUSER:
		if (ns_ref_get(user_ns))
			ns = to_ns_common(user_ns);
		break;
	case CLONE_NEWNS:
		if (ns_ref_get(nsp->mnt_ns))
			ns = to_ns_common(nsp->mnt_ns);
		break;
	case CLONE_NEWUTS:
		if (ns_ref_get(nsp->uts_ns))
			ns = to_ns_common(nsp->uts_ns);
		break;
	case CLONE_NEWIPC:
		if (ns_ref_get(nsp->ipc_ns))
			ns = to_ns_common(nsp->ipc_ns);
		break;
	case CLONE_NEWPID:
		if (ns_ref_get(nsp->pid_ns_for_children))
			ns = to_ns_common(nsp->pid_ns_for_children);
		break;
	case CLONE_NEWCGROUP:
		if (ns_ref_get(nsp->cgroup_ns))
			ns = to_ns_common(nsp->cgroup_ns);
		break;
	case CLONE_NEWNET:
		if (ns_ref_get(nsp->net_ns))
			ns = to_ns_common(nsp->net_ns);
		break;
	case CLONE_NEWTIME:
		/* The one it switches to on exec. */
		if (ns_ref_get(nsp->time_ns_for_children))
			ns = to_ns_common(nsp->time_ns_for_children);
		break;
	}
	if (!ns)
		return -ENOENT;
	/* open_namespace() consumes the reference. */
	return open_namespace(ns);
}

static int embryo_set_ids(struct pidfd_embryo *e,
			  const struct pidfd_config_ids *arg)
{
	const struct cred *old = e->task->real_cred;
	struct user_namespace *ns = old->user_ns;
	struct group_info *groups = NULL;
	kuid_t uid = make_kuid(ns, arg->uid);
	kgid_t gid = make_kgid(ns, arg->gid);
	struct cred *new;
	int err;

	if (arg->__reserved)
		return -EINVAL;
	if (!uid_valid(uid) || !gid_valid(gid))
		return -EINVAL;

	if (arg->groups) {
		u32 __user *ugroups = u64_to_user_ptr(arg->groups);
		u32 i;

		/* As setgroups() in the new process. */
		if (!cred_capable_setid(old, CAP_SETGID) ||
		    !userns_may_setgroups(ns))
			return -EPERM;
		if (arg->ngroups > NGROUPS_MAX)
			return -EINVAL;
		groups = groups_alloc(arg->ngroups);
		if (!groups)
			return -ENOMEM;
		for (i = 0; i < arg->ngroups; i++) {
			u32 g;

			err = -EFAULT;
			if (get_user(g, ugroups + i))
				goto out_groups;
			groups->gid[i] = make_kgid(ns, g);
			err = -EINVAL;
			if (!gid_valid(groups->gid[i]))
				goto out_groups;
		}
		groups_sort(groups);
	} else if (arg->ngroups) {
		return -EINVAL;
	}

	new = prepare_creds_from(old);
	err = -ENOMEM;
	if (!new)
		goto out_groups;

	/* As setgroups(), setresgid() and setresuid() in the new process. */
	err = groups ? cred_setgroups(new, old, groups) : 0;
	if (!err)
		err = cred_setresgid(new, old, gid, gid, gid,
				     cred_capable_setid);
	if (!err)
		err = cred_setresuid(new, old, uid, uid, uid,
				     cred_capable_setid);
	if (err) {
		abort_creds(new);
		goto out_groups;
	}
	embryo_commit_creds(e->task, new);
out_groups:
	if (groups)
		put_group_info(groups);
	return err;
}

static int embryo_set_rlimit(struct pidfd_embryo *e,
			     const struct pidfd_config_rlimit *arg)
{
	struct rlimit rlim = {
		.rlim_cur = arg->rlim_cur,
		.rlim_max = arg->rlim_max,
	};

	if (arg->__reserved || arg->resource >= RLIM_NLIMITS)
		return -EINVAL;
	/* The address space is laid out for this one. */
	if (arg->resource == RLIMIT_STACK && e->exec->program)
		return -EBUSY;
	/*
	 * As setrlimit() in the new process: raising a hard limit needs
	 * CAP_SYS_RESOURCE (in the initial user namespace, as setrlimit()).
	 */
	if (arg->rlim_max > task_rlimit_max(e->task, arg->resource) &&
	    security_capable(e->task->real_cred, &init_user_ns,
			     CAP_SYS_RESOURCE, CAP_OPT_NONE))
		return -EPERM;
	return setrlimit_embryo(e->task, arg->resource, &rlim);
}

static int embryo_set_flags(struct pidfd_embryo *e,
			    const struct pidfd_config_flags *arg)
{
	if (arg->__reserved ||
	    arg->flags & ~(PIDFD_FLAG_SETSID | PIDFD_FLAG_NO_NEW_PRIVS |
			   PIDFD_FLAG_DIE_WITH_PARENT))
		return -EINVAL;
	if (arg->flags & PIDFD_FLAG_NO_NEW_PRIVS && e->exec->program)
		return -EBUSY;
	if (arg->flags & PIDFD_FLAG_SETSID)
		e->exec->setsid = true;
	if (arg->flags & PIDFD_FLAG_NO_NEW_PRIVS)
		task_set_no_new_privs(e->task);
	/* The thread that starts it becomes its parent, atomically. */
	if (arg->flags & PIDFD_FLAG_DIE_WITH_PARENT)
		e->task->pdeath_signal = SIGKILL;
	return 0;
}

static int embryo_set_seccomp(struct pidfd_embryo *e,
			      const struct pidfd_config_seccomp *arg)
{
	struct seccomp_filter *filter;

	if (arg->flags || arg->__reserved)
		return -EINVAL;
	if (e->exec->seccomp)
		return -EBUSY;
	/* As seccomp() in the new process, at this point of its setup. */
	if (!task_no_new_privs(e->task) && !embryo_capable(e, CAP_SYS_ADMIN))
		return -EACCES;
	filter = seccomp_prepare_user_filter(u64_to_user_ptr(arg->filter),
					     false);
	if (IS_ERR(filter))
		return PTR_ERR(filter);
	/*
	 * Filters stack on those of the parent, which are only final when it
	 * is started; and this one must not filter the setup.
	 */
	e->exec->seccomp = filter;
	return 0;
}

static int embryo_set_personality(struct pidfd_embryo *e,
				  const struct pidfd_config_personality *arg)
{
	if (arg->__reserved)
		return -EINVAL;
	e->task->personality = arg->persona;
	return 0;
}

/* Runs in the process once it is started, before it has its address space. */
static int pidfd_embryo_child(void *data)
{
	struct pidfd_embryo_exec *exec = data;
	int err = 0;

	if (exec->setsid)
		err = ksys_setsid() < 0 ? -EPERM : 0;
	/* Last, so it only ever filters the new program. */
	if (!err && exec->seccomp) {
		err = seccomp_install_filter(exec->seccomp);
		exec->seccomp = NULL;
	}
	if (!err) {
		err = exec_commit(exec->program);
		exec->program = NULL;
	}
	embryo_exec_free(exec);
	if (err)
		do_exit(127 << 8);
	/* Return to userspace in the new program. */
	return 0;
}

static int embryo_load(struct pidfd_embryo *e,
		       const struct pidfd_config_load *arg)
{
	struct linux_binprm *program;

	if (arg->flags & ~(AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW))
		return -EINVAL;
	/* No program may gain privileges in a root it does not expect. */
	if (e->root_needs_nnp && !task_no_new_privs(e->task))
		return -EPERM;

	CLASS(filename_uflags, filename)(u64_to_user_ptr(arg->path), arg->flags);
	program = exec_load(e->task, arg->dirfd, filename, arg->flags);
	if (IS_ERR(program))
		return PTR_ERR(program);
	if (e->exec->program)
		exec_discard(e->exec->program);
	e->exec->program = program;
	return 0;
}

static int embryo_set_args(struct pidfd_embryo *e,
			   const struct pidfd_config_args *arg)
{
	if (!e->exec->program)
		return -EINVAL;
	return exec_set_args(e->exec->program, u64_to_user_ptr(arg->argv),
			     u64_to_user_ptr(arg->envp));
}

/*
 * An embryo has no mount namespace and its root on failfs unless it was given
 * others. Leaving it so is what setns(FD_NULL_NS, CLONE_NEWNS) does, so ask the
 * LSMs what that asks them, as the process that is about to start. Being given
 * the caller's own mount namespace is no different from fork(), even if that
 * is none.
 */
static int embryo_check_null(const struct pidfd_embryo *e)
{
	struct task_struct *task = e->task;
	const struct nsset nsset = {
		.flags		= CLONE_NEWNS,
		.nsproxy	= task->nsproxy,
		.fs		= task->fs,
		.cred		= task->real_cred,
	};
	const struct cred *old_cred;
	struct path root;
	int err = 0;

	old_cred = override_creds(task->real_cred);
	if (!(e->ns_chosen & CLONE_NEWNS))
		err = security_namespace_install_null(&nsset, CLONE_NEWNS);
	if (!err && !e->root_chosen) {
		get_fs_root(task->fs, &root);
		err = security_path_chroot(&root);
		path_put(&root);
	}
	revert_creds(old_cred);
	return err;
}

static int embryo_start(struct file *file, struct pidfd_embryo *e)
{
	struct kernel_clone_args args = {
		.flags		= CLONE_UNTRACED,
		.exit_signal	= SIGCHLD,
	};
	struct task_struct *task = e->task;
	struct pid *pid;
	pid_t nr;
	int err;

	if (!e->exec->program || !e->exec->program->args_set)
		return -EINVAL;
	if (e->cgroup) {
		args.flags |= CLONE_INTO_CGROUP;
		args.cgroup_file = e->cgroup;
	}
	if ((e->ns_chosen & PIDFD_NS_REQUIRED) != PIDFD_NS_REQUIRED)
		return -EINVAL;
	err = embryo_check_null(e);
	if (err)
		return err;
	/* As execve() after setresuid(). */
	if ((task->flags & PF_NPROC_EXCEEDED) &&
	    is_rlimit_overlimit(task_ucounts(task), UCOUNT_RLIMIT_NPROC,
				task_rlimit(task, RLIMIT_NPROC)))
		return -EAGAIN;
	task->flags &= ~PF_NPROC_EXCEEDED;

	/* The pid gets the identity the pidfd already has in pidfs. */
	pid = alloc_pid_with_pidfs_ino(task->nsproxy->pid_ns_for_children,
				       NULL, 0, pidfs_future_file_ino(file));
	if (IS_ERR(pid))
		return PTR_ERR(pid);
	err = pidfs_future_file_set_pid(file, pid);
	if (err)
		goto err_pid;

	err = fork_publish_embryo(task, pid, &args);
	if (err)
		goto err_future;
	nr = pid_vnr(pid);
	exec_hand_over(e->exec->program);

	pidfs_future_file_publish_pid(file, pid);
	smp_store_release(&e->pid, get_pid(pid));
	pidfs_future_file_notify(file);

	/* It is on its own now. */
	e->task = NULL;
	e->exec = NULL;
	wake_up_new_task(task);
	return nr;

err_future:
	pidfs_future_file_clear_pid(file, pid);
err_pid:
	free_pid(pid);
	return err;
}

/* Read a command's argument, which may grow by appending fields. */
#define config_arg(karg, uarg, usize)					\
	copy_struct_from_user(&(karg), sizeof(karg), (uarg), (usize))

SYSCALL_DEFINE4(pidfd_config, int, fd, unsigned int, cmd,
		const void __user *, uarg, size_t, usize)
{
	struct pidfd_embryo *e;
	int err;

	CLASS(fd, f)(fd);
	if (fd_empty(f))
		return -EBADF;
	e = file_embryo(fd_file(f));
	if (!e)
		return -EINVAL;
	if (current->mm != e->mm)
		return -EPERM;

	guard(mutex)(&e->lock);
	if (!e->task)
		return -EBUSY;

	switch (cmd) {
	case PIDFD_CONFIG_SET_FD: {
		struct pidfd_config_fd arg;

		err = config_arg(arg, uarg, usize);
		return err ?: embryo_set_fd(e, &arg);
	}
	case PIDFD_CONFIG_SET_ROOT: {
		struct pidfd_config_dir arg;

		err = config_arg(arg, uarg, usize);
		return err ?: embryo_check_not_loaded(e) ?: embryo_set_root(e, &arg);
	}
	case PIDFD_CONFIG_SET_CWD: {
		struct pidfd_config_dir arg;

		err = config_arg(arg, uarg, usize);
		return err ?: embryo_set_cwd(e, &arg);
	}
	case PIDFD_CONFIG_SET_NS: {
		struct pidfd_config_ns arg;

		err = config_arg(arg, uarg, usize);
		return err ?: embryo_set_ns(e, &arg);
	}
	case PIDFD_CONFIG_GET_NS_FD: {
		struct pidfd_config_ns arg;

		err = config_arg(arg, uarg, usize);
		return err ?: embryo_get_ns_fd(e, &arg);
	}
	case PIDFD_CONFIG_SET_IDS: {
		struct pidfd_config_ids arg;

		err = config_arg(arg, uarg, usize);
		return err ?: embryo_check_not_loaded(e) ?: embryo_set_ids(e, &arg);
	}
	case PIDFD_CONFIG_SET_RLIMIT: {
		struct pidfd_config_rlimit arg;

		err = config_arg(arg, uarg, usize);
		return err ?: embryo_set_rlimit(e, &arg);
	}
	case PIDFD_CONFIG_SET_FLAGS: {
		struct pidfd_config_flags arg;

		err = config_arg(arg, uarg, usize);
		return err ?: embryo_set_flags(e, &arg);
	}
	case PIDFD_CONFIG_SET_SECCOMP: {
		struct pidfd_config_seccomp arg;

		err = config_arg(arg, uarg, usize);
		return err ?: embryo_set_seccomp(e, &arg);
	}
	case PIDFD_CONFIG_SET_PERSONALITY: {
		struct pidfd_config_personality arg;

		err = config_arg(arg, uarg, usize);
		return err ?: embryo_check_not_loaded(e) ?: embryo_set_personality(e, &arg);
	}
	case PIDFD_CONFIG_LOAD: {
		struct pidfd_config_load arg;

		err = config_arg(arg, uarg, usize);
		return err ?: embryo_load(e, &arg);
	}
	case PIDFD_CONFIG_SET_ARGS: {
		struct pidfd_config_args arg;

		err = config_arg(arg, uarg, usize);
		return err ?: embryo_set_args(e, &arg);
	}
	case PIDFD_CONFIG_SET_ID_MAP: {
		struct pidfd_config_id_map arg;

		err = config_arg(arg, uarg, usize);
		return err ?: embryo_set_id_map(e, &arg);
	}
	case PIDFD_CONFIG_SET_CGROUP: {
		struct pidfd_config_cgroup arg;

		err = config_arg(arg, uarg, usize);
		return err ?: embryo_set_cgroup(e, &arg);
	}
	case PIDFD_CONFIG_START:
		if (uarg || usize)
			return -EINVAL;
		return embryo_start(fd_file(f), e);
	default:
		return -EOPNOTSUPP;
	}
}
