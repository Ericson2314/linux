/* SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note */

#ifndef _UAPI_LINUX_PIDFD_H
#define _UAPI_LINUX_PIDFD_H

#include <linux/types.h>
#include <linux/fcntl.h>
#include <linux/ioctl.h>

/* Flags for pidfd_open().  */
#define PIDFD_NONBLOCK	O_NONBLOCK
#define PIDFD_THREAD	O_EXCL
#ifdef __KERNEL__
#include <linux/sched.h>
#define PIDFD_STALE CLONE_PIDFD
#define PIDFD_AUTOKILL O_TRUNC
#endif

/* Flags for pidfd_send_signal(). */
#define PIDFD_SIGNAL_THREAD		(1UL << 0)
#define PIDFD_SIGNAL_THREAD_GROUP	(1UL << 1)
#define PIDFD_SIGNAL_PROCESS_GROUP	(1UL << 2)

/* Flags for pidfd_getfd(). */
#define PIDFD_GETFD_NO_SHARED_FILES	(1UL << 0) /* Fail if target shares caller's fd table */

/* Flags for pidfd_info. */
#define PIDFD_INFO_PID			(1UL << 0) /* Always returned, even if not requested */
#define PIDFD_INFO_CREDS		(1UL << 1) /* Always returned, even if not requested */
#define PIDFD_INFO_CGROUPID		(1UL << 2) /* Always returned if available, even if not requested */
#define PIDFD_INFO_EXIT			(1UL << 3) /* Only returned if requested. */
#define PIDFD_INFO_COREDUMP		(1UL << 4) /* Only returned if requested. */
#define PIDFD_INFO_SUPPORTED_MASK	(1UL << 5) /* Want/got supported mask flags */
#define PIDFD_INFO_COREDUMP_SIGNAL	(1UL << 6) /* With PIDFD_INFO_COREDUMP, if a coredump was recorded. */
#define PIDFD_INFO_COREDUMP_CODE	(1UL << 7) /* With PIDFD_INFO_COREDUMP, if a coredump was recorded. */

#define PIDFD_INFO_SIZE_VER0		64 /* sizeof first published struct */
#define PIDFD_INFO_SIZE_VER1		72 /* sizeof second published struct */
#define PIDFD_INFO_SIZE_VER2		80 /* sizeof third published struct */
#define PIDFD_INFO_SIZE_VER3		88 /* sizeof fourth published struct */

/*
 * Values for @coredump_mask in pidfd_info.
 * Only valid if PIDFD_INFO_COREDUMP is set in @mask.
 *
 * Note, the @PIDFD_COREDUMP_ROOT flag indicates that the generated
 * coredump should be treated as sensitive and access should only be
 * granted to privileged users.
 */
#define PIDFD_COREDUMPED	(1U << 0) /* Did crash and... */
#define PIDFD_COREDUMP_SKIP	(1U << 1) /* coredumping generation was skipped. */
#define PIDFD_COREDUMP_USER	(1U << 2) /* coredump was done as the user. */
#define PIDFD_COREDUMP_ROOT	(1U << 3) /* coredump was done as root. */

/*
 * ...and for userland we make life simpler - PIDFD_SELF refers to the current
 * thread, PIDFD_SELF_PROCESS refers to the process thread group leader.
 *
 * For nearly all practical uses, a user will want to use PIDFD_SELF.
 */
#define PIDFD_SELF		PIDFD_SELF_THREAD
#define PIDFD_SELF_PROCESS	PIDFD_SELF_THREAD_GROUP

struct pidfd_info {
	/*
	 * This mask is similar to the request_mask in statx(2).
	 *
	 * Userspace indicates what extensions or expensive-to-calculate fields
	 * they want by setting the corresponding bits in mask. The kernel
	 * will ignore bits that it does not know about.
	 *
	 * When filling the structure, the kernel will only set bits
	 * corresponding to the fields that were actually filled by the kernel.
	 * This also includes any future extensions that might be automatically
	 * filled. If the structure size is too small to contain a field
	 * (requested or not), to avoid confusion the mask will not
	 * contain a bit for that field.
	 *
	 * As such, userspace MUST verify that mask contains the
	 * corresponding flags after the ioctl(2) returns to ensure that it is
	 * using valid data.
	 */
	__u64 mask;
	/*
	 * The information contained in the following fields might be stale at the
	 * time it is received, as the target process might have exited as soon as
	 * the IOCTL was processed, and there is no way to avoid that. However, it
	 * is guaranteed that if the call was successful, then the information was
	 * correct and referred to the intended process at the time the work was
	 * performed. */
	__u64 cgroupid;
	__u32 pid;
	__u32 tgid;
	__u32 ppid;
	__u32 ruid;
	__u32 rgid;
	__u32 euid;
	__u32 egid;
	__u32 suid;
	__u32 sgid;
	__u32 fsuid;
	__u32 fsgid;
	__s32 exit_code;
	struct /* coredump info */ {
		__u32 coredump_mask;
		__u32 coredump_signal;
		__u32 coredump_code;
		__u32 coredump_pad; /* align supported_mask to 8 bytes */
	};
	__u64 supported_mask;	/* Mask flags that this kernel supports */
};

#define PIDFS_IOCTL_MAGIC 0xFF

#define PIDFD_GET_CGROUP_NAMESPACE            _IO(PIDFS_IOCTL_MAGIC, 1)
#define PIDFD_GET_IPC_NAMESPACE               _IO(PIDFS_IOCTL_MAGIC, 2)
#define PIDFD_GET_MNT_NAMESPACE               _IO(PIDFS_IOCTL_MAGIC, 3)
#define PIDFD_GET_NET_NAMESPACE               _IO(PIDFS_IOCTL_MAGIC, 4)
#define PIDFD_GET_PID_NAMESPACE               _IO(PIDFS_IOCTL_MAGIC, 5)
#define PIDFD_GET_PID_FOR_CHILDREN_NAMESPACE  _IO(PIDFS_IOCTL_MAGIC, 6)
#define PIDFD_GET_TIME_NAMESPACE              _IO(PIDFS_IOCTL_MAGIC, 7)
#define PIDFD_GET_TIME_FOR_CHILDREN_NAMESPACE _IO(PIDFS_IOCTL_MAGIC, 8)
#define PIDFD_GET_USER_NAMESPACE              _IO(PIDFS_IOCTL_MAGIC, 9)
#define PIDFD_GET_UTS_NAMESPACE               _IO(PIDFS_IOCTL_MAGIC, 10)
#define PIDFD_GET_INFO                        _IOWR(PIDFS_IOCTL_MAGIC, 11, struct pidfd_info)

/* Return an O_PATH file descriptor for the target task's executable. */
#define PIDFD_GET_EXE                         _IO(PIDFS_IOCTL_MAGIC, 12)
/* Return an O_PATH file descriptor for the target task's working directory. */
#define PIDFD_GET_CWD                         _IO(PIDFS_IOCTL_MAGIC, 13)
/* Return an O_PATH file descriptor for the target task's root directory. */
#define PIDFD_GET_ROOT                        _IO(PIDFS_IOCTL_MAGIC, 14)

/*
 * Embryonic processes.
 *
 * pidfd_open(0, PIDFD_EMPTY) creates a process that does not run yet, and
 * returns its pidfd. It starts in no mount namespace, with its root and
 * working directory on failfs, no open files, the caller's credentials, and
 * every other namespace unchosen. pidfd_config() then sets it up from the
 * outside, one piece per call, each as if the process did it to itself.
 * PIDFD_CONFIG_LOAD loads its program, PIDFD_CONFIG_SET_ARGS sets the arguments
 * for it, and PIDFD_CONFIG_START starts it. Until then it has no pid and is
 * nobody's child; closing its last pidfd destroys it.
 *
 * What loading a program depends on cannot be changed after that (EBUSY): the
 * root directory, ids, personality, no_new_privs and RLIMIT_STACK.
 */
#define PIDFD_EMPTY	(1U << 27)

#define PIDFD_CONFIG_SET_FD	1 /* struct pidfd_config_fd */
#define PIDFD_CONFIG_SET_ROOT	2 /* struct pidfd_config_dir */
#define PIDFD_CONFIG_SET_CWD	3 /* struct pidfd_config_dir */
#define PIDFD_CONFIG_SET_NS	4 /* struct pidfd_config_ns */
#define PIDFD_CONFIG_GET_NS_FD	5 /* struct pidfd_config_ns; returns an fd */
#define PIDFD_CONFIG_SET_IDS	6 /* struct pidfd_config_ids */
#define PIDFD_CONFIG_SET_RLIMIT	7 /* struct pidfd_config_rlimit */
#define PIDFD_CONFIG_SET_FLAGS	8 /* struct pidfd_config_flags */
#define PIDFD_CONFIG_LOAD	9 /* struct pidfd_config_load */
#define PIDFD_CONFIG_SET_SECCOMP	10 /* struct pidfd_config_seccomp */
#define PIDFD_CONFIG_SET_PERSONALITY	11 /* struct pidfd_config_personality */
#define PIDFD_CONFIG_START	12 /* no argument; returns the pid */
#define PIDFD_CONFIG_SET_ARGS	13 /* struct pidfd_config_args */
#define PIDFD_CONFIG_SET_ID_MAP	14 /* struct pidfd_config_id_map */
#define PIDFD_CONFIG_SET_CGROUP	15 /* struct pidfd_config_cgroup */

/* Install @fd at @child_fd in the new process. */
struct pidfd_config_fd {
	__s32 fd;
	__u32 child_fd;
	__u32 flags;		/* O_CLOEXEC */
	__u32 __reserved;
};

/*
 * Set the root or working directory to @dirfd. AT_FDCWD means the
 * caller's own (root or working directory, respectively), which needs no
 * privilege. Any other root needs CAP_SYS_CHROOT, or no_new_privs.
 */
struct pidfd_config_dir {
	__s32 dirfd;
	__u32 __reserved;
};

#define PIDFD_NS_SHARE	1	/* The caller's namespace. */
#define PIDFD_NS_NEW	2	/* A new namespace, as with unshare(). */
#define PIDFD_NS_FD	3	/* The namespace that @fd refers to. */

/*
 * Choose a namespace, given by its CLONE_NEW* flag. Each must be chosen
 * once before PIDFD_CONFIG_START, except the mount namespace, which is
 * unset unless chosen. The order matters as with unshare(): the process has
 * all capabilities in a new user namespace, which then owns the new namespaces
 * chosen after it.
 *
 * PIDFD_NS_FD is for namespaces other than user namespaces. It takes the
 * privileges of the caller over both that namespace and the user namespace of
 * the process, as with setns(). With a mount namespace the process also gets
 * the root of that as its root and working directory.
 */
struct pidfd_config_ns {
	__u64 type;
	__u32 mode;		/* PIDFD_NS_*; 0 for GET_NS_FD */
	__s32 fd;		/* for PIDFD_NS_FD, otherwise 0 */
};

/* setgroups(), setresgid() and setresuid(), all ids alike. */
struct pidfd_config_ids {
	__u32 uid;
	__u32 gid;
	__u64 groups;		/* __u32 array, or 0 to keep the groups */
	__u32 ngroups;
	__u32 __reserved;
};

struct pidfd_config_rlimit {
	__u32 resource;
	__u32 __reserved;
	__u64 rlim_cur;
	__u64 rlim_max;
};

#define PIDFD_FLAG_SETSID		(1U << 0) /* New session and process group */
#define PIDFD_FLAG_NO_NEW_PRIVS		(1U << 1)
#define PIDFD_FLAG_DIE_WITH_PARENT	(1U << 2) /* SIGKILL when the thread that starts it exits */

struct pidfd_config_flags {
	__u32 flags;		/* PIDFD_FLAG_*, added to those already set */
	__u32 __reserved;
};

/*
 * Install a seccomp filter (a struct sock_fprog), as
 * seccomp(SECCOMP_SET_MODE_FILTER) in the new process would. That needs
 * no_new_privs or CAP_SYS_ADMIN.
 */
struct pidfd_config_seccomp {
	__u64 filter;
	__u32 flags;		/* none yet */
	__u32 __reserved;
};

/* personality() */
struct pidfd_config_personality {
	__u32 persona;
	__u32 __reserved;
};

/*
 * Load the program @path, as execveat(@dirfd, @path, ..., @flags) in the
 * process, except that @dirfd is a descriptor of the caller's. @path, and any
 * interpreter, is looked up from the process's own root and working directory,
 * with its credentials.
 *
 * If this fails, for example because there is no such program or it cannot be
 * run, nothing has changed. Loading another program replaces the last one, and
 * its arguments.
 */
struct pidfd_config_load {
	__s32 dirfd;
	__u32 flags;		/* AT_EMPTY_PATH, AT_SYMLINK_NOFOLLOW */
	__u64 path;
};

/*
 * Start the process in the version 2 cgroup whose directory @fd refers to, as
 * with CLONE_INTO_CGROUP, instead of in the caller's. The caller needs the same
 * permissions as for that, both now and for PIDFD_CONFIG_START. A new cgroup
 * namespace chosen after this has that cgroup as its root.
 */
struct pidfd_config_cgroup {
	__s32 fd;
	__u32 __reserved;
};

#define PIDFD_ID_MAP_UID	1
#define PIDFD_ID_MAP_GID	2

/* With PIDFD_ID_MAP_GID, as writing "deny" to /proc/<pid>/setgroups first. */
#define PIDFD_ID_MAP_DENY_SETGROUPS	(1U << 0)

/* A line of /proc/<pid>/uid_map or gid_map. */
struct pidfd_id_extent {
	__u32 first;
	__u32 lower_first;
	__u32 count;
};

/*
 * Set the user or group id map of the process's user namespace, which has to be
 * new: see PIDFD_CONFIG_SET_NS. This is the caller writing to
 * /proc/<pid>/uid_map or gid_map, so it takes the same privileges, of the
 * caller, and can be done once for each. Do this before PIDFD_CONFIG_SET_IDS,
 * whose ids are those of that namespace.
 */
struct pidfd_config_id_map {
	__u64 extents;		/* struct pidfd_id_extent array */
	__u32 nr_extents;
	__u32 type;		/* PIDFD_ID_MAP_UID or PIDFD_ID_MAP_GID */
	__u32 flags;		/* PIDFD_ID_MAP_DENY_SETGROUPS */
	__u32 __reserved;
};

/*
 * Set the arguments and environment of the program that has been loaded, as for
 * execve(). It cannot be started without. @argv must not be empty.
 *
 * Security modules decide now whether the process may run the program with
 * them. After that they cannot be changed (EBUSY), except by loading the program
 * again.
 */
struct pidfd_config_args {
	__u64 argv;
	__u64 envp;
};

#endif /* _UAPI_LINUX_PIDFD_H */
