// SPDX-License-Identifier: GPL-2.0
/*
 * Embryonic processes: pidfd_open(0, PIDFD_EMPTY) and pidfd_config().
 *
 * The children run /bin/sh, so these tests need a shell there that
 * understands $$, $UID, $HOSTNAME and [ -e ], such as bash.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <linux/filter.h>
#include <linux/landlock.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <sys/personality.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <poll.h>
#include <pthread.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include "../kselftest_harness.h"

#ifndef __NR_pidfd_config
#define __NR_pidfd_config 473
#endif

#ifndef PIDFD_CONFIG_LOAD
#define PIDFD_EMPTY	(1U << 27)

#define PIDFD_CONFIG_SET_FD	1
#define PIDFD_CONFIG_SET_ROOT	2
#define PIDFD_CONFIG_SET_CWD	3
#define PIDFD_CONFIG_SET_NS	4
#define PIDFD_CONFIG_GET_NS_FD	5
#define PIDFD_CONFIG_SET_IDS	6
#define PIDFD_CONFIG_SET_RLIMIT	7
#define PIDFD_CONFIG_SET_FLAGS	8
#define PIDFD_CONFIG_LOAD	9
#define PIDFD_CONFIG_START	12

struct pidfd_config_fd {
	int32_t fd;
	uint32_t child_fd;
	uint32_t flags;
	uint32_t __reserved;
};

struct pidfd_config_dir {
	int32_t dirfd;
	uint32_t __reserved;
};

#define PIDFD_NS_SHARE	1
#define PIDFD_NS_NEW	2

struct pidfd_config_ns {
	uint64_t type;
	uint32_t mode;
	int32_t fd;
};

struct pidfd_config_ids {
	uint32_t uid;
	uint32_t gid;
	uint64_t groups;
	uint32_t ngroups;
	uint32_t __reserved;
};

struct pidfd_config_rlimit {
	uint32_t resource;
	uint32_t __reserved;
	uint64_t rlim_cur;
	uint64_t rlim_max;
};

#define PIDFD_FLAG_SETSID		(1U << 0)
#define PIDFD_FLAG_NO_NEW_PRIVS		(1U << 1)
#define PIDFD_FLAG_DIE_WITH_PARENT	(1U << 2)

struct pidfd_config_flags {
	uint32_t flags;
	uint32_t __reserved;
};

struct pidfd_config_load {
	int32_t dirfd;
	uint32_t flags;
	uint64_t path;
};
#endif

#ifndef PIDFD_CONFIG_SET_ARGS
#define PIDFD_CONFIG_SET_ARGS	13

struct pidfd_config_args {
	uint64_t argv;
	uint64_t envp;
};
#endif

#ifndef PIDFD_CONFIG_SET_SECCOMP
#define PIDFD_CONFIG_SET_SECCOMP	10
#define PIDFD_CONFIG_SET_PERSONALITY	11

struct pidfd_config_seccomp {
	uint64_t filter;
	uint32_t flags;
	uint32_t __reserved;
};

struct pidfd_config_personality {
	uint32_t persona;
	uint32_t __reserved;
};
#endif

#ifndef PIDFD_NS_FD
#define PIDFD_NS_FD	3
#endif

#ifndef OPEN_TREE_NAMESPACE
#define OPEN_TREE_NAMESPACE	(1 << 1)
#endif

#ifndef PIDFD_CONFIG_SET_ID_MAP
#define PIDFD_CONFIG_SET_ID_MAP	14
#define PIDFD_CONFIG_SET_CGROUP	15

struct pidfd_config_cgroup {
	int32_t fd;
	uint32_t __reserved;
};

#define PIDFD_ID_MAP_UID	1
#define PIDFD_ID_MAP_GID	2

#define PIDFD_ID_MAP_DENY_SETGROUPS	(1U << 0)

struct pidfd_id_extent {
	uint32_t first;
	uint32_t lower_first;
	uint32_t count;
};

struct pidfd_config_id_map {
	uint64_t extents;
	uint32_t nr_extents;
	uint32_t type;
	uint32_t flags;
	uint32_t __reserved;
};
#endif

#ifndef CLONE_NEWTIME
#define CLONE_NEWTIME 0x00000080
#endif

#define NOBODY 65534

/* Every namespace type that must be chosen; mount is left unset. */
static const uint64_t required_ns[] = {
	CLONE_NEWUSER, CLONE_NEWUTS, CLONE_NEWIPC, CLONE_NEWPID,
	CLONE_NEWCGROUP, CLONE_NEWNET, CLONE_NEWTIME,
};

static int sys_pidfd_config(int fd, unsigned int cmd, const void *arg,
			    size_t size)
{
	return syscall(__NR_pidfd_config, fd, cmd, arg, size);
}

/* What execveat() takes. */
struct program {
	int32_t dirfd;
	uint32_t flags;
	uint64_t path;
	uint64_t argv;
	uint64_t envp;
};

static int set_args(int b, uint64_t argv, uint64_t envp)
{
	struct pidfd_config_args args = { .argv = argv, .envp = envp };

	return sys_pidfd_config(b, PIDFD_CONFIG_SET_ARGS, &args, sizeof(args));
}

static int load_only(int b, const struct program *arg)
{
	struct pidfd_config_load load = {
		.dirfd = arg->dirfd, .flags = arg->flags, .path = arg->path,
	};

	return sys_pidfd_config(b, PIDFD_CONFIG_LOAD, &load, sizeof(load));
}

static int load_program(int b, const struct program *arg)
{
	return load_only(b, arg) ?: set_args(b, arg->argv, arg->envp);
}

/* Load the program and start the process with it; returns the pid. */
static int load_and_start(int b, const struct program *arg)
{
	if (load_program(b, arg))
		return -1;
	return sys_pidfd_config(b, PIDFD_CONFIG_START, NULL, 0);
}

static int embryo_new(void)
{
	return syscall(__NR_pidfd_open, 0, PIDFD_EMPTY);
}

static int set_ns(int b, uint64_t type, uint32_t mode)
{
	struct pidfd_config_ns arg = { .type = type, .mode = mode };

	return sys_pidfd_config(b, PIDFD_CONFIG_SET_NS, &arg, sizeof(arg));
}

/* Share every required namespace except those in @except. */
static int share_ns_except(int b, uint64_t except)
{
	size_t i;

	for (i = 0; i < sizeof(required_ns) / sizeof(required_ns[0]); i++) {
		if (required_ns[i] & except)
			continue;
		if (set_ns(b, required_ns[i], PIDFD_NS_SHARE))
			return -1;
	}
	return 0;
}

static int set_fd(int b, int fd, unsigned int child_fd)
{
	struct pidfd_config_fd arg = { .fd = fd, .child_fd = child_fd };

	return sys_pidfd_config(b, PIDFD_CONFIG_SET_FD, &arg, sizeof(arg));
}

static int set_dir(int b, unsigned int cmd, int dirfd)
{
	struct pidfd_config_dir arg = { .dirfd = dirfd };

	return sys_pidfd_config(b, cmd, &arg, sizeof(arg));
}

static int set_flags(int b, uint32_t flags)
{
	struct pidfd_config_flags arg = { .flags = flags };

	return sys_pidfd_config(b, PIDFD_CONFIG_SET_FLAGS, &arg, sizeof(arg));
}

static char *const shell_envp[] = {
	"PATH=/run/current-system/sw/bin:/bin:/usr/bin", NULL,
};

/* Run /bin/sh -c @script; returns the pidfd. */
static int run_sh(int b, const char *script)
{
	char *const argv[] = { "sh", "-c", (char *)script, NULL };
	struct program arg = {
		.dirfd = AT_FDCWD,
		.path = (uintptr_t)"/bin/sh",
		.argv = (uintptr_t)argv,
		.envp = (uintptr_t)shell_envp,
	};

	/* The embryo is now the pidfd; return one the caller may close. */
	if (load_and_start(b, &arg) <= 0)
		return -1;
	return dup(b);
}

/* Wait for the process behind @pidfd; returns its exit status or -1. */
static int wait_pidfd(int pidfd)
{
	siginfo_t info = {};

	if (waitid(P_PIDFD, pidfd, &info, WEXITED))
		return -1;
	if (info.si_code != CLD_EXITED)
		return -1;
	return info.si_status;
}

/* Read everything from @fd into @buf, NUL-terminated, without newline. */
static void read_all(int fd, char *buf, size_t size)
{
	size_t off = 0;
	ssize_t n;

	while (off + 1 < size && (n = read(fd, buf + off, size - 1 - off)) > 0)
		off += n;
	buf[off] = '\0';
	if (off && buf[off - 1] == '\n')
		buf[off - 1] = '\0';
}

/*
 * Run @script in an embryo configured by the fixture-less defaults plus
 * @except namespaces left to the caller, with stdout to a pipe; store its
 * output in @out and return its exit status.
 */
static int run_capture(int b, const char *script, char *out, size_t size)
{
	int pipefd[2], pidfd, status;

	if (pipe2(pipefd, O_CLOEXEC))
		return -1;
	if (set_fd(b, pipefd[1], STDOUT_FILENO) ||
	    set_fd(b, STDERR_FILENO, STDERR_FILENO)) {
		close(pipefd[0]);
		close(pipefd[1]);
		return -1;
	}
	pidfd = run_sh(b, script);
	close(pipefd[1]);
	if (pidfd < 0) {
		close(pipefd[0]);
		return -1;
	}
	read_all(pipefd[0], out, size);
	close(pipefd[0]);
	status = wait_pidfd(pidfd);
	close(pidfd);
	return status;
}

/* An embryo with the caller's root and cwd and every namespace shared. */
static int embryo_like_fork(void)
{
	int b = embryo_new();

	if (b < 0)
		return -1;
	if (set_dir(b, PIDFD_CONFIG_SET_ROOT, AT_FDCWD) ||
	    set_dir(b, PIDFD_CONFIG_SET_CWD, AT_FDCWD) ||
	    share_ns_except(b, 0)) {
		close(b);
		return -1;
	}
	return b;
}

TEST(embryo_basic)
{
	char out[64];
	int b;

	b = embryo_like_fork();
	ASSERT_GE(b, 0);
	ASSERT_EQ(run_capture(b, "echo hello", out, sizeof(out)), 0);
	ASSERT_STREQ(out, "hello");
	close(b);
}

TEST(embryo_flags)
{
	ASSERT_EQ(syscall(__NR_pidfd_open, 0, PIDFD_EMPTY | O_NONBLOCK), -1);
	ASSERT_EQ(errno, EINVAL);
	ASSERT_EQ(syscall(__NR_pidfd_open, getpid(), PIDFD_EMPTY), -1);
	ASSERT_EQ(errno, EINVAL);
}

TEST(embryo_requires_namespace_choices)
{
	int b;

	b = embryo_new();
	ASSERT_GE(b, 0);
	ASSERT_EQ(set_dir(b, PIDFD_CONFIG_SET_ROOT, AT_FDCWD), 0);
	ASSERT_EQ(share_ns_except(b, CLONE_NEWNET), 0);

	/* Nothing is shared implicitly: the network namespace is unchosen. */
	ASSERT_EQ(run_sh(b, "true"), -1);
	ASSERT_EQ(errno, EINVAL);

	/* A choice is made once. */
	ASSERT_EQ(set_ns(b, CLONE_NEWUTS, PIDFD_NS_SHARE), -1);
	ASSERT_EQ(errno, EBUSY);

	/* Only single, known namespace types. */
	ASSERT_EQ(set_ns(b, CLONE_NEWNET | CLONE_NEWIPC, PIDFD_NS_SHARE), -1);
	ASSERT_EQ(errno, EINVAL);
	ASSERT_EQ(set_ns(b, CLONE_NEWNET, 0), -1);
	ASSERT_EQ(errno, EINVAL);
	close(b);
}

TEST(embryo_started_once)
{
	char out[64];
	int b;

	b = embryo_like_fork();
	ASSERT_GE(b, 0);
	ASSERT_EQ(run_capture(b, "true", out, sizeof(out)), 0);
	ASSERT_EQ(run_sh(b, "true"), -1);
	ASSERT_EQ(errno, EBUSY);
	ASSERT_EQ(set_flags(b, PIDFD_FLAG_SETSID), -1);
	ASSERT_EQ(errno, EBUSY);
	close(b);
}

TEST(embryo_empty_argv)
{
	char *const argv[] = { NULL };
	struct program arg = {
		.dirfd = AT_FDCWD,
		.path = (uintptr_t)"/bin/sh",
		.argv = (uintptr_t)argv,
	};
	int b;

	b = embryo_like_fork();
	ASSERT_GE(b, 0);
	ASSERT_EQ(load_and_start(b, &arg), -1);
	ASSERT_EQ(errno, EINVAL);
	close(b);
}

TEST(embryo_tied_to_creator)
{
	int b, status;
	pid_t pid;

	b = embryo_new();
	ASSERT_GE(b, 0);
	pid = fork();
	ASSERT_GE(pid, 0);
	if (pid == 0) {
		/* Another address space may not use the embryo. */
		if (set_flags(b, PIDFD_FLAG_SETSID) != -1 || errno != EPERM)
			_exit(1);
		_exit(0);
	}
	ASSERT_EQ(waitpid(pid, &status, 0), pid);
	ASSERT_TRUE(WIFEXITED(status));
	ASSERT_EQ(WEXITSTATUS(status), 0);
	close(b);
}

TEST(embryo_default_root_is_failfs)
{
	int b;

	b = embryo_new();
	ASSERT_GE(b, 0);
	ASSERT_EQ(share_ns_except(b, 0), 0);
	/* Nothing can be found from failfs, not even the shell. */
	ASSERT_EQ(run_sh(b, "true"), -1);
	ASSERT_EQ(errno, EOPNOTSUPP);
	close(b);
}

TEST(embryo_no_mount_namespace_by_default)
{
	char out[64];
	int b;

	b = embryo_like_fork();
	ASSERT_GE(b, 0);
	/* Lookups follow mounts, but there is no mount namespace to name. */
	ASSERT_EQ(run_capture(b,
			      "[ -d /proc/self ] && ! [ -e /proc/self/ns/mnt ] && echo ok",
			      out, sizeof(out)), 0);
	ASSERT_STREQ(out, "ok");
	close(b);
}

TEST(embryo_closes_everything_else)
{
	char out[64];
	int b, fd;

	/* An fd the caller holds without O_CLOEXEC is still not inherited. */
	fd = open("/dev/null", O_RDONLY);
	ASSERT_GE(fd, 0);
	ASSERT_EQ(fd < 10, 1);
	b = embryo_like_fork();
	ASSERT_GE(b, 0);
	ASSERT_EQ(run_capture(b, "[ -e /proc/self/fd/0 ] || echo none",
			      out, sizeof(out)), 0);
	ASSERT_STREQ(out, "none");
	close(b);
	close(fd);
}

TEST(embryo_new_pid_namespace)
{
	char out[64];
	int b;

	if (geteuid())
		SKIP(return, "new namespaces need CAP_SYS_ADMIN");

	b = embryo_new();
	ASSERT_GE(b, 0);
	ASSERT_EQ(set_dir(b, PIDFD_CONFIG_SET_ROOT, AT_FDCWD), 0);
	ASSERT_EQ(set_ns(b, CLONE_NEWPID, PIDFD_NS_NEW), 0);
	ASSERT_EQ(share_ns_except(b, CLONE_NEWPID), 0);
	/* The new process is init of the new namespace. */
	ASSERT_EQ(run_capture(b, "echo $$", out, sizeof(out)), 0);
	ASSERT_STREQ(out, "1");
	close(b);
}

TEST(embryo_new_uts_namespace_set_from_outside)
{
	char out[64];
	int b, nsfd, own;
	struct pidfd_config_ns arg = { .type = CLONE_NEWUTS };

	if (geteuid())
		SKIP(return, "new namespaces need CAP_SYS_ADMIN");

	b = embryo_new();
	ASSERT_GE(b, 0);
	ASSERT_EQ(set_dir(b, PIDFD_CONFIG_SET_ROOT, AT_FDCWD), 0);
	ASSERT_EQ(set_ns(b, CLONE_NEWUTS, PIDFD_NS_NEW), 0);
	ASSERT_EQ(share_ns_except(b, CLONE_NEWUTS), 0);

	/* Set its hostname from outside, through the namespace's fd. */
	nsfd = sys_pidfd_config(b, PIDFD_CONFIG_GET_NS_FD, &arg, sizeof(arg));
	ASSERT_GE(nsfd, 0);
	own = open("/proc/self/ns/uts", O_RDONLY | O_CLOEXEC);
	ASSERT_GE(own, 0);
	ASSERT_EQ(setns(nsfd, CLONE_NEWUTS), 0);
	ASSERT_EQ(sethostname("embryo", 6), 0);
	ASSERT_EQ(setns(own, CLONE_NEWUTS), 0);

	ASSERT_EQ(run_capture(b, "echo $HOSTNAME", out, sizeof(out)), 0);
	ASSERT_STREQ(out, "embryo");
	close(own);
	close(nsfd);
	close(b);
}

TEST(embryo_ids)
{
	char out[64];
	int b;
	struct pidfd_config_ids ids = { .uid = NOBODY, .gid = NOBODY };

	if (geteuid())
		SKIP(return, "changing ids needs CAP_SETUID");

	b = embryo_like_fork();
	ASSERT_GE(b, 0);
	ASSERT_EQ(sys_pidfd_config(b, PIDFD_CONFIG_SET_IDS, &ids, sizeof(ids)), 0);
	ASSERT_EQ(run_capture(b, "echo $UID", out, sizeof(out)), 0);
	ASSERT_STREQ(out, "65534");
	close(b);
}

TEST(embryo_ids_checked_against_child)
{
	int b;
	struct pidfd_config_ids ids = { .uid = NOBODY, .gid = NOBODY };
	struct pidfd_config_ids root = { .uid = 0, .gid = 0 };

	if (geteuid())
		SKIP(return, "changing ids needs CAP_SETUID");

	b = embryo_like_fork();
	ASSERT_GE(b, 0);
	ASSERT_EQ(sys_pidfd_config(b, PIDFD_CONFIG_SET_IDS, &ids, sizeof(ids)), 0);
	/* As nobody, the child-to-be cannot become root again. */
	ASSERT_EQ(sys_pidfd_config(b, PIDFD_CONFIG_SET_IDS, &root, sizeof(root)), -1);
	ASSERT_EQ(errno, EPERM);
	close(b);
}

TEST(embryo_no_new_privs)
{
	char out[256];
	int b;

	b = embryo_like_fork();
	ASSERT_GE(b, 0);
	ASSERT_EQ(set_flags(b, PIDFD_FLAG_NO_NEW_PRIVS), 0);
	ASSERT_EQ(run_capture(b, "while read k v; do [ \"$k\" = NoNewPrivs: ] && echo $v; done < /proc/self/status; true",
			      out, sizeof(out)), 0);
	ASSERT_STREQ(out, "1");
	close(b);
}

TEST(embryo_setsid)
{
	char out[64];
	int b;

	b = embryo_like_fork();
	ASSERT_GE(b, 0);
	ASSERT_EQ(set_flags(b, PIDFD_FLAG_SETSID), 0);
	/* Field 6 of /proc/self/stat is the session id. */
	ASSERT_EQ(run_capture(b, "read pid comm state ppid pgrp sid rest < /proc/self/stat; [ $sid = $$ ] && echo leader",
			      out, sizeof(out)), 0);
	ASSERT_STREQ(out, "leader");
	close(b);
}

TEST(embryo_rlimit)
{
	char out[64];
	int b;
	struct pidfd_config_rlimit arg = {
		.resource = RLIMIT_CORE, .rlim_cur = 0, .rlim_max = 0,
	};

	b = embryo_like_fork();
	ASSERT_GE(b, 0);
	ASSERT_EQ(sys_pidfd_config(b, PIDFD_CONFIG_SET_RLIMIT, &arg, sizeof(arg)), 0);
	ASSERT_EQ(run_capture(b, "ulimit -c", out, sizeof(out)), 0);
	ASSERT_STREQ(out, "0");
	close(b);
}

TEST(embryo_chroot_needs_privilege_or_nnp)
{
	int b;

	if (geteuid() == 0)
		ASSERT_EQ(setresuid(NOBODY, NOBODY, NOBODY), 0);

	b = embryo_new();
	ASSERT_GE(b, 0);
	ASSERT_EQ(share_ns_except(b, 0), 0);
	/* A root other than the caller's own is a chroot. */
	ASSERT_EQ(set_dir(b, PIDFD_CONFIG_SET_ROOT, open("/tmp", O_PATH | O_DIRECTORY)), 0);
	ASSERT_EQ(run_sh(b, "true"), -1);
	ASSERT_EQ(errno, EPERM);
	close(b);

	/* With no_new_privs it is allowed. */
	b = embryo_new();
	ASSERT_GE(b, 0);
	ASSERT_EQ(share_ns_except(b, 0), 0);
	ASSERT_EQ(set_dir(b, PIDFD_CONFIG_SET_ROOT, open("/tmp", O_PATH | O_DIRECTORY)), 0);
	ASSERT_EQ(set_flags(b, PIDFD_FLAG_NO_NEW_PRIVS), 0);
	/* It may start, but there is no /bin/sh in /tmp, which we are told. */
	ASSERT_EQ(run_sh(b, "true"), -1);
	ASSERT_EQ(errno, ENOENT);
	close(b);
}

TEST(embryo_exec_by_fd)
{
	char out[64];
	struct program arg = {};
	char *const argv[] = { "sh", "-c", "echo byfd", NULL };
	int b, exe, pipefd[2], pidfd;

	b = embryo_like_fork();
	ASSERT_GE(b, 0);
	exe = open("/bin/sh", O_PATH | O_CLOEXEC);
	ASSERT_GE(exe, 0);
	ASSERT_EQ(pipe2(pipefd, O_CLOEXEC), 0);
	ASSERT_EQ(set_fd(b, pipefd[1], STDOUT_FILENO), 0);
	/* The dirfd is a descriptor of ours, and the process does not get it. */
	arg.dirfd = exe;
	arg.flags = AT_EMPTY_PATH;
	arg.path = (uintptr_t)"";
	arg.argv = (uintptr_t)argv;
	arg.envp = (uintptr_t)shell_envp;
	ASSERT_GT(load_and_start(b, &arg), 0);
	pidfd = dup(b);
	close(pipefd[1]);
	read_all(pipefd[0], out, sizeof(out));
	ASSERT_EQ(wait_pidfd(pidfd), 0);
	ASSERT_STREQ(out, "byfd");
	close(pipefd[0]);
	close(pidfd);
	close(exe);
	close(b);
}

/* A filter making mkdir() and mkdirat() fail with EPERM. */
static struct sock_filter deny_mkdir[] = {
	BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
	BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_mkdir, 2, 0),
	BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_mkdirat, 1, 0),
	BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
	BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
};

static int set_seccomp(int b)
{
	static struct sock_fprog prog = {
		.len = sizeof(deny_mkdir) / sizeof(deny_mkdir[0]),
		.filter = deny_mkdir,
	};
	struct pidfd_config_seccomp arg = { .filter = (uintptr_t)&prog };

	return sys_pidfd_config(b, PIDFD_CONFIG_SET_SECCOMP, &arg, sizeof(arg));
}

TEST(embryo_seccomp)
{
	char out[64];
	int b;

	b = embryo_like_fork();
	ASSERT_GE(b, 0);
	ASSERT_EQ(set_flags(b, PIDFD_FLAG_NO_NEW_PRIVS), 0);
	ASSERT_EQ(set_seccomp(b), 0);
	/* One filter per embryo. */
	ASSERT_EQ(set_seccomp(b), -1);
	ASSERT_EQ(errno, EBUSY);
	ASSERT_EQ(run_capture(b, "mkdir /tmp/embryo_seccomp 2>/dev/null || echo denied",
			      out, sizeof(out)), 0);
	ASSERT_STREQ(out, "denied");
	close(b);
}

TEST(embryo_seccomp_needs_nnp_or_privilege)
{
	int b;

	if (geteuid() == 0)
		ASSERT_EQ(setresuid(NOBODY, NOBODY, NOBODY), 0);

	b = embryo_like_fork();
	ASSERT_GE(b, 0);
	ASSERT_EQ(set_seccomp(b), -1);
	ASSERT_EQ(errno, EACCES);
	close(b);
}

TEST(embryo_personality)
{
	struct pidfd_config_personality arg = { .persona = ADDR_NO_RANDOMIZE };
	char out[64];
	int b;

	b = embryo_like_fork();
	ASSERT_GE(b, 0);
	ASSERT_EQ(sys_pidfd_config(b, PIDFD_CONFIG_SET_PERSONALITY, &arg, sizeof(arg)), 0);
	ASSERT_EQ(run_capture(b, "read p < /proc/self/personality; echo $p", out, sizeof(out)), 0);
	ASSERT_STREQ(out, "00040000");
	close(b);
}

#ifndef OPEN_TREE_CLONE
#define OPEN_TREE_CLONE 1
#endif
#ifndef MOVE_MOUNT_F_EMPTY_PATH
#define MOVE_MOUNT_F_EMPTY_PATH 0x00000004
#endif
#ifndef FSCONFIG_SET_FD
#define FSCONFIG_SET_FD 5
#endif
#ifndef FSCONFIG_CMD_CREATE
#define FSCONFIG_CMD_CREATE 6
#endif

/* Graft a recursive clone of @source at @target in the tree @tree. */
static int graft(int tree, const char *source, const char *target)
{
	int src, ret;

	src = syscall(__NR_open_tree, AT_FDCWD, source, OPEN_TREE_CLONE | AT_RECURSIVE);
	if (src < 0)
		return -1;
	ret = syscall(__NR_move_mount, src, "", tree, target, MOVE_MOUNT_F_EMPTY_PATH);
	close(src);
	return ret;
}

TEST(embryo_root_in_detached_tree)
{
	char dir[] = "/tmp/embryo_tree.XXXXXX";
	struct pidfd_config_ns arg = { .type = CLONE_NEWPID };
	int b, tree, dirfd, pidns, fsfd, mnt;
	char out[64];

	if (geteuid())
		SKIP(return, "mounting needs CAP_SYS_ADMIN");

	ASSERT_NE(mkdtemp(dir), NULL);
	dirfd = open(dir, O_PATH | O_DIRECTORY | O_CLOEXEC);
	ASSERT_GE(dirfd, 0);
	ASSERT_EQ(mkdirat(dirfd, "nix", 0755), 0);
	ASSERT_EQ(mkdirat(dirfd, "bin", 0755), 0);
	ASSERT_EQ(mkdirat(dirfd, "proc", 0755), 0);

	/* A detached tree, in no mount namespace anyone is in. */
	tree = syscall(__NR_open_tree, AT_FDCWD, dir, OPEN_TREE_CLONE);
	ASSERT_GE(tree, 0);
	ASSERT_EQ(graft(tree, "/nix", "nix"), 0);
	ASSERT_EQ(graft(tree, "/bin", "bin"), 0);

	b = embryo_new();
	ASSERT_GE(b, 0);
	ASSERT_EQ(set_ns(b, CLONE_NEWPID, PIDFD_NS_NEW), 0);
	ASSERT_EQ(share_ns_except(b, CLONE_NEWPID), 0);

	/* A /proc for its PID namespace, mounted from outside. */
	pidns = sys_pidfd_config(b, PIDFD_CONFIG_GET_NS_FD, &arg, sizeof(arg));
	ASSERT_GE(pidns, 0);
	fsfd = syscall(__NR_fsopen, "proc", 0);
	ASSERT_GE(fsfd, 0);
	ASSERT_EQ(syscall(__NR_fsconfig, fsfd, FSCONFIG_SET_FD, "pidns", NULL, pidns), 0);
	ASSERT_EQ(syscall(__NR_fsconfig, fsfd, FSCONFIG_CMD_CREATE, NULL, NULL, 0), 0);
	mnt = syscall(__NR_fsmount, fsfd, 0, 0);
	ASSERT_GE(mnt, 0);
	ASSERT_EQ(syscall(__NR_move_mount, mnt, "", tree, "proc", MOVE_MOUNT_F_EMPTY_PATH), 0);

	ASSERT_EQ(set_dir(b, PIDFD_CONFIG_SET_ROOT, tree), 0);
	ASSERT_EQ(set_dir(b, PIDFD_CONFIG_SET_CWD, tree), 0);
	ASSERT_EQ(run_capture(b, "[ -d /nix/store ] && [ -e /proc/1/status ] && ! [ -e /proc/2 ] && echo $$",
			      out, sizeof(out)), 0);
	ASSERT_STREQ(out, "1");
	close(mnt);
	close(fsfd);
	close(pidns);
	close(b);
	close(tree);
	close(dirfd);
}

TEST(embryo_die_with_parent)
{
	int pipefd[2], status, pidfd;
	pid_t middle, child = 0;
	struct pollfd pfd;

	ASSERT_EQ(pipe(pipefd), 0);
	middle = fork();
	ASSERT_GE(middle, 0);
	if (middle == 0) {
		int b = embryo_like_fork(), c;
		struct pidfd_info_min { uint64_t mask, cgroupid; uint32_t pid; uint32_t rest[11]; } info = { .mask = 1 };

		if (b < 0 || set_flags(b, PIDFD_FLAG_DIE_WITH_PARENT))
			_exit(1);
		c = run_sh(b, "exec sleep 100");
		if (c < 0 || ioctl(c, _IOWR(0xFF, 11, struct pidfd_info_min), &info))
			_exit(1);
		if (write(pipefd[1], &info.pid, sizeof(info.pid)) != sizeof(info.pid))
			_exit(1);
		_exit(0);
	}
	close(pipefd[1]);
	ASSERT_EQ(read(pipefd[0], &child, sizeof(child)), sizeof(child));
	pidfd = syscall(__NR_pidfd_open, child, 0);
	ASSERT_GE(pidfd, 0);
	ASSERT_EQ(waitpid(middle, &status, 0), middle);
	ASSERT_TRUE(WIFEXITED(status));
	ASSERT_EQ(WEXITSTATUS(status), 0);

	/* With its creator gone, the child is killed, not left sleeping. */
	pfd.fd = pidfd;
	pfd.events = POLLIN;
	ASSERT_EQ(poll(&pfd, 1, 5000), 1);
	close(pidfd);
	close(pipefd[0]);
}

TEST(embryo_refuses_cycles)
{
	int b, sv[2];

	b = embryo_new();
	ASSERT_GE(b, 0);
	/* Neither itself nor anything that could carry it. */
	ASSERT_EQ(set_fd(b, b, 3), -1);
	ASSERT_EQ(errno, EINVAL);
	ASSERT_EQ(socketpair(AF_UNIX, SOCK_STREAM, 0, sv), 0);
	ASSERT_EQ(set_fd(b, sv[0], 3), -1);
	ASSERT_EQ(errno, EINVAL);
	close(sv[0]);
	close(sv[1]);
	close(b);
}

TEST(embryo_rlimit_raise_needs_privilege)
{
	struct pidfd_config_rlimit arg = { .resource = RLIMIT_NOFILE };
	struct rlimit lim;
	int b;

	if (geteuid() == 0)
		ASSERT_EQ(setresuid(NOBODY, NOBODY, NOBODY), 0);
	ASSERT_EQ(getrlimit(RLIMIT_NOFILE, &lim), 0);

	b = embryo_like_fork();
	ASSERT_GE(b, 0);
	arg.rlim_cur = lim.rlim_cur;
	arg.rlim_max = lim.rlim_max + 1;
	ASSERT_EQ(sys_pidfd_config(b, PIDFD_CONFIG_SET_RLIMIT, &arg, sizeof(arg)), -1);
	ASSERT_EQ(errno, EPERM);
	/* Lowering is fine. */
	arg.rlim_max = lim.rlim_max - 1;
	arg.rlim_cur = arg.rlim_max < lim.rlim_cur ? arg.rlim_max : lim.rlim_cur;
	ASSERT_EQ(sys_pidfd_config(b, PIDFD_CONFIG_SET_RLIMIT, &arg, sizeof(arg)), 0);
	close(b);
}

TEST(embryo_new_time_namespace)
{
	struct pidfd_config_ns arg = { .type = CLONE_NEWTIME };
	char out[64];
	int b, ns, own;

	if (geteuid())
		SKIP(return, "new namespaces need CAP_SYS_ADMIN");

	b = embryo_new();
	ASSERT_GE(b, 0);
	ASSERT_EQ(set_dir(b, PIDFD_CONFIG_SET_ROOT, AT_FDCWD), 0);
	ASSERT_EQ(set_ns(b, CLONE_NEWTIME, PIDFD_NS_NEW), 0);
	ASSERT_EQ(share_ns_except(b, CLONE_NEWTIME), 0);
	ns = sys_pidfd_config(b, PIDFD_CONFIG_GET_NS_FD, &arg, sizeof(arg));
	ASSERT_GE(ns, 0);
	/* The child runs in that namespace, so its offsets are frozen. */
	ASSERT_EQ(run_capture(b, "own=$(readlink /proc/self/ns/time); echo $own > /proc/self/fd/1; echo \"monotonic 1 0\" > /proc/self/timens_offsets 2>/dev/null || echo frozen",
			      out, sizeof(out)), 0);
	own = 0;
	{
		struct stat st, nsst;

		ASSERT_EQ(fstat(ns, &nsst), 0);
		own = sscanf(out, "time:[%lu]", &st.st_ino) == 1 && st.st_ino == nsst.st_ino;
	}
	ASSERT_TRUE(own);
	ASSERT_NE(strstr(out, "frozen"), NULL);
	close(ns);
	close(b);
}

TEST(embryo_is_the_pidfd)
{
	struct { uint64_t mask, cgroupid; uint32_t pid; uint32_t rest[11]; } info = { .mask = 1 };
	char *const argv[] = { "sh", "-c", "exit 7", NULL };
	struct program arg = {
		.dirfd = AT_FDCWD,
		.path = (uintptr_t)"/bin/sh",
		.argv = (uintptr_t)argv,
	};
	int b, pid;

	b = embryo_like_fork();
	ASSERT_GE(b, 0);
	/* No process yet to signal. */
	ASSERT_EQ(syscall(__NR_pidfd_send_signal, b, 0, NULL, 0), -1);

	pid = load_and_start(b, &arg);
	ASSERT_GT(pid, 0);
	/* The same fd now refers to it. */
	ASSERT_EQ(ioctl(b, _IOWR(0xFF, 11, info), &info), 0);
	ASSERT_EQ(info.pid, pid);
	ASSERT_EQ(wait_pidfd(b), 7);
	close(b);
}

/* Until it is started, an embryo is only a pidfd. */
TEST(embryo_unstarted_is_nobodys_child)
{
	char buf[1024], *pid;
	int b, fd, n;

	b = embryo_like_fork();
	ASSERT_GE(b, 0);

	ASSERT_EQ(waitpid(-1, NULL, WNOHANG), -1);
	ASSERT_EQ(errno, ECHILD);

	snprintf(buf, sizeof(buf), "/proc/self/fdinfo/%d", b);
	fd = open(buf, O_RDONLY | O_CLOEXEC);
	ASSERT_GE(fd, 0);
	n = read(fd, buf, sizeof(buf) - 1);
	ASSERT_GT(n, 0);
	buf[n] = '\0';
	close(fd);
	pid = strstr(buf, "\nPid:\t");
	ASSERT_NE(pid, NULL);
	ASSERT_EQ(atoi(pid + 6), -1);

	ASSERT_EQ(syscall(__NR_pidfd_send_signal, b, SIGKILL, NULL, 0), -1);
	close(b);
}

/* Closing the pidfd destroys an embryo, with all it was given. */
TEST(embryo_abandoned)
{
	struct pidfd_config_ids ids = { .uid = NOBODY, .gid = NOBODY };
	struct pidfd_config_rlimit rlim = {
		.resource = RLIMIT_CORE, .rlim_cur = 0, .rlim_max = 0,
	};
	int pipefd[2], b, i;
	char c;

	if (geteuid())
		SKIP(return, "needs root");
	for (i = 0; i < 1000; i++) {
		ASSERT_EQ(pipe2(pipefd, O_CLOEXEC), 0);
		b = embryo_new();
		ASSERT_GE(b, 0);
		ASSERT_EQ(set_dir(b, PIDFD_CONFIG_SET_ROOT, AT_FDCWD), 0);
		ASSERT_EQ(set_ns(b, CLONE_NEWUTS, PIDFD_NS_NEW), 0);
		ASSERT_EQ(set_ns(b, CLONE_NEWIPC, PIDFD_NS_NEW), 0);
		ASSERT_EQ(set_ns(b, CLONE_NEWPID, PIDFD_NS_NEW), 0);
		ASSERT_EQ(set_fd(b, pipefd[1], 1), 0);
		ASSERT_EQ(sys_pidfd_config(b, PIDFD_CONFIG_SET_RLIMIT, &rlim,
					   sizeof(rlim)), 0);
		ASSERT_EQ(sys_pidfd_config(b, PIDFD_CONFIG_SET_IDS, &ids,
					   sizeof(ids)), 0);
		ASSERT_EQ(set_flags(b, PIDFD_FLAG_DIE_WITH_PARENT |
				       PIDFD_FLAG_SETSID), 0);
		close(pipefd[1]);
		close(b);
		/* The embryo held the only other write end. */
		ASSERT_EQ(read(pipefd[0], &c, 1), 0);
		close(pipefd[0]);
	}
}

static int load_sh(int b, const char *script)
{
	char *const argv[] = { "sh", "-c", (char *)script, NULL };
	struct program arg = {
		.dirfd = AT_FDCWD,
		.path = (uintptr_t)"/bin/sh",
		.argv = (uintptr_t)argv,
		.envp = (uintptr_t)shell_envp,
	};

	return load_program(b, &arg);
}

static void *load_in_thread(void *arg)
{
	return (void *)(intptr_t)load_sh(*(int *)arg, "echo loaded; pwd");
}

/* Loading and starting are separate, and can be done by different threads. */
TEST(embryo_load_then_start)
{
	struct pidfd_config_ids ids = { .uid = geteuid(), .gid = getegid() };
	struct pidfd_config_personality pers = {};
	struct pidfd_config_rlimit rlim = { .resource = RLIMIT_STACK };
	int b, pipefd[2], root;
	pthread_t thread;
	char out[64];
	void *ret;

	b = embryo_like_fork();
	ASSERT_GE(b, 0);
	/* There is nothing to start yet. */
	ASSERT_EQ(sys_pidfd_config(b, PIDFD_CONFIG_START, NULL, 0), -1);
	ASSERT_EQ(errno, EINVAL);

	/* This one will be replaced. */
	ASSERT_EQ(load_sh(b, "echo replaced"), 0);
	/* The thread that loads it is gone by the time it starts. */
	ASSERT_EQ(pthread_create(&thread, NULL, load_in_thread, &b), 0);
	ASSERT_EQ(pthread_join(thread, &ret), 0);
	ASSERT_EQ(ret, NULL);
	ASSERT_EQ(waitpid(-1, NULL, WNOHANG), -1);
	ASSERT_EQ(errno, ECHILD);

	/* What the program was loaded for stays as it is... */
	ASSERT_EQ(set_dir(b, PIDFD_CONFIG_SET_ROOT, AT_FDCWD), -1);
	ASSERT_EQ(errno, EBUSY);
	ASSERT_EQ(sys_pidfd_config(b, PIDFD_CONFIG_SET_IDS, &ids, sizeof(ids)), -1);
	ASSERT_EQ(errno, EBUSY);
	ASSERT_EQ(sys_pidfd_config(b, PIDFD_CONFIG_SET_PERSONALITY, &pers,
				   sizeof(pers)), -1);
	ASSERT_EQ(errno, EBUSY);
	ASSERT_EQ(sys_pidfd_config(b, PIDFD_CONFIG_SET_RLIMIT, &rlim,
				   sizeof(rlim)), -1);
	ASSERT_EQ(errno, EBUSY);
	ASSERT_EQ(set_flags(b, PIDFD_FLAG_NO_NEW_PRIVS), -1);
	ASSERT_EQ(errno, EBUSY);

	/* ...and the rest can still be set. */
	root = open("/", O_PATH | O_DIRECTORY | O_CLOEXEC);
	ASSERT_GE(root, 0);
	ASSERT_EQ(set_dir(b, PIDFD_CONFIG_SET_CWD, root), 0);
	ASSERT_EQ(pipe2(pipefd, O_CLOEXEC), 0);
	ASSERT_EQ(set_fd(b, pipefd[1], STDOUT_FILENO), 0);
	ASSERT_GT(sys_pidfd_config(b, PIDFD_CONFIG_START, NULL, 0), 0);
	close(pipefd[1]);
	read_all(pipefd[0], out, sizeof(out));
	ASSERT_EQ(wait_pidfd(b), 0);
	ASSERT_STREQ(out, "loaded\n/");
	close(pipefd[0]);
	close(root);
	close(b);

	/* A loaded embryo can be abandoned like any other. */
	b = embryo_like_fork();
	ASSERT_GE(b, 0);
	ASSERT_EQ(load_sh(b, "true"), 0);
	close(b);
}

/* Whether a program can be run is known before the process exists. */
TEST(embryo_load_errors)
{
	char *const argv[] = { "x", NULL };
	struct program arg = {
		.dirfd = AT_FDCWD,
		.argv = (uintptr_t)argv,
	};
	char script[] = "/tmp/embryo_script.XXXXXX", out[64];
	int b, fd;

	b = embryo_like_fork();
	ASSERT_GE(b, 0);

	arg.path = (uintptr_t)"/no/such/program";
	ASSERT_EQ(load_and_start(b, &arg), -1);
	ASSERT_EQ(errno, ENOENT);
	arg.path = (uintptr_t)"/";
	ASSERT_EQ(load_and_start(b, &arg), -1);
	ASSERT_EQ(errno, EACCES);

	fd = mkstemp(script);
	ASSERT_GE(fd, 0);
	ASSERT_EQ(fchmod(fd, 0755), 0);
	ASSERT_EQ(write(fd, "garbage\n", 8), 8);
	close(fd);
	arg.path = (uintptr_t)script;
	ASSERT_EQ(load_and_start(b, &arg), -1);
	ASSERT_EQ(errno, ENOEXEC);

	/* The interpreter of a script counts as well. */
	fd = open(script, O_WRONLY | O_TRUNC);
	ASSERT_EQ(write(fd, "#!/no/such/sh\n", 14), 14);
	close(fd);
	ASSERT_EQ(load_and_start(b, &arg), -1);
	ASSERT_EQ(errno, ENOENT);
	ASSERT_EQ(unlink(script), 0);

	/* None of this used up the embryo, or us. */
	ASSERT_EQ(waitpid(-1, NULL, WNOHANG), -1);
	ASSERT_EQ(errno, ECHILD);
	ASSERT_EQ(run_capture(b, "echo fine", out, sizeof(out)), 0);
	ASSERT_STREQ(out, "fine");
	close(b);
}

/* A script is run by an interpreter found in the embryo's root. */
TEST(embryo_set_args)
{
	char *const argv[] = { "sh", "-c", "echo $X $0; exit 5", "zero", NULL };
	char *const other[] = { "sh", "-c", "exit 6", NULL };
	char *const envp[] = { "X=x", NULL };
	struct program arg = {
		.dirfd = AT_FDCWD,
		.path = (uintptr_t)"/bin/sh",
	};
	int b, pipefd[2];
	char out[64];

	b = embryo_like_fork();
	ASSERT_GE(b, 0);
	/* There is no program to give them to. */
	ASSERT_EQ(set_args(b, (uintptr_t)argv, (uintptr_t)envp), -1);
	ASSERT_EQ(errno, EINVAL);

	ASSERT_EQ(load_only(b, &arg), 0);
	ASSERT_EQ(sys_pidfd_config(b, PIDFD_CONFIG_START, NULL, 0), -1);
	ASSERT_EQ(errno, EINVAL);

	/* If something is wrong with them they can be set again. */
	ASSERT_EQ(set_args(b, 0, (uintptr_t)envp), -1);
	ASSERT_EQ(errno, EINVAL);
	ASSERT_EQ(set_args(b, (uintptr_t)argv, 1), -1);
	ASSERT_EQ(errno, EFAULT);
	ASSERT_EQ(sys_pidfd_config(b, PIDFD_CONFIG_START, NULL, 0), -1);
	ASSERT_EQ(errno, EINVAL);
	ASSERT_EQ(set_args(b, (uintptr_t)other, (uintptr_t)envp), 0);
	ASSERT_EQ(set_args(b, (uintptr_t)argv, (uintptr_t)envp), -1);
	ASSERT_EQ(errno, EBUSY);

	/* Loading the program again takes new ones. */
	ASSERT_EQ(load_only(b, &arg), 0);
	ASSERT_EQ(set_args(b, (uintptr_t)argv, (uintptr_t)envp), 0);

	ASSERT_EQ(pipe2(pipefd, O_CLOEXEC), 0);
	ASSERT_EQ(set_fd(b, pipefd[1], STDOUT_FILENO), 0);
	close(pipefd[1]);
	ASSERT_GT(sys_pidfd_config(b, PIDFD_CONFIG_START, NULL, 0), 0);
	read_all(pipefd[0], out, sizeof(out));
	EXPECT_STREQ(out, "x zero");
	EXPECT_EQ(wait_pidfd(b), 5);
	close(pipefd[0]);
	close(b);
}

TEST(embryo_script)
{
	char script[] = "/tmp/embryo_script.XXXXXX", out[64];
	char *const argv[] = { "ignored", "arg", NULL };
	struct program arg = {
		.dirfd = AT_FDCWD,
		.path = (uintptr_t)script,
		.argv = (uintptr_t)argv,
		.envp = (uintptr_t)shell_envp,
	};
	static const char text[] = "#!/bin/sh\necho \"$1 $0\"\n";
	int b, fd, pipefd[2];

	fd = mkstemp(script);
	ASSERT_GE(fd, 0);
	ASSERT_EQ(fchmod(fd, 0755), 0);
	ASSERT_EQ(write(fd, text, sizeof(text) - 1), sizeof(text) - 1);
	close(fd);

	b = embryo_like_fork();
	ASSERT_GE(b, 0);
	ASSERT_EQ(pipe2(pipefd, O_CLOEXEC), 0);
	ASSERT_EQ(set_fd(b, pipefd[1], STDOUT_FILENO), 0);
	ASSERT_GT(load_and_start(b, &arg), 0);
	close(pipefd[1]);
	read_all(pipefd[0], out, sizeof(out));
	close(pipefd[0]);
	ASSERT_EQ(wait_pidfd(b), 0);
	ASSERT_EQ(strncmp(out, "arg /tmp/embryo_script.", 23), 0);
	ASSERT_EQ(unlink(script), 0);
	close(b);
}

/* A user with too many processes gets no more, as with setuid() and exec. */
TEST(embryo_nproc_limit)
{
	struct pidfd_config_ids ids = { .uid = 54322, .gid = 54322 };
	struct pidfd_config_rlimit rlim = {
		.resource = RLIMIT_NPROC, .rlim_cur = 0, .rlim_max = 100,
	};
	char out[64];
	int b;

	if (geteuid())
		SKIP(return, "needs root");
	b = embryo_like_fork();
	ASSERT_GE(b, 0);
	ASSERT_EQ(sys_pidfd_config(b, PIDFD_CONFIG_SET_RLIMIT, &rlim,
				   sizeof(rlim)), 0);
	ASSERT_EQ(sys_pidfd_config(b, PIDFD_CONFIG_SET_IDS, &ids,
				   sizeof(ids)), 0);
	ASSERT_EQ(run_sh(b, "true"), -1);
	ASSERT_EQ(errno, EAGAIN);

	rlim.rlim_cur = 100;
	ASSERT_EQ(sys_pidfd_config(b, PIDFD_CONFIG_SET_RLIMIT, &rlim,
				   sizeof(rlim)), 0);
	ASSERT_EQ(run_capture(b, "echo ok", out, sizeof(out)), 0);
	ASSERT_STREQ(out, "ok");
	close(b);
}

/* A failure to start changes nothing: fix the cause and start it again. */
TEST(embryo_start_can_be_retried)
{
	struct pidfd_config_ids ids = { .uid = 54321, .gid = 54321 };
	char out[64];
	int b;

	b = embryo_new();
	ASSERT_GE(b, 0);
	ASSERT_EQ(set_dir(b, PIDFD_CONFIG_SET_ROOT, AT_FDCWD), 0);
	ASSERT_EQ(set_dir(b, PIDFD_CONFIG_SET_CWD, AT_FDCWD), 0);
	ASSERT_EQ(share_ns_except(b, CLONE_NEWNET), 0);
	if (!geteuid())
		ASSERT_EQ(sys_pidfd_config(b, PIDFD_CONFIG_SET_IDS, &ids,
					   sizeof(ids)), 0);
	ASSERT_EQ(run_sh(b, "true"), -1);
	ASSERT_EQ(errno, EINVAL);
	ASSERT_EQ(set_ns(b, CLONE_NEWNET, PIDFD_NS_SHARE), 0);
	ASSERT_EQ(run_capture(b, "echo again", out, sizeof(out)), 0);
	ASSERT_STREQ(out, "again");
	close(b);
}

static int set_id_map(int b, uint32_t type, uint32_t flags,
		      uint32_t first, uint32_t lower_first, uint32_t count)
{
	struct pidfd_id_extent extent = {
		.first = first, .lower_first = lower_first, .count = count,
	};
	struct pidfd_config_id_map arg = {
		.extents = (uintptr_t)&extent,
		.nr_extents = 1,
		.type = type,
		.flags = flags,
	};

	return sys_pidfd_config(b, PIDFD_CONFIG_SET_ID_MAP, &arg, sizeof(arg));
}

/* A new user namespace, with those that need privileges over it. */
static int new_user_ns(int b)
{
	if (set_ns(b, CLONE_NEWUSER, PIDFD_NS_NEW) ||
	    set_ns(b, CLONE_NEWUTS, PIDFD_NS_NEW) ||
	    set_ns(b, CLONE_NEWNET, PIDFD_NS_NEW) ||
	    set_ns(b, CLONE_NEWNS, PIDFD_NS_SHARE) ||
	    share_ns_except(b, CLONE_NEWUSER | CLONE_NEWUTS | CLONE_NEWNET))
		return -1;
	return set_dir(b, PIDFD_CONFIG_SET_ROOT, AT_FDCWD) ?:
	       set_dir(b, PIDFD_CONFIG_SET_CWD, AT_FDCWD);
}

TEST(embryo_new_user_namespace)
{
	struct pidfd_config_ids ids = { .uid = 0, .gid = 0 };
	char out[64];
	int b;

	ASSERT_EQ(geteuid(), 0);
	b = embryo_new();
	ASSERT_GE(b, 0);
	/* There is no map to set in the caller's. */
	ASSERT_EQ(set_id_map(b, PIDFD_ID_MAP_UID, 0, 0, 100000, 1), -1);
	ASSERT_EQ(errno, EPERM);
	ASSERT_EQ(new_user_ns(b), 0);
	/* Without a map there are no ids. */
	ASSERT_EQ(sys_pidfd_config(b, PIDFD_CONFIG_SET_IDS, &ids, sizeof(ids)), -1);
	ASSERT_EQ(errno, EINVAL);

	ASSERT_EQ(set_id_map(b, 3, 0, 0, 100000, 1), -1);
	ASSERT_EQ(errno, EINVAL);
	ASSERT_EQ(set_id_map(b, PIDFD_ID_MAP_UID, PIDFD_ID_MAP_DENY_SETGROUPS,
			     0, 100000, 1), -1);
	ASSERT_EQ(errno, EINVAL);
	ASSERT_EQ(set_id_map(b, PIDFD_ID_MAP_UID, 0, 0, 100000, 0), -1);
	ASSERT_EQ(errno, EINVAL);
	ASSERT_EQ(set_id_map(b, PIDFD_ID_MAP_UID, 0, 0, 100000, 1000), 0);
	ASSERT_EQ(set_id_map(b, PIDFD_ID_MAP_GID, 0, 0, 200000, 1000), 0);
	/* Each can be set once. */
	ASSERT_EQ(set_id_map(b, PIDFD_ID_MAP_UID, 0, 0, 100000, 1), -1);
	ASSERT_EQ(errno, EPERM);
	ASSERT_EQ(sys_pidfd_config(b, PIDFD_CONFIG_SET_IDS, &ids, sizeof(ids)), 0);

	ASSERT_EQ(run_capture(b, "id -u; id -g; echo $(cat /proc/self/uid_map /proc/self/gid_map); hostname embryo && hostname",
			      out, sizeof(out)), 0);
	EXPECT_STREQ(out, "0\n0\n0 100000 1000 0 200000 1000\nembryo");
	close(b);
}

/* What anyone may do with unshare() and the files in /proc. */
TEST(embryo_new_user_namespace_unprivileged)
{
	int pipefd[2], status;
	char out[64];
	pid_t pid;

	ASSERT_EQ(pipe2(pipefd, O_CLOEXEC), 0);
	pid = fork();
	ASSERT_GE(pid, 0);
	if (!pid) {
		int b, c;

		if (setresgid(NOBODY, NOBODY, NOBODY) ||
		    setresuid(NOBODY, NOBODY, NOBODY))
			_exit(1);
		b = embryo_new();
		if (b < 0 || new_user_ns(b))
			_exit(2);
		/* Someone else's id, or more than one. */
		if (set_id_map(b, PIDFD_ID_MAP_UID, 0, 0, 0, 1) != -1 ||
		    errno != EPERM)
			_exit(3);
		if (set_id_map(b, PIDFD_ID_MAP_UID, 0, 0, NOBODY, 2) != -1 ||
		    errno != EPERM)
			_exit(4);
		if (set_id_map(b, PIDFD_ID_MAP_UID, 0, 0, NOBODY, 1))
			_exit(5);
		/* One's own group takes giving up setgroups(). */
		if (set_id_map(b, PIDFD_ID_MAP_GID, 0, 0, NOBODY, 1) != -1 ||
		    errno != EPERM)
			_exit(6);
		if (set_id_map(b, PIDFD_ID_MAP_GID, PIDFD_ID_MAP_DENY_SETGROUPS,
			       0, NOBODY, 1))
			_exit(7);
		if (set_fd(b, pipefd[1], STDOUT_FILENO))
			_exit(8);
		c = run_sh(b, "id -u; id -g; cat /proc/self/setgroups");
		if (c < 0)
			_exit(9);
		_exit(wait_pidfd(c) ? 10 : 0);
	}
	close(pipefd[1]);
	read_all(pipefd[0], out, sizeof(out));
	EXPECT_STREQ(out, "0\n0\ndeny");
	close(pipefd[0]);
	ASSERT_EQ(waitpid(pid, &status, 0), pid);
	ASSERT_TRUE(WIFEXITED(status));
	EXPECT_EQ(WEXITSTATUS(status), 0);
}

static int join_ns(int b, uint64_t type, int fd)
{
	struct pidfd_config_ns arg = {
		.type = type, .mode = PIDFD_NS_FD, .fd = fd,
	};

	return sys_pidfd_config(b, PIDFD_CONFIG_SET_NS, &arg, sizeof(arg));
}

/* Give a second process the namespaces that were set up for a first. */
TEST(embryo_join_namespaces)
{
	static const uint64_t types[] = {
		CLONE_NEWUTS, CLONE_NEWIPC, CLONE_NEWNET, CLONE_NEWCGROUP,
		CLONE_NEWPID, CLONE_NEWTIME,
	};
	struct pidfd_config_ns get = {};
	char out[128];
	size_t i;
	int a, b, c, fd, pipefd[2];

	a = embryo_new();
	b = embryo_new();
	ASSERT_GE(a, 0);
	ASSERT_GE(b, 0);
	ASSERT_EQ(join_ns(b, CLONE_NEWUTS, -1), -1);
	ASSERT_EQ(errno, EBADF);
	fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
	ASSERT_EQ(join_ns(b, CLONE_NEWUTS, fd), -1);
	ASSERT_EQ(errno, EINVAL);
	close(fd);
	for (i = 0; i < sizeof(types) / sizeof(types[0]); i++) {
		ASSERT_EQ(set_ns(a, types[i], PIDFD_NS_NEW), 0);
		get.type = types[i];
		fd = sys_pidfd_config(a, PIDFD_CONFIG_GET_NS_FD, &get, sizeof(get));
		ASSERT_GE(fd, 0);
		/* It has to be of the type that is asked for. */
		ASSERT_EQ(join_ns(b, CLONE_NEWUSER, fd), -1);
		ASSERT_EQ(errno, EINVAL);
		ASSERT_EQ(join_ns(b, types[i], fd), 0);
		ASSERT_EQ(join_ns(b, types[i], fd), -1);
		ASSERT_EQ(errno, EBUSY);
		close(fd);
	}
	for (i = 0; i < 2; i++) {
		int e = i ? b : a;

		ASSERT_EQ(set_ns(e, CLONE_NEWUSER, PIDFD_NS_SHARE), 0);
		ASSERT_EQ(set_ns(e, CLONE_NEWNS, PIDFD_NS_SHARE), 0);
		ASSERT_EQ(set_dir(e, PIDFD_CONFIG_SET_ROOT, AT_FDCWD), 0);
		ASSERT_EQ(set_dir(e, PIDFD_CONFIG_SET_CWD, AT_FDCWD), 0);
	}
	/*
	 * The first to start is the init process of the pid namespace, so
	 * they have to overlap: it waits for the second to change the hostname.
	 */
	ASSERT_EQ(pipe2(pipefd, O_CLOEXEC), 0);
	ASSERT_EQ(set_fd(a, pipefd[1], STDOUT_FILENO), 0);
	close(pipefd[1]);
	c = run_sh(a, "until test $(hostname) = joined; do sleep 0.1; done; hostname");
	ASSERT_GE(c, 0);
	ASSERT_EQ(run_capture(b, "hostname joined; echo $$", out, sizeof(out)), 0);
	EXPECT_STREQ(out, "2");
	read_all(pipefd[0], out, sizeof(out));
	EXPECT_STREQ(out, "joined");
	EXPECT_EQ(wait_pidfd(c), 0);
	close(pipefd[0]);
	close(c);
	close(a);
	close(b);
}

/* A mount namespace made from a directory, for a process that needs one. */
TEST(embryo_join_mount_namespace)
{
	char out[128];
	int b, fd;

	fd = syscall(__NR_open_tree, AT_FDCWD, "/",
		     OPEN_TREE_NAMESPACE | AT_RECURSIVE | O_CLOEXEC);
	if (fd < 0)
		SKIP(return, "no OPEN_TREE_NAMESPACE");
	b = embryo_new();
	ASSERT_GE(b, 0);
	ASSERT_EQ(join_ns(b, CLONE_NEWNS, fd), 0);
	/* With a user namespace, as that may then have its own mounts. */
	ASSERT_EQ(set_ns(b, CLONE_NEWUSER, PIDFD_NS_NEW), 0);
	ASSERT_EQ(set_id_map(b, PIDFD_ID_MAP_UID, 0, 0, 0, 1), 0);
	ASSERT_EQ(set_id_map(b, PIDFD_ID_MAP_GID, 0, 0, 0, 1), 0);
	ASSERT_EQ(share_ns_except(b, CLONE_NEWUSER), 0);
	/* It has mounts, but may only change them in a namespace of its own. */
	ASSERT_EQ(run_capture(b, "grep -q . /proc/self/mounts && ! mount -t tmpfs none /tmp 2>/dev/null && unshare -Urm mount -t tmpfs none /tmp && echo fine",
			      out, sizeof(out)), 0);
	EXPECT_STREQ(out, "fine");
	close(fd);
	close(b);
}

static int set_cgroup(int b, int fd)
{
	struct pidfd_config_cgroup arg = { .fd = fd };

	return sys_pidfd_config(b, PIDFD_CONFIG_SET_CGROUP, &arg, sizeof(arg));
}

TEST(embryo_cgroup)
{
	char mnt[] = "/tmp/embryo-cgroup-XXXXXX", path[64], out[128];
	int b, fd, root;

	ASSERT_NE(mkdtemp(mnt), NULL);
	if (mount("none", mnt, "cgroup2", 0, NULL)) {
		rmdir(mnt);
		SKIP(return, "no cgroup2");
	}
	snprintf(path, sizeof(path), "%s/embryo-test", mnt);
	ASSERT_EQ(mkdir(path, 0755), 0);
	fd = open(path, O_PATH | O_DIRECTORY | O_CLOEXEC);
	ASSERT_GE(fd, 0);

	b = embryo_like_fork();
	ASSERT_GE(b, 0);
	ASSERT_EQ(set_cgroup(b, -1), -1);
	ASSERT_EQ(errno, EBADF);
	/* It has to be a cgroup. */
	root = open("/", O_PATH | O_DIRECTORY | O_CLOEXEC);
	ASSERT_GE(root, 0);
	ASSERT_EQ(set_cgroup(b, root), -1);
	ASSERT_EQ(errno, EBADF);
	close(root);
	ASSERT_EQ(set_cgroup(b, fd), 0);
	ASSERT_EQ(run_capture(b, "grep ^0:: /proc/self/cgroup", out, sizeof(out)), 0);
	EXPECT_STREQ(out, "0::/embryo-test");
	close(b);

	/* A cgroup namespace that comes after it is rooted there. */
	b = embryo_new();
	ASSERT_GE(b, 0);
	ASSERT_EQ(set_cgroup(b, fd), 0);
	ASSERT_EQ(set_ns(b, CLONE_NEWCGROUP, PIDFD_NS_NEW), 0);
	ASSERT_EQ(share_ns_except(b, CLONE_NEWCGROUP), 0);
	ASSERT_EQ(set_ns(b, CLONE_NEWNS, PIDFD_NS_SHARE), 0);
	ASSERT_EQ(set_dir(b, PIDFD_CONFIG_SET_ROOT, AT_FDCWD), 0);
	ASSERT_EQ(set_dir(b, PIDFD_CONFIG_SET_CWD, AT_FDCWD), 0);
	ASSERT_EQ(run_capture(b, "grep ^0:: /proc/self/cgroup", out, sizeof(out)), 0);
	EXPECT_STREQ(out, "0::/");
	close(b);

	/* If it is gone by then the process cannot be started. */
	b = embryo_like_fork();
	ASSERT_GE(b, 0);
	ASSERT_EQ(set_cgroup(b, fd), 0);
	ASSERT_EQ(rmdir(path), 0);
	ASSERT_EQ(run_sh(b, "true"), -1);
	ASSERT_TRUE(errno == ENOENT || errno == ENODEV);
	close(b);

	close(fd);
	umount(mnt);
	rmdir(mnt);
}

/*
 * Leaving the mount namespace is subject to the LSMs, as with setns(): one that
 * confines the caller to it cannot be escaped by starting a process outside.
 */
TEST(embryo_null_mntns_landlock)
{
	struct landlock_ruleset_attr attr = {
		.handled_permissions = LANDLOCK_PERMISSION_NAMESPACE_USE,
	};
	int b, ruleset, status;
	pid_t pid;

	ruleset = syscall(__NR_landlock_create_ruleset, &attr, sizeof(attr), 0);
	if (ruleset < 0)
		SKIP(return, "no Landlock namespace permissions");

	pid = fork();
	ASSERT_GE(pid, 0);
	if (!pid) {
		if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) ||
		    syscall(__NR_landlock_restrict_self, ruleset, 0))
			_exit(1);

		b = embryo_new();
		if (b < 0 || share_ns_except(b, 0) ||
		    set_dir(b, PIDFD_CONFIG_SET_ROOT, AT_FDCWD) ||
		    set_dir(b, PIDFD_CONFIG_SET_CWD, AT_FDCWD))
			_exit(2);
		if (load_sh(b, "exit 7"))
			_exit(3);
		/* It would run outside of our mount namespace. */
		if (sys_pidfd_config(b, PIDFD_CONFIG_START, NULL, 0) != -1 ||
		    errno != EPERM)
			_exit(4);
		/* Inside it, there is nothing to deny. */
		if (set_ns(b, CLONE_NEWNS, PIDFD_NS_SHARE))
			_exit(5);
		if (sys_pidfd_config(b, PIDFD_CONFIG_START, NULL, 0) <= 0)
			_exit(6);
		_exit(wait_pidfd(b));
	}
	ASSERT_EQ(waitpid(pid, &status, 0), pid);
	ASSERT_TRUE(WIFEXITED(status));
	EXPECT_EQ(WEXITSTATUS(status), 7);
	close(ruleset);
}

TEST_HARNESS_MAIN
