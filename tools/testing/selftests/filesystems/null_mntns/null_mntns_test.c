// SPDX-License-Identifier: GPL-2.0
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include "../../kselftest_harness.h"

#ifndef __NR_fchroot
#define __NR_fchroot 472
#endif

#ifndef FD_NULL_NS
#define FD_NULL_NS -10005
#endif

#ifndef FSCONFIG_CMD_CREATE
#define FSCONFIG_CMD_CREATE 6
#endif

#define NOBODY_UID 65534

/* Stack for the CLONE_FS helper in setns_null_shared_fs_struct. */
#define NULL_MNTNS_CLONE_STACK (64 * 1024)

static int sys_fchroot(int fd, unsigned int flags)
{
	return syscall(__NR_fchroot, fd, flags);
}

static int sys_fsopen(const char *fsname, unsigned int flags)
{
	return syscall(__NR_fsopen, fsname, flags);
}

static int sys_fsconfig(int fd, unsigned int cmd, const char *key,
			const void *value, int aux)
{
	return syscall(__NR_fsconfig, fd, cmd, key, value, aux);
}

static int sys_open_tree(int dfd, const char *path, unsigned int flags)
{
	return syscall(__NR_open_tree, dfd, path, flags);
}

/*
 * Raw syscall: glibc's getcwd() rejects the kernel's "(unreachable)"
 * result and falls back to a generic implementation.
 */
static long sys_getcwd(char *buf, size_t size)
{
	return syscall(__NR_getcwd, buf, size);
}

static int drop_to_nobody(void)
{
	return setresuid(NOBODY_UID, NOBODY_UID, NOBODY_UID);
}

static int enter_null_mntns(void)
{
	return setns(FD_NULL_NS, CLONE_NEWNS);
}

/* Parked CLONE_FS child; dies with its parent so it never leaks. */
static int null_mntns_park(void *arg)
{
	pid_t parent = (pid_t)(long)arg;

	prctl(PR_SET_PDEATHSIG, SIGKILL);
	/* The parent may have died before the death signal was armed. */
	if (getppid() != parent)
		_exit(0);
	pause();
	return 0;
}

TEST(setns_null_nstype)
{
	if (geteuid() != 0)
		ASSERT_EQ(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0), 0);

	/* There is no namespace to infer the type from. */
	ASSERT_EQ(setns(FD_NULL_NS, 0), -1);
	ASSERT_EQ(errno, EINVAL);

	/* Only the mount namespace can be null so far. */
	ASSERT_EQ(setns(FD_NULL_NS, CLONE_NEWNET), -1);
	ASSERT_EQ(errno, EINVAL);
	ASSERT_EQ(setns(FD_NULL_NS, CLONE_NEWNS | CLONE_NEWNET), -1);
	ASSERT_EQ(errno, EINVAL);
}

TEST(setns_null_unprivileged)
{
	if (geteuid() == 0)
		ASSERT_EQ(drop_to_nobody(), 0);

	/* Without no_new_privs entering is not allowed... */
	ASSERT_EQ(enter_null_mntns(), -1);
	ASSERT_EQ(errno, EPERM);

	/* ... with no_new_privs set it is allowed. */
	ASSERT_EQ(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0), 0);
	ASSERT_EQ(enter_null_mntns(), 0);
}

TEST(setns_null_root_and_cwd)
{
	char buf[PATH_MAX];
	int rootfd, fd;

	rootfd = open("/", O_PATH | O_DIRECTORY);
	ASSERT_GE(rootfd, 0);

	ASSERT_EQ(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0), 0);
	ASSERT_EQ(enter_null_mntns(), 0);

	/* Like any mount namespace switch, root and cwd move: to failfs. */
	ASSERT_EQ(open("/etc/passwd", O_RDONLY), -1);
	ASSERT_EQ(errno, EOPNOTSUPP);
	ASSERT_EQ(open("etc/passwd", O_RDONLY), -1);
	ASSERT_EQ(errno, EOPNOTSUPP);
	ASSERT_GT(sys_getcwd(buf, sizeof(buf)), 0);
	ASSERT_EQ(strcmp(buf, "/"), 0);

	/* Descriptors held from before keep working. */
	fd = openat(rootfd, "etc/passwd", O_RDONLY);
	ASSERT_GE(fd, 0);
	close(fd);
	close(rootfd);
}

TEST(setns_null_ns_link)
{
	int procfd;

	procfd = open("/proc", O_PATH | O_DIRECTORY);
	ASSERT_GE(procfd, 0);

	ASSERT_EQ(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0), 0);
	ASSERT_EQ(enter_null_mntns(), 0);

	/* There is no mount namespace to name. */
	ASSERT_EQ(openat(procfd, "self/ns/mnt", O_RDONLY), -1);
	ASSERT_EQ(errno, ENOENT);

	/* The other namespaces are untouched. */
	ASSERT_EQ(faccessat(procfd, "self/ns/net", F_OK, 0), 0);
	close(procfd);
}

TEST(setns_null_fork_and_unshare)
{
	int procfd, status;
	pid_t pid;

	procfd = open("/proc", O_PATH | O_DIRECTORY);
	ASSERT_GE(procfd, 0);

	ASSERT_EQ(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0), 0);
	ASSERT_EQ(enter_null_mntns(), 0);

	/*
	 * Not being in any mount namespace is trivially cloned, so
	 * CLONE_NEWNS is ignored, subject to the usual privilege check.
	 */
	if (geteuid() == 0) {
		ASSERT_EQ(unshare(CLONE_NEWNS), 0);
		ASSERT_EQ(openat(procfd, "self/ns/mnt", O_RDONLY), -1);
		ASSERT_EQ(errno, ENOENT);
	} else {
		ASSERT_EQ(unshare(CLONE_NEWNS), -1);
		ASSERT_EQ(errno, EPERM);
	}

	/* A failfs root counts as chrooted: no user namespaces either. */
	ASSERT_EQ(unshare(CLONE_NEWUSER), -1);
	ASSERT_EQ(errno, EPERM);

	/* Children are not in any mount namespace either. */
	pid = fork();
	ASSERT_GE(pid, 0);
	if (pid == 0) {
		if (openat(procfd, "self/ns/mnt", O_RDONLY) >= 0 ||
		    errno != ENOENT)
			_exit(1);
		_exit(0);
	}
	ASSERT_EQ(waitpid(pid, &status, 0), pid);
	ASSERT_TRUE(WIFEXITED(status));
	ASSERT_EQ(WEXITSTATUS(status), 0);
	close(procfd);
}

TEST(setns_null_no_mount_changes)
{
	int rootfd, fsfd;

	if (geteuid() != 0)
		SKIP(return, "checking that privilege does not help requires root");

	rootfd = open("/", O_PATH | O_DIRECTORY);
	ASSERT_GE(rootfd, 0);
	/* An fscontext opened before, as if inherited from an ancestor. */
	fsfd = sys_fsopen("tmpfs", 0);
	ASSERT_GE(fsfd, 0);

	ASSERT_EQ(enter_null_mntns(), 0);

	/* No mount state can change, however privileged the caller. */
	ASSERT_EQ(sys_fsopen("tmpfs", 0), -1);
	ASSERT_EQ(errno, EPERM);
	ASSERT_EQ(sys_fsconfig(fsfd, FSCONFIG_CMD_CREATE, NULL, NULL, 0), -1);
	ASSERT_EQ(errno, EPERM);
	ASSERT_EQ(sys_open_tree(rootfd, "", OPEN_TREE_CLONE | AT_EMPTY_PATH), -1);
	ASSERT_EQ(errno, EPERM);

	close(fsfd);
	close(rootfd);
}

TEST(setns_null_rmdir_mountpoint)
{
	char template[] = "/tmp/null_mntns_test.XXXXXX";
	const char *name = template + strlen("/tmp/");
	int tmpfd, nsfd;

	if (geteuid() != 0)
		SKIP(return, "mounting tmpfs requires CAP_SYS_ADMIN");

	/* A private mount namespace so the test mount never leaks. */
	ASSERT_EQ(unshare(CLONE_NEWNS), 0);
	ASSERT_EQ(mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL), 0);

	tmpfd = open("/tmp", O_PATH | O_DIRECTORY);
	ASSERT_GE(tmpfd, 0);
	ASSERT_NE(mkdtemp(template), NULL);
	ASSERT_EQ(mount("tmpfs", template, "tmpfs", 0, NULL), 0);
	/* Pin the namespace, or leaving it would take the mount with it. */
	nsfd = open("/proc/self/ns/mnt", O_RDONLY);
	ASSERT_GE(nsfd, 0);

	ASSERT_EQ(enter_null_mntns(), 0);

	/*
	 * A mount in another namespace would be detached by rmdir; without
	 * a mount namespace the mountpoint counts as local and stays.
	 */
	ASSERT_EQ(unlinkat(tmpfd, name, AT_REMOVEDIR), -1);
	ASSERT_EQ(errno, EBUSY);
	close(nsfd);
	close(tmpfd);
}

TEST(setns_null_and_back)
{
	int nsfd, fd;

	if (geteuid() != 0)
		SKIP(return, "joining a mount namespace requires CAP_SYS_ADMIN");

	nsfd = open("/proc/self/ns/mnt", O_RDONLY);
	ASSERT_GE(nsfd, 0);

	ASSERT_EQ(enter_null_mntns(), 0);
	ASSERT_EQ(open("/etc/passwd", O_RDONLY), -1);

	/* setns() into a real mount namespace is the way out. */
	ASSERT_EQ(setns(nsfd, CLONE_NEWNS), 0);
	fd = open("/etc/passwd", O_RDONLY);
	ASSERT_GE(fd, 0);
	close(fd);
	close(nsfd);
}

TEST(setns_null_twice)
{
	char buf[PATH_MAX];
	int tmpfd;

	tmpfd = open("/tmp", O_PATH | O_DIRECTORY);
	ASSERT_GE(tmpfd, 0);

	if (geteuid() == 0)
		ASSERT_EQ(drop_to_nobody(), 0);
	ASSERT_EQ(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0), 0);

	ASSERT_EQ(enter_null_mntns(), 0);

	/* Move cwd back onto a real directory in between. */
	ASSERT_EQ(fchdir(tmpfd), 0);
	ASSERT_GT(sys_getcwd(buf, sizeof(buf)), 0);
	ASSERT_NE(strcmp(buf, "/"), 0);

	/*
	 * Leaving again succeeds and resets root and cwd as usual: with the
	 * root already on failfs there is no ".." barrier to lift.
	 */
	ASSERT_EQ(enter_null_mntns(), 0);
	ASSERT_GT(sys_getcwd(buf, sizeof(buf)), 0);
	ASSERT_EQ(strcmp(buf, "/"), 0);
	close(tmpfd);
}

TEST(setns_pidfd_target_without_mntns)
{
	int procfd, pidfd, pipefd[2];
	char c;
	pid_t pid;

	procfd = open("/proc", O_PATH | O_DIRECTORY);
	ASSERT_GE(procfd, 0);
	ASSERT_EQ(pipe(pipefd), 0);
	ASSERT_EQ(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0), 0);

	pid = fork();
	ASSERT_GE(pid, 0);
	if (pid == 0) {
		close(pipefd[0]);
		prctl(PR_SET_PDEATHSIG, SIGKILL);
		if (enter_null_mntns())
			_exit(1);
		if (write(pipefd[1], "x", 1) != 1)
			_exit(1);
		pause();
		_exit(0);
	}
	close(pipefd[1]);
	ASSERT_EQ(read(pipefd[0], &c, 1), 1);

	pidfd = syscall(__NR_pidfd_open, pid, 0);
	ASSERT_GE(pidfd, 0);

	/*
	 * Joining the mount namespace of a task that is not in any leaves
	 * the caller's own, as setns(FD_NULL_NS) would.
	 */
	ASSERT_EQ(setns(pidfd, CLONE_NEWNS), 0);
	ASSERT_EQ(openat(procfd, "self/ns/mnt", O_RDONLY), -1);
	ASSERT_EQ(errno, ENOENT);
	ASSERT_EQ(open("/etc/passwd", O_RDONLY), -1);
	ASSERT_EQ(errno, EOPNOTSUPP);

	ASSERT_EQ(kill(pid, SIGKILL), 0);
	ASSERT_EQ(waitpid(pid, NULL, 0), pid);
	close(pidfd);
	close(procfd);
}

TEST(setns_null_root_not_invariant)
{
	int rootfd, fd;

	if (geteuid() != 0)
		SKIP(return, "fchroot() to a real directory requires CAP_SYS_CHROOT");

	rootfd = open("/", O_PATH | O_DIRECTORY);
	ASSERT_GE(rootfd, 0);

	ASSERT_EQ(enter_null_mntns(), 0);

	/*
	 * The failfs root is only where setns() leaves the task, not an
	 * invariant of the null mount namespace: root and cwd can be set
	 * to real directories again.
	 */
	ASSERT_EQ(sys_fchroot(rootfd, 0), 0);
	ASSERT_EQ(fchdir(rootfd), 0);
	fd = open("/etc/passwd", O_RDONLY);
	ASSERT_GE(fd, 0);
	close(fd);

	/* Still without a mount namespace. */
	ASSERT_EQ(open("/proc/self/ns/mnt", O_RDONLY), -1);
	ASSERT_EQ(errno, ENOENT);
	close(rootfd);
}

TEST(setns_null_rejected_when_chrooted)
{
	char template[] = "/tmp/null_mntns_test.XXXXXX";
	int tmpfd;

	if (geteuid() != 0)
		SKIP(return, "chroot() requires CAP_SYS_CHROOT");

	tmpfd = open("/tmp", O_PATH | O_DIRECTORY);
	ASSERT_GE(tmpfd, 0);
	ASSERT_NE(mkdtemp(template), NULL);
	ASSERT_EQ(chroot(template), 0);
	ASSERT_EQ(chdir("/"), 0);

	/* Remove the jail while still privileged; sticky /tmp blocks nobody. */
	unlinkat(tmpfd, template + strlen("/tmp/"), AT_REMOVEDIR);

	ASSERT_EQ(drop_to_nobody(), 0);
	ASSERT_EQ(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0), 0);

	/* Moving to the failfs root must not lift the ".." barrier. */
	ASSERT_EQ(enter_null_mntns(), -1);
	ASSERT_EQ(errno, EPERM);
}

TEST(setns_null_shared_fs_struct)
{
	char stack[NULL_MNTNS_CLONE_STACK];
	pid_t pid;

	if (geteuid() == 0)
		ASSERT_EQ(drop_to_nobody(), 0);

	/* A CLONE_FS sibling shares the fs_struct: bump fs->users to 2. */
	pid = clone(null_mntns_park, stack + sizeof(stack), CLONE_FS | SIGCHLD,
		    (void *)(long)getpid());
	ASSERT_GE(pid, 0);

	ASSERT_EQ(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0), 0);

	/* The sibling would be left behind on the old root. */
	ASSERT_EQ(enter_null_mntns(), -1);
	ASSERT_EQ(errno, EINVAL);

	ASSERT_EQ(kill(pid, SIGKILL), 0);
	ASSERT_EQ(waitpid(pid, NULL, 0), pid);
}

TEST_HARNESS_MAIN
