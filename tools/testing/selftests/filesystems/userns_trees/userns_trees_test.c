// SPDX-License-Identifier: GPL-2.0
/*
 * Detached mount trees for another user namespace: OPEN_TREE_USERNS and
 * FSOPEN_USERNS.
 *
 * The caller is never privileged over its own mount namespace here, only over
 * the user namespace that the trees are for, which it does not enter.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <linux/mount.h>
#include <sched.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include "../../kselftest_harness.h"

#ifndef OPEN_TREE_USERNS
#define OPEN_TREE_USERNS (1 << 3)
#endif
#ifndef FSOPEN_USERNS
#define FSOPEN_USERNS 0x2
#endif
#ifndef FD_NULL_NS
#define FD_NULL_NS -10005
#endif
#ifndef AT_RECURSIVE
#define AT_RECURSIVE 0x8000
#endif

#define NOBODY 65534
#define BASE "/tmp"

static int open_tree4(int dfd, const char *path, unsigned int flags, int ufd)
{
	return syscall(__NR_open_tree, dfd, path, flags | OPEN_TREE_CLOEXEC, ufd);
}

static int fsopen3(const char *type, unsigned int flags, int ufd)
{
	return syscall(__NR_fsopen, type, flags | FSOPEN_CLOEXEC, ufd);
}

static int fsconfig5(int fd, unsigned int cmd, const char *key, const void *val,
		     int aux)
{
	return syscall(__NR_fsconfig, fd, cmd, key, val, aux);
}

static int attach(int from, int to_dfd, const char *to)
{
	return syscall(__NR_move_mount, from, "", to_dfd, to,
		       MOVE_MOUNT_F_EMPTY_PATH);
}

static int setattr(int fd, uint64_t set, uint64_t clr, uint64_t propagation)
{
	struct mount_attr attr = {
		.attr_set = set, .attr_clr = clr, .propagation = propagation,
	};

	return syscall(__NR_mount_setattr, fd, "", AT_EMPTY_PATH, &attr,
		       sizeof(attr));
}

static int put_file(int dfd, const char *path, const char *text)
{
	int fd = openat(dfd, path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
	int ret;

	if (fd < 0)
		return -1;
	ret = write(fd, text, strlen(text)) == (ssize_t)strlen(text) ? 0 : -1;
	close(fd);
	return ret;
}

/* A new superblock and mount of @type for the user namespace @ufd. */
static int new_fs(const char *type, int ufd, int pidns)
{
	int fs = fsopen3(type, FSOPEN_USERNS, ufd), mnt, err;

	if (fs < 0)
		return -1;
	if ((pidns >= 0 &&
	     fsconfig5(fs, FSCONFIG_SET_FD, "pidns", NULL, pidns)) ||
	    fsconfig5(fs, FSCONFIG_CMD_CREATE, NULL, NULL, 0))
		mnt = -1;
	else
		mnt = syscall(__NR_fsmount, fs, FSMOUNT_CLOEXEC, 0);
	err = errno;
	close(fs);
	errno = err;
	return mnt;
}

FIXTURE(trees)
{
	int userns, pidns;
	pid_t child;
};

FIXTURE_VARIANT(trees)
{
	bool masked;
};

FIXTURE_VARIANT_ADD(trees, plain) { .masked = false, };

/* Part of /proc is covered, as container runtimes do it. */
FIXTURE_VARIANT_ADD(trees, masked_proc) { .masked = true, };

/*
 * BASE is a shared mount:
 *	covered/under.txt	covered by a tmpfs with over.txt
 *	target/
 *	ro/			a read-only mount
 */
FIXTURE_SETUP(trees)
{
	int up[2], down[2];
	char path[64], c;
	pid_t init;

	if (geteuid() != 0)
		SKIP(return, "needs root to set up");

	ASSERT_EQ(unshare(CLONE_NEWNS), 0);
	ASSERT_EQ(mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL), 0);
	ASSERT_EQ(mount("tmpfs", BASE, "tmpfs", 0, "mode=0777"), 0);
	ASSERT_EQ(mount(NULL, BASE, NULL, MS_SHARED, NULL), 0);
	ASSERT_EQ(mkdir(BASE "/covered", 0755), 0);
	ASSERT_EQ(mkdir(BASE "/target", 0755), 0);
	ASSERT_EQ(mkdir(BASE "/ro", 0755), 0);
	ASSERT_EQ(put_file(AT_FDCWD, BASE "/covered/under.txt", "hidden"), 0);
	ASSERT_EQ(mount("tmpfs", BASE "/covered", "tmpfs", 0, NULL), 0);
	ASSERT_EQ(put_file(AT_FDCWD, BASE "/covered/over.txt", "shown"), 0);
	ASSERT_EQ(mount("tmpfs", BASE "/ro", "tmpfs", MS_RDONLY, NULL), 0);

	if (variant->masked)
		ASSERT_EQ(mount("tmpfs", "/proc/sys", "tmpfs", 0, NULL), 0);

	ASSERT_EQ(setgroups(0, NULL), 0);
	ASSERT_EQ(setresgid(NOBODY, NOBODY, NOBODY), 0);
	ASSERT_EQ(setresuid(NOBODY, NOBODY, NOBODY), 0);
	ASSERT_EQ(prctl(PR_SET_DUMPABLE, 1), 0);

	ASSERT_EQ(pipe(up), 0);
	ASSERT_EQ(pipe(down), 0);
	self->child = fork();
	ASSERT_GE(self->child, 0);
	if (self->child == 0) {
		prctl(PR_SET_PDEATHSIG, SIGKILL);
		close(up[0]);
		close(down[1]);
		if (unshare(CLONE_NEWUSER | CLONE_NEWPID) ||
		    put_file(AT_FDCWD, "/proc/self/setgroups", "deny") ||
		    put_file(AT_FDCWD, "/proc/self/uid_map", "0 65534 1") ||
		    put_file(AT_FDCWD, "/proc/self/gid_map", "0 65534 1"))
			_exit(1);
		init = fork();
		if (init == 0) {
			prctl(PR_SET_PDEATHSIG, SIGKILL);
			for (;;)
				pause();
		}
		if (init < 0 || write(up[1], "x", 1) != 1)
			_exit(1);
		(void)!read(down[0], &c, 1);
		kill(init, SIGKILL);
		_exit(0);
	}
	close(up[1]);
	close(down[0]);
	if (read(up[0], &c, 1) != 1)
		SKIP(return, "cannot create user namespaces");
	snprintf(path, sizeof(path), "/proc/%d/ns/user", self->child);
	self->userns = open(path, O_RDONLY | O_CLOEXEC);
	ASSERT_GE(self->userns, 0);
	snprintf(path, sizeof(path), "/proc/%d/ns/pid_for_children", self->child);
	self->pidns = open(path, O_RDONLY | O_CLOEXEC);
	ASSERT_GE(self->pidns, 0);
}

FIXTURE_TEARDOWN(trees)
{
	if (self->child > 0) {
		kill(self->child, SIGKILL);
		waitpid(self->child, NULL, 0);
	}
}

TEST_F(trees, needs_privilege_over_owner)
{
	int own = open("/proc/self/ns/user", O_RDONLY | O_CLOEXEC);
	int null = open("/dev/null", O_RDONLY | O_CLOEXEC);

	ASSERT_GE(own, 0);
	ASSERT_GE(null, 0);
	EXPECT_EQ(open_tree4(AT_FDCWD, BASE, OPEN_TREE_CLONE | AT_RECURSIVE, self->userns), -1);
	EXPECT_EQ(errno, EPERM);
	EXPECT_EQ(fsopen3("tmpfs", 0, self->userns), -1);
	EXPECT_EQ(errno, EPERM);
	EXPECT_EQ(open_tree4(AT_FDCWD, BASE, OPEN_TREE_CLONE | OPEN_TREE_USERNS | AT_RECURSIVE, own), -1);
	EXPECT_EQ(errno, EPERM);
	EXPECT_EQ(fsopen3("tmpfs", FSOPEN_USERNS, own), -1);
	EXPECT_EQ(errno, EPERM);
	EXPECT_EQ(open_tree4(AT_FDCWD, BASE, OPEN_TREE_CLONE | OPEN_TREE_USERNS | AT_RECURSIVE, null), -1);
	EXPECT_EQ(errno, EINVAL);
	EXPECT_EQ(fsopen3("tmpfs", FSOPEN_USERNS, self->pidns), -1);
	EXPECT_EQ(errno, EINVAL);
	EXPECT_EQ(open_tree4(AT_FDCWD, BASE, OPEN_TREE_CLONE | OPEN_TREE_USERNS | AT_RECURSIVE, -1), -1);
	EXPECT_EQ(errno, EBADF);
	/* Nothing is created that could be owned. */
	EXPECT_EQ(open_tree4(AT_FDCWD, BASE, OPEN_TREE_USERNS, self->userns), -1);
	EXPECT_EQ(errno, EINVAL);
}

TEST_F(trees, nothing_revealed)
{
	int tree, again;

	EXPECT_EQ(open_tree4(AT_FDCWD, BASE, OPEN_TREE_CLONE | OPEN_TREE_USERNS, self->userns), -1);
	EXPECT_EQ(errno, EINVAL);

	tree = open_tree4(AT_FDCWD, BASE, OPEN_TREE_CLONE | OPEN_TREE_USERNS | AT_RECURSIVE, self->userns);
	ASSERT_GE(tree, 0);
	EXPECT_EQ(faccessat(tree, "covered/over.txt", F_OK, 0), 0);
	EXPECT_EQ(faccessat(tree, "covered/under.txt", F_OK, 0), -1);

	/* Neither does a copy of the copy, or taking it apart. */
	again = open_tree4(tree, "", OPEN_TREE_CLONE | OPEN_TREE_USERNS | AT_EMPTY_PATH, self->userns);
	EXPECT_EQ(again, -1);
	EXPECT_EQ(errno, EINVAL);
	EXPECT_EQ(syscall(__NR_move_mount, tree, "covered", tree, "target", 0), -1);
	EXPECT_EQ(umount2(BASE "/covered", MNT_DETACH), -1);
	EXPECT_EQ(errno, EPERM);

	/* A directory with nothing mounted below can be copied on its own. */
	again = open_tree4(AT_FDCWD, BASE "/target", OPEN_TREE_CLONE | OPEN_TREE_USERNS, self->userns);
	EXPECT_GE(again, 0);
}

TEST_F(trees, locked_properties)
{
	int tree;

	tree = open_tree4(AT_FDCWD, BASE "/ro", OPEN_TREE_CLONE | OPEN_TREE_USERNS, self->userns);
	ASSERT_GE(tree, 0);
	EXPECT_EQ(setattr(tree, 0, MOUNT_ATTR_RDONLY, 0), -1);
	EXPECT_EQ(errno, EPERM);
	EXPECT_EQ(setattr(tree, MOUNT_ATTR_NOSUID, 0, 0), 0);
	EXPECT_EQ(setattr(tree, 0, 0, MS_PRIVATE), 0);
	EXPECT_EQ(setattr(tree, 0, 0, MS_SHARED), 0);
}

TEST_F(trees, build)
{
	struct stat st;
	int tree, fs, proc;
	char link[32] = "";

	tree = open_tree4(AT_FDCWD, BASE, OPEN_TREE_CLONE | OPEN_TREE_USERNS | AT_RECURSIVE, self->userns);
	ASSERT_GE(tree, 0);

	fs = new_fs("tmpfs", self->userns, -1);
	ASSERT_GE(fs, 0);
	ASSERT_EQ(mkdirat(fs, "proc", 0755), 0);
	ASSERT_EQ(attach(fs, tree, "target"), 0);
	ASSERT_EQ(put_file(tree, "target/file", "x"), 0);
	ASSERT_EQ(fstatat(tree, "target/file", &st, 0), 0);
	EXPECT_EQ(st.st_uid, NOBODY);

	/* It is not seen where the tree was copied from. */
	EXPECT_EQ(access(BASE "/target/file", F_OK), -1);
	EXPECT_EQ(errno, ENOENT);

	fs = new_fs("devpts", self->userns, -1);
	EXPECT_GE(fs, 0);

	proc = new_fs("proc", self->userns, self->pidns);
	if (variant->masked) {
		EXPECT_EQ(proc, -1);
		EXPECT_EQ(errno, EPERM);
		return;
	}
	if (proc < 0 && errno == EPERM)
		SKIP(return, "/proc is not fully visible here");
	ASSERT_GE(proc, 0);
	ASSERT_EQ(attach(proc, tree, "target/proc"), 0);
	EXPECT_EQ(faccessat(tree, "target/proc/1/status", F_OK, 0), 0);
	/* We are not in there. */
	EXPECT_EQ(readlinkat(tree, "target/proc/self", link, sizeof(link)), -1);
}

TEST_F(trees, not_for_the_mount_namespace)
{
	int tree, fs;

	tree = open_tree4(AT_FDCWD, BASE "/target", OPEN_TREE_CLONE | OPEN_TREE_USERNS, self->userns);
	ASSERT_GE(tree, 0);
	fs = new_fs("tmpfs", self->userns, -1);
	ASSERT_GE(fs, 0);
	/* To it, from it and within it. */
	EXPECT_EQ(attach(fs, AT_FDCWD, BASE "/target"), -1);
	EXPECT_EQ(errno, EPERM);
	EXPECT_EQ(syscall(__NR_move_mount, AT_FDCWD, BASE "/ro", tree, ".", 0), -1);
	EXPECT_EQ(errno, EPERM);
	EXPECT_EQ(syscall(__NR_move_mount, AT_FDCWD, BASE "/ro", AT_FDCWD, BASE "/target", 0), -1);
	EXPECT_EQ(errno, EPERM);
	EXPECT_EQ(setattr(open(BASE "/ro", O_PATH | O_CLOEXEC), MOUNT_ATTR_NOSUID, 0, 0), -1);
	EXPECT_EQ(errno, EPERM);
	/* A block device filesystem is not for user namespaces. */
	EXPECT_EQ(new_fs("ext4", self->userns, -1), -1);
}

TEST_F(trees, other_user_namespace)
{
	int tree, fs;

	tree = open_tree4(AT_FDCWD, BASE "/target", OPEN_TREE_CLONE | OPEN_TREE_USERNS, self->userns);
	ASSERT_GE(tree, 0);
	fs = new_fs("tmpfs", self->userns, -1);
	ASSERT_GE(fs, 0);
	/* Privileged in a sibling of the owner: the fds alone don't suffice. */
	ASSERT_EQ(unshare(CLONE_NEWUSER), 0);
	EXPECT_EQ(attach(fs, tree, "."), -1);
	EXPECT_EQ(errno, EPERM);
	EXPECT_EQ(setattr(tree, MOUNT_ATTR_NOSUID, 0, 0), -1);
	EXPECT_EQ(errno, EPERM);
	EXPECT_EQ(fsopen3("tmpfs", FSOPEN_USERNS, self->userns), -1);
	EXPECT_EQ(errno, EPERM);
}

TEST_F(trees, null_mount_namespace)
{
	int tree, fs, fsfd;

	tree = open_tree4(AT_FDCWD, BASE "/target", OPEN_TREE_CLONE | OPEN_TREE_USERNS, self->userns);
	ASSERT_GE(tree, 0);
	fs = new_fs("tmpfs", self->userns, -1);
	ASSERT_GE(fs, 0);
	fsfd = fsopen3("tmpfs", FSOPEN_USERNS, self->userns);
	ASSERT_GE(fsfd, 0);
	ASSERT_EQ(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0), 0);
	if (setns(FD_NULL_NS, CLONE_NEWNS))
		SKIP(return, "no null mount namespace");

	EXPECT_EQ(open_tree4(tree, "", OPEN_TREE_CLONE | OPEN_TREE_USERNS | AT_EMPTY_PATH, self->userns), -1);
	EXPECT_EQ(errno, EPERM);
	EXPECT_EQ(fsopen3("tmpfs", FSOPEN_USERNS, self->userns), -1);
	EXPECT_EQ(errno, EPERM);
	EXPECT_EQ(fsconfig5(fsfd, FSCONFIG_CMD_CREATE, NULL, NULL, 0), -1);
	EXPECT_EQ(errno, EPERM);
	EXPECT_EQ(attach(fs, tree, "."), -1);
	EXPECT_EQ(errno, EPERM);
	EXPECT_EQ(setattr(tree, MOUNT_ATTR_NOSUID, 0, 0), -1);
	EXPECT_EQ(errno, EPERM);
}

TEST_HARNESS_MAIN
