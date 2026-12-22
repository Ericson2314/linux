// SPDX-License-Identifier: GPL-2.0
/*
 * setns() to namespaces that the caller owns, without privileges in its own
 * user namespace: that takes no_new_privs.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <net/if.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include "kselftest_harness.h"

#ifndef CLONE_NEWTIME
#define CLONE_NEWTIME 0x00000080
#endif

#define NOBODY 65534

static const struct {
	int type;
	const char *name;
} types[] = {
	{ CLONE_NEWNS, "mnt" },		{ CLONE_NEWUTS, "uts" },
	{ CLONE_NEWIPC, "ipc" },	{ CLONE_NEWNET, "net" },
	{ CLONE_NEWCGROUP, "cgroup" },	{ CLONE_NEWTIME, "time_for_children" },
	{ CLONE_NEWPID, "pid_for_children" },
};
#define NTYPES (sizeof(types) / sizeof(types[0]))

FIXTURE(owned)
{
	int fds[NTYPES];
	pid_t child;
};

FIXTURE_VARIANT(owned)
{
	bool chrooted;
};

FIXTURE_VARIANT_ADD(owned, plain) { .chrooted = false, };
FIXTURE_VARIANT_ADD(owned, chrooted) { .chrooted = true, };

FIXTURE_SETUP(owned)
{
	int pipefd[2], proc;
	char path[64], c;
	size_t i;

	self->child = 0;
	if (geteuid() != 0)
		SKIP(return, "needs root to set up");
	proc = open("/proc", O_PATH | O_CLOEXEC);
	ASSERT_GE(proc, 0);
	ASSERT_EQ(pipe(pipefd), 0);

	ASSERT_EQ(setgroups(0, NULL), 0);
	ASSERT_EQ(setresgid(NOBODY, NOBODY, NOBODY), 0);
	self->child = fork();
	ASSERT_GE(self->child, 0);
	if (self->child == 0) {
		/* The user that owns the namespaces, from outside. */
		if (setresuid(NOBODY, NOBODY, NOBODY) ||
		    prctl(PR_SET_DUMPABLE, 1) ||
		    prctl(PR_SET_PDEATHSIG, SIGKILL) ||
		    unshare(CLONE_NEWUSER) ||
		    unshare(CLONE_NEWNS | CLONE_NEWUTS | CLONE_NEWIPC |
			    CLONE_NEWNET | CLONE_NEWCGROUP | CLONE_NEWTIME |
			    CLONE_NEWPID))
			_exit(1);
		/* The pid namespace needs an init process. */
		if (fork() == 0) {
			prctl(PR_SET_PDEATHSIG, SIGKILL);
			for (;;)
				pause();
		}
		(void)!write(pipefd[1], "x", 1);
		for (;;)
			pause();
	}
	close(pipefd[1]);
	if (read(pipefd[0], &c, 1) != 1)
		SKIP(return, "cannot create the namespaces");
	if (variant->chrooted) {
		ASSERT_EQ(chroot("/usr"), 0);
		ASSERT_EQ(chdir("/"), 0);
	}
	ASSERT_EQ(setresuid(NOBODY, NOBODY, NOBODY), 0);
	ASSERT_EQ(prctl(PR_SET_DUMPABLE, 1), 0);

	for (i = 0; i < NTYPES; i++) {
		snprintf(path, sizeof(path), "%d/ns/%s", self->child, types[i].name);
		self->fds[i] = openat(proc, path, O_RDONLY | O_CLOEXEC);
		ASSERT_GE(self->fds[i], 0);
	}
}

FIXTURE_TEARDOWN(owned)
{
	if (self->child > 0) {
		kill(self->child, SIGKILL);
		waitpid(self->child, NULL, 0);
	}
}

TEST_F(owned, needs_no_new_privs)
{
	size_t i;

	for (i = 0; i < NTYPES; i++) {
		EXPECT_EQ(setns(self->fds[i], types[i].type), -1);
		EXPECT_EQ(errno, EPERM);
	}
}

TEST_F(owned, with_no_new_privs)
{
	struct ifreq ifr = { .ifr_name = "lo", .ifr_flags = IFF_UP };
	size_t i;
	int sock;

	ASSERT_EQ(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0), 0);
	for (i = 0; i < NTYPES; i++) {
		/* A mount namespace would be a way out of the chroot. */
		if (variant->chrooted && types[i].type == CLONE_NEWNS) {
			EXPECT_EQ(setns(self->fds[i], types[i].type), -1);
			EXPECT_EQ(errno, EPERM);
			continue;
		}
		EXPECT_EQ(setns(self->fds[i], types[i].type), 0) {
			TH_LOG("%s: %s", types[i].name, strerror(errno));
		}
	}

	/* The privileges over the namespaces are of use there. */
	EXPECT_EQ(sethostname("inside", 6), 0);
	sock = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	ASSERT_GE(sock, 0);
	EXPECT_EQ(ioctl(sock, SIOCSIFFLAGS, &ifr), 0);
}

TEST_F(owned, not_for_others)
{
	int self_uts = open("/proc/self/ns/uts", O_RDONLY | O_CLOEXEC);

	if (self_uts < 0)
		SKIP(return, "no /proc");
	ASSERT_EQ(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0), 0);
	EXPECT_EQ(setns(self_uts, CLONE_NEWUTS), -1);
	EXPECT_EQ(errno, EPERM);
}

TEST_HARNESS_MAIN
