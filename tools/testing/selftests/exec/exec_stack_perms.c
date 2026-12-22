// SPDX-License-Identifier: GPL-2.0
/*
 * Whether the stack and heap of a program are executable is decided by the
 * program and its personality, not by the personality of whoever executes it.
 */
#define _GNU_SOURCE
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <link.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/personality.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include "../kselftest_harness.h"

/* Bit 0: the stack is executable, bit 1: the heap is. */
static int own_perms(void)
{
	char line[512], perms[8];
	int ret = 0;
	FILE *f;

	free(malloc(1));
	/* The heap may not have been needed yet. */
	if (sbrk(4096) == (void *)-1)
		return 100;
	f = fopen("/proc/self/maps", "r");
	if (!f)
		return 101;
	while (fgets(line, sizeof(line), f)) {
		if (sscanf(line, "%*s %7s", perms) != 1)
			continue;
		if (strstr(line, "[stack]") && perms[2] == 'x')
			ret |= 1;
		if (strstr(line, "[heap]") && perms[2] == 'x')
			ret |= 2;
	}
	fclose(f);
	return ret;
}

/* A copy of this program that does not say whether it needs an exec stack. */
static int without_gnu_stack(void)
{
	int in, out, i;
	ElfW(Ehdr) eh;
	ElfW(Phdr) ph;
	char buf[4096];
	ssize_t n;

	in = open("/proc/self/exe", O_RDONLY);
	out = memfd_create("no-gnu-stack", 0);
	if (in < 0 || out < 0)
		return -1;
	while ((n = read(in, buf, sizeof(buf))) > 0)
		if (write(out, buf, n) != n)
			return -1;
	close(in);

	if (pread(out, &eh, sizeof(eh), 0) != sizeof(eh))
		return -1;
	for (i = 0; i < eh.e_phnum; i++) {
		off_t off = eh.e_phoff + i * sizeof(ph);

		if (pread(out, &ph, sizeof(ph), off) != sizeof(ph))
			return -1;
		if (ph.p_type != PT_GNU_STACK)
			continue;
		ph.p_type = PT_NULL;
		if (pwrite(out, &ph, sizeof(ph), off) != sizeof(ph))
			return -1;
	}
	return out;
}

static int perms_executed_with(int fd, unsigned long persona)
{
	char *argv[] = { "perms", "perms", NULL };
	int status;
	pid_t pid;

	pid = fork();
	if (!pid) {
		if (personality(persona) == -1)
			_exit(102);
		syscall(__NR_execveat, fd, "", argv, environ, AT_EMPTY_PATH);
		_exit(103);
	}
	if (pid < 0 || waitpid(pid, &status, 0) != pid || !WIFEXITED(status))
		return -1;
	return WEXITSTATUS(status);
}

TEST(read_implies_exec_of_caller)
{
	int fd, plain;

#if !defined(__x86_64__) && !defined(__aarch64__)
	SKIP(return, "programs here inherit READ_IMPLIES_EXEC");
#endif
	fd = without_gnu_stack();
	ASSERT_GE(fd, 0);
	plain = perms_executed_with(fd, PER_LINUX);
	ASSERT_GE(plain, 0);
	ASSERT_LT(plain, 100);
	EXPECT_EQ(perms_executed_with(fd, PER_LINUX | READ_IMPLIES_EXEC), plain);
	close(fd);
}

int main(int argc, char **argv)
{
	if (argc == 2 && !strcmp(argv[1], "perms"))
		return own_perms();
	return test_harness_run(argc, argv);
}
