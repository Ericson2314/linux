// SPDX-License-Identifier: GPL-2.0
/*
 * perf forgets a process's mappings when it execs, so the mappings of the new
 * program have to be reported after the exec, not before it.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/perf_event.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include "kselftest_harness.h"

#define DATA_PAGES 64

TEST(mmap_events_follow_exec)
{
	struct perf_event_attr attr = {
		.type = PERF_TYPE_SOFTWARE,
		.size = sizeof(attr),
		.config = PERF_COUNT_SW_DUMMY,
		.exclude_kernel = 1,
		.comm = 1,
		.comm_exec = 1,
		.mmap = 1,
		.mmap2 = 1,
	};
	size_t psz = sysconf(_SC_PAGESIZE), size = DATA_PAGES * psz;
	struct perf_event_mmap_page *ring;
	int go[2], fd, status, execs = 0, before = 0, after = 0;
	char self[256], ev[1024];
	__u64 pos, head;
	ssize_t n;
	pid_t pid;
	char *data;

	n = readlink("/proc/self/exe", self, sizeof(self) - 1);
	ASSERT_GT(n, 0);
	self[n] = '\0';

	ASSERT_EQ(pipe2(go, O_CLOEXEC), 0);
	pid = fork();
	ASSERT_GE(pid, 0);
	if (pid == 0) {
		char c;

		close(go[1]);
		if (read(go[0], &c, 1) != 1)
			_exit(1);
		execl(self, self, "-l", NULL);
		_exit(2);
	}

	fd = syscall(__NR_perf_event_open, &attr, pid, -1, -1,
		     PERF_FLAG_FD_CLOEXEC);
	if (fd < 0) {
		kill(pid, SIGKILL);
		waitpid(pid, NULL, 0);
		SKIP(return, "perf_event_open: %s", strerror(errno));
	}
	ring = mmap(NULL, psz + size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	ASSERT_NE(ring, MAP_FAILED);
	data = (char *)ring + psz;

	ASSERT_EQ(write(go[1], "x", 1), 1);
	ASSERT_EQ(waitpid(pid, &status, 0), pid);
	/* Listing the tests has its own exit status; these are our failures. */
	ASSERT_TRUE(WIFEXITED(status));
	ASSERT_NE(WEXITSTATUS(status), 1);
	ASSERT_NE(WEXITSTATUS(status), 2);

	head = __atomic_load_n(&ring->data_head, __ATOMIC_ACQUIRE);
	ASSERT_LE(head, size);
	for (pos = 0; pos < head;) {
		struct perf_event_header *h = (void *)(data + pos);

		ASSERT_GT(h->size, 0);
		if (h->type == PERF_RECORD_COMM &&
		    (h->misc & PERF_RECORD_MISC_COMM_EXEC))
			execs++;
		if (h->type == PERF_RECORD_MMAP2) {
			/* header, pid, tid, addr, len, pgoff, 24 more, prot, flags */
			size_t off = sizeof(*h) + 8 + 24 + 24 + 8;

			memset(ev, 0, sizeof(ev));
			memcpy(ev, (char *)h + off, h->size - off);
			if (!strcmp(ev, self))
				*(execs ? &after : &before) += 1;
		}
		pos += h->size;
	}
	TH_LOG("%d mappings of the program before the exec, %d after", before, after);
	EXPECT_EQ(execs, 1);
	EXPECT_EQ(before, 0);
	EXPECT_GT(after, 0);
}

TEST_HARNESS_MAIN
