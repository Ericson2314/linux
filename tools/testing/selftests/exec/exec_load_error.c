// SPDX-License-Identifier: GPL-2.0
/*
 * A program the ELF loader cannot load makes execve() fail instead of
 * killing the caller, on architectures that load it before the point of no
 * return (CONFIG_ARCH_HAS_STAGED_EXEC, so far x86-64).
 */
#define _GNU_SOURCE
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include "kselftest_harness.h"

#ifndef MFD_EXEC
#define MFD_EXEC 0x0010U
#endif

/* An executable whose only segment ends beyond any address space. */
static int unloadable_elf(void)
{
	struct {
		Elf64_Ehdr eh;
		Elf64_Phdr ph;
	} img = {
		.eh = {
			.e_ident = { ELFMAG0, ELFMAG1, ELFMAG2, ELFMAG3,
				     ELFCLASS64, ELFDATA2LSB, EV_CURRENT },
			.e_type = ET_EXEC,
			.e_machine = EM_X86_64,
			.e_version = EV_CURRENT,
			.e_entry = 0x7ffffff00000,
			.e_phoff = sizeof(Elf64_Ehdr),
			.e_ehsize = sizeof(Elf64_Ehdr),
			.e_phentsize = sizeof(Elf64_Phdr),
			.e_phnum = 1,
		},
		.ph = {
			.p_type = PT_LOAD,
			.p_flags = PF_R | PF_X,
			.p_offset = 0,
			.p_vaddr = 0x7ffffff00000,
			.p_filesz = sizeof(img),
			.p_memsz = 0x100000000,
			.p_align = 0x1000,
		},
	};
	int fd = memfd_create("unloadable", MFD_EXEC);

	if (fd < 0)
		return -1;
	if (write(fd, &img, sizeof(img)) != sizeof(img)) {
		close(fd);
		return -1;
	}
	return fd;
}

TEST(unloadable_program_fails_exec)
{
	char *const argv[] = { "unloadable", NULL };
	char *const envp[] = { NULL };
	int fd, status;
	pid_t pid;

#ifndef __x86_64__
	SKIP(return, "only x86-64 loads before the point of no return");
#endif
	fd = unloadable_elf();
	ASSERT_GE(fd, 0);

	pid = fork();
	ASSERT_GE(pid, 0);
	if (pid == 0) {
		syscall(__NR_execveat, fd, "", argv, envp, AT_EMPTY_PATH);
		/* Still here, as the caller: report why. */
		_exit(errno);
	}

	ASSERT_EQ(waitpid(pid, &status, 0), pid);
	/* Before, the loader failed after the point of no return: SIGSEGV. */
	ASSERT_TRUE(WIFEXITED(status)) {
		TH_LOG("exec killed the caller with signal %d",
		       WIFSIGNALED(status) ? WTERMSIG(status) : 0);
	}
	EXPECT_TRUE(WEXITSTATUS(status) == EINVAL ||
		    WEXITSTATUS(status) == ENOMEM) {
		TH_LOG("execveat() failed with %d", WEXITSTATUS(status));
	}
	close(fd);
}

TEST_HARNESS_MAIN
