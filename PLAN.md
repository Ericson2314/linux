# Linux plan: embryonic process spawning

> **Disclaimer:** this plan was drafted by an AI assistant (Claude) working with John Ericson, not written by John himself.
> Treat it as working notes, not as a statement of his views.

The end goal is a Linux spawn API that plays the role of John's FreeBSD
embryonic-process work (`~/src/freebsd/src`, branch `better-proc-spawn`,
review D58688): create a process that has never run, configure each piece of
its state with an explicit operation, then start it.

On Linux that API will be built on Li Chen's pidfd spawn builder RFC
(phase 2), which follows Christian Brauner's request for a pidfs builder
modelled on `fsconfig()`.
That, not the no-mount-namespace work, is the counterpart of the FreeBSD
patches.

The no-mount-namespace work (phase 1) is a prerequisite.
It provides the cheap, least-privileged default state for a new process:
not in any namespace, with root and cwd on failfs, Christian's stand-in for
"unset".
The spawner then sets each piece independently: fds, root, cwd, namespaces,
credentials and so on.
None of the pieces is an invariant of the others.
For example, being in no mount namespace does not imply a failfs root.

## Status (2026-12-21): working prototype

A first version of phase 2 and of the Nix consumer works end to end in a
VM.
Nothing of it is reviewed or sent.

Kernel: branch `spawn-exec-split` (worktree `4`; formerly `spawn`), a reviewable series on top of
phase 1: Li Chen's taskless-pidfd patches first, then refactors of
existing code (cred, fs, nsproxy, seccomp, fork, exec, rlimit) so the
builder mostly calls it, then the builder and its selftests.
The first prototype (`spawn-builder`, 9265b063a9f5) is deleted.
The series is tested in QEMU (selftests `pidfd_builder_test` 27/27, plus
null_mntns, failfs, clone3 and the pidfd suites).

- `pidfd_open(0, PIDFD_EMPTY)` returns a builder; `pidfd_config(fd, cmd,
  arg, size)` (syscall 473, one small versioned struct per command)
  configures it; `PIDFD_CONFIG_RUN` creates the process and returns its
  pid.
  Only a few pieces are taken from Li Chen's series; the design differs.
- The builder holds real kernel state (fd table, fs_struct, nsproxy,
  cred); configuration is checked as if the new process did it to itself.
  At run time `copy_process()` builds the task from that state with no
  address space (`embryo`), and it only execs.
- Defaults: no fds, root and cwd on failfs, no mount namespace, every
  other namespace unchosen (start fails until chosen).
- Commands: fds, root, cwd, namespaces (share/new, and an nsfs fd to set a
  new one up from outside), ids, rlimits, setsid, no_new_privs,
  die-with-parent, seccomp filter, personality.
- The builder fd becomes the child's pidfd; run returns its pid.
- Not supported yet: new user namespaces and cgroup placement; nothing
  hides the child between creation and exec.

Nix: the Linux embryo work is branch `linux-embryo`
(<https://github.com/Ericson2314/nix/tree/linux-embryo>, worktree
`~/src/nix/freebsd`), three commits atop `freebsd-no-fork-explore`
(<https://github.com/NixOS/nix/tree/freebsd-no-fork-explore>).

- `nix::Embryo` is shared with the FreeBSD version: `linux::Embryo` uses
  the builder through raw syscalls and falls back to the old code on
  kernels without it.
- `spawnProgram()` and unsandboxed builders use it.
- Sandboxed builders without a user namespace, cgroups, uid ranges or
  recursive Nix are set up entirely by the parent: the mount tree is
  built as a detached tree (with `/proc` via `pidns=`), hostname and
  loopback are set by a thread that enters the new namespaces, and the
  builder is rooted in the tree, in no mount namespace.
  The old fork path remains for the rest.
- Remaining forks have no exec: builtin builders, `killUser()`, and the
  namespace support probe.

Phase 3 turned out not to be needed for the Nix daemon, which is root and
can build the detached tree itself; it is still needed for unprivileged
spawners.

## Current work: chopping up exec (`spawn-exec-split`, worktree `4`)

`spawn-exec-split` replaces `spawn`: the same series rebased on master
(2026-12-21), (2026-12-21), with refactors of fork, exec and mm added before the
feature.
More red than green: refactor existing exec and mm code to take the
target explicitly instead of duplicating it.
Refactors go before features.

Where it stands (2026-12-22):

- `copy_process()` is split into building and publishing a task, so the
  embryo is a real task from `pidfd_open(PIDFD_EMPTY)` on, and
  `pidfd_config()` changes it directly. Only `setsid`, the seccomp filter
  and committing to the program are left for the child.
- It gets its pid at start, not at creation: a pid without a task keeps
  its pid namespace from being torn down (`zap_pid_ns_processes()`), and a
  visible task that never runs keeps the system from freezing.
- The program is loaded from the parent (`exec_load()`), with the embryo's
  root and credentials; the child only commits (`exec_commit()`). A bad
  path, script or image is an error of `PIDFD_CONFIG_RUN`, and the embryo
  can be changed and started again. `dirfd` is the caller's.
- Embryos work on every architecture, with and without an MMU.
- Tests: the VM groups, and again on a KASAN + lockdep + kmemleak kernel.
- `LOAD` and `START` are separate calls; loading again replaces the program.
- Next: one exec order everywhere (below), `SET_ARGS`, `SET_ID_MAP`,
  `SET_CGROUP`, then the man page.

One exec order everywhere (decided 2026-12-22, no opt-in and no second path
left for later):

- Done: every architecture and format (ELF, compat ELF, ELF FDPIC, flat)
  loads before the point of no return. The old order,
  `ARCH_HAS_STAGED_EXEC` and the per-architecture fallbacks are gone.
- Next: resolve and load, then the arguments, then commit. The security
  checks of every file in the chain run when the arguments are set, each
  with the arguments it sees today, so argv and envp are one call,
  `SET_ARGS`, any time after `LOAD`. `binfmt_script` and `binfmt_misc`
  record how they change the arguments (`bprm_run_by()`).

Testing beyond x86: a small init built with nolibc runs exec and embryos
(static, with an interpreter, scripts, unloadable programs, 32-bit
programs) in QEMU.

- Pass: arm, arm64 (with 32-bit programs), s390, loongarch, riscv, riscv
  without an MMU
  (FDPIC and flat), m68k (and flat).
- To boot: powerpc (radix and hash), mips (32 and 64).
- Only compiled: sparc64, UML. No compiler here: parisc. Not compiled yet:
  alpha, arc, csky, hexagon, microblaze, nios2, openrisc, sh, xtensa.

An embryo left without a mount namespace, or with its root still on
failfs, is subject to the LSM hooks of `setns(FD_NULL_NS)` when it is
started.

Design direction:

- The embryo's ABI (64-bit, ia32, x32, arm64 compat, ...) is a
  first-class setting chosen up front; the mm layout and vdso follow from
  it.
  The kernel ELF loader checks it against the image (or fills it in).
  `binfmt_misc` resolves foreign architectures against the *child's*
  user namespace and root, or the caller passes the interpreter fd.
  Nix's `system` maps onto this directly.
- Someday, ELF loading in userspace: the caller populates the child's
  address space itself (map, protect, write, set registers).
  So the mm is passed explicitly through the mapping core, and the
  in-kernel loader becomes one client of those primitives (FreeBSD's
  `vmspace_rwmem` is the counterpart).
- When the image is chosen is open: John's original FreeBSD design fixed
  it at embryo creation; the current FreeBSD branch loads it at
  `pdexec(PD_NOSTART)` and starts with `pdstart`.
  Linux leans towards `PIDFD_CONFIG_LOAD` then `PIDFD_CONFIG_START`.

Steps:

1. Split `begin_new_exec()` into steps that take the target task (done:
   files, task reset, comm, `exec_mmap()`, creds), and make
   `setup_arg_pages()` use the stack vma's mm (done).
2. The ELF loader computes the ABI and applies it to a given task: x86
   personality setters take a task (done); next a task-taking
   `SET_PERSONALITY2()`, x86 first, other architectures falling back to
   current.
3. The mm layout (`arch_pick_mmap_layout`, `TASK_SIZE`, `mmap_base`)
   takes the ABI from the mm, not the current thread's flags.
4. Pass the mm explicitly through `vm_mmap`, `vm_munmap`,
   `vm_brk_flags`, `do_mmap`, `mmap_region`, and the per-architecture
   `arch_setup_additional_pages` (about 30), keeping the old names as
   wrappers.
   Target of the mapping core (decided 2026-12-21, option A): `(mm, task,
   compat)`. Syscalls pass `(current->mm, current, in_32bit_syscall())`;
   exec and `LOAD` pass the new mm, the target task and its ABI. The builder
   *is* the embryo: `pidfd_open(0, PIDFD_EMPTY)` creates the unscheduled
   task, as FreeBSD's `pdrfork(RFEMBRYO)` does, and the fd is its pidfd
   from the start. Configuration (`SET_RLIMIT`, `SET_PERSONALITY`,
   `SET_ABI`, ...) changes that task directly; there is no shadow state,
   and `START` only wakes it.
   Terminology: the object is the embryonic process itself, configured
   builder-style (incrementally, one call per choice); there is no separate
   builder object. Rename with the rework: `fs/pidfd_embryo.c`, "pidfd: add
   embryonic processes", `pidfd_embryo_test`.
   Tree-wide: the `->get_unmapped_area` file operations (about 30) take
   the target too.
   Per-arch ABI details below arch_get_unmapped_area() (TASK_SIZE,
   TASK_UNMAPPED_BASE, DEFAULT_MAP_WINDOW, compat checks) are converted
   to the target task on x86 only so far; elsewhere they still read
   current, so `LOAD` must refuse an ABI different from the caller's on
   those architectures until each is converted (arm64, powerpc, mips,
   loongarch, sparc64 depend on it; the rest have a constant TASK_SIZE).
5. `binfmt_misc` and `open_exec` for the target (done, without touching
   them): loading runs with `current->fs` and the credentials overridden
   with the embryo's, and the execfd is installed by the child at commit.
6. Restructure plain `execve()` as "resolve, build the mm, copy strings,
   commit", so `execve()` and the builder share one control flow:
   - Resolve the handler chain first (`#!`, `binfmt_misc`, ELF); the
     handlers return their argv prefix instead of rewriting argv in
     place. The ABI and the prefix are then known.
   - Create the new mm with its final layout and map the image into it
     (needs step 4).
   - Copy envp and argv from the caller straight into the final stack:
     no provisional stack, no `relocate_vma_down`.
   - Write the tables, and only then pass the point of no return and
     commit the mm to the task (`begin_new_exec`).
   Bonus: every failure (bad image, `EFAULT` on argv, `ENOMEM` while
   mapping) returns an error instead of killing the process.
   Staging (decided 2026-12-21): loading must not change the caller before
   the point of no return, so the new mm carries its ABI (x86: a
   `mm->context` bit, used by the mapping code when the mm is not the
   caller's live one), the personality bits and `PF_RANDOMIZE` are
   computed into the bprm and applied in `begin_new_exec()`, and the load
   runs under `override_creds(bprm->cred)`. The embryo commits the same
   staged state at `START`. `start_thread()` on a task that is not running
   (x86 segment/fs/gs state, shadow stack) comes with `LOAD`/`START`.
   Architectures that keep the ABI in thread flags (arm64, powerpc, mips,
   sparc, ...) would lay out the new mm with the old ABI, so the staged
   order is an opt-in (`ARCH_HAS_STAGED_EXEC`), x86 first; the others keep
   the old order until converted. Done so far: `mm_personality()`,
   `mm_randomize()`, `mm_task_size()` and x86 `MM_CONTEXT_ADDR32` readers.
   Done (2026-12-21): on x86-64, `execve()` loads the whole ELF image into
   `bprm->mm` before `begin_new_exec()` (`exec_prepare_creds()`,
   `STAGE_PERSONALITY()`, `exec_stage_layout()`, `override_creds()`,
   `AT_EXECFD` filled in after commit), and an unloadable program now fails
   `execve()` instead of SIGSEGV (selftest `exec/exec_load_error`, fails on
   the old kernel). Still open in that path: argv/envp are copied before
   the image (the provisional stack remains), and `#!`/`binfmt_misc` still
   rewrite argv in place.
7. Features:
   - `SET_ABI`.
   - `LOAD {dirfd, path, flags}`, then `SET_ARGV` and `SET_ENVP` in either
     order (argv's block is moved down when envp comes second, keeping
     exec's usual layout), then `START` (tables, registers, wake).
     Executable first is the one enforced order; credential and stack
     rlimit changes after `LOAD` fail with `EBUSY`; setting argv or envp
     twice fails for now. `RUN` and `struct pidfd_config_run` go away once the steps exist (nothing is
     upstream to stay compatible with); one-call spawning belongs in
     userspace (`posix_spawn()`, Nix's `Embryo::exec()`).
   - `DUP`: duplicate an embryo into a new embryo pidfd (`copy_process()`
     from the embryo task: fd table, root/cwd, namespaces, creds, rlimits,
     seccomp; after `LOAD` also a copy-on-write `dup_mmap()` of the loaded
     image). For spawning many similar processes (one compiler, many
     files): path lookup, binfmt resolution, ELF and `ld.so` mapping and
     the set-uid/LSM checks happen once; each copy only sets argv/envp and
     starts. Unlike Li Chen's rejected v1 templates, it is fork of a real
     embryo, not a new template object.
   - Later, the userspace-loading primitives.
   - `SET_ID_MAP` (new user namespaces and their maps, also covering
     `uid-range`) and `SET_CGROUP` (as `CLONE_INTO_CGROUP`), so every Nix
     sandbox is set up by the parent and the embryo is then only started:
     Nix drops the `userNamespaceSync` pipe and the `\1`/`\2` setup messages
     (`processSandboxSetupMessages()`); recursive-nix just mounts the daemon
     socket into the detached tree. The fork path stays only as the
     fallback for kernels without embryos.
   - Once pushed and tested: a man-pages branch in `~/src/linux-man-pages`
     documenting `pidfd_open(PIDFD_EMPTY)` and `pidfd_config()`, like
     `setns-null-ns`; John reviews those.

Tested in QEMU (2026-12-21) with no regressions against the old `spawn`,
including the exec and `binfmt_misc` selftests and an i686 exec.
The old branches are deleted: `spawn` (77e51cf76402), `spawn-builder`
(9265b063a9f5) and `spawn-builder-onefd` (ba35a6ce8e4d, never pushed).
Worktree `3` is the detached incremental build tree with the VM `.config`.

## Phase 1: no mount namespace (`null-mount-namespace`, worktree `1`)

Status: complete and tested in the VM (null_mntns 13/13, failfs 17/17); not sent.

1. `fs/namespace: tolerate tasks with a NULL mount namespace`.
   This fails closed: no mount changes, regardless of capabilities;
   `CLONE_NEWNS` is ignored; rmdir on a mountpoint gives `EBUSY`;
   `current_chrooted()` is true.
2. `nsproxy: let setns() enter the null mount namespace`.
   This adds `setns(FD_NULL_NS, CLONE_NEWNS)`, allowed unprivileged under
   no_new_privs, which resets root and cwd to failfs.
   `setns(pidfd, CLONE_NEWNS)` on a target that is not in any mount namespace
   makes the caller leave its own.
3. `selftests/filesystems: add null mount namespace tests`.

Man page: `~/src/linux-man-pages` (bare; worktree `master`), branch `setns-null-ns`, one commit for `setns.2`.

Links:

- Branch: <https://github.com/Ericson2314/linux/tree/null-mount-namespace>
- Commits: <https://github.com/Ericson2314/linux/compare/c44104f3642d...null-mount-namespace>
- Man page: <https://github.com/Ericson2314/linux-man-pages/commits/setns-null-ns> (`setns.2`; fork of the stale `mkerrisk/man-pages` mirror, upstream is kernel.org)
- Discussion: "[RFC] Null Namespaces" on LKML, <https://lore.kernel.org/all/a49ce818-f38d-41b0-bbf7-80b8aad998b1@app.fastmail.com/>
  (last message: Christian Brauner, 2026-07-24, agreeing that failfs cannot be mounted on)
- FreeBSD counterpart of phase 2: <https://reviews.freebsd.org/D58688>
- John's 2021 thread with Christian about spawning: <https://lore.kernel.org/all/f8457e20-c3cc-6e56-96a4-3090d7da0cb6@JohnEricson.me/>
- This plan: <https://github.com/Ericson2314/linux/blob/meta/PLAN.md>

### Before sending

- [ ] Reword the kernel side away from "the null mount namespace" toward
      "not in any mount namespace" (commit subjects, messages, comments,
      tests), to match the man page.
- [ ] Cover letter, including:
  - the LSM question: leaving a namespace skips `security_namespace_install()`,
    so Landlock cannot deny it; should LSMs see the transition?
  - the "since Linux 7.5" guess in the man page.
- [ ] Recipients: the usual fsdevel/namespace people plus
      `linux-api@vger.kernel.org`.
      Send the man page separately to `linux-man@vger.kernel.org` and
      Alejandro Colomar, linked from the cover letter.
- [ ] Depends on Brauner's failfs / `fchroot` series; say so.

## Phase 2: spawn builder, atop phase 1 and Li Chen's patches

Not started.
Build on Li Chen's series rather than from scratch:

- v1, "[RFC PATCH v1 00/13] exec: add spawn templates for repeated
  executable startup" (2026-05-28):
  <https://lore.kernel.org/all/20260528095235.2491226-1-me@linux.beauty/>.
  Reviewers rejected the template design, but wanted a better spawn API:
  - Christian Brauner and Kees Cook: build it on pidfds/pidfs as a builder,
    modelled on `fsconfig()`, e.g. `pidfd_open(0, PIDFD_EMPTY)` plus
    `pidfd_config()`; `posix_spawn()` must be implementable on top.
  - Mateusz Guzik: create a pristine child, without fork's address-space
    work; map fds directly; NUMA is an open objection (parent-side setup
    allocates on the parent's node).
  - Andy Lutomirski: is a pidfd right for a process that has never run?
  - John's replies (2026-06-08 to 06-11): real, unscheduled process state
    rather than a template; one fd, which becomes the real pidfd on start;
    null namespaces as the cheap default; a NUMA answer.
- v2, "[RFC PATCH 00/24] pidfd: add a minimal process spawn builder"
  (2026-07-16): <https://lore.kernel.org/all/cover.1784204592.git.me@linux.beauty/>.
  This is the pidfs builder Christian asked for.
  Its review discussion still needs reading.

What phase 2 adds on top of Li Chen's builder:

- Every choice is its own configuration call on the builder fd, made any
  time before the start call; nothing is passed as flags or arguments at
  creation.
- Namespaces are never shared by default.
  For types that can be "none" (mount, after phase 1), a new builder starts
  in none.
  For the rest, the builder has no default: each needs a configuration
  call on the builder fd choosing either the creator's namespace or a new
  one, and the start call fails if any is still unchosen.
  Each type moves to a "none" default once support for it lands.
  This is the forward-compatibility rule: a later "none" default only
  affects calls that used to fail, so no working caller changes behaviour.
- PID in particular needs no "none" state for now: a configuration call
  chooses the creator's namespace or a new child one, with the child as
  PID 1, before the start call.
  A PID namespace for children that is "none" (no forking, as on branch
  `null-namespace`), or later pidfd-only forking, can become the default
  afterwards.
  Making the child PID 1 of a new namespace adds a level to its
  `struct pid` after allocation.
  It has never run, so this is safe; reserving one spare level when
  allocating an embryo's `struct pid` keeps the pidfd stable.
- Root and cwd start on failfs, using phase 1.
- An unprivileged spawner must be able to give the child its *own* root and
  cwd, the counterpart of FreeBSD's `AT_FDROOT`/`AT_FDCWD`.
  Today, moving a root off failfs onto a real directory needs
  `CAP_SYS_CHROOT`, so this needs a "your own root isn't a chroot" exception.
- A child that won't get `CAP_SYS_ADMIN` has no reason to be in any mount
  namespace.

Mapping from FreeBSD, to check against Li Chen's actual API:

| FreeBSD                    | Linux                                              |
|----------------------------|----------------------------------------------------|
| `pdrfork(RFEMBRYO)`        | create a builder: no namespaces, failfs root/cwd   |
| `pdsetfd`, `pdsetfdrange`  | install fds into the child                         |
| `pdchdir`, `pdchroot`      | set cwd/root by fd                                 |
| `AT_FDCWD`, `AT_FDROOT`    | "same as mine", which needs no privilege           |
| `pdsetsigmask` etc.        | signal state                                       |
| `pdexec`                   | exec in the child's own context                    |

## Phase 3: mount namespace admin by fd

Not started.
The one right needed now: holding a suitable fd to a mount namespace grants
admin over it, i.e. permission to mount, unmount and change attributes in it,
without being a member or holding `CAP_SYS_ADMIN` over its owning user
namespace.

- Phase 1 refuses every mount operation to a task in no mount namespace,
  even on trees it holds.
  With this, that becomes "no *ambient* mount authority": the fd is the
  authority.
- A spawner, or a Nix-like sandbox, can then build a child's mount tree from
  outside: create an anonymous mount namespace
  (`open_tree(OPEN_TREE_NAMESPACE)` and `fsmount(FSMOUNT_NAMESPACE)` already
  return one), populate it through the fd, and hand it to the child, with or
  without the admin fd.
- Nothing then needs to *enter* a mount namespace.
  The child stays in none; its root and cwd are set to directories in the
  tree it was given, and lookups follow mounts there.
  Since the spawner controls that tree, setuid must be handled
  (no_new_privs for the child, or `nosuid` on the tree's mounts).
- A single right needs no general rights machinery.
  Open question: is admin a property of how the fd was obtained (the fd
  returned on creation, as opposed to one opened later from
  `/proc/PID/ns/mnt`), or an explicit flag?

General Capsicum-style per-fd rights are parked below.

## Consumer: the Nix sandbox

The Nix Linux sandbox (`src/libstore/linux/build/linux-derivation-builder.cc`)
forks a helper that `clone()`s the builder with new PID, mount, IPC and UTS
namespaces, plus network for sandboxed builds and user when available, and
then sets each up from inside.
A FreeBSD counterpart without fork, built on the embryo API, is prototyped on
Nix branch `freebsd-no-fork-explore`
(<https://github.com/NixOS/nix/tree/freebsd-no-fork-explore>, worktree
`~/src/nix/freebsd`, commit "Dream code: FreeBSD process spawning without
fork"); it still forks for
builtin builders and for bringing up jail networking.

Under the phase 2 rules, Nix's builder configuration would be:

| Namespace | Nix's choice                                | Setup from outside            | Gap?                         |
|-----------|---------------------------------------------|-------------------------------|------------------------------|
| Mount     | none (default)                              | root/cwd into a tree built by admin fd | phase 3          |
| PID       | new, child is PID 1                         | `/proc` for it, in the tree   | verify procfs `pidns` option |
| User      | new                                         | `uid_map`/`gid_map` via `/proc/PID/` | probably none          |
| Network   | new (sandboxed); share (fixed-output)       | bring up `lo`                 | yes                          |
| UTS       | new                                         | hostname `localhost`          | yes, or a later soft "none"  |
| IPC       | new (as today)                              | nothing                       | none; "none" later           |
| cgroup    | new with the cgroup feature, else share     | nothing                       | none; "none" later           |
| Time      | share (as today, now explicit)              | nothing                       | none                         |

Gaps before Nix can spawn builders without fork:

1. Mount tree by admin fd (phase 3).
2. Bringing up `lo` in a new network namespace without entering it
   (the Linux side of the FreeBSD jail-networking TODO).
3. Setting the hostname of a new UTS namespace without entering it.
   Alternatively, a soft UTS "none" (`uname()` reports the kernel's real
   values with a fixed nodename) would give Nix what it wants with no
   namespace.
4. Mounting `/proc` for the child's new PID namespace from outside; check
   whether procfs accepts a `pidns` option via `fsconfig()`.

Items 2 and 3 are the same pattern as phase 3, admin of a namespace by fd,
for network and UTS.

## Later and parked

- General per-fd rights (Capsicum-style), beyond mount namespace admin:

  Reference: Google's Capsicum port, <https://github.com/google/capsicum-linux>
  (branch `capsicum`, last based on v4.11 in 2017, unmaintained since 2020;
  fetched locally as remote `capsicum`).
  Rebasing is not practical, and much of that tree has since gone upstream in
  other forms (`execveat()`, seccomp `TSYNC`, `openat2()` `RESOLVE_BENEATH`,
  pidfds in place of procdesc).
  The per-fd rights are what remain.

  How the old tree did it:

  - A capability is a wrapper `struct file` in the fd table, pointing at the
    real file and carrying rights, plus allowed `fcntl` commands and `ioctl`
    numbers.
  - Every fd lookup was converted to a rights-checking variant
    (`fdgetr(fd, CAP_READ, ...)`), roughly 150 call sites, returning
    `-ENOTCAPABLE`.
  - Lookups relative to a limited directory fd check lookup rights, and new fds
    opened through it inherit them.
  - Upstream reviewers objected to the wrapper files in particular.

  Proposed re-implementation:

  - Store rights alongside the fd-table slot, as FreeBSD does with
    `fde_caps`, not in a wrapper file: a parallel array, or a pointer
    allocated only for limited fds.
  - Use a `CLASS(fd_rights, f)(fd, CAP_...)` variant of today's `CLASS(fd)`,
    so each call-site change is one line.
    Unconverted sites require all rights, which fails closed.
  - Match FreeBSD's rights constants, so Capsicum-aware userspace (including
    the FreeBSD Nix prototype) ports directly.
  - First series: rights on directory fds (lookup-only, read-only versus
    write, no `fchmod`/`fchown`), which covers handing detached trees to a
    child.
    Read, write and mmap rights on regular files come later.

- Other namespace types not being in any (user, net, IPC, UTS, cgroup,
  time, PID). `FD_NULL_NS` and the man page are already written to allow it.
  This work is on branch `null-namespace` (worktree `2`), rebased onto
  phase 1, with `CLONE_NEW*` ignored for every type that can be "none",
  as for mount.
  It is not needed for phases 1 to 3 or for Nix.
  Note that "none" for time means the task cannot read the clock at all
  (syscalls denied, vDSO data page replaced with a zero page).
  UTS should be redone as a soft "none" before going anywhere.
- `..` handling: blocked conservatively for now. Future: unbounded `..`,
  a `CAP_SYS_ADMIN` root-unset, and a global `O_BENEATH`.
- RFC to fsdevel: a hierarchy-aware rule for rmdir/unlink detaching mounts in
  other namespaces (mounts owned by ancestors give `EBUSY`; others detach).
  The 3.18 lazy-detach behaviour ignores the hierarchy.
