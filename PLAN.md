# Plans

> **Disclaimer:** these plans were drafted by an AI assistant (Claude) working with John Ericson, not written by John himself.
> Treat them as working notes, not as a statement of his views.

- [Embryonic process spawning](#linux-plan-embryonic-process-spawning): starting processes on Linux without `fork()`
- [CASFS for a Nix build farm](#casfs-for-a-nix-build-farm): sharing sources and build products by their hashes

They meet in the Nix sandbox, where the parent process builds the mounts of a build before it starts.

## Linux plan: embryonic process spawning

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

### Status (2026-12-21): working prototype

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
`~/src/nix/freebsd`), on top of `freebsd-no-fork-explore`
(<https://github.com/NixOS/nix/tree/freebsd-no-fork-explore>).

- `nix::Embryo` is shared with the FreeBSD version: `linux::Embryo` uses
  the builder through raw syscalls and falls back to the old code on
  kernels without it.
- `spawnProgram()` and unsandboxed builders use it.
- Sandboxed builders, also with a user namespace, cgroups or recursive
  Nix, are set up entirely by the parent, without the
  `userNamespaceSync` pipe or `\1`/`\2` messages: the mount tree is built
  as a detached tree (with `/proc` via `pidns=`), hostname and loopback
  are set by a thread that enters the new namespaces, and the builder is
  rooted in the tree, in no mount namespace. A path added by recursive Nix
  is mounted into the tree directly.
- The old way, a forked child that sets itself up and reports through the
  log, is only the fallback for kernels without embryos.
- Builtin builders are our own code, so they are forked copies of Nix. The
  sandbox is set up beforehand and a thread that has entered it forks; the
  child just joins the user namespace and drops its privileges.
- With `recursive-nix` and a mount namespace, the detached tree is shared, so
  that paths mounted in it later appear in the namespace made from it.
- In no mount namespace, `/proc/self/mounts` is empty and the builder
  cannot create user namespaces. That stays the default; derivations that
  need more opt in with the `mount-namespace` system feature. Their tree
  becomes a mount namespace (`OPEN_TREE_NAMESPACE`) that the embryo joins
  (`PIDFD_NS_FD`). `uid-range` builds and builtin builders get one as well.
- Nix without root sets sandboxes up from the outside in the same way, with
  what phase 3 adds. There is no helper process.
- Remaining forks have no exec: builtin builders, `killUser()`, and the
  namespace support probe.

The Nix daemon is root and does not need phase 3. Nix without root does.

### Current work: chopping up exec (`spawn-exec-split`, worktree `4`)

`spawn-exec-split` replaces `spawn`: the same series rebased on master
(2026-12-22), with refactors of fork, exec and mm added before the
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
  path, script or image is an error of `LOAD`. `dirfd` is the caller's.
- Embryos work on every architecture, with and without an MMU.
- Tests: the VM groups, and again on a KASAN + lockdep + kmemleak kernel.
- `LOAD {dirfd, flags, path}`, `SET_ARGS {argv, envp}` and `START` are
  separate calls, in that order. Loading again replaces the program.
- `SET_NS` can give it a new user namespace, `SET_ID_MAP` sets the maps of
  that with the caller's privileges, as writing to `/proc/<pid>/uid_map`,
  and `SET_CGROUP` is `CLONE_INTO_CGROUP`.
- `SET_NS` can also have it join an existing namespace, by fd.
- Next: `DUP`, then the man page.

One exec order everywhere (decided 2026-12-22, no opt-in and no second path
left for later), for `execve()` and embryos alike. All done:

1. Resolve and load: every architecture and format (ELF, compat ELF, ELF
   FDPIC, flat), with and without an MMU, loads before the point of no
   return, so a program that cannot be loaded is an error and not a
   SIGSEGV. The mm is passed explicitly through the mapping code, and
   records what program it is for (`mm_personality()` and friends).
2. Set the arguments: they are copied to the stack where it stays. There
   is no provisional stack any more, and `relocate_vma_down()` and its
   special cases in mm are gone. `binfmt_script` and `binfmt_misc` only
   record how they change the arguments (`bprm_run_by()`); that is
   replayed now, with the LSM check of each file in the chain.
3. Commit.

Testing beyond x86: a small init built with nolibc runs exec and embryos
(static, with an interpreter, scripts, unloadable programs, 32-bit
programs) in QEMU.

- Pass: arm, arm64 (with 32-bit programs), s390, loongarch, mips (32, 64,
  and 32-bit programs on 64), powerpc with the hash MMU, riscv, riscv
  without an MMU (FDPIC and flat), m68k (and flat). All but the last three
  have to be booted again with the arguments set after loading.
- powerpc with the radix MMU crashes at boot in QEMU, also without this
  series (`patch_mem()`).
- Only compiled: alpha, arc, microblaze, sh, sparc64, UML.
- Never compiled: parisc (which has its own code for the arguments, as its
  stack grows up), csky, hexagon, nios2, openrisc, xtensa.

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
- The image is chosen at `LOAD`. John's original FreeBSD design fixed it at
  embryo creation; the current FreeBSD branch loads it at
  `pdexec(PD_NOSTART)` and starts with `pdstart`.

Features still to do:

- `SET_ABI`.
- `DUP`: duplicate an embryo into a new embryo pidfd (`copy_process()`
  from the embryo task: fd table, root/cwd, namespaces, creds, rlimits,
  seccomp; after `LOAD` also a copy-on-write `dup_mmap()` of the loaded
  image). For spawning many similar processes (one compiler, many
  files): path lookup, binfmt resolution, ELF and `ld.so` mapping happen
  once; each copy only sets its arguments, which is when the LSMs are
  asked, and starts. Unlike Li Chen's rejected v1 templates, it is fork of a real
  embryo, not a new template object.
- Later, the userspace-loading primitives.
- Once pushed and tested: a man-pages branch in `~/src/linux-man-pages`
  documenting `pidfd_open(PIDFD_EMPTY)` and `pidfd_config()`, like
  `setns-null-ns`; John reviews those.

Tested in QEMU (2026-12-21) with no regressions against the old `spawn`,
including the exec and `binfmt_misc` selftests and an i686 exec.
The old branches are deleted: `spawn` (77e51cf76402), `spawn-builder`
(9265b063a9f5) and `spawn-builder-onefd` (ba35a6ce8e4d, never pushed).
Worktree `3` is the detached incremental build tree with the VM `.config`.

### Phase 1: no mount namespace (`null-mount-namespace`, worktree `1`)

Sent as an RFC, v1, on 2026-12-22:
<https://patch.msgid.link/20261222-null-mount-namespace-v1-0-72d42cfeb1f9@Obsidian.Systems>
(tag `sent/20261222-null-mount-namespace-df2b921b4a1e-v1`).
The branch is managed with `b4 prep`: its first commit is the cover letter,
now a draft for v2, so its hashes differ from those of the tag.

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

#### Before sending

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

### Phase 2: spawn builder, atop phase 1 and Li Chen's patches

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

### Phase 3: detached mount trees without root

Written and tested on x86, in `spawn-exec-split` and Nix's `linux-embryo`.
Goal: making and changing a mount tree that is attached nowhere should not
take root. `open_tree(OPEN_TREE_CLONE)`, `fsmount()` and `move_mount()` all
ask for `CAP_SYS_ADMIN` over the mount namespace the caller is in, whatever
they act on.

The rule: it takes privileges over the user namespace that owns the tree.
The parent of a sandbox has these, because it created that user namespace.

- `open_tree(..., OPEN_TREE_USERNS, userns_fd)` and
  `fsopen(..., FSOPEN_USERNS, userns_fd)` name the owner.
- `fsmount()`, `move_mount()` between detached trees, and `mount_setattr()`
  on one go by the owner. Anything that involves an actual mount namespace
  takes the same privileges as before.
- `setns()` to a namespace that one owns works with no_new_privs instead of
  `CAP_SYS_ADMIN` in one's own user namespace. Needed to set the hostname and
  bring up loopback; the reason for the old rule is setuid programs
  (5e4a08476b50).

What the old checks protect, from the history of `fs/namespace.c`, and what
does so here:

- Files covered by a mount must not be revealed (0febe278ec45,
  5ff9d8a65ce8): the copy is like that of `unshare()`: nothing left out,
  everything locked. A new proc or sysfs takes all mounts on top of the
  caller's into account, not just locked ones: container runtimes that don't
  use user namespaces mask parts of /proc without locking anything.
- Mounts must not propagate to others (7a472ef4be83): the copy is a slave.
- The number of mounts is limited per mount namespace (d29216842a85):
  detached trees already count as mount namespaces of the user, and each is
  limited in size.
- A setuid program must not run in a tree that someone else arranged: a tree
  can only be the root of a process with no_new_privs, or with privileges in
  its own user namespace, as `fchroot()` has it.

The earlier idea, which this makes unnecessary for Nix:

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

### Consumer: the Nix sandbox

The Nix Linux sandbox (`src/libstore/linux/build/linux-derivation-builder.cc`)
forks a helper that `clone()`s the builder with new PID, mount, IPC and UTS
namespaces, plus network for sandboxed builds and user when available, and
then sets each up from inside.
A FreeBSD counterpart without fork, built on the embryo API, is prototyped on
Nix branch `freebsd-no-fork-explore`
(<https://github.com/NixOS/nix/tree/freebsd-no-fork-explore>,
commit "Dream code: FreeBSD process spawning without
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

### Later and parked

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

## CASFS for a Nix build farm

[CASFS](https://github.com/google/abfs-casfs) is a Linux file system in which
files and directories are named by their Git hashes. We are converting it to
Rust, on top of our kernel, to share sources and build products between the
machines of a build farm.

- Module: branch `rust` of
  <https://github.com/obsidiansystems/casfs-experiments>. Branch `fixes` there
  has fixes for the original C, without anything else.
- Kernel: branch `casfs` of <https://github.com/Ericson2314/linux>, which is
  `spawn-exec-split` plus the Rust interfaces that the module needs.
- Nix: branch `merkle-files-with-type`, where the content address of a store
  object is the type of its root along with its Git hash. That is what it takes
  to create an object from a hash alone.

### What it is for

**Sources.** A monorepo already has a Git hash for each of its directories.
Setting a directory to that hash takes no time, whatever its size. What is in it
is loaded when it is used, and unchanged files are shared between commits.
Copying trees into the store for each build is slow and wasteful.

**Build products.** A build finishes with just enough content hashing for others
to continue from it:

1. The build ends, and its output has a tree hash.
2. The scheduler learns "this derivation has this output, and this machine has
   it". Builds that need it start, on any machine.
3. The builder takes its next build. Everything else happens in the background.

Nothing waits for an upload. S3 can be the store of record, but it is not in the
way.

### Data moves freely between builders

Each builder has a content-addressed store. An object can come from any machine
that has it, because the hash shows whether it is the right one.

A daemon on each builder answers when CASFS misses something. It looks in the
local cache, then asks whichever source it expects to be fastest: another
builder, or S3 if the object is there. If the answer takes long, it asks a
second source as well, and uses what comes first. A builder that is busy says no
right away, so that helping others does not slow down its own build.

Durability does not matter much. If a builder is lost before anyone has fetched
an output, it is built again. The scheduler has to know which outputs exist on
only one machine, and that machine must not delete them before then.

Only one claim needs a signature: that a derivation has a certain output.

#### Chunks

Machines exchange chunks (content-defined, e.g. FastCDC, with BLAKE3). The local
cache has whole files.

- A dependency that changed often only changes a store path inside of a file.
  Sharing whole files does not help then, but sharing chunks does.
- BLAKE3 can verify part of a file, while a Git hash needs all of it.
- CASFS opens files of the cache directly, so reading them is as fast as reading
  any other file. Putting chunks together for each read would lose that. In
  [cache-shootout](https://github.com/Mic92/cache-shootout), the servers that do
  this are the slowest, though that may have other reasons.

[Iroh](https://github.com/n0-computer/iroh-blobs) can move the chunks. It names
data by BLAKE3 hashes, so there has to be a record of which one belongs to a Git
hash. This does not have to be trusted, since the Git hash is checked at the
end. By default it uses public servers to find peers, which a farm must not.
`iroh-blobs` does not call itself ready for production yet, so it should be easy
to replace.

None of this is the business of the kernel.

### What CASFS needs

- [x] Get missing objects from a daemon. The original does this. It does not
      connect again on current kernels, where kernel threads start in an empty
      mount and cannot find the socket.
- [ ] SHA-256. One kind of hash per mount, SHA-1 by default. The messages to the
      daemon, the ioctl that lists a directory, and the records of what a build
      used all have a size of 20 bytes built in.
- [ ] Hash files soon after they are closed, on idle CPUs. Now it all happens
      when somebody asks for the hash of a directory.
- [ ] Look for references while hashing, since the file is being read anyway,
      and keep the result with the blob. A build that uses the output needs to
      know what else to mount.
- [ ] Check that content matches its hash. At the moment, whoever can write to
      `.git/objects` can store anything under any hash.
- [ ] Fixed timestamps, and trees that really are read-only.
- [ ] When fetching fails in the middle of a build, say so in a way that the
      build is tried again, and not recorded as a failure.

### Open questions

- Nix wants a `narHash`, and computing it reads the whole output again. Can it
  come later, or not at all for these objects?
- An output that contains its own path has to be rewritten once its hash is
  known. That is some files and the directories above them.
- A tree in CASFS comes with the sizes of its entries, which Git does not have
  in its trees. Where do they come from for a large repository?
- How long does hashing take at the end of a real build? This has not been
  measured.

### Conversion

One file at a time, with C and Rust in the same module, and all tests after each
step on a normal kernel and on one with KASAN and lockdep.

- [x] Hashing, compressed streams, trees, deep trees
- [x] The cache: stores and scratch files
- [x] Git objects
- [ ] The connection to the daemon
- [ ] Blobs, files, directories, inodes
- [ ] Recording what a build uses ("tap")
- [ ] Mounting, sysfs, and the module itself
