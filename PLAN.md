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

Man page: `~/src/man-pages`, branch `setns-null-ns`, one commit for `setns.2`.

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

- New builders start not in any namespace, with root and cwd on failfs,
  using phase 1; configuration opts into each namespace explicitly.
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

## Later and parked

- Other namespace types not being in any (user, net, IPC, UTS, cgroup,
  time, PID). `FD_NULL_NS` and the man page are already written to allow it.
  Older work on this is on branch `null-namespace`, based on v7.1-rc4,
  which needs rebasing onto phase 1.
- `..` handling: blocked conservatively for now. Future: unbounded `..`,
  a `CAP_SYS_ADMIN` root-unset, and a global `O_BENEATH`.
- RFC to fsdevel: a hierarchy-aware rule for rmdir/unlink detaching mounts in
  other namespaces (mounts owned by ancestors give `EBUSY`; others detach).
  The 3.18 lazy-detach behaviour ignores the hierarchy.
