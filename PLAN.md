# Linux plan: embryonic process spawning

> **Disclaimer:** this plan was drafted by an AI assistant (Claude) working with John Ericson, not written by John himself.
> Treat it as working notes, not as a statement of his views.

The end goal is a Linux port of the embryonic-process spawn model from FreeBSD
(`~/src/freebsd/src`, branch `better-proc-spawn`, review D58688):
create a process that has never run and inherits nothing, configure each piece
of its state with an explicit operation, then exec it.

The FreeBSD embryo starts with its cwd and root unset.
On Linux the equivalent starting point is:

- not in any namespace of any type, and
- root and cwd on failfs, Christian Brauner's stand-in for "unset".

The spawner then sets each piece independently: fds, root, cwd, namespaces,
credentials and so on.
None of the pieces is an invariant of the others.
For example, being in no mount namespace does not imply a failfs root.

## Series 1: no mount namespace (`null-mount-namespace`, worktree `1`)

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
- FreeBSD counterpart: <https://reviews.freebsd.org/D58688>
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

## Series 2: the spawn API

Not started.
A sketch of the mapping from FreeBSD:

| FreeBSD                    | Linux (to design)                                  |
|----------------------------|----------------------------------------------------|
| `pdrfork(RFEMBRYO)`        | create the embryo: no namespaces, failfs root/cwd  |
| `pdsetfd`, `pdsetfdrange`  | install fds into the embryo                        |
| `pdchdir`, `pdchroot`      | set cwd/root by fd                                 |
| `AT_FDCWD`, `AT_FDROOT`    | "same as mine", which needs no privilege           |
| `pdsetsigmask` etc.        | signal state                                       |
| `pdexec`                   | exec in the embryo's own context                   |

Known requirement: an unprivileged spawner must be able to give the embryo its
*own* root.
Today, moving a root off failfs onto a real directory needs `CAP_SYS_CHROOT`,
so this needs a "your own root isn't a chroot" exception, the counterpart of
`pdchroot(pd, AT_FDROOT)`.

Namespaces for the embryo: setting one is like `setns()` into a namespace;
leaving one unset is the default.
A child that won't get `CAP_SYS_ADMIN` has no reason to be in any mount namespace.

## Later and parked

- Other namespace types not being in any (user, net, IPC, UTS, cgroup,
  time, PID). `FD_NULL_NS` and the man page are already written to allow it.
  Older work on this is on branch `null-namespace`, based on v7.1-rc4,
  which needs rebasing onto series 1.
- `..` handling: blocked conservatively for now. Future: unbounded `..`,
  a `CAP_SYS_ADMIN` root-unset, and a global `O_BENEATH`.
- RFC to fsdevel: a hierarchy-aware rule for rmdir/unlink detaching mounts in
  other namespaces (mounts owned by ancestors give `EBUSY`; others detach).
  The 3.18 lazy-detach behaviour ignores the hierarchy.
