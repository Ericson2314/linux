# Plans

> **Disclaimer:** these plans were drafted by an AI assistant (Claude) working with John Ericson, not written by John himself.
> Treat them as working notes, not as a statement of his views.

- **[Embryonic process spawning](embryo.md):** starting processes on Linux without `fork()`.
  A process is created without anything, and gets its root directory,
  namespaces, credentials, and program before it runs for the first time.
  The null mount namespace series is the first part of this.
- **[CASFS for a Nix build farm](casfs.md):** a file system where files and directories are named by their hashes,
  so that machines can share sources and build products without copying them first.

They meet in the Nix sandbox,
where the parent process builds the mounts of a build before it starts.
