# CASFS for a Nix build farm

Garbled LLM notes, like the rest of this branch.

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

## What it is for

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

## Data moves freely between builders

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

### Chunks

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

## What CASFS needs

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

## Open questions

- Nix wants a `narHash`, and computing it reads the whole output again. Can it
  come later, or not at all for these objects?
- An output that contains its own path has to be rewritten once its hash is
  known. That is some files and the directories above them.
- A tree in CASFS comes with the sizes of its entries, which Git does not have
  in its trees. Where do they come from for a large repository?
- How long does hashing take at the end of a real build? This has not been
  measured.

## Conversion

One file at a time, with C and Rust in the same module, and all tests after each
step on a normal kernel and on one with KASAN and lockdep.

- [x] Hashing, compressed streams, trees, deep trees
- [x] The cache: stores and scratch files
- [x] Git objects
- [ ] The connection to the daemon
- [ ] Blobs, files, directories, inodes
- [ ] Recording what a build uses ("tap")
- [ ] Mounting, sysfs, and the module itself
