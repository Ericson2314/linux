# CASFS for a Nix build farm

Part of the [plans](PLAN.md), with the same disclaimer.

[CASFS](https://github.com/google/abfs-casfs) is a Linux file system in which files and directories are named by their Git hashes.
We are converting it to Rust, on top of our kernel,
to share sources and build products between the machines of a build farm.

- Module: branch `rust` of <https://github.com/obsidiansystems/casfs-experiments>.
  Branch `fixes` there has fixes for the original C, without anything else.
- Kernel: branch `casfs` of <https://github.com/Ericson2314/linux>,
  which is `spawn-exec-split` plus the Rust interfaces that the module needs.
- Nix: branch `merkle-files-with-type`,
  where the content address of a store object is the type of its root along with its Git hash.
  That is what it takes to create an object from a hash alone.

## What it is for

**Sources.** A monorepo already has a Git hash for each of its directories.
Setting a directory to that hash takes no time, whatever its size.
What is in it is loaded when it is used, and unchanged files are shared between commits.
Copying trees into the store for each build is slow and wasteful.

**Build products.** A build finishes with just enough content hashing for others to continue from it:

1. The build ends, and its output has a tree hash.
2. The scheduler learns "this derivation has this output, and this machine has it".
   Builds that need it start, on any machine.
3. The builder takes its next build.
   Everything else happens in the background.

Nothing waits for an upload.
S3 can be the store of record, but it is not in the way.
As soon as the root hashes make their way to the machine doing the next downstream build,
it can begin, and all the IO is lazy.
(c.f. socket activation,
where messages can be sent before the server that reads the socket is started.)

## Data moves freely between builders

Each builder has a content-addressed store.
An object can come from any machine that has it,
because the hash shows whether it is the right one.

A daemon on each builder answers when CASFS misses something.
It looks in the local cache, then asks whichever source it expects to be fastest:
another builder, or S3 if the object is there.
If the answer takes long, it asks a second source as well, and uses what comes first.
A builder that is busy says no right away,
so that helping others does not slow down its own build.

Durability does not matter much.
If a builder is lost before anyone has fetched an output, it is built again.
The scheduler has to know which outputs exist on only one machine,
and that machine must not delete them before then.

Only one claim needs a signature: that a derivation has a certain output.

### Chunks

Machines exchange chunks (content-defined, e.g. FastCDC, with BLAKE3).
The local cache has whole files.

- A dependency that changed often only changes a store path inside of a file.
  Sharing whole files does not help then, but sharing chunks does.
- BLAKE3 can verify part of a file, while a Git hash needs all of it.
- CASFS opens files of the cache directly,
  so reading them is as fast as reading any other file.
  Putting chunks together for each read would lose that.
  In [cache-shootout](https://github.com/Mic92/cache-shootout),
  the servers that do this are the slowest, though that may have other reasons.

[Iroh](https://github.com/n0-computer/iroh-blobs) can move the chunks.
It names data by BLAKE3 hashes,
so there has to be a record of which one belongs to a Git hash.
This does not have to be trusted, since the Git hash is checked at the end.
By default it uses public servers to find peers, which a farm must not.
`iroh-blobs` does not call itself ready for production yet,
so it should be easy to replace.

None of this is the business of the kernel.

## What CASFS needs

- [x] Get missing objects from a daemon.
- [ ] More formats than Git with SHA-1, see below.
- [ ] A way to ask for the hash of a tree as part of syncing it, see below.
- [ ] Look for references while hashing, since the file is being read anyway,
  and keep the result with the blob.
  A build that uses the output needs to know what else to mount.
- [ ] Check that content matches its hash.
  At the moment, whoever can write to `.git/objects` can store anything under any hash.
- [ ] Fixed timestamps, and trees that really are read-only.
- [ ] When fetching fails in the middle of a build,
  say so in a way that the build is tried again, and not recorded as a failure.

## Formats

A mount has one format.
It says how a file, a link, and a directory are encoded,
and which hash is taken of that.
There should be three:

- **Git with SHA-1**, for most repositories, and to work with ABFS.
- **Git with SHA-256.** The same encoding with longer hashes.
- **Our own, with BLAKE3.** There is nothing to be compatible with,
  so it can be made for this:
  - Entries have the size of what they refer to.
    Git does not have it, which is why there is a second file next to each tree now.
  - The hash of a file does not start with its size,
    so data can be hashed while it arrives.
  - BLAKE3 is a tree of hashes itself.
    Parts of a file can be verified before the rest is there,
    and a large file can be hashed by many CPUs.
  - It is what Iroh uses, so no table is needed to translate.
  - Nothing that depends on the machine, like owners and times.
  - Open: are large directories split, as in prolly trees?
    Is this the format of Snix, or close enough to share data with it?

Hashes of different formats must not be mixed up, even if they have the same length,
so the store and the messages have to say which one they use.
The messages, the ioctl that lists a directory,
and the records of what a build used all have a size of 20 bytes built in.

The kernel has BLAKE2 but not BLAKE3, so that has to be added.

In the code, this is a trait or an enum behind `Hash` and the encoding of trees.
`tree.rs` and `git.rs` are the only places that know about Git.

## Nothing is hashed until it is asked for

While a build runs, its files are ordinary files.
What the VFS keeps in memory is like a journal that nobody will read again if the machine stops.
Addresses of content only exist after a sync.
This is what makes the build itself fast without doing anything for it:
the kernel does what it always does.

So closing a file does not do more than on other file systems.
There is one operation at the end of the build that writes out what is needed,
computes the hashes, and gives them to user space.
It should fit in with the ways to sync that exist,
but `fsync()` and `syncfs()` only return an error,
so the hash has to come from something else:
reading an extended attribute, as now, or an ioctl on the directory.

At the moment, a new file is created in the scratch directory of the cache,
and renamed when it gets its hash.
The file system of the cache then does all of the work for a file that might be deleted again.
It would be better to only have it in the page cache until the sync,
as tmpfs does, with swap for when there is not enough memory.
Then hashing and writing can be one pass over the data.

Hashing only uses one processor, also before the conversion.
Directories that do not contain each other can be hashed at the same time,
which should help most at the end of a large build.

## The kernel, and FUSE later

For now this is a kernel module, and it can use whatever the kernel has.
In the long run, as much as possible should be in user space.

What makes FUSE slow is not only the switches between processes.
Where the data is in memory matters more:

- By default, a file has pages in the page cache for the FUSE file.
  The server reads its own file to fill them,
  so the same data is also in the page cache for that one, and is copied in between.
- If one file is in two mounts, each has its own copy.
- With passthrough, the server gives the kernel a file for each open.
  Reading, writing, and mapping memory then use the pages of that file.
  There is only one copy, no matter how many mounts there are,
  and the server is not involved.
  This needs `CAP_SYS_ADMIN`.
- Names and attributes are kept for as long as the server allows.
  For objects that cannot change, this can be forever.
  Looking something up for the first time still asks the server,
  and so does creating, renaming, or removing.

CASFS works like passthrough now.
So reading sources and build products could move to FUSE without losing much,
once they are loaded.
The hard part is a build that creates and removes many files,
since each of these waits for the server.
That is also the part that is not specific to CASFS.
It could be an overlay on tmpfs, on top of a read-only file system in user space,
if the sync at the end can find out what changed.

## Open questions

- Nix wants a `narHash`, and computing it reads the whole output again.
  Can it come later, or not at all for these objects?
- An output that contains its own path has to be rewritten once its hash is known.
  That is some files and the directories above them.
- A tree in CASFS comes with the sizes of its entries,
  which Git does not have in its trees.
  Where do they come from for a large repository?
- How long does hashing take at the end of a real build?
  This has not been measured.

## Conversion

This came before everything else here, and is done.

It went one file at a time, with C and Rust in the same module,
and all tests after each step on a normal kernel and on one with KASAN and lockdep.

- [x] Hashing, compressed streams, trees, deep trees
- [x] The cache: stores and scratch files
- [x] Git objects
- [x] The connection to the daemon
- [x] Files, and the index of directories
- [x] Directories, inodes, and extended attributes
- [x] Recording what a build uses ("tap")
- [x] Mounting, sysfs, and the module itself

There is no C left in the module, except in its tests.

One thing that lockdep reports is left:
`splice` and `mmap` take the same locks in different orders.
Keeping new files in memory until a sync would fix it, see above.
