// SPDX-License-Identifier: GPL-2.0

//! Compression in the zlib format.
//!
//! C header: [`include/linux/zlib.h`](srctree/include/linux/zlib.h)

use crate::{
    alloc::{
        flags::GFP_KERNEL,
        KBox,
        VVec, //
    },
    bindings,
    error::{
        code::*,
        Result, //
    },
    ffi::{
        c_int,
        c_ulong, //
    },
};

/// What a call to [`Deflate::run`] or [`Inflate::run`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Progress {
    /// The number of bytes taken from the start of the input.
    pub consumed: usize,
    /// The number of bytes written to the start of the output.
    pub produced: usize,
    /// Whether the end of the compressed stream was reached.
    pub done: bool,
}

/// The state that compression and decompression have in common.
///
/// zlib's internal state points back to the `z_stream`, so that must not move.
///
/// # Invariants
///
/// `stream.workspace` points to the memory of `_workspace`.
struct Stream {
    stream: KBox<bindings::z_stream>,
    _workspace: VVec<u8>,
}

// SAFETY: The stream and its workspace are plain memory owned by this value.
unsafe impl Send for Stream {}

// SAFETY: There are no methods that access the stream through a shared reference.
unsafe impl Sync for Stream {}

impl Stream {
    fn new(workspace_size: c_int) -> Result<Self> {
        let mut workspace: VVec<u8> = VVec::zeroed(workspace_size as usize, GFP_KERNEL)?;
        let stream = KBox::new(
            bindings::z_stream {
                workspace: workspace.as_mut_ptr().cast(),
                ..Default::default()
            },
            GFP_KERNEL,
        )?;
        // INVARIANT: The workspace was just set. Moving a `VVec` does not move its memory.
        Ok(Self {
            stream,
            _workspace: workspace,
        })
    }

    /// Runs `step`, a zlib function that processes a stream, on `input` and `output`.
    fn run(
        &mut self,
        input: &[u8],
        output: &mut [u8],
        step: impl FnOnce(&mut bindings::z_stream) -> c_int,
    ) -> Result<Progress> {
        self.stream.next_in = input.as_ptr();
        self.stream.avail_in = input.len() as c_ulong;
        self.stream.next_out = output.as_mut_ptr();
        self.stream.avail_out = output.len() as c_ulong;

        let ret = step(&mut self.stream);

        let progress = Progress {
            consumed: input.len() - self.stream.avail_in as usize,
            produced: output.len() - self.stream.avail_out as usize,
            done: ret == bindings::Z_STREAM_END as c_int,
        };

        // The buffers are only borrowed for this call.
        self.stream.next_in = core::ptr::null();
        self.stream.avail_in = 0;
        self.stream.next_out = core::ptr::null_mut();
        self.stream.avail_out = 0;

        if !progress.done {
            to_result(ret)?;
        }
        Ok(progress)
    }
}

/// Compresses data.
pub struct Deflate(Stream);

impl Deflate {
    /// The level that balances speed and size.
    pub const DEFAULT_LEVEL: c_int = bindings::Z_DEFAULT_COMPRESSION;

    /// Starts a new stream with the given compression level, from 0 to 9.
    pub fn new(level: c_int) -> Result<Self> {
        const WINDOW_BITS: c_int = bindings::MAX_WBITS as c_int;
        const MEM_LEVEL: c_int = bindings::MAX_MEM_LEVEL as c_int;

        // SAFETY: This only computes a size.
        let size = unsafe { bindings::zlib_deflate_workspacesize(WINDOW_BITS, MEM_LEVEL) };
        let mut stream = Stream::new(size)?;

        // This is `zlib_deflateInit()`, except for the memory level, which is its default.
        // SAFETY: The workspace has the size that these parameters need.
        to_result(unsafe {
            bindings::zlib_deflateInit2(
                &mut *stream.stream,
                level,
                bindings::Z_DEFLATED as c_int,
                WINDOW_BITS,
                bindings::DEF_MEM_LEVEL as c_int,
                bindings::Z_DEFAULT_STRATEGY as c_int,
            )
        })?;
        Ok(Self(stream))
    }

    /// Compresses some of `input` into `output`.
    ///
    /// If `finish` is set, `input` is the last of the data. The function must then be called with
    /// the rest of it until the result is [`Progress::done`].
    pub fn run(&mut self, input: &[u8], output: &mut [u8], finish: bool) -> Result<Progress> {
        let flush = if finish {
            bindings::Z_FINISH
        } else {
            bindings::Z_NO_FLUSH
        };
        self.0.run(input, output, |stream| {
            // SAFETY: The stream was initialized by `new()`, and its buffers are valid.
            unsafe { bindings::zlib_deflate(stream, flush as c_int) }
        })
    }
}

/// Decompresses data.
pub struct Inflate(Stream);

impl Inflate {
    /// Starts a new stream.
    pub fn new() -> Result<Self> {
        // SAFETY: This only computes a size.
        let mut stream = Stream::new(unsafe { bindings::zlib_inflate_workspacesize() })?;

        // SAFETY: The workspace is large enough for any window.
        to_result(unsafe {
            bindings::zlib_inflateInit2(&mut *stream.stream, bindings::MAX_WBITS as c_int)
        })?;
        Ok(Self(stream))
    }

    /// Decompresses some of `input` into `output`.
    ///
    /// It is an error if no progress is possible, because either of them is empty.
    pub fn run(&mut self, input: &[u8], output: &mut [u8]) -> Result<Progress> {
        self.0.run(input, output, |stream| {
            // SAFETY: The stream was initialized by `new()`, and its buffers are valid.
            unsafe { bindings::zlib_inflate(stream, bindings::Z_NO_FLUSH as c_int) }
        })
    }
}

fn to_result(ret: c_int) -> Result {
    match ret {
        0 => Ok(()),
        bindings::Z_MEM_ERROR => Err(ENOMEM),
        bindings::Z_DATA_ERROR => Err(EILSEQ),
        bindings::Z_STREAM_ERROR => Err(EINVAL),
        _ => Err(EIO),
    }
}
