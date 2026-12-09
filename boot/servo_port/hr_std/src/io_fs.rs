//! OS, filesystem, and I/O modules for HR-OS `std` shim.

extern crate alloc as alloc_crate;

pub mod os {
    pub mod raw {
        pub use core::ffi::{c_char, c_int, c_long, c_uint, c_ulong, c_void};
    }

    pub mod hros {
        //! HR-OS-specific extensions.
        pub fn getpid() -> u32 {
            unsafe { libhr_user::process::hr_user_getpid() as u32 }
        }
    }
}

pub mod fs {
    use alloc_crate::{string::String, vec::Vec};

    /// Minimal File implementation wrapping HR-OS file descriptors.
    pub struct File {
        fd: i64,
    }

    fn c_path_buf(path_bytes: &[u8]) -> Result<Vec<u8>, crate::io::Error> {
        if path_bytes.is_empty() || path_bytes.contains(&0) {
            return Err(crate::io::Error::from_raw_os_error(-22));
        }
        let mut buf = Vec::with_capacity(path_bytes.len() + 1);
        buf.extend_from_slice(path_bytes);
        buf.push(0);
        Ok(buf)
    }

    impl File {
        pub fn open<P: AsRef<[u8]>>(path: P) -> Result<Self, crate::io::Error> {
            let c_path = c_path_buf(path.as_ref())?;
            let fd = unsafe { libhr_user::file::hr_user_open(c_path.as_ptr()) };
            if fd < 0 {
                Err(crate::io::Error::from_raw_os_error(fd as i32))
            } else {
                Ok(Self { fd })
            }
        }

        pub fn create<P: AsRef<[u8]>>(_path: P) -> Result<Self, crate::io::Error> {
            Err(crate::io::Error::from_raw_os_error(-1))
        }
    }

    impl crate::io::Read for File {
        fn read(&mut self, buf: &mut [u8]) -> Result<usize, crate::io::Error> {
            let res = unsafe {
                libhr_user::file::hr_user_read(self.fd, buf.as_mut_ptr(), buf.len() as i64)
            };
            if res < 0 {
                Err(crate::io::Error::from_raw_os_error(res as i32))
            } else {
                Ok(res as usize)
            }
        }
    }

    impl crate::io::Write for File {
        fn write(&mut self, buf: &[u8]) -> Result<usize, crate::io::Error> {
            let res =
                unsafe { libhr_user::file::hr_user_write(self.fd, buf.as_ptr(), buf.len() as i64) };
            if res < 0 {
                Err(crate::io::Error::from_raw_os_error(res as i32))
            } else {
                Ok(res as usize)
            }
        }
        fn flush(&mut self) -> Result<(), crate::io::Error> {
            Ok(())
        }
    }

    impl Drop for File {
        fn drop(&mut self) {
            unsafe {
                libhr_user::file::hr_user_close(self.fd);
            }
        }
    }

    pub fn read_to_string<P: AsRef<[u8]>>(path: P) -> Result<String, crate::io::Error> {
        use crate::io::Read;
        let mut f = File::open(path)?;
        let mut buf = Vec::new();
        let mut chunk = [0u8; 1024];
        loop {
            let n = f.read(&mut chunk)?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
        }
        String::from_utf8(buf)
            .map_err(|utf8_err| crate::io::Error::new(crate::io::ErrorKind::InvalidData, utf8_err))
    }

    pub fn metadata<P: AsRef<[u8]>>(_path: P) -> Result<Metadata, crate::io::Error> {
        Err(crate::io::Error::from_raw_os_error(-1))
    }

    pub struct Metadata;
}

pub mod io {
    use alloc_crate::{string::String, vec::Vec};

    #[derive(Debug)]
    pub struct Error {
        code: i32,
    }

    impl Error {
        pub fn from_raw_os_error(code: i32) -> Self {
            Self { code }
        }

        pub fn new<E>(_kind: ErrorKind, _error: E) -> Self {
            Self { code: -1 }
        }

        pub fn kind(&self) -> ErrorKind {
            match self.code {
                -2 => ErrorKind::NotFound,
                -13 => ErrorKind::PermissionDenied,
                -22 => ErrorKind::InvalidInput,
                _ => ErrorKind::Other,
            }
        }

        pub fn raw_os_error(&self) -> Option<i32> {
            Some(self.code)
        }
    }

    impl core::fmt::Display for Error {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            write!(f, "OS error {}", self.code)
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum ErrorKind {
        NotFound,
        PermissionDenied,
        ConnectionRefused,
        ConnectionReset,
        ConnectionAborted,
        NotConnected,
        AddrInUse,
        AddrNotAvailable,
        BrokenPipe,
        AlreadyExists,
        WouldBlock,
        InvalidInput,
        InvalidData,
        TimedOut,
        WriteZero,
        Interrupted,
        UnexpectedEof,
        Other,
        Unsupported,
    }

    pub type Result<T> = core::result::Result<T, Error>;

    pub trait Read {
        fn read(&mut self, buf: &mut [u8]) -> Result<usize>;

        fn read_to_end(&mut self, buf: &mut Vec<u8>) -> Result<usize> {
            let mut total = 0;
            let mut chunk = [0u8; 1024];
            loop {
                match self.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(n) => {
                        buf.extend_from_slice(&chunk[..n]);
                        total += n;
                    }
                    Err(e) => return Err(e),
                }
            }
            Ok(total)
        }

        fn read_to_string(&mut self, buf: &mut String) -> Result<usize> {
            let mut bytes = Vec::new();
            let n = self.read_to_end(&mut bytes)?;
            match core::str::from_utf8(&bytes) {
                Ok(s) => {
                    buf.push_str(s);
                    Ok(n)
                }
                Err(utf8_err) => Err(Error::new(ErrorKind::InvalidData, utf8_err)),
            }
        }

        fn read_exact(&mut self, mut buf: &mut [u8]) -> Result<()> {
            while !buf.is_empty() {
                match self.read(buf) {
                    Ok(0) => return Err(Error::new(ErrorKind::UnexpectedEof, "unexpected EOF")),
                    Ok(n) => buf = &mut buf[n..],
                    Err(e) => return Err(e),
                }
            }
            Ok(())
        }
    }

    pub trait Write {
        fn write(&mut self, buf: &[u8]) -> Result<usize>;
        fn flush(&mut self) -> Result<()>;

        fn write_all(&mut self, mut buf: &[u8]) -> Result<()> {
            while !buf.is_empty() {
                match self.write(buf) {
                    Ok(0) => return Err(Error::new(ErrorKind::WriteZero, "write zero")),
                    Ok(n) => buf = &buf[n..],
                    Err(e) => return Err(e),
                }
            }
            Ok(())
        }

        fn write_fmt(&mut self, fmt: core::fmt::Arguments<'_>) -> Result<()> {
            use alloc_crate::format;
            let s = format!("{}", fmt);
            self.write_all(s.as_bytes())
        }
    }

    pub trait Seek {
        fn seek(&mut self, pos: SeekFrom) -> Result<u64>;
    }

    pub enum SeekFrom {
        Start(u64),
        End(i64),
        Current(i64),
    }

    pub trait BufRead: Read {
        fn fill_buf(&mut self) -> Result<&[u8]>;
        fn consume(&mut self, amt: usize);

        fn read_line(&mut self, _buf: &mut String) -> Result<usize> {
            Err(Error::from_raw_os_error(-1))
        }
    }

    pub struct BufReader<R> {
        inner: R,
        buf: Vec<u8>,
        pos: usize,
        filled: usize,
    }

    impl<R: Read> BufReader<R> {
        pub fn new(inner: R) -> Self {
            Self {
                inner,
                buf: alloc_crate::vec![0u8; 8192],
                pos: 0,
                filled: 0,
            }
        }

        pub fn with_capacity(capacity: usize, inner: R) -> Self {
            Self {
                inner,
                buf: alloc_crate::vec![0u8; capacity],
                pos: 0,
                filled: 0,
            }
        }
    }

    impl<R: Read> Read for BufReader<R> {
        fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
            if self.pos >= self.filled {
                self.filled = self.inner.read(&mut self.buf)?;
                self.pos = 0;
            }
            if self.pos >= self.filled {
                return Ok(0);
            }
            let available = &self.buf[self.pos..self.filled];
            let n = core::cmp::min(available.len(), buf.len());
            buf[..n].copy_from_slice(&available[..n]);
            self.pos += n;
            Ok(n)
        }
    }

    pub struct BufWriter<W> {
        inner: W,
    }

    impl<W: Write> BufWriter<W> {
        pub fn new(inner: W) -> Self {
            Self { inner }
        }

        pub fn with_capacity(_capacity: usize, inner: W) -> Self {
            Self { inner }
        }

        pub fn get_ref(&self) -> &W {
            &self.inner
        }

        pub fn get_mut(&mut self) -> &mut W {
            &mut self.inner
        }

        pub fn into_inner(self) -> core::result::Result<W, IntoInnerError<BufWriter<W>>> {
            Ok(self.inner)
        }
    }

    impl<W: Write> Write for BufWriter<W> {
        fn write(&mut self, buf: &[u8]) -> Result<usize> {
            self.inner.write(buf)
        }
        fn flush(&mut self) -> Result<()> {
            self.inner.flush()
        }
    }

    /// Error returned by `BufWriter::into_inner`.
    pub struct IntoInnerError<W>(W, Error);

    impl<W> IntoInnerError<W> {
        pub fn error(&self) -> &Error {
            &self.1
        }
        pub fn into_inner(self) -> W {
            self.0
        }
    }

    impl<W: core::fmt::Debug> core::fmt::Debug for IntoInnerError<W> {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            write!(f, "IntoInnerError({:?})", self.1)
        }
    }

    /// Cursor wraps an in-memory buffer for Read/Write.
    pub struct Cursor<T> {
        inner: T,
        pos: u64,
    }

    impl<T> Cursor<T> {
        pub fn new(inner: T) -> Self {
            Self { inner, pos: 0 }
        }

        pub fn position(&self) -> u64 {
            self.pos
        }

        pub fn set_position(&mut self, pos: u64) {
            self.pos = pos;
        }

        pub fn into_inner(self) -> T {
            self.inner
        }

        pub fn get_ref(&self) -> &T {
            &self.inner
        }

        pub fn get_mut(&mut self) -> &mut T {
            &mut self.inner
        }
    }

    impl<T: AsRef<[u8]>> Read for Cursor<T> {
        fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
            let data = self.inner.as_ref();
            let pos = self.pos as usize;
            if pos >= data.len() {
                return Ok(0);
            }
            let available = &data[pos..];
            let n = core::cmp::min(available.len(), buf.len());
            buf[..n].copy_from_slice(&available[..n]);
            self.pos += n as u64;
            Ok(n)
        }
    }

    impl Write for Cursor<Vec<u8>> {
        fn write(&mut self, buf: &[u8]) -> Result<usize> {
            let pos = self.pos as usize;
            // Extend the vec if needed
            if pos + buf.len() > self.inner.len() {
                self.inner.resize(pos + buf.len(), 0);
            }
            self.inner[pos..pos + buf.len()].copy_from_slice(buf);
            self.pos += buf.len() as u64;
            Ok(buf.len())
        }
        fn flush(&mut self) -> Result<()> {
            Ok(())
        }
    }

    impl Write for Cursor<&mut Vec<u8>> {
        fn write(&mut self, buf: &[u8]) -> Result<usize> {
            let pos = self.pos as usize;
            if pos + buf.len() > self.inner.len() {
                self.inner.resize(pos + buf.len(), 0);
            }
            self.inner[pos..pos + buf.len()].copy_from_slice(buf);
            self.pos += buf.len() as u64;
            Ok(buf.len())
        }
        fn flush(&mut self) -> Result<()> {
            Ok(())
        }
    }

    impl Write for Cursor<&mut [u8]> {
        fn write(&mut self, buf: &[u8]) -> Result<usize> {
            let pos = self.pos as usize;
            if pos >= self.inner.len() {
                return Ok(0);
            }
            let n = core::cmp::min(buf.len(), self.inner.len() - pos);
            self.inner[pos..pos + n].copy_from_slice(&buf[..n]);
            self.pos += n as u64;
            Ok(n)
        }
        fn flush(&mut self) -> Result<()> {
            Ok(())
        }
    }

    impl<T: AsRef<[u8]>> Seek for Cursor<T> {
        fn seek(&mut self, pos: SeekFrom) -> Result<u64> {
            let new_pos = match pos {
                SeekFrom::Start(p) => p as i64,
                SeekFrom::End(off) => self.inner.as_ref().len() as i64 + off,
                SeekFrom::Current(off) => self.pos as i64 + off,
            };
            if new_pos < 0 {
                return Err(Error::new(
                    ErrorKind::InvalidInput,
                    "seek to negative position",
                ));
            }
            self.pos = new_pos as u64;
            Ok(self.pos)
        }
    }

    /// Standard output handle.
    pub struct Stdout;
    /// Standard error handle.
    pub struct Stderr;
    /// Standard input handle.
    pub struct Stdin;

    pub fn stdout() -> Stdout {
        Stdout
    }
    pub fn stderr() -> Stderr {
        Stderr
    }
    pub fn stdin() -> Stdin {
        Stdin
    }

    impl Write for Stdout {
        fn write(&mut self, buf: &[u8]) -> Result<usize> {
            unsafe {
                libhr_user::console::hr_user_print_bytes(buf.as_ptr(), buf.len() as i64);
            }
            Ok(buf.len())
        }
        fn flush(&mut self) -> Result<()> {
            Ok(())
        }
    }

    impl Write for Stderr {
        fn write(&mut self, buf: &[u8]) -> Result<usize> {
            unsafe {
                libhr_user::console::hr_user_print_bytes(buf.as_ptr(), buf.len() as i64);
            }
            Ok(buf.len())
        }
        fn flush(&mut self) -> Result<()> {
            Ok(())
        }
    }

    impl Read for Stdin {
        fn read(&mut self, _buf: &mut [u8]) -> Result<usize> {
            // Stub: no stdin in bare-metal HR-OS
            Ok(0)
        }
    }

    /// A reader that always returns EOF.
    pub struct Empty;

    /// Returns a reader that is always at EOF.
    pub fn empty() -> Empty {
        Empty
    }

    impl Read for Empty {
        fn read(&mut self, _buf: &mut [u8]) -> Result<usize> {
            Ok(0)
        }
    }

    /// A writer that discards all data.
    pub struct Sink;

    /// Returns a writer that discards all data.
    pub fn sink() -> Sink {
        Sink
    }

    impl Write for Sink {
        fn write(&mut self, buf: &[u8]) -> Result<usize> {
            Ok(buf.len())
        }
        fn flush(&mut self) -> Result<()> {
            Ok(())
        }
    }

    /// A reader that yields infinite copies of a single byte.
    pub struct Repeat {
        byte: u8,
    }

    /// Returns an infinite reader yielding byte `b`.
    pub fn repeat(byte: u8) -> Repeat {
        Repeat { byte }
    }

    impl Read for Repeat {
        fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
            for b in buf.iter_mut() {
                *b = self.byte;
            }
            Ok(buf.len())
        }
    }

    /// Copy all bytes from `reader` to `writer`.
    pub fn copy<R: Read + ?Sized, W: Write + ?Sized>(
        reader: &mut R,
        writer: &mut W,
    ) -> Result<u64> {
        let mut buf = [0u8; 8192];
        let mut total: u64 = 0;
        loop {
            let n = reader.read(&mut buf)?;
            if n == 0 {
                break;
            }
            writer.write_all(&buf[..n])?;
            total += n as u64;
        }
        Ok(total)
    }

    impl crate::error::Error for Error {}
}
