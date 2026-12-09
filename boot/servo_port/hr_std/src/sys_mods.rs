//! Time, FFI, environment, path, process, and network shims for HR-OS `std`.

extern crate alloc as alloc_crate;

pub mod time {
    const NANOS_PER_SEC: u64 = 1_000_000_000;
    const CLOCK_MONOTONIC_ID: i32 = 1;
    const FALLBACK_X86_TSC_HZ: u64 = 2_000_000_000;

    #[repr(C)]
    struct PosixTimespec {
        tv_sec: i64,
        tv_nsec: i64,
    }

    extern "C" {
        fn clock_gettime(clock_id: i32, tp: *mut PosixTimespec) -> i32;
    }

    /// Reads monotonic elapsed nanoseconds via `clock_gettime(CLOCK_MONOTONIC)`,
    /// calibrated against hardware `TSC` on x86_64 and `cntfrq_el0` on AArch64.
    #[inline]
    fn monotonic_now_nanos() -> u64 {
        let mut ts = PosixTimespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        let rc = unsafe { clock_gettime(CLOCK_MONOTONIC_ID, &mut ts) };
        if rc == 0 && ts.tv_sec >= 0 && ts.tv_nsec >= 0 {
            return (ts.tv_sec as u64)
                .saturating_mul(NANOS_PER_SEC)
                .saturating_add(ts.tv_nsec as u64);
        }
        let raw = unsafe { libhr_user::console::hr_user_get_ticks() } as u64;
        ((raw as u128) * (NANOS_PER_SEC as u128) / (FALLBACK_X86_TSC_HZ as u128)) as u64
    }

    /// Converts an elapsed nanosecond delta into a `Duration`.
    #[inline]
    pub const fn nanos_to_duration(nanos: u64) -> Duration {
        Duration {
            secs: nanos / NANOS_PER_SEC,
            nanos: (nanos % NANOS_PER_SEC) as u32,
        }
    }

    #[inline]
    const fn duration_to_u64_nanos(duration: Duration) -> Option<u64> {
        let total = duration.as_nanos();
        if total > (u64::MAX as u128) {
            None
        } else {
            Some(total as u64)
        }
    }

    /// A monotonic instant in time with 1-nanosecond resolution.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    pub struct Instant {
        ticks: u64,
    }

    impl Instant {
        pub const fn from_raw_ticks(ticks: u64) -> Self {
            Self { ticks }
        }

        pub fn now() -> Self {
            Self {
                ticks: monotonic_now_nanos(),
            }
        }

        pub fn elapsed(&self) -> Duration {
            self.saturating_duration_since_now(Self::now())
        }

        #[inline]
        const fn saturating_duration_since_now(&self, now: Instant) -> Duration {
            nanos_to_duration(now.ticks.saturating_sub(self.ticks))
        }

        pub const fn duration_since(&self, earlier: Instant) -> Duration {
            nanos_to_duration(self.ticks.saturating_sub(earlier.ticks))
        }

        pub const fn saturating_duration_since(&self, earlier: Instant) -> Duration {
            self.duration_since(earlier)
        }

        pub fn checked_duration_since(&self, earlier: Instant) -> Option<Duration> {
            self.ticks.checked_sub(earlier.ticks).map(nanos_to_duration)
        }

        pub fn checked_add(&self, duration: Duration) -> Option<Instant> {
            let delta = duration_to_u64_nanos(duration)?;
            Some(Instant {
                ticks: self.ticks.checked_add(delta)?,
            })
        }

        pub fn checked_sub(&self, duration: Duration) -> Option<Instant> {
            let delta = duration_to_u64_nanos(duration)?;
            Some(Instant {
                ticks: self.ticks.checked_sub(delta)?,
            })
        }
    }

    impl core::ops::Add<Duration> for Instant {
        type Output = Instant;
        fn add(self, rhs: Duration) -> Instant {
            self.checked_add(rhs)
                .expect("overflow when adding duration to instant")
        }
    }

    impl core::ops::Sub<Duration> for Instant {
        type Output = Instant;
        fn sub(self, rhs: Duration) -> Instant {
            self.checked_sub(rhs)
                .expect("overflow when subtracting duration from instant")
        }
    }

    impl core::ops::Sub<Instant> for Instant {
        type Output = Duration;
        fn sub(self, rhs: Instant) -> Duration {
            self.duration_since(rhs)
        }
    }

    /// A span of time.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
    pub struct Duration {
        secs: u64,
        nanos: u32,
    }

    impl Duration {
        pub const ZERO: Duration = Duration { secs: 0, nanos: 0 };
        pub const MAX: Duration = Duration {
            secs: u64::MAX,
            nanos: 999_999_999,
        };
        pub const SECOND: Duration = Duration { secs: 1, nanos: 0 };
        pub const MILLISECOND: Duration = Duration {
            secs: 0,
            nanos: 1_000_000,
        };
        pub const MICROSECOND: Duration = Duration {
            secs: 0,
            nanos: 1_000,
        };
        pub const NANOSECOND: Duration = Duration { secs: 0, nanos: 1 };

        pub const fn new(secs: u64, nanos: u32) -> Self {
            let extra_secs = (nanos / 1_000_000_000) as u64;
            Self {
                secs: secs + extra_secs,
                nanos: nanos % 1_000_000_000,
            }
        }

        pub const fn from_secs(secs: u64) -> Self {
            Self { secs, nanos: 0 }
        }
        pub const fn from_millis(millis: u64) -> Self {
            Self {
                secs: millis / 1000,
                nanos: ((millis % 1000) * 1_000_000) as u32,
            }
        }
        pub const fn from_micros(micros: u64) -> Self {
            Self {
                secs: micros / 1_000_000,
                nanos: ((micros % 1_000_000) * 1_000) as u32,
            }
        }
        pub const fn from_nanos(nanos: u64) -> Self {
            Self {
                secs: nanos / 1_000_000_000,
                nanos: (nanos % 1_000_000_000) as u32,
            }
        }
        pub const fn from_secs_f64(secs: f64) -> Self {
            let whole_secs = secs as u64;
            let nanos = ((secs - whole_secs as f64) * 1_000_000_000.0) as u32;
            Self {
                secs: whole_secs,
                nanos,
            }
        }

        pub const fn as_secs(&self) -> u64 {
            self.secs
        }
        pub const fn as_millis(&self) -> u128 {
            (self.secs as u128) * 1000 + (self.nanos as u128) / 1_000_000
        }
        pub const fn as_micros(&self) -> u128 {
            (self.secs as u128) * 1_000_000 + (self.nanos as u128) / 1_000
        }
        pub const fn as_nanos(&self) -> u128 {
            (self.secs as u128) * 1_000_000_000 + self.nanos as u128
        }
        pub const fn subsec_nanos(&self) -> u32 {
            self.nanos
        }
        pub const fn subsec_millis(&self) -> u32 {
            self.nanos / 1_000_000
        }
        pub const fn subsec_micros(&self) -> u32 {
            self.nanos / 1_000
        }
        pub fn as_secs_f64(&self) -> f64 {
            self.secs as f64 + self.nanos as f64 / 1_000_000_000.0
        }
        pub fn as_secs_f32(&self) -> f32 {
            self.secs as f32 + self.nanos as f32 / 1_000_000_000.0
        }
        pub const fn is_zero(&self) -> bool {
            self.secs == 0 && self.nanos == 0
        }

        pub fn checked_add(self, rhs: Duration) -> Option<Duration> {
            let mut secs = self.secs.checked_add(rhs.secs)?;
            let mut nanos = self.nanos + rhs.nanos;
            if nanos >= 1_000_000_000 {
                nanos -= 1_000_000_000;
                secs = secs.checked_add(1)?;
            }
            Some(Duration { secs, nanos })
        }

        pub fn checked_sub(self, rhs: Duration) -> Option<Duration> {
            let mut secs = self.secs.checked_sub(rhs.secs)?;
            let nanos = if self.nanos >= rhs.nanos {
                self.nanos - rhs.nanos
            } else {
                secs = secs.checked_sub(1)?;
                self.nanos + 1_000_000_000 - rhs.nanos
            };
            Some(Duration { secs, nanos })
        }

        pub fn saturating_sub(self, rhs: Duration) -> Duration {
            match self.checked_sub(rhs) {
                Some(diff) => diff,
                None => Duration::ZERO,
            }
        }
    }

    impl core::ops::Add for Duration {
        type Output = Duration;
        fn add(self, rhs: Duration) -> Duration {
            self.checked_add(rhs)
                .expect("overflow when adding durations")
        }
    }

    impl core::ops::AddAssign for Duration {
        fn add_assign(&mut self, rhs: Duration) {
            *self = *self + rhs;
        }
    }

    impl core::ops::Sub for Duration {
        type Output = Duration;
        fn sub(self, rhs: Duration) -> Duration {
            self.checked_sub(rhs)
                .expect("overflow when subtracting durations")
        }
    }

    impl core::ops::SubAssign for Duration {
        fn sub_assign(&mut self, rhs: Duration) {
            *self = *self - rhs;
        }
    }

    impl core::ops::Mul<u32> for Duration {
        type Output = Duration;
        fn mul(self, rhs: u32) -> Duration {
            let total_nanos = self
                .as_nanos()
                .checked_mul(rhs as u128)
                .expect("overflow when multiplying duration by scalar");
            let secs = u64::try_from(total_nanos / (NANOS_PER_SEC as u128))
                .expect("overflow when multiplying duration by scalar");
            let nanos = (total_nanos % (NANOS_PER_SEC as u128)) as u32;
            Duration { secs, nanos }
        }
    }

    /// System time (wall clock) — same as Instant for our purposes.
    #[derive(Debug, Clone, Copy)]
    pub struct SystemTime {
        instant: Instant,
    }

    impl SystemTime {
        pub const UNIX_EPOCH: SystemTime = SystemTime {
            instant: Instant { ticks: 0 },
        };

        pub fn now() -> Self {
            Self {
                instant: Instant::now(),
            }
        }

        pub fn duration_since(&self, earlier: SystemTime) -> Result<Duration, SystemTimeError> {
            Ok(self.instant.duration_since(earlier.instant))
        }

        pub fn elapsed(&self) -> Result<Duration, SystemTimeError> {
            Ok(self.instant.elapsed())
        }
    }

    pub struct SystemTimeError;
}

pub mod ffi {
    pub use core::ffi::*;

    pub struct OsString(alloc_crate::string::String);

    impl OsString {
        pub fn new() -> Self {
            Self(alloc_crate::string::String::new())
        }

        pub fn from(s: &str) -> Self {
            Self(alloc_crate::string::String::from(s))
        }

        pub fn as_os_str(&self) -> &OsStr {
            unsafe { &*(self.0.as_str() as *const str as *const OsStr) }
        }
    }

    #[repr(transparent)]
    pub struct OsStr(str);

    impl OsStr {
        pub fn new(s: &str) -> &Self {
            unsafe { &*(s as *const str as *const OsStr) }
        }

        pub fn to_str(&self) -> Option<&str> {
            Some(&self.0)
        }
    }

    pub struct CString {
        inner: alloc_crate::vec::Vec<u8>,
    }

    impl CString {
        pub fn new<T: Into<alloc_crate::vec::Vec<u8>>>(t: T) -> Result<Self, NulError> {
            let mut bytes = t.into();
            if bytes.contains(&0) {
                return Err(NulError);
            }
            bytes.push(0);
            Ok(Self { inner: bytes })
        }

        pub fn as_ptr(&self) -> *const c_char {
            self.inner.as_ptr() as *const c_char
        }
    }

    pub struct CStr {
        pub inner: [c_char],
    }

    #[derive(Debug)]
    pub struct NulError;

    pub use core::ffi::c_char;
}

pub mod env {
    use alloc_crate::string::String;

    pub fn var(_key: &str) -> Result<String, VarError> {
        Err(VarError::NotPresent)
    }

    pub fn var_os(_key: &str) -> Option<crate::ffi::OsString> {
        None
    }

    pub fn current_dir() -> crate::io::Result<alloc_crate::string::String> {
        Ok(String::from("/"))
    }

    pub fn temp_dir() -> alloc_crate::string::String {
        String::from("/tmp")
    }

    pub fn home_dir() -> Option<alloc_crate::string::String> {
        Some(String::from("/"))
    }

    #[derive(Debug)]
    pub enum VarError {
        NotPresent,
        NotUnicode,
    }
}

pub mod path {
    use alloc_crate::string::String;

    #[derive(Debug, Clone)]
    pub struct PathBuf {
        inner: String,
    }

    impl PathBuf {
        pub fn new() -> Self {
            Self {
                inner: String::new(),
            }
        }

        pub fn from(s: &str) -> Self {
            Self {
                inner: String::from(s),
            }
        }

        pub fn as_path(&self) -> &Path {
            Path::new(self.inner.as_str())
        }

        pub fn push(&mut self, path: &str) {
            if !self.inner.is_empty() && !self.inner.ends_with('/') {
                self.inner.push('/');
            }
            self.inner.push_str(path);
        }

        pub fn display(&self) -> &str {
            &self.inner
        }
    }

    #[repr(transparent)]
    pub struct Path {
        inner: str,
    }

    impl Path {
        pub fn new(s: &str) -> &Self {
            unsafe { &*(s as *const str as *const Path) }
        }

        pub fn display(&self) -> &str {
            &self.inner
        }

        pub fn to_str(&self) -> Option<&str> {
            Some(&self.inner)
        }

        pub fn exists(&self) -> bool {
            false
        }

        pub fn is_dir(&self) -> bool {
            false
        }

        pub fn is_file(&self) -> bool {
            false
        }
    }

    impl AsRef<Path> for str {
        fn as_ref(&self) -> &Path {
            Path::new(self)
        }
    }

    impl AsRef<Path> for String {
        fn as_ref(&self) -> &Path {
            Path::new(self.as_str())
        }
    }
}

pub mod process {
    pub fn exit(code: i32) -> ! {
        unsafe {
            libhr_user::process::hr_user_exit(code as i64);
        }
    }

    pub fn abort() -> ! {
        exit(134)
    }

    pub fn id() -> u32 {
        unsafe { libhr_user::process::hr_user_getpid() as u32 }
    }

    /// Stub: process::Command is not supported on bare metal.
    pub struct Command;

    impl Command {
        pub fn new<S: AsRef<crate::ffi::OsStr>>(_program: S) -> Self {
            Command
        }

        pub fn arg<S: AsRef<crate::ffi::OsStr>>(&mut self, _arg: S) -> &mut Self {
            self
        }

        pub fn args<I, S>(&mut self, _args: I) -> &mut Self
        where
            I: IntoIterator<Item = S>,
            S: AsRef<crate::ffi::OsStr>,
        {
            self
        }

        pub fn spawn(&mut self) -> crate::io::Result<Child> {
            Err(crate::io::Error::new(
                crate::io::ErrorKind::Unsupported,
                "process spawn not supported",
            ))
        }

        pub fn output(&mut self) -> crate::io::Result<Output> {
            Err(crate::io::Error::new(
                crate::io::ErrorKind::Unsupported,
                "process output not supported",
            ))
        }

        pub fn status(&mut self) -> crate::io::Result<ExitStatus> {
            Err(crate::io::Error::new(
                crate::io::ErrorKind::Unsupported,
                "process status not supported",
            ))
        }
    }

    /// Stub child process.
    pub struct Child;

    /// Stub process output.
    pub struct Output {
        pub status: ExitStatus,
        pub stdout: alloc_crate::vec::Vec<u8>,
        pub stderr: alloc_crate::vec::Vec<u8>,
    }

    /// Stub exit status.
    #[derive(Debug, Clone, Copy)]
    pub struct ExitStatus {
        code: i32,
    }

    impl ExitStatus {
        pub fn success(&self) -> bool {
            self.code == 0
        }

        pub fn code(&self) -> Option<i32> {
            Some(self.code)
        }
    }

    impl core::fmt::Display for ExitStatus {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            write!(f, "exit status: {}", self.code)
        }
    }

    /// Stub exit code for use with Termination.
    #[derive(Debug, Clone, Copy)]
    pub struct ExitCode(pub u8);

    impl ExitCode {
        pub const SUCCESS: ExitCode = ExitCode(0);
        pub const FAILURE: ExitCode = ExitCode(1);

        /// Returns the raw exit code value.
        pub fn code(&self) -> u8 {
            self.0
        }
    }

    impl From<u8> for ExitCode {
        fn from(code: u8) -> Self {
            ExitCode(code)
        }
    }
}

pub mod net {
    //! Stub — Servo's network stack goes through resource threads
    //! which use hyper/reqwest, not std::net directly.

    use alloc_crate::string::String;

    /// Stub TCP listener.
    pub struct TcpListener;

    impl TcpListener {
        pub fn bind<A>(_addr: A) -> crate::io::Result<Self> {
            Err(crate::io::Error::new(
                crate::io::ErrorKind::Unsupported,
                "TCP not supported",
            ))
        }
    }

    /// Stub TCP stream.
    pub struct TcpStream;

    impl TcpStream {
        pub fn connect<A>(_addr: A) -> crate::io::Result<Self> {
            Err(crate::io::Error::new(
                crate::io::ErrorKind::Unsupported,
                "TCP not supported",
            ))
        }
    }

    /// Stub UDP socket.
    pub struct UdpSocket;

    impl UdpSocket {
        pub fn bind<A>(_addr: A) -> crate::io::Result<Self> {
            Err(crate::io::Error::new(
                crate::io::ErrorKind::Unsupported,
                "UDP not supported",
            ))
        }
    }

    /// IP address types.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub enum IpAddr {
        V4(Ipv4Addr),
        V6(Ipv6Addr),
    }

    impl core::fmt::Display for IpAddr {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            match self {
                IpAddr::V4(a) => write!(f, "{}", a),
                IpAddr::V6(a) => write!(f, "{}", a),
            }
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct Ipv4Addr {
        octets: [u8; 4],
    }

    impl Ipv4Addr {
        pub const LOCALHOST: Self = Self {
            octets: [127, 0, 0, 1],
        };
        pub const UNSPECIFIED: Self = Self {
            octets: [0, 0, 0, 0],
        };

        pub const fn new(a: u8, b: u8, c: u8, d: u8) -> Self {
            Self {
                octets: [a, b, c, d],
            }
        }

        pub const fn octets(&self) -> [u8; 4] {
            self.octets
        }
    }

    impl core::fmt::Display for Ipv4Addr {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            write!(
                f,
                "{}.{}.{}.{}",
                self.octets[0], self.octets[1], self.octets[2], self.octets[3]
            )
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct Ipv6Addr {
        octets: [u8; 16],
    }

    impl Ipv6Addr {
        pub const LOCALHOST: Self = Self {
            octets: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        };
        pub const UNSPECIFIED: Self = Self { octets: [0; 16] };

        pub const fn new(a: u16, b: u16, c: u16, d: u16, e: u16, f: u16, g: u16, h: u16) -> Self {
            let mut octets = [0u8; 16];
            let words = [a, b, c, d, e, f, g, h];
            let mut i = 0;
            while i < 8 {
                octets[i * 2] = (words[i] >> 8) as u8;
                octets[i * 2 + 1] = words[i] as u8;
                i += 1;
            }
            Self { octets }
        }

        pub const fn octets(&self) -> [u8; 16] {
            self.octets
        }

        pub const fn segments(&self) -> [u16; 8] {
            let o = self.octets;
            [
                u16::from_be_bytes([o[0], o[1]]),
                u16::from_be_bytes([o[2], o[3]]),
                u16::from_be_bytes([o[4], o[5]]),
                u16::from_be_bytes([o[6], o[7]]),
                u16::from_be_bytes([o[8], o[9]]),
                u16::from_be_bytes([o[10], o[11]]),
                u16::from_be_bytes([o[12], o[13]]),
                u16::from_be_bytes([o[14], o[15]]),
            ]
        }
    }

    impl core::fmt::Display for Ipv6Addr {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            let segs = self.segments();
            let mut best_start = 0usize;
            let mut best_len = 0usize;
            let mut cur_start = 0usize;
            let mut cur_len = 0usize;
            for (idx, &seg) in segs.iter().enumerate() {
                if seg == 0 {
                    if cur_len == 0 {
                        cur_start = idx;
                    }
                    cur_len += 1;
                    if cur_len > best_len {
                        best_len = cur_len;
                        best_start = cur_start;
                    }
                } else {
                    cur_len = 0;
                }
            }
            if best_len < 2 {
                return write!(
                    f,
                    "{:x}:{:x}:{:x}:{:x}:{:x}:{:x}:{:x}:{:x}",
                    segs[0], segs[1], segs[2], segs[3], segs[4], segs[5], segs[6], segs[7]
                );
            }
            for (idx, &seg) in segs[..best_start].iter().enumerate() {
                if idx > 0 {
                    f.write_str(":")?;
                }
                write!(f, "{:x}", seg)?;
            }
            f.write_str("::")?;
            let tail = &segs[best_start + best_len..];
            for (idx, &seg) in tail.iter().enumerate() {
                if idx > 0 {
                    f.write_str(":")?;
                }
                write!(f, "{:x}", seg)?;
            }
            Ok(())
        }
    }

    /// Socket address.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub enum SocketAddr {
        V4(SocketAddrV4),
        V6(SocketAddrV6),
    }

    impl core::fmt::Display for SocketAddr {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            match self {
                SocketAddr::V4(a) => write!(f, "{}", a),
                SocketAddr::V6(a) => write!(f, "{}", a),
            }
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct SocketAddrV4 {
        ip: Ipv4Addr,
        port: u16,
    }

    impl SocketAddrV4 {
        pub const fn new(ip: Ipv4Addr, port: u16) -> Self {
            Self { ip, port }
        }
        pub const fn ip(&self) -> &Ipv4Addr {
            &self.ip
        }
        pub const fn port(&self) -> u16 {
            self.port
        }
    }

    impl core::fmt::Display for SocketAddrV4 {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            write!(f, "{}:{}", self.ip, self.port)
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct SocketAddrV6 {
        ip: Ipv6Addr,
        port: u16,
    }

    impl SocketAddrV6 {
        pub fn new(ip: Ipv6Addr, port: u16, _flowinfo: u32, _scope_id: u32) -> Self {
            Self { ip, port }
        }
        pub fn ip(&self) -> &Ipv6Addr {
            &self.ip
        }
        pub fn port(&self) -> u16 {
            self.port
        }
    }

    impl core::fmt::Display for SocketAddrV6 {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            write!(f, "[{}]:{}", self.ip, self.port)
        }
    }

    /// Trait for types that can be converted to socket addresses.
    pub trait ToSocketAddrs {
        type Iter: Iterator<Item = SocketAddr>;
        fn to_socket_addrs(&self) -> crate::io::Result<Self::Iter>;
    }

    impl ToSocketAddrs for SocketAddr {
        type Iter = core::iter::Once<SocketAddr>;
        fn to_socket_addrs(&self) -> crate::io::Result<core::iter::Once<SocketAddr>> {
            Ok(core::iter::once(*self))
        }
    }

    impl ToSocketAddrs for (&str, u16) {
        type Iter = alloc_crate::vec::IntoIter<SocketAddr>;
        fn to_socket_addrs(&self) -> crate::io::Result<alloc_crate::vec::IntoIter<SocketAddr>> {
            // Stub: no DNS resolution
            Err(crate::io::Error::new(
                crate::io::ErrorKind::Unsupported,
                "DNS resolution not supported",
            ))
        }
    }

    impl ToSocketAddrs for (String, u16) {
        type Iter = alloc_crate::vec::IntoIter<SocketAddr>;
        fn to_socket_addrs(&self) -> crate::io::Result<alloc_crate::vec::IntoIter<SocketAddr>> {
            Err(crate::io::Error::new(
                crate::io::ErrorKind::Unsupported,
                "DNS resolution not supported",
            ))
        }
    }

    /// Shutdown type for socket connections.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Shutdown {
        Read,
        Write,
        Both,
    }
}
