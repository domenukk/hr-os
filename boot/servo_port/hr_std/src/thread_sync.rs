//! Threading and synchronization primitives for HR-OS `std` shim.

extern crate alloc as alloc_crate;

pub mod thread {
    use alloc_crate::{boxed::Box, string::String, sync::Arc};

    pub struct JoinHandle<T> {
        tid: i64,
        result: Arc<spin::Mutex<Option<T>>>,
    }

    impl<T> JoinHandle<T> {
        pub fn join(self) -> Result<T, Box<dyn core::any::Any + Send>> {
            unsafe {
                libhr_user::thread::hr_user_thread_join(self.tid);
            }
            match self.result.lock().take() {
                Some(val) => Ok(val),
                None => Err(Box::new("thread terminated without storing return value")),
            }
        }
    }

    pub struct Builder {
        name: Option<String>,
        stack_size: Option<usize>,
    }

    impl Default for Builder {
        fn default() -> Self {
            Self::new()
        }
    }

    impl Builder {
        pub fn new() -> Self {
            Self {
                name: None,
                stack_size: None,
            }
        }

        pub fn name(mut self, name: String) -> Self {
            self.name = Some(name);
            self
        }

        pub fn stack_size(mut self, size: usize) -> Self {
            self.stack_size = Some(size);
            self
        }

        pub fn spawn<F, T>(self, f: F) -> crate::io::Result<JoinHandle<T>>
        where
            F: FnOnce() -> T + Send + 'static,
            T: Send + 'static,
        {
            core::hint::black_box((self.name.as_deref(), self.stack_size));
            let result: Arc<spin::Mutex<Option<T>>> = Arc::new(spin::Mutex::new(None));
            let result_slot = Arc::clone(&result);
            let tid = libhr_user::thread::spawn(move || {
                let val = f();
                *result_slot.lock() = Some(val);
            });
            if tid < 0 {
                Err(crate::io::Error::from_raw_os_error(tid as i32))
            } else {
                Ok(JoinHandle { tid, result })
            }
        }
    }

    /// Spawn a new thread.
    pub fn spawn<F, T>(f: F) -> JoinHandle<T>
    where
        F: FnOnce() -> T + Send + 'static,
        T: Send + 'static,
    {
        Builder::new().spawn(f).expect("failed to spawn thread")
    }

    /// Yield execution to the scheduler.
    pub fn yield_now() {
        unsafe {
            libhr_user::process::hr_user_yield();
        }
    }

    /// Sleep for a duration (approximate, uses cooperative yield).
    pub fn sleep(dur: crate::time::Duration) {
        let start = crate::time::Instant::now();
        while start.elapsed() < dur {
            yield_now();
        }
    }

    pub fn current() -> Thread {
        Thread {
            id: unsafe { libhr_user::process::hr_user_getpid() },
        }
    }

    /// Cooperatively give up a timeslice to the OS scheduler.
    pub fn park() {
        yield_now();
    }

    /// Unpark (wake up) this thread. No-op in our cooperative scheduler.
    pub fn unpark() {}

    /// Unique identifier for a thread.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct ThreadId(u64);

    pub struct Thread {
        id: i64,
    }

    impl Thread {
        pub fn id(&self) -> ThreadId {
            ThreadId(self.id as u64)
        }

        pub fn name(&self) -> Option<&str> {
            None
        }

        pub fn unpark(&self) {
            // No-op for cooperative scheduling
        }
    }

    /// Available parallelism (returns 1 for bare-metal).
    pub fn available_parallelism() -> crate::io::Result<core::num::NonZero<usize>> {
        Ok(unsafe { core::num::NonZero::new_unchecked(1) })
    }

    /// Thread-local storage key.
    pub struct LocalKey<T: 'static> {
        _phantom: core::marker::PhantomData<T>,
    }

    impl<T: 'static> LocalKey<T> {
        pub fn with<F, R>(&'static self, _f: F) -> R
        where
            F: FnOnce(&T) -> R,
        {
            crate::process::abort()
        }
    }
}

pub mod sync {
    pub use core::sync::atomic;

    pub use alloc_crate::sync::Arc;

    /// Mutex backed by spinlock primitives.
    pub struct Mutex<T: ?Sized> {
        inner: spin::Mutex<T>,
    }

    impl<T> Mutex<T> {
        pub const fn new(t: T) -> Self {
            Mutex {
                inner: spin::Mutex::new(t),
            }
        }

        pub fn into_inner(self) -> Result<T, PoisonError<T>> {
            Ok(self.inner.into_inner())
        }
    }

    impl<T: ?Sized> Mutex<T> {
        pub fn lock(&self) -> Result<MutexGuard<'_, T>, PoisonError<MutexGuard<'_, T>>> {
            Ok(MutexGuard {
                lock: &self.inner,
                guard: self.inner.lock(),
            })
        }

        pub fn try_lock(&self) -> Result<MutexGuard<'_, T>, TryLockError<MutexGuard<'_, T>>> {
            match self.inner.try_lock() {
                Some(guard) => Ok(MutexGuard {
                    lock: &self.inner,
                    guard,
                }),
                None => Err(TryLockError::WouldBlock),
            }
        }

        pub fn get_mut(&mut self) -> Result<&mut T, PoisonError<&mut T>> {
            Ok(self.inner.get_mut())
        }
    }

    impl<T: Default> Default for Mutex<T> {
        fn default() -> Self {
            Self::new(T::default())
        }
    }

    unsafe impl<T: ?Sized + Send> Send for Mutex<T> {}
    unsafe impl<T: ?Sized + Send> Sync for Mutex<T> {}

    pub struct MutexGuard<'a, T: ?Sized> {
        lock: &'a spin::Mutex<T>,
        guard: spin::MutexGuard<'a, T>,
    }

    impl<'a, T: ?Sized> core::ops::Deref for MutexGuard<'a, T> {
        type Target = T;
        fn deref(&self) -> &T {
            &self.guard
        }
    }

    impl<'a, T: ?Sized> core::ops::DerefMut for MutexGuard<'a, T> {
        fn deref_mut(&mut self) -> &mut T {
            &mut self.guard
        }
    }

    /// RwLock using spin-based implementation.
    pub struct RwLock<T: ?Sized> {
        inner: spin::RwLock<T>,
    }

    impl<T> RwLock<T> {
        pub const fn new(t: T) -> Self {
            RwLock {
                inner: spin::RwLock::new(t),
            }
        }
    }

    impl<T: ?Sized> RwLock<T> {
        pub fn read(&self) -> Result<RwLockReadGuard<'_, T>, PoisonError<RwLockReadGuard<'_, T>>> {
            Ok(RwLockReadGuard {
                guard: self.inner.read(),
            })
        }

        pub fn write(
            &self,
        ) -> Result<RwLockWriteGuard<'_, T>, PoisonError<RwLockWriteGuard<'_, T>>> {
            Ok(RwLockWriteGuard {
                guard: self.inner.write(),
            })
        }
    }

    impl<T: Default> Default for RwLock<T> {
        fn default() -> Self {
            Self::new(T::default())
        }
    }

    unsafe impl<T: ?Sized + Send> Send for RwLock<T> {}
    unsafe impl<T: ?Sized + Send + Sync> Sync for RwLock<T> {}

    pub struct RwLockReadGuard<'a, T: ?Sized> {
        guard: spin::RwLockReadGuard<'a, T>,
    }

    impl<'a, T: ?Sized> core::ops::Deref for RwLockReadGuard<'a, T> {
        type Target = T;
        fn deref(&self) -> &T {
            &self.guard
        }
    }

    pub struct RwLockWriteGuard<'a, T: ?Sized> {
        guard: spin::RwLockWriteGuard<'a, T>,
    }

    impl<'a, T: ?Sized> core::ops::Deref for RwLockWriteGuard<'a, T> {
        type Target = T;
        fn deref(&self) -> &T {
            &self.guard
        }
    }

    impl<'a, T: ?Sized> core::ops::DerefMut for RwLockWriteGuard<'a, T> {
        fn deref_mut(&mut self) -> &mut T {
            &mut self.guard
        }
    }

    /// Condvar (condition variable) backed by atomic notification sequence counter.
    pub struct Condvar {
        seq: core::sync::atomic::AtomicUsize,
    }

    impl Default for Condvar {
        fn default() -> Self {
            Self::new()
        }
    }

    impl Condvar {
        pub const fn new() -> Self {
            Self {
                seq: core::sync::atomic::AtomicUsize::new(0),
            }
        }

        pub fn wait<'a, T>(
            &self,
            guard: MutexGuard<'a, T>,
        ) -> Result<MutexGuard<'a, T>, PoisonError<MutexGuard<'a, T>>> {
            let lock = guard.lock;
            let start_seq = self.seq.load(core::sync::atomic::Ordering::Acquire);
            drop(guard);
            while self.seq.load(core::sync::atomic::Ordering::Acquire) == start_seq {
                crate::thread::yield_now();
            }
            Ok(MutexGuard {
                lock,
                guard: lock.lock(),
            })
        }

        pub fn wait_timeout<'a, T>(
            &self,
            guard: MutexGuard<'a, T>,
            dur: crate::time::Duration,
        ) -> Result<
            (MutexGuard<'a, T>, WaitTimeoutResult),
            PoisonError<(MutexGuard<'a, T>, WaitTimeoutResult)>,
        > {
            let start = crate::time::Instant::now();
            let lock = guard.lock;
            let start_seq = self.seq.load(core::sync::atomic::Ordering::Acquire);
            drop(guard);
            let mut notified = false;
            while start.elapsed() < dur {
                if self.seq.load(core::sync::atomic::Ordering::Acquire) != start_seq {
                    notified = true;
                    break;
                }
                crate::thread::yield_now();
            }
            let reacquired = MutexGuard {
                lock,
                guard: lock.lock(),
            };
            Ok((
                reacquired,
                WaitTimeoutResult {
                    timed_out: !notified,
                },
            ))
        }

        pub fn wait_while<'a, T, F>(
            &self,
            mut guard: MutexGuard<'a, T>,
            mut condition: F,
        ) -> Result<MutexGuard<'a, T>, PoisonError<MutexGuard<'a, T>>>
        where
            F: FnMut(&mut T) -> bool,
        {
            while condition(&mut *guard) {
                guard = self.wait(guard)?;
            }
            Ok(guard)
        }

        pub fn notify_one(&self) {
            self.seq.fetch_add(1, core::sync::atomic::Ordering::AcqRel);
        }

        pub fn notify_all(&self) {
            self.seq.fetch_add(1, core::sync::atomic::Ordering::AcqRel);
        }
    }

    /// Result of a timed wait on a condition variable.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct WaitTimeoutResult {
        timed_out: bool,
    }

    impl WaitTimeoutResult {
        pub fn timed_out(&self) -> bool {
            self.timed_out
        }
    }

    /// Once — run initialization exactly once.
    pub struct Once {
        state: core::sync::atomic::AtomicU8,
    }

    impl Default for Once {
        fn default() -> Self {
            Self::new()
        }
    }

    impl Once {
        pub const fn new() -> Self {
            Self {
                state: core::sync::atomic::AtomicU8::new(0),
            }
        }

        pub fn call_once<F: FnOnce()>(&self, f: F) {
            use core::sync::atomic::Ordering;
            match self
                .state
                .compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed)
            {
                Ok(_) => {
                    f();
                    self.state.store(2, Ordering::Release);
                }
                Err(_observed) => {
                    while self.state.load(Ordering::Acquire) != 2 {
                        core::hint::spin_loop();
                    }
                }
            }
        }
    }

    /// Barrier — threads wait until all have arrived, using a monotonic generation counter
    /// so back-to-back reusable barrier cycles never mix generations.
    pub struct Barrier {
        count: usize,
        state: spin::Mutex<(usize, usize)>,
    }

    impl Barrier {
        pub fn new(n: usize) -> Self {
            Self {
                count: n.max(1),
                state: spin::Mutex::new((0, 0)),
            }
        }

        pub fn wait(&self) -> BarrierWaitResult {
            let local_gen = {
                let mut st = self.state.lock();
                let gen_id = st.0;
                st.1 += 1;
                if st.1 >= self.count {
                    st.0 = st.0.wrapping_add(1);
                    st.1 = 0;
                    return BarrierWaitResult { is_leader: true };
                }
                gen_id
            };
            while self.state.lock().0 == local_gen {
                crate::thread::yield_now();
            }
            BarrierWaitResult { is_leader: false }
        }
    }

    pub struct BarrierWaitResult {
        is_leader: bool,
    }

    impl BarrierWaitResult {
        pub fn is_leader(&self) -> bool {
            self.is_leader
        }
    }

    pub struct PoisonError<T> {
        guard: T,
    }

    impl<T> core::fmt::Debug for PoisonError<T> {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.debug_struct("PoisonError").finish_non_exhaustive()
        }
    }

    impl<T> PoisonError<T> {
        pub fn new(guard: T) -> Self {
            Self { guard }
        }

        pub fn into_inner(self) -> T {
            self.guard
        }

        pub fn get_ref(&self) -> &T {
            &self.guard
        }

        pub fn get_mut(&mut self) -> &mut T {
            &mut self.guard
        }
    }

    impl<T> core::fmt::Display for PoisonError<T> {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            write!(f, "poisoned lock: another task failed inside")
        }
    }

    impl<T> crate::error::Error for PoisonError<T> {}

    pub enum TryLockError<T> {
        Poisoned(PoisonError<T>),
        WouldBlock,
    }

    impl<T> core::fmt::Debug for TryLockError<T> {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            match self {
                TryLockError::Poisoned(_) => f.debug_tuple("Poisoned").finish(),
                TryLockError::WouldBlock => f.write_str("WouldBlock"),
            }
        }
    }

    impl<T> core::fmt::Display for TryLockError<T> {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            match self {
                TryLockError::Poisoned(_) => write!(f, "poisoned lock: another task failed inside"),
                TryLockError::WouldBlock => {
                    write!(f, "try_lock failed because the operation would block")
                }
            }
        }
    }

    impl<T> crate::error::Error for TryLockError<T> {}

    pub use core::sync::atomic::{
        AtomicBool, AtomicI32, AtomicI64, AtomicU32, AtomicU64, AtomicUsize, Ordering,
    };

    /// Weak alias for alloc::sync::Weak
    pub use alloc_crate::sync::Weak;

    /// mpsc channels (basic multi-producer single-consumer)
    pub mod mpsc {
        use alloc_crate::{collections::VecDeque, sync::Arc};

        struct Inner<T> {
            queue: spin::Mutex<VecDeque<T>>,
            bound: Option<usize>,
            rendezvous_delivered: core::sync::atomic::AtomicUsize,
            senders: core::sync::atomic::AtomicUsize,
            closed: core::sync::atomic::AtomicBool,
        }

        pub struct Sender<T> {
            inner: Arc<Inner<T>>,
        }

        impl<T> Clone for Sender<T> {
            fn clone(&self) -> Self {
                self.inner
                    .senders
                    .fetch_add(1, core::sync::atomic::Ordering::AcqRel);
                Sender {
                    inner: self.inner.clone(),
                }
            }
        }

        impl<T> Drop for Sender<T> {
            fn drop(&mut self) {
                if self
                    .inner
                    .senders
                    .fetch_sub(1, core::sync::atomic::Ordering::AcqRel)
                    == 1
                {
                    self.inner
                        .closed
                        .store(true, core::sync::atomic::Ordering::Release);
                }
            }
        }

        impl<T> Sender<T> {
            pub fn send(&self, t: T) -> Result<(), SendError<T>> {
                if self
                    .inner
                    .closed
                    .load(core::sync::atomic::Ordering::Acquire)
                {
                    return Err(SendError(t));
                }
                self.inner.queue.lock().push_back(t);
                Ok(())
            }
        }

        pub struct Receiver<T> {
            inner: Arc<Inner<T>>,
        }

        impl<T> Receiver<T> {
            pub fn recv(&self) -> Result<T, RecvError> {
                loop {
                    if let Some(val) = self.inner.queue.lock().pop_front() {
                        if self.inner.bound == Some(0) {
                            self.inner
                                .rendezvous_delivered
                                .fetch_add(1, core::sync::atomic::Ordering::AcqRel);
                        }
                        return Ok(val);
                    }
                    if self
                        .inner
                        .closed
                        .load(core::sync::atomic::Ordering::Acquire)
                    {
                        return Err(RecvError);
                    }
                    crate::thread::yield_now();
                }
            }

            pub fn try_recv(&self) -> Result<T, TryRecvError> {
                match self.inner.queue.lock().pop_front() {
                    Some(val) => {
                        if self.inner.bound == Some(0) {
                            self.inner
                                .rendezvous_delivered
                                .fetch_add(1, core::sync::atomic::Ordering::AcqRel);
                        }
                        Ok(val)
                    }
                    None => {
                        if self
                            .inner
                            .closed
                            .load(core::sync::atomic::Ordering::Acquire)
                        {
                            Err(TryRecvError::Disconnected)
                        } else {
                            Err(TryRecvError::Empty)
                        }
                    }
                }
            }
        }

        impl<T> Drop for Receiver<T> {
            fn drop(&mut self) {
                self.inner
                    .closed
                    .store(true, core::sync::atomic::Ordering::Release);
            }
        }

        pub fn channel<T>() -> (Sender<T>, Receiver<T>) {
            let inner = Arc::new(Inner {
                queue: spin::Mutex::new(VecDeque::new()),
                bound: None,
                rendezvous_delivered: core::sync::atomic::AtomicUsize::new(0),
                senders: core::sync::atomic::AtomicUsize::new(1),
                closed: core::sync::atomic::AtomicBool::new(false),
            });
            (
                Sender {
                    inner: inner.clone(),
                },
                Receiver { inner },
            )
        }

        /// Bounded synchronous channel enforcing `bound` in `send` and `try_send`.
        pub fn sync_channel<T>(bound: usize) -> (SyncSender<T>, Receiver<T>) {
            let inner = Arc::new(Inner {
                queue: spin::Mutex::new(VecDeque::with_capacity(bound.max(1))),
                bound: Some(bound),
                rendezvous_delivered: core::sync::atomic::AtomicUsize::new(0),
                senders: core::sync::atomic::AtomicUsize::new(1),
                closed: core::sync::atomic::AtomicBool::new(false),
            });
            (
                SyncSender {
                    inner: inner.clone(),
                },
                Receiver { inner },
            )
        }

        /// Synchronous sender for bounded channels.
        pub struct SyncSender<T> {
            inner: Arc<Inner<T>>,
        }

        impl<T> Clone for SyncSender<T> {
            fn clone(&self) -> Self {
                self.inner
                    .senders
                    .fetch_add(1, core::sync::atomic::Ordering::AcqRel);
                SyncSender {
                    inner: self.inner.clone(),
                }
            }
        }

        impl<T> Drop for SyncSender<T> {
            fn drop(&mut self) {
                if self
                    .inner
                    .senders
                    .fetch_sub(1, core::sync::atomic::Ordering::AcqRel)
                    == 1
                {
                    self.inner
                        .closed
                        .store(true, core::sync::atomic::Ordering::Release);
                }
            }
        }

        impl<T> SyncSender<T> {
            pub fn send(&self, mut t: T) -> Result<(), SendError<T>> {
                let cap = match self.inner.bound {
                    Some(bound) => bound,
                    None => usize::MAX,
                };
                if cap == 0 {
                    loop {
                        if self
                            .inner
                            .closed
                            .load(core::sync::atomic::Ordering::Acquire)
                        {
                            return Err(SendError(t));
                        }
                        let mut q = self.inner.queue.lock();
                        if q.is_empty() {
                            let ack_before = self
                                .inner
                                .rendezvous_delivered
                                .load(core::sync::atomic::Ordering::Acquire);
                            q.push_back(t);
                            drop(q);
                            while self
                                .inner
                                .rendezvous_delivered
                                .load(core::sync::atomic::Ordering::Acquire)
                                == ack_before
                                && !self
                                    .inner
                                    .closed
                                    .load(core::sync::atomic::Ordering::Acquire)
                            {
                                crate::thread::yield_now();
                            }
                            return Ok(());
                        }
                        drop(q);
                        crate::thread::yield_now();
                    }
                }

                loop {
                    match self.try_send(t) {
                        Ok(()) => return Ok(()),
                        Err(TrySendError::Disconnected(val)) => return Err(SendError(val)),
                        Err(TrySendError::Full(val)) => {
                            t = val;
                            crate::thread::yield_now();
                        }
                    }
                }
            }

            pub fn try_send(&self, t: T) -> Result<(), TrySendError<T>> {
                if self
                    .inner
                    .closed
                    .load(core::sync::atomic::Ordering::Acquire)
                {
                    return Err(TrySendError::Disconnected(t));
                }
                let cap = match self.inner.bound {
                    Some(bound) => bound,
                    None => usize::MAX,
                };
                if cap == 0 {
                    return Err(TrySendError::Full(t));
                }
                let mut q = self.inner.queue.lock();
                if q.len() >= cap {
                    return Err(TrySendError::Full(t));
                }
                q.push_back(t);
                Ok(())
            }
        }

        #[derive(Debug)]
        pub struct SendError<T>(pub T);

        impl<T> core::fmt::Display for SendError<T> {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                write!(f, "sending on a closed channel")
            }
        }

        #[derive(Debug)]
        pub struct RecvError;

        impl core::fmt::Display for RecvError {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                write!(f, "receiving on a closed channel")
            }
        }

        #[derive(Debug)]
        pub enum TryRecvError {
            Empty,
            Disconnected,
        }

        impl core::fmt::Display for TryRecvError {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                match self {
                    TryRecvError::Empty => write!(f, "channel is empty"),
                    TryRecvError::Disconnected => write!(f, "channel is disconnected"),
                }
            }
        }

        #[derive(Debug)]
        pub enum TrySendError<T> {
            Full(T),
            Disconnected(T),
        }

        impl<T> core::fmt::Display for TrySendError<T> {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                match self {
                    TrySendError::Full(_) => write!(f, "channel is full"),
                    TrySendError::Disconnected(_) => write!(f, "channel is disconnected"),
                }
            }
        }

        /// Receiver iterator.
        pub struct IntoIter<T> {
            rx: Receiver<T>,
        }

        impl<T> Iterator for IntoIter<T> {
            type Item = T;
            fn next(&mut self) -> Option<T> {
                match self.rx.recv() {
                    Ok(item) => Some(item),
                    Err(RecvError) => None,
                }
            }
        }

        impl<T> IntoIterator for Receiver<T> {
            type Item = T;
            type IntoIter = IntoIter<T>;
            fn into_iter(self) -> IntoIter<T> {
                IntoIter { rx: self }
            }
        }
    }
}
