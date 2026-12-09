//! Unit and multi-threaded stress tests for `libc_stubs::pthread` scheduler, stacks,
//! TLS, `PthreadMutex`, `PthreadRwlock`, `PthreadCond`, `PthreadBarrier`, and `PosixSem`.

use super::*;

#[test]
fn test_atomic_tid_allocation() {
    let _guard = crate::test_mocks::lock_test();
    let tid1 = NEXT_THREAD_ID.fetch_add(1, Ordering::SeqCst);
    let tid2 = NEXT_THREAD_ID.fetch_add(1, Ordering::SeqCst);
    assert_ne!(tid1, tid2);
    assert_eq!(tid2, tid1 + 1);
}

#[test]
fn test_slot_verification() {
    let _guard = crate::test_mocks::lock_test();
    unsafe {
        extern "C" fn dummy_routine(_arg: *mut u8) -> *mut u8 {
            core::ptr::null_mut()
        }
        for s in 1..MAX_THREADS {
            set_slot_state(s, THREAD_STATE_READY);
        }
        NEXT_THREAD_ID.store(3, Ordering::SeqCst);
        let mut thread: PthreadT = 0;
        let ret_full = pthread_create(
            &mut thread,
            core::ptr::null(),
            dummy_routine,
            core::ptr::null_mut(),
        );
        assert_eq!(ret_full, EAGAIN);
        for s in 1..MAX_THREADS {
            set_slot_state(s, THREAD_STATE_EMPTY);
        }
    }
}

#[test]
fn test_blocked_thread_preserved_and_slot_recycled_across_100_spawns() {
    let _guard = crate::test_mocks::lock_test();
    extern "C" fn noop_worker(_arg: *mut u8) -> *mut u8 {
        core::ptr::null_mut()
    }
    unsafe {
        for (s, wchan) in WCHAN_TABLE.0.iter().enumerate().skip(1) {
            set_slot_state(s, THREAD_STATE_EMPTY);
            wchan.store(0, Ordering::Release);
        }
        let sentinel_arg = 0xDEAD_BEEFusize as *mut u8;
        TCB[2].arg = sentinel_arg;
        prepare_slot_wait(2, 0xCAFE_0002);
        assert_eq!(hr_has_runnable_threads(), 0);

        NEXT_THREAD_ID.store(46, Ordering::SeqCst);
        for iter in 0..100 {
            let mut th: PthreadT = 0;
            let rc = pthread_create(
                &mut th,
                core::ptr::null(),
                noop_worker,
                core::ptr::null_mut(),
            );
            assert_eq!(
                rc, 0,
                "pthread_create must recycle free/finished slots on iter {iter}"
            );
            assert_eq!(hr_has_runnable_threads(), 1);
            let assigned_slot = th % MAX_THREADS;
            assert_ne!(
                assigned_slot, 0,
                "main thread slot 0 must never be assigned"
            );
            assert_ne!(
                assigned_slot, 2,
                "Blocked thread in slot 2 must never be overwritten"
            );
            assert_eq!(TCB[2].state.load(Ordering::Acquire), THREAD_STATE_BLOCKED);
            assert_eq!(TCB[2].arg, sentinel_arg);
            // Unjoined FINISHED slots are preserved until pthread_join or pthread_detach reaps them.
            set_slot_state(assigned_slot, THREAD_STATE_FINISHED);
            assert_eq!(hr_has_runnable_threads(), 0);
            assert_eq!(pthread_join(th, core::ptr::null_mut()), 0);
            assert_eq!(
                TCB[assigned_slot].state.load(Ordering::Acquire),
                THREAD_STATE_EMPTY
            );
        }
        wake_channel_one(0xCAFE_0002);
        assert_eq!(TCB[2].state.load(Ordering::Acquire), THREAD_STATE_READY);
        assert_eq!(hr_has_runnable_threads(), 1);
        set_slot_state(2, THREAD_STATE_EMPTY);
        assert_eq!(hr_has_runnable_threads(), 0);
    }
}

#[test]
fn test_hr_has_runnable_threads_distinguishes_cpu_bound_vs_sleeping_workers() {
    let _guard = crate::test_mocks::lock_test();
    unsafe {
        for s in 1..MAX_THREADS {
            set_slot_state(s, THREAD_STATE_EMPTY);
        }
        assert_eq!(hr_has_runnable_threads(), 0);

        set_slot_state(4, THREAD_STATE_READY);
        SLEEPING_MASK.fetch_or(1u64 << 4, Ordering::Release);
        assert_eq!(hr_has_runnable_threads(), 0);

        set_slot_state(3, THREAD_STATE_READY);
        assert_eq!(hr_has_runnable_threads(), 1);

        set_slot_state(3, THREAD_STATE_FINISHED);
        assert_eq!(hr_has_runnable_threads(), 0);

        SLEEPING_MASK.fetch_and(!(1u64 << 4), Ordering::Release);
        assert_eq!(hr_has_runnable_threads(), 1);

        set_slot_state(4, THREAD_STATE_EMPTY);
        assert_eq!(hr_has_runnable_threads(), 0);
    }
}

#[test]
fn test_stateful_eventfd_and_pipe_waker_epoll_quiescence() {
    let _guard = crate::test_mocks::lock_test();
    unsafe {
        let efd = crate::file_io::eventfd2(0, 0x80800);
        assert!((116..=199).contains(&efd));
        assert!(!crate::file_io::waker_is_readable(efd));
        let mut drain_buf = [0u8; 8];
        assert_eq!(crate::file_io::read(efd, drain_buf.as_mut_ptr(), 8), -1);

        let one = 1u64.to_le_bytes();
        assert_eq!(crate::file_io::write(efd, one.as_ptr(), 8), 8);
        assert!(crate::file_io::waker_is_readable(efd));
        assert_eq!(crate::file_io::read(efd, drain_buf.as_mut_ptr(), 8), 8);
        assert!(!crate::file_io::waker_is_readable(efd));

        let mut pfd = [0i32; 2];
        assert_eq!(crate::file_io::pipe2(pfd.as_mut_ptr(), 0), 0);
        assert!(!crate::file_io::waker_is_readable(pfd[0]));
        assert_eq!(crate::file_io::write(pfd[1], one.as_ptr(), 1), 1);
        assert!(crate::file_io::waker_is_readable(pfd[0]));
        assert_eq!(crate::file_io::read(pfd[0], drain_buf.as_mut_ptr(), 1), 1);
        assert!(!crate::file_io::waker_is_readable(pfd[0]));
    }
}

#[test]
fn test_select_next_ready_slot_prefers_active_compute_over_sleeping_mask() {
    let _guard = crate::test_mocks::lock_test();
    unsafe {
        for s in 1..MAX_THREADS {
            set_slot_state(s, THREAD_STATE_EMPTY);
        }
        SLEEPING_MASK.store(0, Ordering::Release);
        NEXT_WAKE_HINT.store(u32::MAX, Ordering::Release);

        set_slot_state(1, THREAD_STATE_READY);
        SLEEPING_MASK.fetch_or(1u64 << 1, Ordering::Release);
        set_slot_state(2, THREAD_STATE_READY);

        assert_eq!(select_next_ready_slot(0), 2);

        set_slot_state(2, THREAD_STATE_FINISHED);
        assert_eq!(select_next_ready_slot(0), 1);

        set_slot_state(1, THREAD_STATE_EMPTY);
        set_slot_state(2, THREAD_STATE_EMPTY);
        SLEEPING_MASK.store(0, Ordering::Release);
    }
}

#[test]
fn test_wake_channel_one_sets_next_wake_hint_and_selects_waiter() {
    let _guard = crate::test_mocks::lock_test();
    unsafe {
        for (s, wchan) in WCHAN_TABLE.0.iter().enumerate().skip(1) {
            set_slot_state(s, THREAD_STATE_EMPTY);
            wchan.store(0, Ordering::Release);
        }
        SLEEPING_MASK.store(0, Ordering::Release);
        NEXT_WAKE_HINT.store(u32::MAX, Ordering::Release);

        set_slot_state(2, THREAD_STATE_READY);
        prepare_slot_wait(5, 0xCAFE_BABE);

        wake_channel_one(0xCAFE_BABE);
        assert_eq!(TCB[5].state.load(Ordering::Acquire), THREAD_STATE_READY);
        assert_eq!(NEXT_WAKE_HINT.load(Ordering::Acquire), 5);

        assert_eq!(select_next_ready_slot(0), 5);
        assert_eq!(NEXT_WAKE_HINT.load(Ordering::Acquire), u32::MAX);
        assert_eq!(select_next_ready_slot(0), 2);

        set_slot_state(2, THREAD_STATE_EMPTY);
        set_slot_state(5, THREAD_STATE_EMPTY);
        NEXT_WAKE_HINT.store(u32::MAX, Ordering::Release);
    }
}

#[test]
fn test_pthread_join_waits_for_blocked_thread_and_clears_slot() {
    let _guard = crate::test_mocks::lock_test();
    assert!(is_thread_join_pending(THREAD_STATE_READY));
    assert!(is_thread_join_pending(THREAD_STATE_RUNNING));
    assert!(is_thread_join_pending(THREAD_STATE_BLOCKED));
    assert!(!is_thread_join_pending(THREAD_STATE_FINISHED));
    assert!(!is_thread_join_pending(THREAD_STATE_EMPTY));

    unsafe {
        for (s, wchan) in WCHAN_TABLE.0.iter().enumerate().skip(1) {
            set_slot_state(s, THREAD_STATE_EMPTY);
            wchan.store(0, Ordering::Release);
        }
        CURRENT_SLOT = 0;
        set_slot_state(0, THREAD_STATE_RUNNING);

        let target_slot = 6usize;
        let target_tid = MAX_THREADS + target_slot;
        TCB[target_slot].tid = target_tid;
        THREAD_RESULTS[target_slot] = core::ptr::null_mut();
        prepare_slot_wait(target_slot, 0xCAFE_1234);
        let mut stale_retval: *mut u8 = core::ptr::null_mut();
        assert_eq!(
            pthread_join(target_tid + MAX_THREADS, &mut stale_retval),
            crate::errno_impl::ESRCH,
            "pthread_join must reject mismatched generation TID in same slot"
        );
        let start_sched = core::ptr::read_volatile(core::ptr::addr_of!(SCHED_COUNT));

        std::thread::scope(|s| {
            s.spawn(move || {
                while core::ptr::read_volatile(core::ptr::addr_of!(SCHED_COUNT))
                    < start_sched.wrapping_add(16)
                {
                    core::hint::spin_loop();
                }
                assert_eq!(
                    TCB[target_slot].state.load(Ordering::Acquire),
                    THREAD_STATE_BLOCKED
                );
                THREAD_RESULTS[target_slot] = 0xABCD_1234usize as *mut u8;
                set_slot_state(target_slot, THREAD_STATE_FINISHED);
            });

            let mut retval: *mut u8 = core::ptr::null_mut();
            let rc = pthread_join(target_tid, &mut retval);
            assert_eq!(rc, 0);
            assert_eq!(retval, 0xABCD_1234usize as *mut u8);
        });

        assert_eq!(
            TCB[target_slot].state.load(Ordering::Acquire),
            THREAD_STATE_EMPTY
        );
    }
}

#[test]
fn test_thread_stack_4kib_alignment_and_cross_thread_pthread_attr_getstack() {
    let _guard = crate::test_mocks::lock_test();
    extern "C" fn noop_entry(_arg: *mut u8) -> *mut u8 {
        core::ptr::null_mut()
    }
    unsafe {
        for (s, stack) in crate::static_ref(&raw const THREAD_STACKS)
            .iter()
            .enumerate()
            .take(MAX_THREADS)
        {
            let addr = stack.0.as_ptr() as usize;
            assert_eq!(
                addr & 4095,
                0,
                "THREAD_STACKS[{s}] must be 4096-byte page aligned"
            );
            if s >= 1 {
                set_slot_state(s, THREAD_STATE_EMPTY);
            }
        }

        let mut attr = [0xAAu8; PTHREAD_ATTR_SIZE];
        assert_eq!(pthread_attr_init(attr.as_mut_ptr()), 0);
        assert!(attr.iter().all(|&b| b == 0));
        let mut fallback_base: *mut u8 = core::ptr::null_mut();
        let mut fallback_size: usize = 0;
        assert_eq!(
            pthread_attr_getstack(attr.as_ptr(), &mut fallback_base, &mut fallback_size),
            0
        );
        assert_eq!((fallback_base as usize) & 4095, 0);
        assert_eq!(fallback_size, THREAD_STACK_SIZE - STACK_GUARD_SIZE);

        let mut worker_tid: PthreadT = 0;
        assert_eq!(
            pthread_create(
                &mut worker_tid,
                core::ptr::null(),
                noop_entry,
                core::ptr::null_mut()
            ),
            0
        );
        let slot = worker_tid % MAX_THREADS;
        assert_eq!(TCB[slot].tid, worker_tid);
        let expected_worker_base = THREAD_STACKS[slot].0.as_ptr() as usize + STACK_GUARD_SIZE;

        assert_eq!(pthread_getattr_np(worker_tid, attr.as_mut_ptr()), 0);
        let mut base: *mut u8 = core::ptr::null_mut();
        let mut size: usize = 0;
        assert_eq!(
            pthread_attr_getstack(attr.as_ptr(), &mut base, &mut size),
            0
        );
        assert_eq!(base as usize, expected_worker_base);
        assert_eq!((base as usize) & 4095, 0);
        assert_eq!(size, THREAD_STACK_SIZE - STACK_GUARD_SIZE);

        let worker_fs = TCB[slot].fs_base as PthreadT;
        assert_ne!(worker_fs, 0);
        assert_eq!(pthread_getattr_np(worker_fs, attr.as_mut_ptr()), 0);
        assert_eq!(
            pthread_attr_getstack(attr.as_ptr(), &mut base, &mut size),
            0
        );
        assert_eq!(base as usize, expected_worker_base);
        assert_eq!(size, THREAD_STACK_SIZE - STACK_GUARD_SIZE);

        for main_handle in [0usize, 1usize] {
            assert_eq!(pthread_getattr_np(main_handle, attr.as_mut_ptr()), 0);
            assert_eq!(
                pthread_attr_getstack(attr.as_ptr(), &mut base, &mut size),
                0
            );
            assert_eq!(base as usize, MAIN_STACK_BASE + STACK_GUARD_SIZE);
            assert_eq!(size, MAIN_STACK_SIZE - STACK_GUARD_SIZE);
        }

        set_slot_state(slot, THREAD_STATE_EMPTY);
    }
}

struct PthreadTidStateGuard {
    prev_slot: usize,
    prev_tid: usize,
    prev_tcb_tids: [usize; 3],
    prev_tcb_fs: [u64; 3],
}

impl Drop for PthreadTidStateGuard {
    fn drop(&mut self) {
        unsafe {
            CURRENT_SLOT = self.prev_slot;
            CURRENT_TID = self.prev_tid;
            for (idx, tcb) in crate::static_mut(&raw mut TCB)
                .iter_mut()
                .enumerate()
                .take(3)
            {
                tcb.tid = self.prev_tcb_tids[idx];
                tcb.fs_base = self.prev_tcb_fs[idx];
            }
            set_slot_state(1, THREAD_STATE_EMPTY);
            set_slot_state(2, THREAD_STATE_EMPTY);
        }
    }
}

#[test]
fn test_sys_gettid_main_vs_worker_tids_and_slot_stack_routing() {
    let _guard = crate::test_mocks::lock_test();
    unsafe {
        let _restore = PthreadTidStateGuard {
            prev_slot: CURRENT_SLOT,
            prev_tid: CURRENT_TID,
            prev_tcb_tids: [TCB[0].tid, TCB[1].tid, TCB[2].tid],
            prev_tcb_fs: [TCB[0].fs_base, TCB[1].fs_base, TCB[2].fs_base],
        };

        TCB[0].tid = 1;
        TCB[1].tid = MAX_THREADS + 1;
        TCB[2].tid = MAX_THREADS + 2;

        CURRENT_SLOT = 0;
        let main_tid = crate::process::syscall(186, 0, 0, 0, 0, 0, 0);
        assert_eq!(main_tid, 1);
        assert_eq!(main_tid, crate::process::getpid() as i64);
        assert_eq!(crate::process::gettid(), 1);
        assert_eq!(slot_linux_tid(0), 1);

        CURRENT_SLOT = 1;
        let worker1_tid = crate::process::syscall(186, 0, 0, 0, 0, 0, 0);
        assert_eq!(crate::process::gettid() as i64, worker1_tid);
        CURRENT_SLOT = 2;
        let worker2_tid = crate::process::syscall(186, 0, 0, 0, 0, 0, 0);
        assert_eq!(crate::process::gettid() as i64, worker2_tid);
        assert!(worker1_tid >= 49 && worker2_tid >= 49);
        assert_ne!(worker1_tid, worker2_tid);
        assert_eq!(worker1_tid, TCB[1].tid as i64);
        assert_eq!(worker2_tid, TCB[2].tid as i64);

        TCB[1].tid = 0;
        TCB[2].tid = 0;
        CURRENT_SLOT = 1;
        let fallback1 = crate::process::syscall(186, 0, 0, 0, 0, 0, 0);
        CURRENT_SLOT = 2;
        let fallback2 = crate::process::syscall(186, 0, 0, 0, 0, 0, 0);
        assert!(fallback1 >= 49 && fallback2 >= 49 && fallback1 != fallback2);

        TCB[1].tid = 3 * MAX_THREADS + 1;
        TCB[2].tid = 3 * MAX_THREADS + 2;

        let mut attr = [0u8; PTHREAD_ATTR_SIZE];
        let mut base: *mut u8 = core::ptr::null_mut();
        let mut size: usize = 0;

        assert_eq!(pthread_getattr_np(1, attr.as_mut_ptr()), 0);
        assert_eq!(
            pthread_attr_getstack(attr.as_ptr(), &mut base, &mut size),
            0
        );
        assert_eq!(base as usize, MAIN_STACK_BASE + STACK_GUARD_SIZE);
        assert_eq!(size, MAIN_STACK_SIZE - STACK_GUARD_SIZE);

        for &(target, slot_idx) in &[(2usize, 2usize), (TCB[1].tid, 1), (TCB[2].tid, 2)] {
            assert_eq!(pthread_getattr_np(target, attr.as_mut_ptr()), 0);
            assert_eq!(
                pthread_attr_getstack(attr.as_ptr(), &mut base, &mut size),
                0
            );
            assert_eq!(
                base as usize,
                THREAD_STACKS[slot_idx].0.as_ptr() as usize + STACK_GUARD_SIZE
            );
            assert_eq!((base as usize) & 4095, 0);
            assert_eq!(size, THREAD_STACK_SIZE - STACK_GUARD_SIZE);
        }
    }
}

#[test]
fn test_gate_r_pthread_attr_getstack_guard_carveout_and_canary() {
    let _guard = crate::test_mocks::lock_test();
    extern "C" fn noop_worker(_arg: *mut u8) -> *mut u8 {
        core::ptr::null_mut()
    }
    unsafe {
        for s in 1..MAX_THREADS {
            set_slot_state(s, THREAD_STATE_EMPTY);
        }
        let mut sz: usize = 0;
        assert_eq!(pthread_attr_getstacksize(core::ptr::null(), &mut sz), 0);
        assert_eq!(sz, THREAD_STACK_SIZE - 4096);

        let mut t1: PthreadT = 0;
        let mut t2: PthreadT = 0;
        assert_eq!(
            pthread_create(
                &mut t1,
                core::ptr::null(),
                noop_worker,
                core::ptr::null_mut()
            ),
            0
        );
        assert_eq!(
            pthread_create(
                &mut t2,
                core::ptr::null(),
                noop_worker,
                core::ptr::null_mut()
            ),
            0
        );
        let s1 = t1 % MAX_THREADS;
        let s2 = t2 % MAX_THREADS;

        let mut attr = [0u8; PTHREAD_ATTR_SIZE];
        let mut base: *mut u8 = core::ptr::null_mut();
        let mut size: usize = 0;
        assert_eq!(pthread_getattr_np(t1, attr.as_mut_ptr()), 0);
        assert_eq!(
            pthread_attr_getstack(attr.as_ptr(), &mut base, &mut size),
            0
        );
        assert_eq!(base as usize, THREAD_STACKS[s1].0.as_ptr() as usize + 4096);
        assert_eq!(size, THREAD_STACK_SIZE - 4096);
        assert_eq!((base as usize) % 4096, 0);
        assert_eq!((base as usize + size) % 4096, 0);

        assert_eq!(pthread_getattr_np(1, attr.as_mut_ptr()), 0);
        assert_eq!(
            pthread_attr_getstack(attr.as_ptr(), &mut base, &mut size),
            0
        );
        assert_eq!(base as usize, MAIN_STACK_BASE + 4096);
        assert_eq!(size, MAIN_STACK_SIZE - 4096);

        let c1 = *((TCB[s1].fs_base as *const u8).add(0x28) as *const u64);
        let c2 = *((TCB[s2].fs_base as *const u8).add(0x28) as *const u64);
        assert_eq!(c1 & 0xFF, 0);
        assert_eq!(c2 & 0xFF, 0);
        assert_ne!(c1, 0);
        assert_ne!(c1, 0x595e_9fbd_94fd_a766);
        assert_ne!(c1, c2);

        set_slot_state(s1, THREAD_STATE_EMPTY);
        set_slot_state(s2, THREAD_STATE_EMPTY);
    }
}

#[test]
fn test_r6_pthread_mutex_rwlock_atomic_no_lost_wakeup_and_barrier_sem() {
    let _guard = crate::test_mocks::lock_test();
    unsafe {
        for (s, wchan) in WCHAN_TABLE.0.iter().enumerate().skip(1) {
            set_slot_state(s, THREAD_STATE_EMPTY);
            wchan.store(0, Ordering::Release);
        }
        CURRENT_SLOT = 0;
        set_slot_state(0, THREAD_STATE_RUNNING);

        // 1. Deterministic lost-wakeup race regression check:
        // Simulate another thread holding `mtx` when waiter enters wait path, then releasing BEFORE schedule().
        #[repr(align(8))]
        struct AlignedMutex([u8; 40]);
        let mut raw_m = AlignedMutex([0u8; 40]);
        let m_ptr = raw_m.0.as_mut_ptr();
        assert_eq!(pthread_mutex_init(m_ptr, core::ptr::null()), 0);
        let m_ref = &*(m_ptr as *const PthreadMutex);
        m_ref.lock_state.store(1, Ordering::SeqCst);
        m_ref.owner_slot.store(3, Ordering::SeqCst);

        std::thread::scope(|s| {
            let m_addr = m_ptr as usize;
            s.spawn(move || {
                // Spin until waiter registers on WCHAN_TABLE or immediately release to race compare_exchange!
                let mr = &*(m_addr as *const PthreadMutex);
                mr.owner_slot.store(u32::MAX, Ordering::Release);
                mr.lock_state.store(0, Ordering::SeqCst);
                wake_channel_one(m_addr as u64);
            });
            assert_eq!(pthread_mutex_lock(m_ptr), 0);
            assert_eq!(
                WCHAN_TABLE.0[0].load(Ordering::Acquire),
                0,
                "clear_slot_wait must clear WCHAN_TABLE after acquiring mutex"
            );
            assert_ne!(
                TCB[0].state.load(Ordering::Acquire),
                THREAD_STATE_BLOCKED,
                "waiter must never remain THREAD_STATE_BLOCKED after lock acquisition"
            );
            assert_eq!(pthread_mutex_unlock(m_ptr), 0);
        });

        // 2. Contended 4-thread OS-thread stress on PthreadMutex, PthreadRwlock, PthreadBarrier, and PosixSem
        #[repr(align(8))]
        struct AlignedRw([u8; 56]);
        #[repr(align(8))]
        struct AlignedBar([u8; 32]);
        #[repr(align(8))]
        struct AlignedSem([u8; 32]);

        let mut raw_rw = AlignedRw([0u8; 56]);
        let mut raw_bar = AlignedBar([0u8; 32]);
        let mut raw_sem = AlignedSem([0u8; 32]);
        assert_eq!(
            pthread_rwlock_init(raw_rw.0.as_mut_ptr(), core::ptr::null()),
            0
        );
        assert_eq!(
            pthread_barrier_init(raw_bar.0.as_mut_ptr(), core::ptr::null(), 4),
            0
        );
        assert_eq!(sem_init(raw_sem.0.as_mut_ptr(), 0, 2), 0);

        let shared_counter = core::sync::atomic::AtomicUsize::new(0);
        let serial_winners = core::sync::atomic::AtomicUsize::new(0);
        let m_addr = m_ptr as usize;
        let rw_addr = raw_rw.0.as_mut_ptr() as usize;
        let bar_addr = raw_bar.0.as_mut_ptr() as usize;
        let sem_addr = raw_sem.0.as_mut_ptr() as usize;

        std::thread::scope(|s| {
            for _ in 0..4 {
                let cnt = &shared_counter;
                let winners = &serial_winners;
                s.spawn(move || {
                    let b_rc = pthread_barrier_wait(bar_addr as *mut u8);
                    if b_rc == PTHREAD_BARRIER_SERIAL_THREAD {
                        winners.fetch_add(1, Ordering::SeqCst);
                    } else {
                        assert_eq!(b_rc, 0);
                    }
                    for step in 0..200 {
                        assert_eq!(sem_wait(sem_addr as *mut u8), 0);
                        if step % 4 == 0 {
                            assert_eq!(pthread_rwlock_wrlock(rw_addr as *mut u8), 0);
                            assert_eq!(pthread_mutex_lock(m_addr as *mut u8), 0);
                            cnt.fetch_add(1, Ordering::Relaxed);
                            assert_eq!(pthread_mutex_unlock(m_addr as *mut u8), 0);
                            assert_eq!(pthread_rwlock_unlock(rw_addr as *mut u8), 0);
                        } else {
                            assert_eq!(pthread_rwlock_rdlock(rw_addr as *mut u8), 0);
                            assert_eq!(pthread_mutex_lock(m_addr as *mut u8), 0);
                            cnt.fetch_add(1, Ordering::Relaxed);
                            assert_eq!(pthread_mutex_unlock(m_addr as *mut u8), 0);
                            assert_eq!(pthread_rwlock_unlock(rw_addr as *mut u8), 0);
                        }
                        assert_eq!(sem_post(sem_addr as *mut u8), 0);
                    }
                });
            }
        });

        assert_eq!(serial_winners.load(Ordering::Acquire), 1);
        assert_eq!(shared_counter.load(Ordering::Acquire), 800);
        let mut sem_val = 0i32;
        assert_eq!(sem_getvalue(raw_sem.0.as_mut_ptr(), &mut sem_val), 0);
        assert_eq!(sem_val, 2);
        assert_eq!(pthread_barrier_destroy(raw_bar.0.as_mut_ptr()), 0);
        assert_eq!(sem_destroy(raw_sem.0.as_mut_ptr()), 0);
        assert_eq!(pthread_rwlock_destroy(raw_rw.0.as_mut_ptr()), 0);
        assert_eq!(pthread_mutex_destroy(m_ptr), 0);
    }
}

#[test]
fn test_aarch64_elf_variant1_tls_layout_places_tdata_after_16b_tcb() {
    assert_eq!(compute_aarch64_tls_offset(0), 16);
    assert_eq!(compute_aarch64_tls_offset(1), 16);
    assert_eq!(compute_aarch64_tls_offset(8), 16);
    assert_eq!(compute_aarch64_tls_offset(16), 16);
    assert_eq!(compute_aarch64_tls_offset(32), 32);
    assert_eq!(compute_aarch64_tls_offset(64), 64);
    assert_eq!(compute_aarch64_tls_offset(4096), 4096);
    // Non-power-of-two or oversized alignments fall back safely to the 16-byte TCB.
    assert_eq!(compute_aarch64_tls_offset(24), 16);
    assert_eq!(compute_aarch64_tls_offset(8192), 16);

    let mut block = [0xAAu8; 65536];
    let sample_tdata = [0x11u8, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    unsafe {
        let (tp, tdata_ptr) = layout_aarch64_variant1_tls(&mut block, 128, 8, &sample_tdata);
        assert_eq!(tp, block.as_mut_ptr());
        assert_eq!(tdata_ptr, tp.add(16));
        // 16-byte TCB (`[dtv, priv]`) at `[tp..tp+16)` must be zeroed.
        assert_eq!(&block[0..16], &[0u8; 16]);
        // `.tdata` lives immediately at `[tp+16..tp+24)`, followed by zeroed `.tbss` (no 0x28 canary!).
        assert_eq!(&block[16..24], &sample_tdata);
        assert!(block[24..144].iter().all(|&b| b == 0));

        // Over-aligned `PT_TLS` (`p_align = 64`) places `.tdata` at `tp + 64`.
        let (tp64, tdata64) = layout_aarch64_variant1_tls(&mut block, 128, 64, &sample_tdata);
        assert_eq!(tdata64, tp64.add(64));
        assert!(block[0..64].iter().all(|&b| b == 0));
        assert_eq!(&block[64..72], &sample_tdata);
        assert!(block[72..192].iter().all(|&b| b == 0));
    }
}

#[test]
fn test_smp_atomic_worker_claim_assigns_disjoint_slots_per_cpu() {
    let _guard = crate::test_mocks::lock_test();
    unsafe {
        set_slot_state(3, THREAD_STATE_READY);
        set_slot_state(4, THREAD_STATE_READY);
        let c1 = hr_pthread_try_claim_worker(1);
        let c2 = hr_pthread_try_claim_worker(2);
        assert!(c1 == 3 || c1 == 4);
        assert!(c2 == 3 || c2 == 4);
        assert_ne!(c1, c2, "two AP cores must never claim the same worker slot");
        assert_eq!(CPU_CURRENT_SLOT[1].load(Ordering::Acquire), c1 as usize);
        assert_eq!(CPU_CURRENT_SLOT[2].load(Ordering::Acquire), c2 as usize);
        assert_eq!(hr_pthread_try_claim_worker(MAX_SMP_CPUS), -1);

        // Clean up slots back to EMPTY.
        set_slot_state(3, THREAD_STATE_EMPTY);
        set_slot_state(4, THREAD_STATE_EMPTY);
        CPU_CURRENT_SLOT[1].store(0, Ordering::Release);
        CPU_CURRENT_SLOT[2].store(0, Ordering::Release);
    }
}

#[test]
fn test_3state_pthread_mutex_uncontended_skips_wake_and_contended_wakes_all_waiters() {
    let _guard = crate::test_mocks::lock_test();
    unsafe {
        for (s, wchan) in WCHAN_TABLE.0.iter().enumerate().skip(1) {
            set_slot_state(s, THREAD_STATE_EMPTY);
            wchan.store(0, Ordering::Release);
        }
        CURRENT_SLOT = 0;
        set_slot_state(0, THREAD_STATE_RUNNING);
        NEXT_WAKE_HINT.store(u32::MAX, Ordering::Release);

        #[repr(align(8))]
        struct AlignedMutex([u8; 40]);
        let mut raw_m = AlignedMutex([0u8; 40]);
        let m_ptr = raw_m.0.as_mut_ptr();
        assert_eq!(pthread_mutex_init(m_ptr, core::ptr::null()), 0);
        let m_ref = &*(m_ptr as *const PthreadMutex);

        // 1. Uncontended 0 -> 1 -> 0 skips wake_channel_one (waiter on channel stays untouched).
        assert_eq!(pthread_mutex_lock(m_ptr), 0);
        assert_eq!(m_ref.lock_state.load(Ordering::Acquire), 1);
        prepare_slot_wait(7, m_ptr as u64);
        assert_eq!(pthread_mutex_unlock(m_ptr), 0);
        assert_eq!(m_ref.lock_state.load(Ordering::Acquire), 0);
        assert_eq!(
            TCB[7].state.load(Ordering::Acquire),
            THREAD_STATE_BLOCKED,
            "uncontended unlock (state 1 -> 0) must skip wake_channel_one"
        );
        assert_eq!(NEXT_WAKE_HINT.load(Ordering::Acquire), u32::MAX);

        // 2. Contended state (2 -> 0) wakes blocked waiter on the channel.
        assert_eq!(pthread_mutex_lock(m_ptr), 0);
        m_ref.lock_state.store(2, Ordering::SeqCst);
        assert_eq!(pthread_mutex_unlock(m_ptr), 0);
        assert_eq!(TCB[7].state.load(Ordering::Acquire), THREAD_STATE_READY);
        assert_eq!(NEXT_WAKE_HINT.load(Ordering::Acquire), 7);
        set_slot_state(7, THREAD_STATE_EMPTY);
        NEXT_WAKE_HINT.store(u32::MAX, Ordering::Release);

        // 3. Multi-threaded 4-thread contended critical-section mutual exclusion & zero lost wakeups.
        let mut non_atomic_sum = 0usize;
        let sum_addr = core::ptr::addr_of_mut!(non_atomic_sum) as usize;
        let m_addr = m_ptr as usize;
        std::thread::scope(|s| {
            for _ in 0..4 {
                s.spawn(move || {
                    for _ in 0..500 {
                        assert_eq!(pthread_mutex_lock(m_addr as *mut u8), 0);
                        let p = sum_addr as *mut usize;
                        let v = core::ptr::read_volatile(p);
                        core::ptr::write_volatile(p, v + 1);
                        assert_eq!(pthread_mutex_unlock(m_addr as *mut u8), 0);
                    }
                });
            }
        });
        assert_eq!(non_atomic_sum, 2000);
        assert_eq!(m_ref.lock_state.load(Ordering::Acquire), 0);
        assert_eq!(pthread_mutex_destroy(m_ptr), 0);
    }
}
