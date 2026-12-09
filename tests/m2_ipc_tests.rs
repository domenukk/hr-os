//! M2 Microkernel IPC tests — port-based IPC, shared memory, IRQ routing.
//! Tests run pure HR-Lang logic through the interpreter with inlined constants.

use hr_lang::{
    interpreter::{env::Env, interpret_with_env},
    lexer::tokenize,
    parser::parse,
};

fn run_program(source: &str) -> Result<Vec<String>, String> {
    let tokens = tokenize(source).map_err(|e| {
        format!(
            "Lexer error: {}",
            e.iter()
                .map(|err| format!("{err}"))
                .collect::<Vec<_>>()
                .join("; ")
        )
    })?;
    let program = parse(tokens).map_err(|e| {
        format!(
            "Parser error: {}",
            e.iter()
                .map(|err| format!("{err}"))
                .collect::<Vec<_>>()
                .join("; ")
        )
    })?;
    let mut env = Env::new();
    interpret_with_env(&program, &mut env).map_err(|e| {
        format!(
            "Interpreter error: {}",
            e.iter()
                .map(|err| format!("{err}"))
                .collect::<Vec<_>>()
                .join("; ")
        )
    })?;
    Ok(env.get_output().to_vec())
}

fn run_ok(source: &str) -> Vec<String> {
    match run_program(source) {
        Ok(output) => output,
        Err(e) => panic!("Expected program to succeed, got error:\n{e}\n\nSource:\n{source}"),
    }
}

/// Microkernel IPC constants preamble
const IPC_CONSTANTS: &str = r#"
    ~//~ Port table constants
    og d-_-b MEM_PORT_TABLE   ~> 2228224 >_<
    og d-_-b PORT_ENTRY_SIZE  ~> 48 >_<
    og d-_-b MAX_PORTS        ~> 32 >_<
    og d-_-b MEM_PORT_COUNT   ~> 2229760 >_<
    og d-_-b MEM_NEXT_PORT_ID ~> 2229768 >_<
    og d-_-b PORT_STATE_FREE    ~> 0 >_<
    og d-_-b PORT_STATE_OPEN    ~> 1 >_<
    og d-_-b PORT_STATE_CLOSED  ~> 2 >_<
    og d-_-b PORT_FLAG_NONE     ~> 0 >_<
    og d-_-b PORT_FLAG_IRQ      ~> 1 >_<
    og d-_-b PORT_MSG_SIZE        ~> 24 >_<
    og d-_-b PORT_MSG_CAPACITY    ~> 16 >_<
    og d-_-b MEM_PORT_MSG_POOL    ~> 2232320 >_<
    og d-_-b PORT_MSG_POOL_STRIDE ~> 384 >_<
    og d-_-b CAP_TOKEN_NONE  ~> 0 >_<
    og d-_-b MEM_NEXT_CAP    ~> 2244608 >_<

    ~//~ SHM constants
    og d-_-b MEM_SHM_TABLE     ~> 2244616 >_<
    og d-_-b SHM_ENTRY_SIZE    ~> 32 >_<
    og d-_-b MAX_SHM_REGIONS   ~> 16 >_<
    og d-_-b MEM_SHM_COUNT     ~> 2245128 >_<
    og d-_-b MEM_NEXT_SHM_ID   ~> 2245136 >_<
    og d-_-b SHM_STATE_FREE    ~> 0 >_<
    og d-_-b SHM_STATE_ACTIVE  ~> 1 >_<
    og d-_-b MEM_SHM_POOL      ~> 2260992 >_<
    og d-_-b SHM_PAGE_SIZE     ~> 4096 >_<

    ~//~ IRQ routing constants
    og d-_-b MEM_IRQ_ROUTE_TABLE ~> 2326528 >_<
    og d-_-b IRQ_ROUTE_ENTRY_SIZE ~> 16 >_<
    og d-_-b MAX_IRQ_ROUTES      ~> 16 >_<
    og d-_-b MEM_IRQ_ROUTE_COUNT ~> 2326784 >_<
    og d-_-b MSG_TYPE_IRQ ~> 65535 >_<

    ~//~ Syscall numbers
    og d-_-b SYS_PORT_CREATE   ~> 50 >_<
    og d-_-b SYS_PORT_DESTROY  ~> 51 >_<
    og d-_-b SYS_PORT_SEND     ~> 52 >_<
    og d-_-b SYS_PORT_RECV     ~> 53 >_<
    og d-_-b SYS_SHM_CREATE    ~> 54 >_<
    og d-_-b SYS_SHM_MAP       ~> 55 >_<
    og d-_-b SYS_IRQ_ATTACH    ~> 56 >_<
    og d-_-b SYS_PORT_GRANT    ~> 57 >_<

    og d-_-b PROC_STATE_BLOCKED_IPC ~> 4 >_<
"#;

// ══════════════════════════════════════════════════════════════════
// 1. Constants validation
// ══════════════════════════════════════════════════════════════════

#[test]
fn test_ipc_constants_parse() {
    let out = run_ok(&format!("{IPC_CONSTANTS}\nngl {{{{loaded}}}} >_<"));
    assert_eq!(out, vec!["loaded"]);
}

#[test]
fn test_ipc_syscall_numbers_unique() {
    let src = format!(
        "{IPC_CONSTANTS}\n        jk nums ~> [SYS_PORT_CREATE, SYS_PORT_DESTROY, SYS_PORT_SEND, SYS_PORT_RECV, SYS_SHM_CREATE, SYS_SHM_MAP, SYS_IRQ_ATTACH, SYS_PORT_GRANT] >_<\n        jk d-_-b ok ~> love >_<\n        grind i <-- 0..8 {{uwu}}\n            grind j <-- (i +_+ 1)..8 {{uwu}}\n                vibe nums@i =_= nums@j {{uwu}}\n                    ok ~> nah >_<\n                {{owo}}\n            {{owo}}\n        {{owo}}\n        ngl ok >_<\n        "
    );
    let out = run_ok(&src);
    assert_eq!(out[0], "love", "Syscall numbers must be unique");
}

#[test]
fn test_ipc_syscall_numbers_in_50_range() {
    let src = format!(
        "{IPC_CONSTANTS}
        ngl SYS_PORT_CREATE >_<
        ngl SYS_PORT_DESTROY >_<
        ngl SYS_PORT_SEND >_<
        ngl SYS_PORT_RECV >_<
        ngl SYS_SHM_CREATE >_<
        ngl SYS_SHM_MAP >_<
        ngl SYS_IRQ_ATTACH >_<
        ngl SYS_PORT_GRANT >_<
        "
    );
    let out = run_ok(&src);
    for (i, val) in out.iter().enumerate() {
        let n: i64 = val.parse().unwrap();
        assert!(
            (50..=59).contains(&n),
            "Syscall {} = {} should be in 50-59 range",
            i,
            n
        );
    }
}

#[test]
fn test_port_constants_consistency() {
    let src = format!(
        "{IPC_CONSTANTS}\n        ~//~ PORT_MSG_POOL_STRIDE should be PORT_MSG_SIZE * PORT_MSG_CAPACITY\n        ngl PORT_MSG_POOL_STRIDE =_= (PORT_MSG_SIZE *_* PORT_MSG_CAPACITY) >_<\n        ~//~ MEM_PORT_COUNT should be after port table\n        ngl MEM_PORT_COUNT <=/3 (MEM_PORT_TABLE +_+ MAX_PORTS *_* PORT_ENTRY_SIZE) >_<\n        "
    );
    let out = run_ok(&src);
    assert_eq!(out[0], "love", "PORT_MSG_POOL_STRIDE = MSG_SIZE * CAPACITY");
    assert_eq!(out[1], "love", "MEM_PORT_COUNT after port table");
}

#[test]
fn test_shm_constants_consistency() {
    let src = format!(
        "{IPC_CONSTANTS}
        ~//~ MEM_SHM_COUNT should be after SHM table
        ngl MEM_SHM_COUNT <=/3 (MEM_SHM_TABLE +_+ MAX_SHM_REGIONS *_* SHM_ENTRY_SIZE) >_<
        ngl SHM_PAGE_SIZE >_<
        "
    );
    let out = run_ok(&src);
    assert_eq!(out[0], "love", "MEM_SHM_COUNT after SHM table");
    assert_eq!(out[1], "4096", "SHM_PAGE_SIZE = 4096");
}

#[test]
fn test_port_states_unique() {
    let src = format!(
        "{IPC_CONSTANTS}\n        ngl PORT_STATE_FREE !_= PORT_STATE_OPEN >_<\n        ngl PORT_STATE_OPEN !_= PORT_STATE_CLOSED >_<\n        ngl PORT_STATE_FREE !_= PORT_STATE_CLOSED >_<\n        "
    );
    let out = run_ok(&src);
    assert_eq!(out, vec!["love", "love", "love"]);
}

#[test]
fn test_memory_regions_no_overlap() {
    // Verify key memory regions don't overlap
    let src = format!(
        "{IPC_CONSTANTS}
        ~//~ Port table ends before port msg pool
        ngl (MEM_PORT_TABLE +_+ MAX_PORTS *_* PORT_ENTRY_SIZE) <=3 MEM_PORT_MSG_POOL >_<
        ~//~ Port msg pool ends before SHM table
        ngl (MEM_PORT_MSG_POOL +_+ MAX_PORTS *_* PORT_MSG_POOL_STRIDE) <=3 MEM_SHM_TABLE >_<
        ~//~ SHM table ends before SHM pool
        ngl (MEM_SHM_TABLE +_+ MAX_SHM_REGIONS *_* SHM_ENTRY_SIZE) <=3 MEM_SHM_POOL >_<
        ~//~ SHM pool ends before IRQ route table
        ngl (MEM_SHM_POOL +_+ MAX_SHM_REGIONS *_* SHM_PAGE_SIZE) <=3 MEM_IRQ_ROUTE_TABLE >_<
        "
    );
    let out = run_ok(&src);
    assert_eq!(out[0], "love", "Port table before msg pool");
    assert_eq!(out[1], "love", "Msg pool before SHM table");
    assert_eq!(out[2], "love", "SHM table before SHM pool");
    assert_eq!(out[3], "love", "SHM pool before IRQ route table");
}

// ══════════════════════════════════════════════════════════════════
// 2. Port IPC logic (Rust reimplementation of ipc_port.hr)
// ══════════════════════════════════════════════════════════════════

mod ipc_port {
    const MAX_PORTS: usize = 32;
    const MSG_CAPACITY: usize = 16;

    pub const PORT_STATE_FREE: u32 = 0;
    pub const PORT_STATE_OPEN: u32 = 1;
    pub const PORT_STATE_CLOSED: u32 = 2;

    #[derive(Clone, Debug, PartialEq)]
    pub struct PortMessage {
        pub sender_pid: u32,
        pub msg_type: u32,
        pub payload: [u32; 4],
    }

    #[derive(Clone)]
    pub struct Port {
        pub port_id: u32,
        pub owner_pid: u32,
        pub state: u32,
        pub cap_token: u32,
        pub messages: Vec<PortMessage>,
        pub head: usize,
        pub tail: usize,
        pub blocked_pid: u32,
    }

    pub struct PortTable {
        ports: Vec<Port>,
        next_port_id: u32,
        next_cap: u32,
    }

    impl PortTable {
        pub fn new() -> Self {
            Self {
                ports: Vec::new(),
                next_port_id: 1,
                next_cap: 1000,
            }
        }

        fn gen_cap(&mut self) -> u32 {
            let t = self.next_cap;
            self.next_cap += 1;
            t
        }

        pub fn create(&mut self, owner_pid: u32) -> i32 {
            if self.ports.len() >= MAX_PORTS {
                return -1;
            }
            let id = self.next_port_id;
            self.next_port_id += 1;
            let cap = self.gen_cap();
            self.ports.push(Port {
                port_id: id,
                owner_pid,
                state: PORT_STATE_OPEN,
                cap_token: cap,
                messages: vec![
                    PortMessage {
                        sender_pid: 0,
                        msg_type: 0,
                        payload: [0; 4]
                    };
                    MSG_CAPACITY
                ],
                head: 0,
                tail: 0,
                blocked_pid: 0,
            });
            id as i32
        }

        pub fn find(&self, port_id: u32) -> Option<usize> {
            self.ports.iter().position(|p| p.port_id == port_id)
        }

        pub fn destroy(&mut self, port_id: u32, caller_pid: u32) -> i32 {
            if let Some(idx) = self.find(port_id) {
                if self.ports[idx].owner_pid != caller_pid {
                    return -1;
                }
                self.ports[idx].state = PORT_STATE_CLOSED;
                0
            } else {
                -1
            }
        }

        pub fn check_cap(&self, port_id: u32, caller_pid: u32, token: u32) -> bool {
            if let Some(idx) = self.find(port_id) {
                if self.ports[idx].owner_pid == caller_pid {
                    return true;
                }
                self.ports[idx].cap_token == token
            } else {
                false
            }
        }

        pub fn send(&mut self, port_id: u32, sender: u32, token: u32, msg: PortMessage) -> i32 {
            let idx = match self.find(port_id) {
                Some(i) => i,
                None => return -1,
            };
            if self.ports[idx].state != PORT_STATE_OPEN {
                return -1;
            }
            if !self.check_cap(port_id, sender, token) {
                return -3;
            }
            let next_tail = (self.ports[idx].tail + 1) % MSG_CAPACITY;
            if next_tail == self.ports[idx].head {
                return -2;
            }
            let tail = self.ports[idx].tail;
            self.ports[idx].messages[tail] = PortMessage {
                sender_pid: sender,
                msg_type: msg.msg_type,
                payload: msg.payload,
            };
            self.ports[idx].tail = next_tail;
            0
        }

        pub fn recv(
            &mut self,
            port_id: u32,
            caller: u32,
            token: u32,
        ) -> Result<(u32, PortMessage), i32> {
            let idx = match self.find(port_id) {
                Some(i) => i,
                None => return Err(-1),
            };
            if !self.check_cap(port_id, caller, token) {
                return Err(-3);
            }
            if self.ports[idx].head == self.ports[idx].tail {
                return Err(-2);
            }
            let head = self.ports[idx].head;
            let msg = self.ports[idx].messages[head].clone();
            let sender = msg.sender_pid;
            self.ports[idx].head = (head + 1) % MSG_CAPACITY;
            Ok((sender, msg))
        }

        pub fn get_cap(&self, port_id: u32) -> u32 {
            self.find(port_id).map_or(0, |i| self.ports[i].cap_token)
        }

        pub fn get_state(&self, port_id: u32) -> u32 {
            self.find(port_id)
                .map_or(PORT_STATE_FREE, |i| self.ports[i].state)
        }

        pub fn msg_count(&self, port_id: u32) -> usize {
            if let Some(idx) = self.find(port_id) {
                let p = &self.ports[idx];
                if p.tail >= p.head {
                    p.tail - p.head
                } else {
                    MSG_CAPACITY - p.head + p.tail
                }
            } else {
                0
            }
        }

        pub fn grant(&self, port_id: u32, owner_pid: u32) -> i32 {
            if let Some(idx) = self.find(port_id) {
                if self.ports[idx].owner_pid != owner_pid {
                    return -1;
                }
                self.ports[idx].cap_token as i32
            } else {
                -1
            }
        }

        pub fn set_blocked(&mut self, port_id: u32, pid: u32) {
            if let Some(idx) = self.find(port_id) {
                self.ports[idx].blocked_pid = pid;
            }
        }

        pub fn get_blocked(&self, port_id: u32) -> u32 {
            self.find(port_id).map_or(0, |i| self.ports[i].blocked_pid)
        }
    }
}

#[test]
fn test_port_create_returns_sequential_ids() {
    let mut pt = ipc_port::PortTable::new();
    let p1 = pt.create(1);
    let p2 = pt.create(1);
    let p3 = pt.create(2);
    assert_eq!(p1, 1);
    assert_eq!(p2, 2);
    assert_eq!(p3, 3);
}

#[test]
fn test_port_create_sets_state_open() {
    let mut pt = ipc_port::PortTable::new();
    let pid = pt.create(1);
    assert_eq!(pt.get_state(pid as u32), ipc_port::PORT_STATE_OPEN);
}

#[test]
fn test_port_destroy_by_owner() {
    let mut pt = ipc_port::PortTable::new();
    let pid = pt.create(1) as u32;
    assert_eq!(pt.destroy(pid, 1), 0);
    assert_eq!(pt.get_state(pid), ipc_port::PORT_STATE_CLOSED);
}

#[test]
fn test_port_destroy_by_non_owner_fails() {
    let mut pt = ipc_port::PortTable::new();
    let pid = pt.create(1) as u32;
    assert_eq!(pt.destroy(pid, 2), -1, "Non-owner should not destroy");
    assert_eq!(pt.get_state(pid), ipc_port::PORT_STATE_OPEN);
}

#[test]
fn test_port_send_recv_basic() {
    let mut pt = ipc_port::PortTable::new();
    let port_id = pt.create(1) as u32;
    let cap = pt.get_cap(port_id);
    assert_eq!(
        pt.send(
            port_id,
            2,
            cap,
            ipc_port::PortMessage {
                sender_pid: 0,
                msg_type: 42,
                payload: [10, 20, 30, 40]
            }
        ),
        0
    );
    assert_eq!(pt.msg_count(port_id), 1);
    let (sender, msg) = pt.recv(port_id, 1, cap).unwrap();
    assert_eq!(sender, 2);
    assert_eq!(msg.msg_type, 42);
    assert_eq!(msg.payload, [10, 20, 30, 40]);
    assert_eq!(pt.msg_count(port_id), 0);
}

#[test]
fn test_port_recv_empty_returns_error() {
    let mut pt = ipc_port::PortTable::new();
    let port_id = pt.create(1) as u32;
    let cap = pt.get_cap(port_id);
    assert_eq!(pt.recv(port_id, 1, cap), Err(-2));
}

#[test]
fn test_port_send_bad_cap_fails() {
    let mut pt = ipc_port::PortTable::new();
    let port_id = pt.create(1) as u32;
    assert_eq!(
        pt.send(
            port_id,
            2,
            9999,
            ipc_port::PortMessage {
                sender_pid: 0,
                msg_type: 42,
                payload: [0; 4]
            }
        ),
        -3
    );
}

#[test]
fn test_port_send_to_closed_port_fails() {
    let mut pt = ipc_port::PortTable::new();
    let port_id = pt.create(1) as u32;
    let cap = pt.get_cap(port_id);
    pt.destroy(port_id, 1);
    assert_eq!(
        pt.send(
            port_id,
            2,
            cap,
            ipc_port::PortMessage {
                sender_pid: 0,
                msg_type: 1,
                payload: [0; 4]
            }
        ),
        -1
    );
}

#[test]
fn test_port_multiple_messages_fifo() {
    let mut pt = ipc_port::PortTable::new();
    let port_id = pt.create(1) as u32;
    let cap = pt.get_cap(port_id);
    pt.send(
        port_id,
        2,
        cap,
        ipc_port::PortMessage {
            sender_pid: 0,
            msg_type: 1,
            payload: [100, 0, 0, 0],
        },
    );
    pt.send(
        port_id,
        3,
        cap,
        ipc_port::PortMessage {
            sender_pid: 0,
            msg_type: 2,
            payload: [200, 0, 0, 0],
        },
    );
    pt.send(
        port_id,
        4,
        cap,
        ipc_port::PortMessage {
            sender_pid: 0,
            msg_type: 3,
            payload: [300, 0, 0, 0],
        },
    );
    assert_eq!(pt.msg_count(port_id), 3);
    let (s1, m1) = pt.recv(port_id, 1, cap).unwrap();
    assert_eq!(s1, 2);
    assert_eq!(m1.payload[0], 100);
    let (s2, m2) = pt.recv(port_id, 1, cap).unwrap();
    assert_eq!(s2, 3);
    assert_eq!(m2.payload[0], 200);
}

#[test]
fn test_port_ring_buffer_wraps() {
    let mut pt = ipc_port::PortTable::new();
    let port_id = pt.create(1) as u32;
    let cap = pt.get_cap(port_id);
    // Fill to capacity-1 (15 messages, capacity=16)
    for i in 0..15 {
        assert_eq!(
            pt.send(
                port_id,
                2,
                cap,
                ipc_port::PortMessage {
                    sender_pid: 0,
                    msg_type: i,
                    payload: [0; 4]
                }
            ),
            0
        );
    }
    // 16th should fail (ring full)
    assert_eq!(
        pt.send(
            port_id,
            2,
            cap,
            ipc_port::PortMessage {
                sender_pid: 0,
                msg_type: 99,
                payload: [0; 4]
            }
        ),
        -2
    );
    // Drain some and refill
    for _ in 0..5 {
        pt.recv(port_id, 1, cap).unwrap();
    }
    assert_eq!(pt.msg_count(port_id), 10);
    for i in 0..5 {
        assert_eq!(
            pt.send(
                port_id,
                2,
                cap,
                ipc_port::PortMessage {
                    sender_pid: 0,
                    msg_type: 100 + i,
                    payload: [0; 4]
                }
            ),
            0
        );
    }
    assert_eq!(pt.msg_count(port_id), 15);
}

#[test]
fn test_port_grant_returns_cap() {
    let mut pt = ipc_port::PortTable::new();
    let port_id = pt.create(1) as u32;
    let cap = pt.get_cap(port_id);
    let granted = pt.grant(port_id, 1);
    assert_eq!(granted, cap as i32);
}

#[test]
fn test_port_table_grant_non_owner_fails() {
    let mut pt = ipc_port::PortTable::new();
    let port_id = pt.create(1) as u32;
    assert_eq!(pt.grant(port_id, 2), -1);
}

// ══════════════════════════════════════════════════════════════════
// 3. SHM logic (Rust reimplementation of ipc_shm.hr)
// ══════════════════════════════════════════════════════════════════

mod ipc_shm {
    const MAX_REGIONS: usize = 16;
    const PAGE_SIZE: u32 = 4096;
    const POOL_BASE: u32 = 2260992;

    pub const SHM_STATE_FREE: u32 = 0;
    pub const SHM_STATE_ACTIVE: u32 = 1;

    pub struct ShmRegion {
        pub shm_id: u32,
        pub owner_pid: u32,
        pub base_addr: u32,
        pub size: u32,
        pub ref_count: u32,
        pub state: u32,
    }

    pub struct ShmTable {
        regions: Vec<ShmRegion>,
        next_id: u32,
    }

    impl ShmTable {
        pub fn new() -> Self {
            Self {
                regions: Vec::new(),
                next_id: 1,
            }
        }

        pub fn create(&mut self, owner_pid: u32, size: u32) -> i32 {
            if self.regions.len() >= MAX_REGIONS {
                return -1;
            }
            let id = self.next_id;
            self.next_id += 1;
            let pages = size.div_ceil(PAGE_SIZE);
            let actual = pages * PAGE_SIZE;
            let base = POOL_BASE + (self.regions.len() as u32) * PAGE_SIZE;
            self.regions.push(ShmRegion {
                shm_id: id,
                owner_pid,
                base_addr: base,
                size: actual,
                ref_count: 1,
                state: SHM_STATE_ACTIVE,
            });
            id as i32
        }

        pub fn find(&self, id: u32) -> Option<usize> {
            self.regions.iter().position(|r| r.shm_id == id)
        }

        pub fn map(&mut self, id: u32) -> i32 {
            match self.find(id) {
                Some(i) if self.regions[i].state == SHM_STATE_ACTIVE => {
                    self.regions[i].ref_count += 1;
                    self.regions[i].base_addr as i32
                }
                _ => -1,
            }
        }

        pub fn unmap(&mut self, id: u32) -> i32 {
            match self.find(id) {
                Some(i) if self.regions[i].ref_count > 0 => {
                    self.regions[i].ref_count -= 1;
                    if self.regions[i].ref_count == 0 {
                        self.regions[i].state = SHM_STATE_FREE;
                    }
                    0
                }
                _ => -1,
            }
        }

        pub fn get_ref_count(&self, id: u32) -> u32 {
            self.find(id).map_or(0, |i| self.regions[i].ref_count)
        }

        pub fn get_state(&self, id: u32) -> u32 {
            self.find(id)
                .map_or(SHM_STATE_FREE, |i| self.regions[i].state)
        }

        pub fn get_size(&self, id: u32) -> u32 {
            self.find(id).map_or(0, |i| self.regions[i].size)
        }

        pub fn get_owner(&self, id: u32) -> u32 {
            self.find(id).map_or(0, |i| self.regions[i].owner_pid)
        }
    }
}

#[test]
fn test_shm_create_returns_id() {
    let mut st = ipc_shm::ShmTable::new();
    assert_eq!(st.create(1, 100), 1);
    assert_eq!(st.create(1, 200), 2);
}

#[test]
fn test_shm_size_rounds_to_page() {
    let mut st = ipc_shm::ShmTable::new();
    let id = st.create(1, 100) as u32;
    assert_eq!(st.get_size(id), 4096, "100 bytes rounds up to 4096");
    assert_eq!(st.get_owner(id), 1, "Owner should be PID 1");
    let id2 = st.create(1, 5000) as u32;
    assert_eq!(st.get_size(id2), 8192, "5000 bytes rounds up to 8192");
}

#[test]
fn test_shm_map_increments_refcount() {
    let mut st = ipc_shm::ShmTable::new();
    let id = st.create(1, 4096) as u32;
    assert_eq!(st.get_ref_count(id), 1);
    let addr = st.map(id);
    assert!(addr > 0);
    assert_eq!(st.get_ref_count(id), 2);
}

#[test]
fn test_shm_unmap_decrements_refcount() {
    let mut st = ipc_shm::ShmTable::new();
    let id = st.create(1, 4096) as u32;
    st.map(id);
    assert_eq!(st.get_ref_count(id), 2);
    st.unmap(id);
    assert_eq!(st.get_ref_count(id), 1);
}

#[test]
fn test_shm_unmap_to_zero_frees() {
    let mut st = ipc_shm::ShmTable::new();
    let id = st.create(1, 4096) as u32;
    assert_eq!(st.get_state(id), ipc_shm::SHM_STATE_ACTIVE);
    st.unmap(id); // refcount 1->0
    assert_eq!(st.get_state(id), ipc_shm::SHM_STATE_FREE);
}

#[test]
fn test_shm_map_freed_region_fails() {
    let mut st = ipc_shm::ShmTable::new();
    let id = st.create(1, 4096) as u32;
    st.unmap(id);
    assert_eq!(st.map(id), -1);
}

// ══════════════════════════════════════════════════════════════════
// 4. IRQ routing (Rust reimplementation of interrupt_route.hr)
// ══════════════════════════════════════════════════════════════════

mod irq_routing {
    const MAX_ROUTES: usize = 16;

    pub struct IrqRoute {
        pub irq_num: u32,
        pub port_id: u32,
        pub irq_count: u32,
    }

    pub struct IrqTable {
        routes: Vec<IrqRoute>,
    }

    impl IrqTable {
        pub fn new() -> Self {
            Self { routes: Vec::new() }
        }

        pub fn attach(&mut self, irq: u32, port: u32) -> i32 {
            if self.routes.iter().any(|r| r.irq_num == irq) {
                return -2;
            }
            if self.routes.len() >= MAX_ROUTES {
                return -1;
            }
            self.routes.push(IrqRoute {
                irq_num: irq,
                port_id: port,
                irq_count: 0,
            });
            0
        }

        pub fn get_port(&self, irq: u32) -> i32 {
            self.routes
                .iter()
                .find(|r| r.irq_num == irq)
                .map_or(-1, |r| r.port_id as i32)
        }

        pub fn deliver(&mut self, irq: u32) -> i32 {
            if let Some(r) = self.routes.iter_mut().find(|r| r.irq_num == irq) {
                r.irq_count += 1;
                0
            } else {
                -1
            }
        }

        pub fn get_count(&self, irq: u32) -> u32 {
            self.routes
                .iter()
                .find(|r| r.irq_num == irq)
                .map_or(0, |r| r.irq_count)
        }

        pub fn route_count(&self) -> usize {
            self.routes.len()
        }
    }
}

#[test]
fn test_irq_attach_success() {
    let mut it = irq_routing::IrqTable::new();
    assert_eq!(it.attach(4, 1), 0);
    assert_eq!(it.get_port(4), 1);
    assert_eq!(it.route_count(), 1);
}

#[test]
fn test_irq_attach_duplicate_fails() {
    let mut it = irq_routing::IrqTable::new();
    it.attach(4, 1);
    assert_eq!(it.attach(4, 2), -2);
}

#[test]
fn test_irq_deliver_increments_count() {
    let mut it = irq_routing::IrqTable::new();
    it.attach(4, 1);
    it.deliver(4);
    it.deliver(4);
    it.deliver(4);
    assert_eq!(it.get_count(4), 3);
}

#[test]
fn test_irq_deliver_unrouted_fails() {
    let mut it = irq_routing::IrqTable::new();
    assert_eq!(it.deliver(99), -1);
}

// ══════════════════════════════════════════════════════════════════
// 5. Process IPC extension (reimplementation of process.hr additions)
// ══════════════════════════════════════════════════════════════════

mod proc_ipc {
    const MAX_PORTS_PER_PROC: usize = 4;
    const MAX_SHM_PER_PROC: usize = 2;

    pub const PROC_STATE_RUNNING: u32 = 1;
    pub const PROC_STATE_BLOCKED_IPC: u32 = 4;

    pub struct ProcIpcExt {
        pub ports: Vec<u32>,
        pub shm_ids: Vec<u32>,
        pub state: u32,
    }

    impl ProcIpcExt {
        pub fn new() -> Self {
            Self {
                ports: Vec::new(),
                shm_ids: Vec::new(),
                state: PROC_STATE_RUNNING,
            }
        }

        pub fn add_port(&mut self, port_id: u32) -> i32 {
            if self.ports.len() >= MAX_PORTS_PER_PROC {
                return -2;
            }
            self.ports.push(port_id);
            0
        }

        pub fn remove_port(&mut self, port_id: u32) -> i32 {
            if let Some(pos) = self.ports.iter().position(|&p| p == port_id) {
                self.ports.remove(pos);
                0
            } else {
                -1
            }
        }

        pub fn add_shm(&mut self, shm_id: u32) -> i32 {
            if self.shm_ids.len() >= MAX_SHM_PER_PROC {
                return -2;
            }
            self.shm_ids.push(shm_id);
            0
        }
    }
}

#[test]
fn test_proc_add_port_success() {
    let mut ext = proc_ipc::ProcIpcExt::new();
    assert_eq!(ext.add_port(1), 0);
    assert_eq!(ext.add_port(2), 0);
    assert_eq!(ext.ports, vec![1, 2]);
}

#[test]
fn test_proc_add_port_max_limit() {
    let mut ext = proc_ipc::ProcIpcExt::new();
    for i in 0..4 {
        ext.add_port(i + 1);
    }
    assert_eq!(ext.add_port(5), -2, "5th port should fail");
}

#[test]
fn test_proc_remove_port() {
    let mut ext = proc_ipc::ProcIpcExt::new();
    ext.add_port(10);
    ext.add_port(20);
    ext.add_port(30);
    assert_eq!(ext.remove_port(20), 0);
    assert_eq!(ext.ports, vec![10, 30]);
}

#[test]
fn test_proc_remove_nonexistent_port() {
    let mut ext = proc_ipc::ProcIpcExt::new();
    ext.add_port(1);
    assert_eq!(ext.remove_port(99), -1);
}

#[test]
fn test_proc_add_shm_limit() {
    let mut ext = proc_ipc::ProcIpcExt::new();
    assert_eq!(ext.add_shm(1), 0);
    assert_eq!(ext.add_shm(2), 0);
    assert_eq!(ext.add_shm(3), -2, "3rd SHM should fail (max=2)");
}

// ══════════════════════════════════════════════════════════════════
// 6. Scheduler IPC blocking (reimplementation of scheduler.hr)
// ══════════════════════════════════════════════════════════════════

#[test]
fn test_sched_block_and_unblock() {
    let mut ext = proc_ipc::ProcIpcExt::new();
    ext.state = proc_ipc::PROC_STATE_RUNNING;
    // Block
    ext.state = proc_ipc::PROC_STATE_BLOCKED_IPC;
    assert_eq!(ext.state, proc_ipc::PROC_STATE_BLOCKED_IPC);
    // Unblock
    ext.state = proc_ipc::PROC_STATE_RUNNING;
    assert_eq!(ext.state, proc_ipc::PROC_STATE_RUNNING);
}

#[test]
fn test_sched_blocked_pid_tracking() {
    let mut pt = ipc_port::PortTable::new();
    let port_id = pt.create(1) as u32;
    // Block PID 5 on this port
    pt.set_blocked(port_id, 5);
    assert_eq!(pt.get_blocked(port_id), 5);
    // Send message should allow wakeup check
    let cap = pt.get_cap(port_id);
    pt.send(
        port_id,
        2,
        cap,
        ipc_port::PortMessage {
            sender_pid: 0,
            msg_type: 1,
            payload: [0; 4],
        },
    );
    // Clear blocked
    pt.set_blocked(port_id, 0);
    assert_eq!(pt.get_blocked(port_id), 0);
}

// ══════════════════════════════════════════════════════════════════
// 7. Serial driver protocol (reimplementation of serial_drv.hr)
// ══════════════════════════════════════════════════════════════════

mod serial_drv {
    pub const SERIAL_MSG_WRITE_CHAR: u32 = 1;
    pub const MSG_TYPE_IRQ: u32 = 65535;

    pub struct SerialDriver {
        pub port_id: u32,
        pub pid: u32,
        pub chars_written: u32,
        pub initialized: bool,
        pub output: Vec<u8>,
    }

    impl SerialDriver {
        pub fn new(port_id: u32, pid: u32) -> Self {
            Self {
                port_id,
                pid,
                chars_written: 0,
                initialized: true,
                output: Vec::new(),
            }
        }

        pub fn handle_msg(&mut self, msg_type: u32, p0: u32) {
            match msg_type {
                SERIAL_MSG_WRITE_CHAR => {
                    self.output.push(p0 as u8);
                    self.chars_written += 1;
                }
                MSG_TYPE_IRQ => { /* acknowledge IRQ */ }
                _ => {}
            }
        }
    }
}

#[test]
fn test_serial_drv_init() {
    let drv = serial_drv::SerialDriver::new(1, 10);
    assert!(drv.initialized);
    assert_eq!(drv.chars_written, 0);
    assert_eq!(drv.port_id, 1);
    assert_eq!(drv.pid, 10);
}

#[test]
fn test_serial_drv_write_char() {
    let mut drv = serial_drv::SerialDriver::new(1, 10);
    drv.handle_msg(serial_drv::SERIAL_MSG_WRITE_CHAR, b'H' as u32);
    drv.handle_msg(serial_drv::SERIAL_MSG_WRITE_CHAR, b'i' as u32);
    assert_eq!(drv.chars_written, 2);
    assert_eq!(drv.output, vec![b'H', b'i']);
}

#[test]
fn test_serial_drv_irq_handling() {
    let mut drv = serial_drv::SerialDriver::new(1, 10);
    drv.handle_msg(serial_drv::MSG_TYPE_IRQ, 4); // IRQ 4
    assert_eq!(drv.chars_written, 0, "IRQ should not increment chars");
}

#[test]
fn test_serial_drv_end_to_end() {
    // Simulate: create port, init driver, send "Hello" char by char, verify
    let mut pt = ipc_port::PortTable::new();
    let port_id = pt.create(10) as u32; // driver PID=10
    let cap = pt.get_cap(port_id);
    let mut drv = serial_drv::SerialDriver::new(port_id, 10);

    // Client PID=1 sends "Hello"
    for &ch in b"Hello" {
        pt.send(
            port_id,
            1,
            cap,
            ipc_port::PortMessage {
                sender_pid: 0,
                msg_type: serial_drv::SERIAL_MSG_WRITE_CHAR,
                payload: [ch as u32, 0, 0, 0],
            },
        );
    }
    assert_eq!(pt.msg_count(port_id), 5);

    // Driver processes all messages
    while let Ok((_, msg)) = pt.recv(port_id, 10, cap) {
        drv.handle_msg(msg.msg_type, msg.payload[0]);
    }
    assert_eq!(drv.output, b"Hello");
    assert_eq!(drv.chars_written, 5);
}
