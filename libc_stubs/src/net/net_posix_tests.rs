//! Unit tests for `bind`, `listen`, `accept`, and `accept4` across `AF_INET` and `AF_UNIX`.

use super::*;

#[test]
fn test_af_inet_loopback_bind_listen_accept4_send_recv_lifecycle() {
    let _guard = crate::test_mocks::lock_test();
    unsafe {
        let listener = socket(2, 1 | SOCK_NONBLOCK, 0);
        assert!(listener >= KERNEL_FD_BASE);

        let bind_sa = sockaddr_in {
            sin_family: 2,
            sin_port: 18_420u16.to_be(),
            sin_addr: u32::from_le_bytes([127, 0, 0, 1]),
            sin_zero: [0; 8],
        };
        assert_eq!(bind(listener, &bind_sa as *const _ as *const u8, 16), 0);
        assert_eq!(listen(listener, 8), 0);

        // Duplicate bind on active listening port must fail with EADDRINUSE
        let dup_sock = socket(2, 1, 0);
        assert_eq!(bind(dup_sock, &bind_sa as *const _ as *const u8, 16), -1);
        assert_eq!(*crate::__errno_location(), EADDRINUSE);
        assert_eq!(crate::file_io::close(dup_sock), 0);

        // Non-blocking accept with empty backlog must return EAGAIN
        assert_eq!(
            accept(listener, core::ptr::null_mut(), core::ptr::null_mut()),
            -1
        );
        assert_eq!(*crate::__errno_location(), EAGAIN);

        // Invalid accept4 flags must return EINVAL
        assert_eq!(
            accept4(
                listener,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                0x1234
            ),
            -1
        );
        assert_eq!(*crate::__errno_location(), EINVAL);

        // Client connects to 127.0.0.1:18420
        let client = socket(2, 1, 0);
        assert!(client >= KERNEL_FD_BASE);
        assert_eq!(connect(client, &bind_sa as *const _ as *const u8, 16), 0);

        // Server accepts with SOCK_NONBLOCK and inspects peer address
        let mut peer_sa = sockaddr_in {
            sin_family: 0,
            sin_port: 0,
            sin_addr: 0,
            sin_zero: [0; 8],
        };
        let mut peer_len: u32 = 16;
        let accepted = accept4(
            listener,
            &mut peer_sa as *mut _ as *mut u8,
            &mut peer_len,
            SOCK_NONBLOCK,
        );
        assert!(accepted >= KERNEL_FD_BASE);
        assert_eq!(peer_len, 16);
        assert_eq!(peer_sa.sin_family, 2);
        assert_ne!(u16::from_be(peer_sa.sin_port), 0);

        // Bidirectional TCP loopback payload exchange
        let req = b"GET /health HTTP/1.1\r\n\r\n";
        assert_eq!(send(client, req.as_ptr(), req.len(), 0), req.len() as isize);

        let mut rx = [0u8; 64];
        let n = recv(accepted, rx.as_mut_ptr(), rx.len(), 0);
        assert_eq!(n, req.len() as isize);
        assert_eq!(&rx[..n as usize], req);

        // Second non-blocking recv with empty buffer must return EAGAIN
        assert_eq!(recv(accepted, rx.as_mut_ptr(), rx.len(), 0), -1);
        assert_eq!(*crate::__errno_location(), EAGAIN);

        let resp = b"HTTP/1.1 200 OK\r\n\r\nok";
        assert_eq!(
            send(accepted, resp.as_ptr(), resp.len(), 0),
            resp.len() as isize
        );
        let n2 = recv(client, rx.as_mut_ptr(), rx.len(), 0);
        assert_eq!(n2, resp.len() as isize);
        assert_eq!(&rx[..n2 as usize], resp);

        // Closing accepted socket delivers clean EOF (0) to client
        assert_eq!(crate::file_io::close(accepted), 0);
        assert_eq!(recv(client, rx.as_mut_ptr(), rx.len(), 0), 0);

        assert_eq!(crate::file_io::close(client), 0);
        assert_eq!(crate::file_io::close(listener), 0);
    }
}

#[test]
fn test_af_unix_bind_listen_connect_accept_and_eof() {
    let _guard = crate::test_mocks::lock_test();
    unsafe {
        let srv = socket(1, 1 | SOCK_NONBLOCK, 0);
        assert!(srv >= SOCKET_BASE);

        let mut sun = sockaddr_un {
            sun_family: 1,
            sun_path: [0; 108],
        };
        let sock_path = b"/tmp/hros_ipc_test.sock";
        sun.sun_path[..sock_path.len()].copy_from_slice(sock_path);
        let addr_len = (2 + sock_path.len() + 1) as u32;

        assert_eq!(bind(srv, &sun as *const _ as *const u8, addr_len), 0);
        assert_eq!(listen(srv, 4), 0);

        // Duplicate AF_UNIX path bind must return EADDRINUSE
        let dup_u = socket(1, 1, 0);
        assert_eq!(bind(dup_u, &sun as *const _ as *const u8, addr_len), -1);
        assert_eq!(*crate::__errno_location(), EADDRINUSE);
        assert_eq!(crate::file_io::close(dup_u), 0);

        let cli = socket(1, 1, 0);
        assert_eq!(connect(cli, &sun as *const _ as *const u8, addr_len), 0);

        let mut out_sun = sockaddr_un {
            sun_family: 0,
            sun_path: [0; 108],
        };
        let mut out_len: u32 = core::mem::size_of::<sockaddr_un>() as u32;
        let conn = accept4(
            srv,
            &mut out_sun as *mut _ as *mut u8,
            &mut out_len,
            SOCK_NONBLOCK | SOCK_CLOEXEC,
        );
        assert!(conn >= SOCKET_BASE);
        assert_eq!(out_sun.sun_family, 1);
        assert_eq!(&out_sun.sun_path[..sock_path.len()], sock_path);

        let payload = b"ipc-frame-payload";
        assert_eq!(
            send(cli, payload.as_ptr(), payload.len(), 0),
            payload.len() as isize
        );

        let mut buf = [0u8; 64];
        let got = recv(conn, buf.as_mut_ptr(), buf.len(), 0);
        assert_eq!(got, payload.len() as isize);
        assert_eq!(&buf[..got as usize], payload);

        let reply = b"ipc-ack";
        assert_eq!(
            send(conn, reply.as_ptr(), reply.len(), 0),
            reply.len() as isize
        );
        let got_reply = recv(cli, buf.as_mut_ptr(), buf.len(), 0);
        assert_eq!(got_reply, reply.len() as isize);
        assert_eq!(&buf[..got_reply as usize], reply);

        // Closing client delivers EOF to accepted UNIX socket
        assert_eq!(crate::file_io::close(cli), 0);
        assert_eq!(recv(conn, buf.as_mut_ptr(), buf.len(), 0), 0);

        assert_eq!(crate::file_io::close(conn), 0);
        assert_eq!(crate::file_io::close(srv), 0);
    }
}
