//! Synchronous network RPCs (`avf_raw_http_fetch`, `hr_avf_net_request`) and live bridge
//! telemetry counters over Android AVF `virtio-vsock`.

use alloc::vec::Vec;
use libhr_common::syscall::{EINVAL, ENOMEM, ENOSYS, ETIMEDOUT};

use super::protocol::AvfNetOp;
use super::{
    desktop, is_avf_platform, poll_and_tick_desktop, read_ticks_u64, with_bridge, ENOTCONN,
    ERR_MSG_BRIDGE_DISCONNECTED, ERR_MSG_NET_TIMEOUT, NET_TIMEOUT_SPINS, NET_TIMEOUT_TICKS,
};

/// Returns live AVF bridge driver telemetry:
/// `(connected, net_ops, net_bytes, frames_sent, fb_bytes, hid_events, console_bytes)`.
pub(crate) fn avf_driver_counters() -> (bool, u64, u64, u64, u64, u64, u64) {
    with_bridge(|st| {
        (
            st.connected,
            st.net_ops,
            st.net_bytes,
            st.frames_sent,
            st.fb_bytes,
            st.hid_events,
            st.console_bytes,
        )
    })
}

/// Executes a raw HTTP/HTTPS GET over the Android AVF `virtio-vsock` Wi-Fi bridge (`op = 5`),
/// returning `(status_code, raw_http_response_bytes)` for `HROS_SYS_AVF_HTTP_FETCH`.
pub(crate) fn avf_raw_http_fetch(url: &[u8]) -> Result<(u16, Vec<u8>), i64> {
    if !is_avf_platform() {
        return Err(-ENOSYS);
    }
    if url.is_empty() {
        return Err(-EINVAL);
    }
    let req_id = with_bridge(|st| {
        if !st.initialized || !st.connected {
            return None;
        }
        let id = st.next_net_req_id;
        st.next_net_req_id = id.wrapping_add(1).max(1);
        st.net_resp.ready = false;
        st.net_resp.req_id = 0;
        let idb = id.to_le_bytes();
        let hdr = [AvfNetOp::RawHttp.as_u8(), idb[0], idb[1], 0u8];
        st.send_net_req_chunked(&hdr, url).then_some(id)
    })
    .ok_or(-ENOTCONN)?;

    let start_ticks = read_ticks_u64();
    for _ in 0..NET_TIMEOUT_SPINS {
        let done = with_bridge(|st| {
            st.drain_rx_queue();
            if st.net_resp.ready && st.net_resp.req_id == req_id {
                let status = st.net_resp.status;
                let bytes = core::mem::take(&mut st.net_resp.buf);
                st.net_resp.ready = false;
                st.net_resp.len = 0;
                return Some(Ok((status, bytes)));
            }
            if !st.connected {
                return Some(Err(-ENOTCONN));
            }
            None
        });
        if let Some(res) = done {
            return res;
        }
        if read_ticks_u64().saturating_sub(start_ticks) >= NET_TIMEOUT_TICKS {
            break;
        }
        core::hint::spin_loop();
    }
    Err(-ETIMEDOUT)
}

/// Polls pending `virtio-vsock` RX/TX/desktop state once.
#[no_mangle]
pub extern "C" fn hr_avf_poll() {
    poll_and_tick_desktop();
}

/// Renders and pushes the `800x600` HR-OS desktop over `virtio-vsock` (`force != 0` forces redraw).
/// Returns `1` if sent to a connected host bridge, `0` otherwise.
#[no_mangle]
pub extern "C" fn hr_avf_present_desktop(force: i64) -> i64 {
    if !is_avf_platform() {
        return 0;
    }
    with_bridge(|st| i64::from(st.present_desktop_locked(force != 0)))
}

/// Issues a synchronous network RPC (`1=HTTP_GET`, `2=DNS_LOOKUP`, `3=TCP_PING`, `4=NET_INFO`) over
/// the Android AVF `virtio-vsock` bridge (`wlan0`), updates the desktop Wi-Fi Network Bridge card,
/// NUL-terminates the response in `out_ptr`, and returns copied byte length or negative errno.
///
/// # Safety
/// `arg_ptr` (when `arg_len > 0`) must point to readable memory and `out_ptr` must point to at
/// least `out_cap` writable bytes (kernel `MEM_*` addresses are translated automatically).
#[no_mangle]
pub unsafe extern "C" fn hr_avf_net_request(
    op: i64,
    arg_ptr: i64,
    arg_len: i64,
    out_ptr: i64,
    out_cap: i64,
) -> i64 {
    let Some(net_op) = AvfNetOp::from_cli_op(op) else {
        return -EINVAL;
    };
    if out_ptr == 0 || out_cap <= 1 {
        return -EINVAL;
    }
    let mut arg_buf = Vec::new();
    if arg_ptr != 0 && arg_len > 0 {
        let n = arg_len as usize;
        if let Err(_oom) = arg_buf.try_reserve_exact(n) {
            return -ENOMEM;
        }
        let src = crate::hw_io::translate_addr(arg_ptr) as *const u8;
        arg_buf.extend_from_slice(core::slice::from_raw_parts(src, n));
    }

    let dst = crate::hw_io::translate_addr(out_ptr) as *mut u8;
    let cap = (out_cap as usize).saturating_sub(1);

    let req_id_opt = with_bridge(|st| {
        if !st.initialized || !st.connected {
            return None;
        }
        let req_id = st.next_net_req_id;
        st.next_net_req_id = req_id.wrapping_add(1).max(1);
        st.net_resp.ready = false;
        st.net_resp.req_id = 0;
        let id_bytes = req_id.to_le_bytes();
        let req_hdr = [net_op.as_u8(), id_bytes[0], id_bytes[1], 0u8];
        if st.send_net_req_chunked(&req_hdr, &arg_buf) {
            Some(req_id)
        } else {
            None
        }
    });

    let Some(req_id) = req_id_opt else {
        let n = ERR_MSG_BRIDGE_DISCONNECTED.len().min(cap);
        core::ptr::copy_nonoverlapping(ERR_MSG_BRIDGE_DISCONNECTED.as_ptr(), dst, n);
        *dst.add(n) = 0;
        return -ENOTCONN;
    };

    let start_ticks = read_ticks_u64();
    for _ in 0..NET_TIMEOUT_SPINS {
        let done = with_bridge(|st| {
            st.drain_rx_queue();
            if st.net_resp.ready && st.net_resp.req_id == req_id {
                let status = st.net_resp.status;
                let resp_len = st.net_resp.len;
                let resp_buf = core::mem::take(&mut st.net_resp.buf);
                st.net_resp.len = 0;
                let n = resp_len.min(cap);
                core::ptr::copy_nonoverlapping(resp_buf.as_ptr(), dst, n);
                *dst.add(n) = 0;
                let title = net_op.status_banner(status);
                desktop::set_network_card(title, &resp_buf[..resp_len]);
                st.net_resp.ready = false;
                if !st.present_desktop_locked(true) && st.connected {
                    st.pending_full_fb = true;
                }
                return Some((n as i64, resp_buf));
            }
            if !st.connected {
                return Some((-ENOTCONN, alloc::vec::Vec::new()));
            }
            None
        });
        if let Some((res, resp_buf)) = done {
            drop(resp_buf);
            return res;
        }
        if read_ticks_u64().saturating_sub(start_ticks) >= NET_TIMEOUT_TICKS {
            break;
        }
        core::hint::spin_loop();
    }

    let n = ERR_MSG_NET_TIMEOUT.len().min(cap);
    core::ptr::copy_nonoverlapping(ERR_MSG_NET_TIMEOUT.as_ptr(), dst, n);
    *dst.add(n) = 0;
    -ETIMEDOUT
}
