//! The kernel's view of a TCP connection, `TCP_INFO`, on Linux and Android.
//! See docs/design/estimator.md.

use std::ffi::c_int;
use std::os::fd::AsRawFd as _;
use std::time::Duration;

use tokio::net::TcpStream;

/// The fields of the kernel's `struct tcp_info` (`linux/tcp.h`) up to
/// `tcpi_total_retrans`, as 32-bit words: every kernel since 2.6 has them, and
/// a newer one copies out only what fits. Read by offset, since not every
/// libc declares the struct.
type TcpInfo = [u32; 26];

/// The word of `tcpi_rtt`, the smoothed round-trip time in microseconds: it
/// follows eight one-byte fields and fifteen words.
const RTT: usize = 17;

/// The kernel's smoothed round-trip time to the peer of `stream`.
///
/// `None` before the kernel has measured one, and for a peer on this host,
/// such as a local proxy: the time to it says nothing about the network.
pub(crate) fn round_trip_time(stream: &TcpStream) -> Option<Duration> {
    if stream.peer_addr().ok()?.ip().to_canonical().is_loopback() {
        return None;
    }
    let mut info: TcpInfo = [0; 26];
    let mut length = libc::socklen_t::try_from(size_of::<TcpInfo>()).ok()?;
    // SAFETY: `stream` keeps the descriptor open for the call, and the kernel
    // writes at most `length` bytes to `info`, which is that long and for
    // which every bit pattern is valid.
    let result: c_int = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_INFO,
            (&raw mut info).cast(),
            &raw mut length,
        )
    };
    // A field the kernel did not write is still zero, as one it has no
    // measurement for is.
    (result == 0 && info[RTT] > 0).then(|| Duration::from_micros(info[RTT].into()))
}

#[cfg(test)]
mod tests {
    use super::round_trip_time;

    #[tokio::test]
    async fn a_peer_on_this_host_has_no_round_trip_time() {
        for address in ["127.0.0.1:0", "[::1]:0"] {
            // A host may have no IPv6.
            let Ok(listener) = tokio::net::TcpListener::bind(address).await else {
                continue;
            };
            let address = listener.local_addr().expect("an address");
            let stream = tokio::net::TcpStream::connect(address)
                .await
                .expect("connect");
            assert_eq!(round_trip_time(&stream), None);
        }
    }
}
