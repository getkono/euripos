//! The kernel's view of a TCP connection, `TCP_INFO`, on Linux and Android.
//! See docs/design/estimator.md.

use std::ffi::c_int;
use std::io;
use std::mem::offset_of;
use std::os::fd::AsRawFd as _;
use std::task::Poll;
use std::time::Duration;

use tokio::net::TcpStream;

use super::RoundTrip;

/// The kernel's `struct tcp_info` (`linux/tcp.h`) up to `tcpi_bytes_acked`,
/// declared here since not every libc has it. A newer kernel copies out only
/// what fits, and an older one leaves the end unwritten.
#[repr(C)]
#[derive(Default)]
struct TcpInfo {
    /// Eight one-byte fields and fifteen words.
    _before: [u32; 17],
    /// `tcpi_rtt`, the smoothed round-trip time in microseconds.
    rtt: u32,
    /// Eight words, and two rates of 64 bits each.
    _between: [u32; 12],
    /// `tcpi_bytes_acked`, since Linux 4.1.
    bytes_acked: u64,
}

const _: () = assert!(offset_of!(TcpInfo, rtt) == 68 && offset_of!(TcpInfo, bytes_acked) == 120);

/// The kernel's smoothed round-trip time to the peer of `stream`.
///
/// `None` before the kernel has measured one, and for a peer on this host,
/// such as a local proxy: the time to it says nothing about the network.
pub(crate) fn round_trip_time(stream: &mut TcpStream) -> Poll<Option<RoundTrip>> {
    let remote = stream
        .peer_addr()
        .is_ok_and(|peer| !peer.ip().to_canonical().is_loopback());
    Poll::Ready(if remote { read(stream) } else { None })
}

fn read(stream: &TcpStream) -> Option<RoundTrip> {
    measurement(&tcp_info(stream).ok()?)
}

/// What the kernel reports for `stream`. A field it did not write is zero.
fn tcp_info(stream: &TcpStream) -> io::Result<TcpInfo> {
    let mut info = TcpInfo::default();
    let mut length = libc::socklen_t::try_from(size_of::<TcpInfo>()).map_err(io::Error::other)?;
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
    if result == 0 {
        Ok(info)
    } else {
        Err(io::Error::last_os_error())
    }
}

/// The round trip in `info`: `None` while its time is zero, as it is when the
/// kernel has no measurement or did not write the field.
fn measurement(info: &TcpInfo) -> Option<RoundTrip> {
    (info.rtt > 0).then(|| RoundTrip {
        time: Duration::from_micros(info.rtt.into()),
        acked: info.bytes_acked,
    })
}

#[cfg(test)]
mod tests {
    use std::task::Poll;
    use std::time::Duration;

    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    use super::{RoundTrip, TcpInfo, measurement, round_trip_time, tcp_info};

    #[tokio::test]
    async fn a_peer_on_this_host_has_no_round_trip_time() {
        for address in ["127.0.0.1:0", "[::1]:0"] {
            // A host may have no IPv6.
            let Ok(listener) = tokio::net::TcpListener::bind(address).await else {
                continue;
            };
            let address = listener.local_addr().expect("an address");
            let mut stream = tokio::net::TcpStream::connect(address)
                .await
                .expect("connect");
            assert_eq!(round_trip_time(&mut stream), Poll::Ready(None));
        }
    }

    #[tokio::test]
    async fn only_an_acknowledgement_of_sent_bytes_counts_as_a_new_measurement() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let address = listener.local_addr().expect("an address");
        let mut near = tokio::net::TcpStream::connect(address)
            .await
            .expect("connect");
        let (mut far, _) = listener.accept().await.expect("accept");
        let mut buffer = [0; 5];

        // The counts alone: a loopback round trip may measure as zero.
        let acked = |stream: &tokio::net::TcpStream| {
            tcp_info(stream).expect("getsockopt(TCP_INFO)").bytes_acked
        };
        let opened = acked(&near);
        far.write_all(b"bytes").await.expect("send");
        near.read_exact(&mut buffer).await.expect("receive");
        assert_eq!(acked(&near), opened);

        // What the peer sends after it has read them acknowledges them.
        near.write_all(b"bytes").await.expect("send");
        far.read_exact(&mut buffer).await.expect("receive");
        far.write_all(b"bytes").await.expect("send");
        near.read_exact(&mut buffer).await.expect("receive");
        assert_eq!(acked(&near), opened + 5);
    }

    #[test]
    fn a_round_trip_of_zero_is_no_measurement() {
        let info = |rtt| TcpInfo {
            rtt,
            bytes_acked: 7,
            ..TcpInfo::default()
        };
        assert_eq!(measurement(&info(0)), None);
        assert_eq!(
            measurement(&info(1)),
            Some(RoundTrip {
                time: Duration::from_micros(1),
                acked: 7,
            })
        );
    }
}
