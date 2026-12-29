//! Response decompression: the content codings a build asks for in
//! `Accept-Encoding` (RFC 9110 §12.5.3) and decodes (§8.4), one Cargo
//! feature each.
//!
//! See docs/design/parity.md, "Response decompression".

use std::io;

use bytes::{Buf as _, Bytes, BytesMut};
use http::{HeaderValue, Method, Response, StatusCode, header};

use crate::Body;

/// Each content coding a build can decode, with whether this build does.
const CODINGS: [(&str, bool); 3] = [
    ("gzip", cfg!(feature = "gzip")),
    ("br", cfg!(feature = "brotli")),
    ("zstd", cfg!(feature = "zstd")),
];

/// The `Accept-Encoding` this build sends: the codings it decodes, or
/// `None` when it decodes none and so asks for none.
pub(crate) fn accept_encoding() -> Option<HeaderValue> {
    let codings: Vec<&str> = CODINGS
        .iter()
        .filter(|(_, enabled)| *enabled)
        .map(|(name, _)| *name)
        .collect();
    (!codings.is_empty())
        .then(|| HeaderValue::from_str(&codings.join(", ")))?
        .ok()
}

/// `response` to a request of `method`, its body decoded when it carries
/// one content coding this build decodes. The decoded response has no
/// `Content-Encoding` and no `Content-Length`, which described the encoded
/// bytes. Anything else is returned as it is.
pub(crate) fn decode(mut response: Response<Body>, method: &Method) -> Response<Body> {
    let status = response.status();
    if *method == Method::HEAD
        || status == StatusCode::NO_CONTENT
        || status == StatusCode::NOT_MODIFIED
    {
        return response;
    }
    let mut codings = response.headers().get_all(header::CONTENT_ENCODING).iter();
    let (Some(coding), None) = (codings.next(), codings.next()) else {
        return response;
    };
    let Some(decoder) = coding.to_str().ok().and_then(Decoder::for_coding) else {
        return response;
    };
    let headers = response.headers_mut();
    headers.remove(header::CONTENT_ENCODING);
    headers.remove(header::CONTENT_LENGTH);
    response.map(|body| Body::decoded(body, decoder))
}

/// The most decoded output one step hands out: 32 KiB, so however far a
/// few encoded bytes expand, a decoded body holds no more than about this
/// much output at once. gzip's decoder buffers its output in steps of the
/// same size.
#[cfg_attr(
    not(any(feature = "brotli", feature = "zstd")),
    expect(dead_code, reason = "only the brotli and zstd decoders use it")
)]
const STEP: usize = 32 << 10;

/// A decoder for one content coding, fed the encoded body piece by piece
/// and drained a bounded step at a time.
pub(crate) struct Decoder {
    coding: Coding,
    /// Encoded bytes received and not yet decoded.
    pending: BytesMut,
    /// Set once the encoded body has had a byte.
    started: bool,
}

/// The decoding state of one content coding.
enum Coding {
    /// gzip (RFC 9110 §8.4.1.3, RFC 1952), every member of the stream.
    #[cfg(feature = "gzip")]
    Gzip(Box<flate2::write::MultiGzDecoder<Vec<u8>>>),
    /// Brotli (RFC 7932).
    #[cfg(feature = "brotli")]
    Brotli(Box<brotli::Brotli>),
    /// Zstandard (RFC 8878 §7.2).
    #[cfg(feature = "zstd")]
    Zstd(Box<zstd::Zstd>),
    /// A build with no coding has no decoder to make.
    #[cfg(not(any(feature = "gzip", feature = "brotli", feature = "zstd")))]
    #[expect(
        dead_code,
        reason = "uninhabited: it only makes the matches exhaustive"
    )]
    None(std::convert::Infallible),
}

#[cfg_attr(
    not(any(feature = "brotli", feature = "zstd")),
    expect(dead_code, reason = "only the brotli and zstd decoders use it")
)]
fn invalid(error: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
}

impl Decoder {
    /// The decoder for the content coding named `coding`, if this build has
    /// one.
    fn for_coding(coding: &str) -> Option<Self> {
        let coding = coding.trim();
        #[cfg(feature = "gzip")]
        if coding.eq_ignore_ascii_case("gzip") || coding.eq_ignore_ascii_case("x-gzip") {
            return Some(Self::new(Coding::Gzip(Box::new(
                flate2::write::MultiGzDecoder::new(Vec::new()),
            ))));
        }
        #[cfg(feature = "brotli")]
        if coding.eq_ignore_ascii_case("br") {
            return Some(Self::new(Coding::Brotli(Box::default())));
        }
        #[cfg(feature = "zstd")]
        if coding.eq_ignore_ascii_case("zstd") {
            return Some(Self::new(Coding::Zstd(Box::default())));
        }
        let _ = coding;
        None
    }

    #[cfg_attr(
        not(any(feature = "gzip", feature = "brotli", feature = "zstd")),
        expect(dead_code, reason = "a build with no coding makes no decoder")
    )]
    fn new(coding: Coding) -> Self {
        Self {
            coding,
            pending: BytesMut::new(),
            started: false,
        }
    }

    /// Takes `input`, the next piece of the encoded body. Call
    /// [`next`](Self::next) until it returns `None` before feeding more, so
    /// the encoded bytes held stay those of one unfinished unit of the
    /// coding.
    pub(crate) fn feed(&mut self, input: &[u8]) {
        self.started |= !input.is_empty();
        self.pending.extend_from_slice(input);
    }

    /// The next step of output, at most about [`STEP`] bytes, from the
    /// input fed so far, or `None` once that input is used up.
    pub(crate) fn next(&mut self) -> io::Result<Option<Bytes>> {
        loop {
            let (used, output) = self.coding.step(&self.pending)?;
            self.pending.advance(used);
            if !output.is_empty() {
                return Ok(Some(output));
            }
            if used == 0 {
                return Ok(None);
            }
        }
    }

    /// Once the encoded body has ended: the next step of the output left,
    /// `None` once it is all handed out, or an error when the body ended
    /// before its coding's end. An encoded body of no bytes is an empty
    /// body, not a stream cut short.
    pub(crate) fn finish(&mut self) -> io::Result<Option<Bytes>> {
        if !self.started {
            return Ok(None);
        }
        if let Some(output) = self.next()? {
            return Ok(Some(output));
        }
        if !self.pending.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "the encoded body ended inside its coding",
            ));
        }
        let output = self.coding.finish()?;
        Ok((!output.is_empty()).then_some(output))
    }
}

impl Coding {
    /// Decodes from the start of `input` until a step of output is ready
    /// or `input` is used up, and returns how much of `input` it used and
    /// the output. No output and nothing used means it needs more input.
    fn step(&mut self, input: &[u8]) -> io::Result<(usize, Bytes)> {
        let _ = input;
        match self {
            #[cfg(feature = "gzip")]
            Self::Gzip(decoder) => {
                use std::io::Write as _;
                if input.is_empty() {
                    return Ok((0, Bytes::new()));
                }
                // One `write` decodes into the decoder's own 32 KiB buffer
                // and moves what it held before into the `Vec`, so each
                // step's output is bounded by that buffer.
                let used = decoder.write(input)?;
                Ok((used, std::mem::take(decoder.get_mut()).into()))
            }
            #[cfg(feature = "brotli")]
            Self::Brotli(decoder) => decoder.step(input),
            #[cfg(feature = "zstd")]
            Self::Zstd(decoder) => decoder.step(input),
            #[cfg(not(any(feature = "gzip", feature = "brotli", feature = "zstd")))]
            Self::None(never) => match *never {},
        }
    }

    /// The output left once all input has been decoded, or an error when
    /// the coding has not reached its end.
    fn finish(&mut self) -> io::Result<Bytes> {
        match self {
            #[cfg(feature = "gzip")]
            Self::Gzip(decoder) => {
                decoder.try_finish()?;
                Ok(std::mem::take(decoder.get_mut()).into())
            }
            #[cfg(feature = "brotli")]
            Self::Brotli(decoder) => decoder.finish().map(|()| Bytes::new()),
            #[cfg(feature = "zstd")]
            Self::Zstd(decoder) => decoder.finish().map(|()| Bytes::new()),
            #[cfg(not(any(feature = "gzip", feature = "brotli", feature = "zstd")))]
            Self::None(never) => match *never {},
        }
    }
}

/// A Brotli decoder that writes at most [`STEP`] bytes of output a step.
#[cfg(feature = "brotli")]
mod brotli {
    use std::io;

    use brotli_decompressor::{BrotliDecompressStream, BrotliResult, BrotliState, StandardAlloc};
    use bytes::Bytes;

    use super::{STEP, invalid};

    pub(crate) struct Brotli {
        state: BrotliState<StandardAlloc, StandardAlloc, StandardAlloc>,
        total_out: usize,
        /// Set once the stream has reached its end.
        ended: bool,
    }

    impl Default for Brotli {
        fn default() -> Self {
            Self {
                state: BrotliState::new(
                    StandardAlloc::default(),
                    StandardAlloc::default(),
                    StandardAlloc::default(),
                ),
                total_out: 0,
                ended: false,
            }
        }
    }

    impl Brotli {
        pub(crate) fn step(&mut self, input: &[u8]) -> io::Result<(usize, Bytes)> {
            if self.ended {
                return if input.is_empty() {
                    Ok((0, Bytes::new()))
                } else {
                    Err(invalid("data after the end of the brotli stream"))
                };
            }
            let mut output = vec![0; STEP];
            let (mut available_in, mut used) = (input.len(), 0);
            let (mut available_out, mut written) = (output.len(), 0);
            match BrotliDecompressStream(
                &mut available_in,
                &mut used,
                input,
                &mut available_out,
                &mut written,
                &mut output,
                &mut self.total_out,
                &mut self.state,
            ) {
                BrotliResult::ResultFailure => return Err(invalid("a corrupt brotli stream")),
                BrotliResult::ResultSuccess => self.ended = true,
                BrotliResult::NeedsMoreInput | BrotliResult::NeedsMoreOutput => {}
            }
            output.truncate(written);
            Ok((used, output.into()))
        }

        pub(crate) fn finish(&self) -> io::Result<()> {
            if self.ended {
                Ok(())
            } else {
                Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "the brotli stream ended early",
                ))
            }
        }
    }
}

/// A Zstandard decoder over a body that arrives in pieces of any size.
///
/// `ruzstd` decodes whole blocks from a reader, so the frame and block
/// headers are read here to hand it only complete blocks (RFC 8878 §3.1.1).
/// One block decodes to at most 128 KiB, which is handed out a [`STEP`] at
/// a time before the next block is decoded.
#[cfg(feature = "zstd")]
mod zstd {
    use std::io::{self, Read as _};

    use bytes::Bytes;
    use ruzstd::decoding::{BlockDecodingStrategy, FrameDecoder};

    use super::{STEP, invalid};

    /// The largest window a `zstd` content coding may use (RFC 9659 §3).
    const MAX_WINDOW: u64 = 8 << 20;

    /// The magic number that starts a Zstandard frame.
    const MAGIC: u32 = 0xFD2F_B528;

    pub(crate) struct Zstd {
        decoder: FrameDecoder,
        /// Inside a frame: what is known of it.
        frame: Option<Frame>,
        /// Inside a skippable frame: how many bytes of it are still to be
        /// dropped.
        skip: u32,
    }

    #[derive(Clone, Copy)]
    struct Frame {
        /// Whether its blocks end with a checksum.
        checksum: bool,
        /// Whether its last block has been decoded.
        ended: bool,
    }

    impl Default for Zstd {
        fn default() -> Self {
            let mut decoder = FrameDecoder::new();
            decoder.set_max_window_size(MAX_WINDOW);
            Self {
                decoder,
                frame: None,
                skip: 0,
            }
        }
    }

    impl Zstd {
        pub(crate) fn step(&mut self, input: &[u8]) -> io::Result<(usize, Bytes)> {
            let mut used = 0;
            loop {
                // Output already decoded goes out first, a step at a time.
                let ready = self.decoder.can_collect();
                if ready > 0 {
                    let mut output = vec![0; ready.min(STEP)];
                    let read = self.decoder.read(&mut output)?;
                    output.truncate(read);
                    return Ok((used, output.into()));
                }
                let rest = &input[used..];
                if self.skip > 0 {
                    // Dropped as it arrives: the frame may be up to 4 GiB.
                    let dropped = u32::try_from(rest.len()).unwrap_or(u32::MAX).min(self.skip);
                    if dropped == 0 {
                        return Ok((used, Bytes::new()));
                    }
                    self.skip -= dropped;
                    used += dropped as usize;
                    continue;
                }
                let Some(frame) = self.frame else {
                    let header = self.start_frame(rest)?;
                    if header == 0 {
                        return Ok((used, Bytes::new()));
                    }
                    used += header;
                    continue;
                };
                if frame.ended {
                    // The checksum covers the output, so it is checked once
                    // all of it has been read out.
                    if frame.checksum
                        && self.decoder.get_checksum_from_data()
                            != self.decoder.get_calculated_checksum()
                    {
                        return Err(invalid("a zstd frame failed its checksum"));
                    }
                    self.frame = None;
                    continue;
                }
                // A block is a three-byte header, then its content: the
                // block's size for a raw or compressed block, one byte for
                // an RLE block (§3.1.1.2).
                let Some(header) = rest.get(..3) else {
                    return Ok((used, Bytes::new()));
                };
                let header = u32::from_le_bytes([header[0], header[1], header[2], 0]);
                let last = header & 1 == 1;
                let size = (header >> 3) as usize;
                let content = match (header >> 1) & 3 {
                    0 | 2 => size,
                    1 => 1,
                    _ => return Err(invalid("a reserved zstd block type")),
                };
                let whole = 3 + content + if last && frame.checksum { 4 } else { 0 };
                let Some(mut block) = rest.get(..whole) else {
                    return Ok((used, Bytes::new()));
                };
                self.decoder
                    .decode_blocks(&mut block, BlockDecodingStrategy::UptoBlocks(1))
                    .map_err(invalid)?;
                used += whole;
                self.frame = Some(Frame {
                    ended: last,
                    ..frame
                });
            }
        }

        /// Starts the next frame, skippable or not, once its header is at
        /// the start of `input`, and returns how many bytes the header is:
        /// none while it has not all arrived.
        fn start_frame(&mut self, input: &[u8]) -> io::Result<usize> {
            let Some(magic) = input.get(..4) else {
                return Ok(0);
            };
            let magic = u32::from_le_bytes([magic[0], magic[1], magic[2], magic[3]]);
            if magic & 0xFFFF_FFF0 == 0x184D_2A50 {
                // A skippable frame (§3.1.2): its size, then that many bytes.
                let Some(size) = input.get(4..8) else {
                    return Ok(0);
                };
                self.skip = u32::from_le_bytes([size[0], size[1], size[2], size[3]]);
                return Ok(8);
            }
            if magic != MAGIC {
                return Err(invalid("not a zstd frame"));
            }
            // §3.1.1.1: the descriptor sets which optional fields follow.
            let Some(&descriptor) = input.get(4) else {
                return Ok(0);
            };
            let single_segment = descriptor & 0x20 != 0;
            let window = usize::from(!single_segment);
            let dictionary = [0, 1, 2, 4][usize::from(descriptor & 3)];
            let content_size = match descriptor >> 6 {
                0 => usize::from(single_segment),
                1 => 2,
                2 => 4,
                _ => 8,
            };
            let header = 5 + window + dictionary + content_size;
            let Some(mut source) = input.get(..header) else {
                return Ok(0);
            };
            self.decoder.reset(&mut source).map_err(invalid)?;
            self.frame = Some(Frame {
                checksum: descriptor & 0x04 != 0,
                ended: false,
            });
            Ok(header)
        }

        pub(crate) fn finish(&self) -> io::Result<()> {
            if self.frame.is_some() || self.skip > 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "the zstd stream ended inside a frame",
                ));
            }
            Ok(())
        }
    }
}

/// Checks what must hold for any `encoded` body under `coding`, where this
/// build decodes it: it is decoded without a panic, a bounded step at a time,
/// and to the same result whatever pieces it arrives in.
#[cfg(any(test, fuzzing))]
pub(crate) fn check(coding: &str, encoded: &[u8]) {
    /// Where to stop: a few bytes may expand to any amount.
    const ENOUGH: usize = 1 << 20;
    // The output, and whether it is all of it: `None` where it was enough.
    let decode = |piece: usize| {
        let mut decoder = Decoder::for_coding(coding)?;
        let mut output = Vec::new();
        let mut pieces = encoded.chunks(piece);
        let whole = loop {
            let next = pieces.next();
            if let Some(input) = next {
                decoder.feed(input);
            }
            let end = loop {
                let step = if next.is_some() {
                    decoder.next()
                } else {
                    decoder.finish()
                };
                match step {
                    Ok(Some(step)) => {
                        assert!(!step.is_empty() && step.len() <= 64 << 10, "unbounded");
                        output.extend_from_slice(&step);
                        if output.len() > ENOUGH {
                            break Some(None);
                        }
                    }
                    Ok(None) => break next.is_none().then_some(Some(true)),
                    Err(_) => break Some(Some(false)),
                }
            };
            if let Some(end) = end {
                break end;
            }
        };
        Some((output, whole))
    };
    let (Some((at_once, whole)), Some((in_pieces, piecewise))) =
        (decode(encoded.len().max(1)), decode(7))
    else {
        return;
    };
    let common = at_once.len().min(in_pieces.len());
    assert!(at_once[..common] == in_pieces[..common], "other output");
    if let (Some(whole), Some(piecewise)) = (whole, piecewise) {
        assert_eq!(whole, piecewise, "valid in one of the two only");
        assert!(!whole || at_once.len() == in_pieces.len(), "other length");
    }
}

#[cfg(test)]
mod tests {
    #[cfg(any(feature = "gzip", feature = "brotli", feature = "zstd"))]
    use super::Decoder;
    use super::{accept_encoding, check, decode};
    use crate::Body;
    use crate::property::{bytes, config};
    use http::{Method, Response, header};
    use proptest::prelude::proptest;

    /// `hello, world\n` repeated 64 times, the plain text every fixture
    /// encodes (made with the `gzip`, `brotli` and `zstd` tools).
    #[cfg(any(feature = "gzip", feature = "brotli", feature = "zstd"))]
    fn plain() -> String {
        "hello, world\n".repeat(64)
    }

    #[test]
    fn accept_encoding_names_exactly_the_enabled_codings() {
        let expected: Vec<&str> = [
            (cfg!(feature = "gzip"), "gzip"),
            (cfg!(feature = "brotli"), "br"),
            (cfg!(feature = "zstd"), "zstd"),
        ]
        .into_iter()
        .filter_map(|(on, name)| on.then_some(name))
        .collect();
        let sent = accept_encoding().map(|value| value.to_str().expect("ascii").to_owned());
        assert_eq!(sent, (!expected.is_empty()).then(|| expected.join(", ")));
    }

    #[test]
    fn an_unknown_or_layered_coding_is_left_as_it_is() {
        for codings in [&["compress"][..], &["gzip", "br"]] {
            let mut response = Response::new(Body::from("x"));
            for coding in codings {
                response
                    .headers_mut()
                    .append(header::CONTENT_ENCODING, coding.parse().expect("a value"));
            }
            let response = decode(response, &Method::GET);
            assert_eq!(
                response
                    .headers()
                    .get_all(header::CONTENT_ENCODING)
                    .iter()
                    .count(),
                codings.len()
            );
        }
    }

    proptest! {
        #![proptest_config(config())]

        #[test]
        fn any_body_decodes_alike_in_any_pieces(
            gzip in bytes(include_bytes!("../tests/parity/fixtures/hello.gz")),
            brotli in bytes(include_bytes!("../tests/parity/fixtures/hello.br")),
            zstd in bytes(include_bytes!("../tests/parity/fixtures/hello.zst")),
        ) {
            check("gzip", &gzip);
            check("br", &brotli);
            check("zstd", &zstd);
        }
    }

    #[cfg(feature = "zstd")]
    proptest! {
        #![proptest_config(config())]

        #[test]
        fn zstd_frames_decode_to_what_was_encoded(
            // `None` is a skippable frame.
            frames in proptest::collection::vec(
                proptest::option::of(proptest::collection::vec(0_u8..4, 0..2000)),
                0..5,
            ),
            step in 1_usize..5000,
        ) {
            use ruzstd::encoding::{CompressionLevel, compress_to_vec};
            let encoded: Vec<u8> = frames
                .iter()
                .flat_map(|frame| match frame {
                    Some(plain) => compress_to_vec(&plain[..], CompressionLevel::Fastest),
                    None => skippable(300),
                })
                .collect();
            let decoded = decode_in_steps("zstd", &encoded, step).expect("decodes");
            let plain: Vec<u8> = frames.into_iter().flatten().flatten().collect();
            proptest::prop_assert_eq!(decoded, plain);
        }
    }

    /// Feeds `encoded` to a decoder for `coding` in pieces of `step` bytes.
    #[cfg(any(feature = "gzip", feature = "brotli", feature = "zstd"))]
    fn decode_in_steps(coding: &str, encoded: &[u8], step: usize) -> std::io::Result<Vec<u8>> {
        let mut decoder = Decoder::for_coding(coding).expect("a decoder in this build");
        let mut out = Vec::new();
        for piece in encoded.chunks(step) {
            decoder.feed(piece);
            while let Some(output) = decoder.next()? {
                out.extend_from_slice(&output);
            }
        }
        while let Some(output) = decoder.finish()? {
            out.extend_from_slice(&output);
        }
        Ok(out)
    }

    /// Checks that `encoded` decodes to [`plain`] fed in pieces of any
    /// size, and that it fails truncated. Corrupted, it fails when
    /// `checksummed`, and otherwise never decodes to the original: brotli
    /// carries no checksum, so a flipped byte may still decode.
    #[cfg(any(feature = "gzip", feature = "brotli", feature = "zstd"))]
    fn check_coding(coding: &str, encoded: &[u8], checksummed: bool) {
        for step in [1, 7, 4096] {
            let decoded = decode_in_steps(coding, encoded, step).expect("decodes");
            assert_eq!(
                String::from_utf8(decoded).expect("utf-8"),
                plain(),
                "{step}"
            );
        }
        let truncated = &encoded[..encoded.len() - 3];
        assert!(decode_in_steps(coding, truncated, 5).is_err(), "truncated");
        let mut corrupt = encoded.to_vec();
        let middle = corrupt.len() / 2;
        corrupt[middle] ^= 0xff;
        let decoded = decode_in_steps(coding, &corrupt, 5);
        if checksummed {
            assert!(decoded.is_err(), "corrupt");
        } else {
            assert_ne!(decoded.ok(), Some(plain().into_bytes()), "corrupt");
        }
    }

    #[cfg(feature = "gzip")]
    #[test]
    fn gzip_decodes_in_any_pieces_and_rejects_truncation_and_corruption() {
        check_coding(
            "gzip",
            include_bytes!("../tests/parity/fixtures/hello.gz"),
            true,
        );
        assert!(Decoder::for_coding("X-GZIP").is_some());
    }

    /// RFC 1952 §2.2: a gzip stream is one member after another, as `cat a.gz
    /// b.gz` makes it, and the members decode to one body.
    #[cfg(feature = "gzip")]
    #[test]
    fn gzip_decodes_member_after_member_and_rejects_a_truncated_one() {
        let member = include_bytes!("../tests/parity/fixtures/hello.gz");
        let encoded = [&member[..], member, member].concat();
        for step in [1, 7, member.len(), encoded.len()] {
            let decoded = decode_in_steps("gzip", &encoded, step).expect("decodes");
            assert_eq!(decoded, plain().repeat(3).into_bytes(), "{step}");
        }
        // Cut inside the last member's trailer, then inside its header.
        for cut in [3, member.len() - 5] {
            let truncated = &encoded[..encoded.len() - cut];
            assert!(decode_in_steps("gzip", truncated, 7).is_err(), "{cut}");
        }
    }

    /// What follows the end of the encoded stream and starts no other is
    /// not dropped in silence: the body is not what its coding says.
    #[cfg(any(feature = "gzip", feature = "brotli", feature = "zstd"))]
    #[test]
    fn data_after_the_end_of_a_coding_is_refused() {
        let fixtures: [(&str, &[u8]); 3] = [
            ("gzip", include_bytes!("../tests/parity/fixtures/hello.gz")),
            ("br", include_bytes!("../tests/parity/fixtures/hello.br")),
            ("zstd", include_bytes!("../tests/parity/fixtures/hello.zst")),
        ];
        for (coding, encoded) in fixtures {
            if Decoder::for_coding(coding).is_none() {
                continue;
            }
            for trailing in [&b"trailing data"[..], b"x", b"\0"] {
                let encoded = [encoded, trailing].concat();
                for step in [1, 7, encoded.len()] {
                    let decoded = decode_in_steps(coding, &encoded, step);
                    assert!(decoded.is_err(), "{coding}: {trailing:?} by {step}");
                }
            }
        }
    }

    #[cfg(feature = "brotli")]
    #[test]
    fn brotli_decodes_in_any_pieces_and_rejects_truncation() {
        check_coding(
            "br",
            include_bytes!("../tests/parity/fixtures/hello.br"),
            false,
        );
    }

    #[cfg(feature = "zstd")]
    #[test]
    fn zstd_decodes_in_any_pieces_and_rejects_truncation_and_corruption() {
        check_coding(
            "zstd",
            include_bytes!("../tests/parity/fixtures/hello.zst"),
            true,
        );
    }

    /// A body of no bytes under a content coding holds no encoded stream to
    /// be cut short: it decodes to an empty body.
    #[cfg(any(feature = "gzip", feature = "brotli", feature = "zstd"))]
    #[test]
    fn an_empty_encoded_body_decodes_to_an_empty_body() {
        for (coding, enabled) in super::CODINGS {
            if !enabled {
                continue;
            }
            let output = decode_in_steps(coding, b"", 1).expect(coding);
            assert!(output.is_empty(), "{coding}");
            let mut decoder = Decoder::for_coding(coding).expect("a decoder in this build");
            decoder.feed(b"");
            assert!(decoder.finish().expect(coding).is_none(), "{coding}");
        }
    }

    /// A skippable frame of `content` zeros (RFC 8878 §3.1.2).
    #[cfg(feature = "zstd")]
    fn skippable(content: u16) -> Vec<u8> {
        let mut frame = 0x184D_2A53_u32.to_le_bytes().to_vec();
        frame.extend_from_slice(&u32::from(content).to_le_bytes());
        frame.resize(frame.len() + usize::from(content), 0);
        frame
    }

    #[cfg(feature = "zstd")]
    #[test]
    fn zstd_skips_skippable_frames_in_any_pieces_and_rejects_truncation() {
        let mut encoded = skippable(0);
        encoded.extend_from_slice(&skippable(5000));
        encoded.extend_from_slice(include_bytes!("../tests/parity/fixtures/hello.zst"));
        encoded.extend_from_slice(&skippable(9));
        for step in [1, 7, 4096, encoded.len()] {
            let decoded = decode_in_steps("zstd", &encoded, step).expect("decodes");
            assert_eq!(decoded, plain().into_bytes(), "{step}");
        }
        // Cut inside the last frame's content, after its header, then
        // inside its header.
        for cut in [1, 9, 10] {
            let truncated = &encoded[..encoded.len() - cut];
            let error = decode_in_steps("zstd", truncated, 7).expect_err("truncated");
            assert_eq!(error.kind(), std::io::ErrorKind::UnexpectedEof, "{cut}");
        }
    }

    /// A skippable frame may declare 4 GiB, so its content is dropped as it
    /// arrives rather than held until the frame is whole.
    #[cfg(feature = "zstd")]
    #[test]
    fn zstd_does_not_hold_a_skippable_frame() {
        let mut decoder = Decoder::for_coding("zstd").expect("a decoder in this build");
        let mut header = skippable(0);
        header[4..].copy_from_slice(&u32::MAX.to_le_bytes());
        decoder.feed(&header);
        for _ in 0..64 {
            decoder.feed(&[0; 16 << 10]);
            assert!(decoder.next().expect("skips").is_none());
            assert!(decoder.pending.is_empty(), "held");
        }
        assert!(decoder.pending.capacity() <= 64 << 10, "grew");
        assert!(decoder.finish().is_err(), "the frame never ended");
    }

    /// Reads `encoded`, arriving as one piece, through a decoded body for
    /// `coding`, and checks it is 4 MiB of zeros handed out a bounded piece
    /// at a time, so a caller reading chunks holds no more than that.
    #[cfg(any(feature = "gzip", feature = "brotli", feature = "zstd"))]
    async fn check_output_is_bounded(coding: &str, encoded: &'static [u8]) {
        const MOST: usize = 64 << 10;
        let decoder = Decoder::for_coding(coding).expect("a decoder in this build");
        let mut body = Body::decoded(Body::from(encoded), decoder);
        let mut total = 0;
        while let Some(chunk) = body.chunk().await.expect("decodes") {
            assert!(chunk.len() <= MOST, "{coding}: {} bytes", chunk.len());
            assert!(chunk.iter().all(|&byte| byte == 0), "{coding}");
            total += chunk.len();
        }
        assert_eq!(total, 4 << 20, "{coding}");
    }

    /// `head -c 4194304 /dev/zero` through `gzip -9`, `brotli -q 11` and
    /// `zstd -19`: a few bytes that expand a thousandfold or more.
    #[cfg(feature = "gzip")]
    #[tokio::test]
    async fn gzip_output_is_handed_out_a_bounded_piece_at_a_time() {
        check_output_is_bounded("gzip", include_bytes!("../tests/parity/fixtures/zeros.gz")).await;
    }

    #[cfg(feature = "brotli")]
    #[tokio::test]
    async fn brotli_output_is_handed_out_a_bounded_piece_at_a_time() {
        check_output_is_bounded("br", include_bytes!("../tests/parity/fixtures/zeros.br")).await;
    }

    #[cfg(feature = "zstd")]
    #[tokio::test]
    async fn zstd_output_is_handed_out_a_bounded_piece_at_a_time() {
        check_output_is_bounded("zstd", include_bytes!("../tests/parity/fixtures/zeros.zst")).await;
    }

    /// `seq 1 60000` at level 19: several blocks, a window larger than one
    /// block, and a checksum; after a first frame, so frames follow frames.
    #[cfg(feature = "zstd")]
    #[test]
    fn zstd_decodes_frame_after_frame_of_many_blocks() {
        let mut encoded = include_bytes!("../tests/parity/fixtures/hello.zst").to_vec();
        encoded.extend_from_slice(include_bytes!("../tests/parity/fixtures/numbers.zst"));
        let numbers: String = (1..=60_000)
            .flat_map(|n: u32| [n.to_string(), "\n".into()])
            .collect();
        for step in [1000, 65_536] {
            let decoded = decode_in_steps("zstd", &encoded, step).expect("decodes");
            assert_eq!(
                String::from_utf8(decoded).expect("utf-8"),
                plain() + &numbers,
                "{step}"
            );
        }
    }
}
