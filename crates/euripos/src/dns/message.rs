//! A DNS response message (RFC 1035, section 4), read for the HTTPS records
//! in its answer section and the negative-caching TTL in its authority
//! section (RFC 2308, section 5). Platforms that return the whole response
//! (Android's `android_res_nresult`) hand it here.

use super::{Answer, Record};

/// The HTTPS record type (RFC 9460, section 14.1).
pub(crate) const TYPE_HTTPS: u16 = 65;
/// The CNAME record type.
pub(crate) const TYPE_CNAME: u16 = 5;
/// The SOA record type.
const TYPE_SOA: u16 = 6;
/// The Internet class.
pub(crate) const CLASS_IN: u16 = 1;
/// The QR bit of the header's third byte: the message is a response.
const FLAG_RESPONSE: u8 = 0x80;
/// The TC bit of the same byte: records were left out to fit the transport.
const FLAG_TRUNCATED: u8 = 0x02;
/// `NOERROR`.
const RCODE_NOERROR: u8 = 0;
/// `NXDOMAIN`.
const RCODE_NXDOMAIN: u8 = 3;

/// The answer `message` gives to a query for HTTPS records: `None` where it
/// is not a well-formed response, is truncated, or its response code is an
/// error other than `NXDOMAIN`. A truncated response may lack the very records
/// asked for, so what it holds does not say what the name has. The TTLs are
/// bounded by those of the CNAME records in the answer section.
pub(crate) fn answer(message: &[u8]) -> Option<Answer> {
    let header = message.get(..12)?;
    if header[2] & FLAG_RESPONSE == 0 || header[2] & FLAG_TRUNCATED != 0 {
        return None;
    }
    let rcode = header[3] & 0x0f;
    let count = |at: usize| u16::from_be_bytes([header[at], header[at + 1]]);
    let (questions, answers, authorities) = (count(4), count(6), count(8));
    let mut at = 12;
    for _ in 0..questions {
        at = skip_name(message, at)? + 4;
        message.get(..at)?;
    }
    let mut records = Vec::new();
    let mut cname_ttl: Option<u32> = None;
    for _ in 0..answers {
        let (record, next) = resource(message, at)?;
        match (record.kind, record.class) {
            (TYPE_HTTPS, CLASS_IN) => records.push(Record {
                rdata: record.rdata.to_vec(),
                ttl: record.ttl,
            }),
            (TYPE_CNAME, CLASS_IN) => {
                cname_ttl = Some(cname_ttl.map_or(record.ttl, |ttl| ttl.min(record.ttl)));
            }
            _ => {}
        }
        at = next;
    }
    let answer = match rcode {
        RCODE_NOERROR if !records.is_empty() => Answer::Records(records),
        RCODE_NOERROR | RCODE_NXDOMAIN => {
            let mut negative_ttl = None;
            for _ in 0..authorities {
                let (record, next) = resource(message, at)?;
                if record.kind == TYPE_SOA {
                    negative_ttl = Some(soa_negative_ttl(message, &record)?);
                }
                at = next;
            }
            Answer::NoRecords { negative_ttl }
        }
        _ => return None,
    };
    Some(answer.through_cnames(cname_ttl))
}

/// One resource record, borrowed from the message.
struct Resource<'a> {
    kind: u16,
    class: u16,
    ttl: u32,
    /// Where the RDATA starts in the message, for names compressed in it.
    rdata_at: usize,
    rdata: &'a [u8],
}

/// The resource record at `at`, and where the next one starts.
fn resource(message: &[u8], at: usize) -> Option<(Resource<'_>, usize)> {
    let at = skip_name(message, at)?;
    let fixed = message.get(at..at + 10)?;
    let length = usize::from(u16::from_be_bytes([fixed[8], fixed[9]]));
    let rdata_at = at + 10;
    let rdata = message.get(rdata_at..rdata_at + length)?;
    let record = Resource {
        kind: u16::from_be_bytes([fixed[0], fixed[1]]),
        class: u16::from_be_bytes([fixed[2], fixed[3]]),
        ttl: u32::from_be_bytes([fixed[4], fixed[5], fixed[6], fixed[7]]),
        rdata_at,
        rdata,
    };
    Some((record, rdata_at + length))
}

/// The negative-caching TTL an SOA record gives: the lesser of its own TTL
/// and its `MINIMUM` field (RFC 2308, section 5).
fn soa_negative_ttl(message: &[u8], soa: &Resource<'_>) -> Option<u32> {
    let end = soa.rdata_at + soa.rdata.len();
    // MNAME and RNAME, which may be compressed against the whole message.
    let at = skip_name(message, soa.rdata_at)?;
    let at = skip_name(message, at)?;
    // SERIAL, REFRESH, RETRY, EXPIRE, MINIMUM.
    if at + 20 != end {
        return None;
    }
    let minimum = message.get(at + 16..end)?;
    let minimum = u32::from_be_bytes([minimum[0], minimum[1], minimum[2], minimum[3]]);
    Some(soa.ttl.min(minimum))
}

/// Where the domain name at `at` ends. A compression pointer ends the name
/// where it stands; the name it points to is not read.
fn skip_name(message: &[u8], mut at: usize) -> Option<usize> {
    loop {
        let length = *message.get(at)?;
        match length {
            0 => return Some(at + 1),
            1..=63 => {
                at += 1 + usize::from(length);
                message.get(..at)?;
            }
            0xc0..=0xff => {
                message.get(at + 1)?;
                return Some(at + 2);
            }
            _ => return None,
        }
    }
}

/// Checks what must hold for any `message`: it is read without a panic, and
/// no more is taken from it than it holds.
#[cfg(any(test, fuzzing))]
pub(crate) fn check(message: &[u8]) {
    if let Some(Answer::Records(records)) = answer(message) {
        assert_ne!(records.len(), 0);
        // A record is at least a one-byte name and ten bytes before its RDATA.
        let taken: usize = records.iter().map(|record| 11 + record.rdata.len()).sum();
        assert!(12 + taken <= message.len(), "read past the message");
    }
}

#[cfg(test)]
mod tests {
    use super::{CLASS_IN, TYPE_CNAME, TYPE_HTTPS, TYPE_SOA, answer, check};
    use crate::dns::{Answer, Record};
    use crate::property::{bytes, config};
    use proptest::collection::vec;
    use proptest::prelude::{any, prop_assert_eq, proptest};

    proptest! {
        #![proptest_config(config())]

        #[test]
        fn any_message_is_read_within_its_bounds(
            message in bytes(&response(
                0,
                &[(TYPE_CNAME, 60, b"\x03cdn\xc0\x0c"), (TYPE_HTTPS, 300, b"\x00\x01\x00")],
                &[(TYPE_SOA, 3600, &soa(120))],
            )),
        ) {
            check(&message);
        }

        #[test]
        fn every_record_of_a_response_is_read(
            records in vec((vec(any::<u8>(), 0..64), any::<u32>()), 1..8),
            cname_ttl in any::<u32>(),
        ) {
            let mut answers = vec![(TYPE_CNAME, cname_ttl, &b"\xc0\x0c"[..])];
            answers.extend(records.iter().map(|(rdata, ttl)| (TYPE_HTTPS, *ttl, &rdata[..])));
            let expected = records
                .iter()
                .map(|(rdata, ttl)| Record { rdata: rdata.clone(), ttl: cname_ttl.min(*ttl) })
                .collect();
            prop_assert_eq!(answer(&response(0, &answers, &[])), Some(Answer::Records(expected)));
        }
    }

    /// A response to a query for `example.com`'s HTTPS records, with
    /// `answers` and `authorities` as `(type, ttl, rdata)` records whose
    /// owner names point back at the question.
    fn response(
        rcode: u8,
        answers: &[(u16, u32, &[u8])],
        authorities: &[(u16, u32, &[u8])],
    ) -> Vec<u8> {
        let mut out = vec![0x12, 0x34, 0x81, 0x80 | rcode, 0, 1];
        out.extend_from_slice(&u16::try_from(answers.len()).unwrap().to_be_bytes());
        out.extend_from_slice(&u16::try_from(authorities.len()).unwrap().to_be_bytes());
        out.extend_from_slice(&[0, 0]);
        out.extend_from_slice(b"\x07example\x03com\x00");
        out.extend_from_slice(&TYPE_HTTPS.to_be_bytes());
        out.extend_from_slice(&CLASS_IN.to_be_bytes());
        for (kind, ttl, rdata) in answers.iter().chain(authorities) {
            out.extend_from_slice(&[0xc0, 0x0c]);
            out.extend_from_slice(&kind.to_be_bytes());
            out.extend_from_slice(&CLASS_IN.to_be_bytes());
            out.extend_from_slice(&ttl.to_be_bytes());
            out.extend_from_slice(&u16::try_from(rdata.len()).unwrap().to_be_bytes());
            out.extend_from_slice(rdata);
        }
        out
    }

    /// SOA RDATA with compressed names and the given `MINIMUM`.
    fn soa(minimum: u32) -> Vec<u8> {
        let mut out = b"\x02ns\xc0\x0c\x04root\xc0\x0c".to_vec();
        for field in [1_u32, 7200, 900, 1_209_600, minimum] {
            out.extend_from_slice(&field.to_be_bytes());
        }
        out
    }

    #[test]
    fn https_records_are_read_from_the_answer_section() {
        let cname = b"\x03cdn\xc0\x0c";
        let message = response(
            0,
            &[(TYPE_CNAME, 600, cname), (TYPE_HTTPS, 300, b"\x00\x01\x00")],
            &[],
        );
        assert_eq!(
            answer(&message),
            Some(Answer::Records(vec![Record {
                rdata: b"\x00\x01\x00".to_vec(),
                ttl: 300
            }]))
        );
    }

    #[test]
    fn a_cname_bounds_the_ttl_of_what_it_leads_to() {
        let cname = b"\x03cdn\xc0\x0c";
        let message = response(
            0,
            &[
                (TYPE_CNAME, 60, cname),
                (TYPE_CNAME, 5, cname),
                (TYPE_HTTPS, 300, b"\x00\x01\x00"),
            ],
            &[],
        );
        assert_eq!(
            answer(&message),
            Some(Answer::Records(vec![Record {
                rdata: b"\x00\x01\x00".to_vec(),
                ttl: 5
            }]))
        );
        let soa = soa(120);
        let message = response(0, &[(TYPE_CNAME, 5, cname)], &[(TYPE_SOA, 3600, &soa)]);
        assert_eq!(
            answer(&message),
            Some(Answer::NoRecords {
                negative_ttl: Some(5)
            })
        );
    }

    #[test]
    fn no_data_takes_its_ttl_from_the_soa() {
        let soa = soa(120);
        let message = response(0, &[], &[(TYPE_SOA, 3600, &soa)]);
        assert_eq!(
            answer(&message),
            Some(Answer::NoRecords {
                negative_ttl: Some(120)
            })
        );
        let message = response(0, &[], &[(TYPE_SOA, 30, &soa)]);
        assert_eq!(
            answer(&message),
            Some(Answer::NoRecords {
                negative_ttl: Some(30)
            })
        );
    }

    #[test]
    fn nxdomain_is_no_records() {
        let message = response(3, &[], &[]);
        assert_eq!(
            answer(&message),
            Some(Answer::NoRecords { negative_ttl: None })
        );
    }

    #[test]
    fn a_server_failure_is_no_answer() {
        assert_eq!(answer(&response(2, &[], &[])), None);
        assert_eq!(answer(&response(5, &[], &[])), None);
    }

    #[test]
    fn a_truncated_message_is_no_answer() {
        let message = response(0, &[(TYPE_HTTPS, 300, b"\x00\x01\x00")], &[]);
        for end in 0..message.len() {
            assert_eq!(answer(&message[..end]), None, "{end}");
        }
    }

    #[test]
    fn a_reply_flagged_truncated_is_no_answer() {
        for answers in [&[][..], &[(TYPE_HTTPS, 300, &b"\x00\x01\x00"[..])]] {
            let mut message = response(0, answers, &[]);
            assert!(answer(&message).is_some());
            message[2] |= 0x02;
            assert_eq!(answer(&message), None, "{answers:?}");
        }
    }

    #[test]
    fn a_query_is_no_answer() {
        let mut message = response(0, &[], &[]);
        message[2] &= !0x80;
        assert_eq!(answer(&message), None);
    }

    #[test]
    fn a_reserved_label_type_is_no_answer() {
        let mut message = response(0, &[], &[]);
        message[12] = 0x40;
        assert_eq!(answer(&message), None);
    }
}
