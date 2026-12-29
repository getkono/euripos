//! URL-encoded form bodies (`application/x-www-form-urlencoded`), through
//! serde.
//!
//! See docs/design/parity.md, "URL-encoded forms".

use std::fmt::{self, Write as _};

use http::HeaderValue;
use serde::ser::{self, Impossible, Serialize};

use crate::{Body, Error, ErrorKind};

/// The media type of a URL-encoded form, which has no charset parameter: the
/// URL Standard's encoding is UTF-8.
const FORM_URLENCODED: HeaderValue = HeaderValue::from_static("application/x-www-form-urlencoded");

impl Body {
    /// A body holding `value` as a URL-encoded form, which logins and OAuth
    /// 2.0 token requests use.
    ///
    /// `value` is a list of pairs, such as `[("user", "ada")]`, or a map or
    /// a struct, whose entries are the pairs. A name or a value is a string,
    /// a number, a boolean, a character or an enum variant without data. A
    /// pair whose value is `None` is left out. To send a name more than
    /// once, repeat it in a list of pairs. For `multipart/form-data`, which
    /// carries files, use [`Form`](crate::Form).
    ///
    /// A request sent with it carries
    /// `Content-Type: application/x-www-form-urlencoded` unless the request
    /// sets its own `Content-Type`.
    ///
    /// ```
    /// # fn main() -> Result<(), euripos::Error> {
    /// let body = euripos::Body::from_form(&[
    ///     ("grant_type", "refresh_token"),
    ///     ("scope", "read write"),
    /// ])?;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Body`] when `value` cannot be a form: it is not made of
    /// pairs, a name or a value is itself a list, a map or a struct, or its
    /// `Serialize` implementation fails.
    pub fn from_form<T: Serialize + ?Sized>(value: &T) -> Result<Self, Error> {
        let form = encode(value).map_err(|error| Error::with_source(ErrorKind::Body, error))?;
        Ok(Self::from(form).with_content_type(FORM_URLENCODED))
    }
}

/// `value` as a URL-encoded form.
fn encode<T: Serialize + ?Sized>(value: &T) -> Result<String, NotAForm> {
    let mut out = String::new();
    value.serialize(Encoder {
        out: &mut out,
        place: Place::Form,
    })?;
    Ok(out)
}

/// Appends `text` as the URL Standard's `application/x-www-form-urlencoded`
/// serializer writes a name or a value.
fn push_encoded(out: &mut String, text: &str) {
    for byte in text.bytes() {
        match byte {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'*' | b'-' | b'.' | b'_' => {
                out.push(char::from(byte));
            }
            b' ' => out.push('+'),
            _ => write!(out, "%{byte:02X}").expect("writing to a string never fails"),
        }
    }
}

/// Why a value is not a form. It never quotes the value, which may be a
/// password.
#[derive(Debug)]
struct NotAForm(String);

impl fmt::Display for NotAForm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for NotAForm {}

impl ser::Error for NotAForm {
    fn custom<T: fmt::Display>(message: T) -> Self {
        Self(message.to_string())
    }
}

/// Where in the form the value being serialized is.
#[derive(Clone, Copy)]
enum Place {
    Form,
    Pair,
    Name,
    Value,
}

impl Place {
    /// The error for a value that cannot be here.
    fn mismatch(self) -> NotAForm {
        let message = match self {
            Self::Form => "a form is a list of pairs, a map or a struct",
            Self::Pair => "an item of a form is not a pair of a name and a value",
            Self::Name => "a name in a form is not text, a number or a boolean",
            Self::Value => "a value in a form is not text, a number or a boolean",
        };
        NotAForm(message.to_owned())
    }
}

/// Writes one value at its place in the form. Serializing returns whether
/// the value is there: `None` is not, and its pair is left out.
struct Encoder<'a> {
    out: &'a mut String,
    place: Place,
}

impl<'a> Encoder<'a> {
    /// Writes a name or a value.
    fn text(self, text: &str) -> Result<bool, NotAForm> {
        match self.place {
            Place::Name if self.out.is_empty() => {}
            Place::Name => self.out.push('&'),
            Place::Value => self.out.push('='),
            Place::Form | Place::Pair => return Err(self.place.mismatch()),
        }
        push_encoded(self.out, text);
        Ok(true)
    }

    /// The items of a list: the pairs of the form, or the two of a pair.
    fn items(self) -> Result<Items<'a>, NotAForm> {
        let next = match self.place {
            Place::Form => Place::Pair,
            Place::Pair => Place::Name,
            Place::Name | Place::Value => return Err(self.place.mismatch()),
        };
        Ok(Items {
            start: self.out.len(),
            out: self.out,
            next: Some(next),
        })
    }

    /// The entries of a map or a struct, which only the form itself can be.
    fn entries(self) -> Result<Entries<'a>, NotAForm> {
        match self.place {
            Place::Form => Ok(Entries {
                start: self.out.len(),
                out: self.out,
            }),
            place => Err(place.mismatch()),
        }
    }
}

/// Serializes each type as the text its `ToString` gives.
macro_rules! as_text {
    ($($method:ident: $type:ty),* $(,)?) => {
        $(fn $method(self, value: $type) -> Result<bool, NotAForm> {
            self.text(&value.to_string())
        })*
    };
}

impl<'a> ser::Serializer for Encoder<'a> {
    type Ok = bool;
    type Error = NotAForm;
    type SerializeSeq = Items<'a>;
    type SerializeTuple = Items<'a>;
    type SerializeTupleStruct = Items<'a>;
    type SerializeTupleVariant = Impossible<bool, NotAForm>;
    type SerializeMap = Entries<'a>;
    type SerializeStruct = Entries<'a>;
    type SerializeStructVariant = Impossible<bool, NotAForm>;

    as_text! {
        serialize_bool: bool,
        serialize_i8: i8,
        serialize_i16: i16,
        serialize_i32: i32,
        serialize_i64: i64,
        serialize_i128: i128,
        serialize_u8: u8,
        serialize_u16: u16,
        serialize_u32: u32,
        serialize_u64: u64,
        serialize_u128: u128,
        serialize_char: char,
    }

    // `Debug` keeps the `.0` of a whole number and writes a large one with
    // an exponent, as JSON does.
    fn serialize_f32(self, value: f32) -> Result<bool, NotAForm> {
        self.text(&format!("{value:?}"))
    }

    fn serialize_f64(self, value: f64) -> Result<bool, NotAForm> {
        self.text(&format!("{value:?}"))
    }

    fn serialize_str(self, value: &str) -> Result<bool, NotAForm> {
        self.text(value)
    }

    fn serialize_bytes(self, value: &[u8]) -> Result<bool, NotAForm> {
        match std::str::from_utf8(value) {
            Ok(text) => self.text(text),
            Err(_) => Err(self.place.mismatch()),
        }
    }

    fn serialize_none(self) -> Result<bool, NotAForm> {
        match self.place {
            Place::Pair | Place::Value => Ok(false),
            Place::Form | Place::Name => Err(self.place.mismatch()),
        }
    }

    fn serialize_some<T: Serialize + ?Sized>(self, value: &T) -> Result<bool, NotAForm> {
        value.serialize(self)
    }

    fn serialize_unit(self) -> Result<bool, NotAForm> {
        match self.place {
            // A form with no pairs, as `()` is an empty body.
            Place::Form => Ok(false),
            place => Err(place.mismatch()),
        }
    }

    fn serialize_unit_struct(self, _name: &'static str) -> Result<bool, NotAForm> {
        self.serialize_unit()
    }

    fn serialize_unit_variant(
        self,
        _name: &'static str,
        _index: u32,
        variant: &'static str,
    ) -> Result<bool, NotAForm> {
        self.text(variant)
    }

    fn serialize_newtype_struct<T: Serialize + ?Sized>(
        self,
        _name: &'static str,
        value: &T,
    ) -> Result<bool, NotAForm> {
        value.serialize(self)
    }

    fn serialize_newtype_variant<T: Serialize + ?Sized>(
        self,
        _name: &'static str,
        _index: u32,
        _variant: &'static str,
        _value: &T,
    ) -> Result<bool, NotAForm> {
        Err(self.place.mismatch())
    }

    fn serialize_seq(self, _len: Option<usize>) -> Result<Items<'a>, NotAForm> {
        self.items()
    }

    fn serialize_tuple(self, _len: usize) -> Result<Items<'a>, NotAForm> {
        self.items()
    }

    fn serialize_tuple_struct(
        self,
        _name: &'static str,
        _len: usize,
    ) -> Result<Items<'a>, NotAForm> {
        self.items()
    }

    fn serialize_tuple_variant(
        self,
        _name: &'static str,
        _index: u32,
        _variant: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeTupleVariant, NotAForm> {
        Err(self.place.mismatch())
    }

    fn serialize_map(self, _len: Option<usize>) -> Result<Entries<'a>, NotAForm> {
        self.entries()
    }

    fn serialize_struct(self, _name: &'static str, _len: usize) -> Result<Entries<'a>, NotAForm> {
        self.entries()
    }

    fn serialize_struct_variant(
        self,
        _name: &'static str,
        _index: u32,
        _variant: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeStructVariant, NotAForm> {
        Err(self.place.mismatch())
    }
}

/// The pairs of a form, or the name and the value of one pair.
struct Items<'a> {
    out: &'a mut String,
    /// The place of the next item; `None` once a pair has both of its own.
    next: Option<Place>,
    /// Where the pair starts, to leave it out if it has no value.
    start: usize,
}

impl Items<'_> {
    fn item<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), NotAForm> {
        let place = self.next.ok_or_else(|| Place::Pair.mismatch())?;
        let present = value.serialize(Encoder {
            out: self.out,
            place,
        })?;
        self.next = match place {
            Place::Name => Some(Place::Value),
            Place::Value => {
                if !present {
                    self.out.truncate(self.start);
                }
                None
            }
            Place::Form | Place::Pair => Some(place),
        };
        Ok(())
    }

    fn finish(self) -> Result<bool, NotAForm> {
        match self.next {
            // A pair that ended before its value.
            Some(Place::Name | Place::Value) => Err(Place::Pair.mismatch()),
            _ => Ok(true),
        }
    }
}

impl ser::SerializeSeq for Items<'_> {
    type Ok = bool;
    type Error = NotAForm;

    fn serialize_element<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), NotAForm> {
        self.item(value)
    }

    fn end(self) -> Result<bool, NotAForm> {
        self.finish()
    }
}

impl ser::SerializeTuple for Items<'_> {
    type Ok = bool;
    type Error = NotAForm;

    fn serialize_element<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), NotAForm> {
        self.item(value)
    }

    fn end(self) -> Result<bool, NotAForm> {
        self.finish()
    }
}

impl ser::SerializeTupleStruct for Items<'_> {
    type Ok = bool;
    type Error = NotAForm;

    fn serialize_field<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), NotAForm> {
        self.item(value)
    }

    fn end(self) -> Result<bool, NotAForm> {
        self.finish()
    }
}

/// The entries of a map or a struct, each a pair of the form.
struct Entries<'a> {
    out: &'a mut String,
    /// Where the current pair starts, to leave it out if it has no value.
    start: usize,
}

impl ser::SerializeMap for Entries<'_> {
    type Ok = bool;
    type Error = NotAForm;

    fn serialize_key<T: Serialize + ?Sized>(&mut self, key: &T) -> Result<(), NotAForm> {
        self.start = self.out.len();
        key.serialize(Encoder {
            out: self.out,
            place: Place::Name,
        })?;
        Ok(())
    }

    fn serialize_value<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), NotAForm> {
        let present = value.serialize(Encoder {
            out: self.out,
            place: Place::Value,
        })?;
        if !present {
            self.out.truncate(self.start);
        }
        Ok(())
    }

    fn end(self) -> Result<bool, NotAForm> {
        Ok(true)
    }
}

impl ser::SerializeStruct for Entries<'_> {
    type Ok = bool;
    type Error = NotAForm;

    fn serialize_field<T: Serialize + ?Sized>(
        &mut self,
        key: &'static str,
        value: &T,
    ) -> Result<(), NotAForm> {
        ser::SerializeMap::serialize_entry(self, key, value)
    }

    fn end(self) -> Result<bool, NotAForm> {
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::error::Error as _;

    use serde::ser::{Serialize, SerializeStruct, Serializer};
    use serde_json::json;

    use super::encode;
    use crate::{Body, ErrorKind};

    fn encoded<T: Serialize + ?Sized>(value: &T) -> String {
        encode(value).expect("a form")
    }

    /// What `derive(Serialize)` writes for a struct and an enum, which the
    /// crate does not depend on.
    struct Token {
        grant: Grant,
        scope: Option<&'static str>,
        lifetime: u32,
    }

    enum Grant {
        Password,
        Device(u8),
    }

    impl Serialize for Token {
        fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            let mut token = serializer.serialize_struct("Token", 3)?;
            token.serialize_field("grant_type", &self.grant)?;
            token.serialize_field("scope", &self.scope)?;
            token.serialize_field("lifetime", &self.lifetime)?;
            token.end()
        }
    }

    impl Serialize for Grant {
        fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            match self {
                Self::Password => serializer.serialize_unit_variant("Grant", 0, "password"),
                Self::Device(id) => serializer.serialize_newtype_variant("Grant", 1, "device", id),
            }
        }
    }

    #[test]
    fn every_ascii_character_is_encoded_as_the_url_standard_says() {
        for byte in 0..=0x7F_u8 {
            let character = char::from(byte);
            let expected = match character {
                ' ' => "+".to_owned(),
                '*' | '-' | '.' | '_' => character.to_string(),
                _ if character.is_ascii_alphanumeric() => character.to_string(),
                _ => format!("%{byte:02X}"),
            };
            assert_eq!(
                encoded(&[(character, character)]),
                format!("{expected}={expected}")
            );
        }
    }

    #[test]
    fn reserved_characters_spaces_and_non_ascii_text_are_encoded_in_names_and_values() {
        assert_eq!(
            encoded(&[("a&b=c", "1+1=2 & 50%"), ("naïve key", "東京 🗼")]),
            "a%26b%3Dc=1%2B1%3D2+%26+50%25\
             &na%C3%AFve+key=%E6%9D%B1%E4%BA%AC+%F0%9F%97%BC"
        );
    }

    #[test]
    fn repeated_names_and_the_order_of_the_pairs_are_kept() {
        assert_eq!(
            encoded(&vec![("tag", "b"), ("id", "1"), ("tag", "a"), ("tag", "b")]),
            "tag=b&id=1&tag=a&tag=b"
        );
    }

    #[test]
    fn maps_structs_and_lists_of_two_are_forms() {
        assert_eq!(
            encoded(&BTreeMap::from([(2, true), (1, false)])),
            "1=false&2=true"
        );
        assert_eq!(encoded(&json!({ "a": "b" })), "a=b");
        assert_eq!(encoded(&json!([["a", 1], ["a", 1.5]])), "a=1&a=1.5");
        assert_eq!(encoded(&(("a", 1), ("b", 'c'))), "a=1&b=c");
        let token = Token {
            grant: Grant::Password,
            scope: Some("read write"),
            lifetime: 60,
        };
        assert_eq!(
            encoded(&token),
            "grant_type=password&scope=read+write&lifetime=60"
        );
    }

    #[test]
    fn a_pair_whose_value_is_none_is_left_out() {
        let token = Token {
            grant: Grant::Password,
            scope: None,
            lifetime: 60,
        };
        assert_eq!(encoded(&token), "grant_type=password&lifetime=60");
        assert_eq!(
            encoded(&[("a", None), ("b", Some("1")), ("c", None), ("d", Some(""))]),
            "b=1&d="
        );
        assert_eq!(encoded(&[None, Some(("a", 1)), None]), "a=1");
    }

    #[test]
    fn numbers_are_written_as_text() {
        assert_eq!(
            encoded(&(
                ("a", i64::MIN),
                ("b", u128::MAX),
                ("c", 1.0_f64),
                ("d", 0.1_f32)
            )),
            "a=-9223372036854775808&b=340282366920938463463374607431768211455&c=1.0&d=0.1"
        );
    }

    #[test]
    fn a_form_with_no_pairs_is_an_empty_body_that_names_its_media_type() {
        for mut body in [
            Body::from_form(&()).expect("a form"),
            Body::from_form::<[(&str, &str)]>(&[]).expect("a form"),
            Body::from_form(&json!({})).expect("a form"),
        ] {
            assert_eq!(http_body::Body::size_hint(&body).exact(), Some(0));
            assert_eq!(
                body.take_content_type().expect("a media type"),
                "application/x-www-form-urlencoded"
            );
        }
    }

    #[test]
    fn a_value_that_is_not_a_list_of_pairs_fails_as_a_body_error() {
        let form = "a form is a list of pairs, a map or a struct";
        let pair = "an item of a form is not a pair of a name and a value";
        let name = "a name in a form is not text, a number or a boolean";
        let value = "a value in a form is not text, a number or a boolean";
        for (not_a_form, reason) in [
            (json!("a=b"), form),
            (json!(7), form),
            (json!(["a", "b"]), pair),
            (json!([[]]), pair),
            (json!([["a"]]), pair),
            (json!([["a", "b", "c"]]), pair),
            (json!([{ "a": "b" }]), pair),
            (json!([[["a"], "b"]]), name),
            (json!([[null, "b"]]), name),
            (json!({ "a": ["b", "c"] }), value),
            (json!({ "a": { "b": "c" } }), value),
            (json!({ "a": null }), value),
        ] {
            let error = Body::from_form(&not_a_form).expect_err("not a form");
            assert_eq!(error.kind(), ErrorKind::Body, "{not_a_form}");
            let source = error.source().expect("a cause");
            assert_eq!(source.to_string(), reason, "{not_a_form}");
        }
        for not_a_form in [Some([(None, 1)]), None] {
            let error = Body::from_form::<Option<[(Option<&str>, u8); 1]>>(&not_a_form)
                .expect_err("no name, then no form");
            assert_eq!(error.kind(), ErrorKind::Body);
        }
        let error = Body::from_form(&[("grant_type", Grant::Device(1))])
            .expect_err("a variant with data is not text");
        assert_eq!(error.kind(), ErrorKind::Body);
    }
}
