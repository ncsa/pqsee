//! Single-pass extraction of selected fields from one Zeek JSON record.
//!
//! The whole line is validated, unknown fields are skipped without allocating,
//! and a repeated key keeps its last value, as in Python's `json` and json-c.

use std::borrow::Cow;
use std::fmt;

use serde::de::{self, DeserializeSeed, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};

/// A JSON value reduced to what the aggregations inspect.
#[derive(Clone, Debug, PartialEq)]
pub enum Val<'a> {
    Null,
    Bool(bool),
    Int(i64),
    UInt(u64),
    Float(f64),
    Str(Cow<'a, str>),
    /// An array: whether it is non-empty, and its first element when that is a string.
    Seq { nonempty: bool, first: Option<Box<Val<'a>>> },
    /// An object: whether it is non-empty.
    Map { nonempty: bool },
}

impl<'a> Val<'a> {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Val::Str(text) => Some(text),
            _ => None,
        }
    }

    /// Python truthiness.
    pub fn truthy(&self) -> bool {
        match self {
            Val::Null => false,
            Val::Bool(b) => *b,
            Val::Int(n) => *n != 0,
            Val::UInt(n) => *n != 0,
            Val::Float(x) => *x != 0.0,
            Val::Str(text) => !text.is_empty(),
            Val::Seq { nonempty, .. } | Val::Map { nonempty } => *nonempty,
        }
    }

    /// The value as a JSON integer literal, if it is one.
    pub fn as_int(&self) -> Option<i128> {
        match self {
            Val::Int(n) => Some((*n).into()),
            Val::UInt(n) => Some((*n).into()),
            _ => None,
        }
    }
}

/// The string value of a field, treating an absent key like JSON null.
pub fn field_str<'v>(value: &'v Option<Val<'_>>) -> Option<&'v str> {
    value.as_ref().and_then(Val::as_str)
}

struct ValVisitor;

impl<'de> Visitor<'de> for ValVisitor {
    type Value = Val<'de>;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("any JSON value")
    }
    fn visit_unit<E>(self) -> Result<Val<'de>, E> {
        Ok(Val::Null)
    }
    fn visit_none<E>(self) -> Result<Val<'de>, E> {
        Ok(Val::Null)
    }
    fn visit_bool<E>(self, v: bool) -> Result<Val<'de>, E> {
        Ok(Val::Bool(v))
    }
    fn visit_i64<E>(self, v: i64) -> Result<Val<'de>, E> {
        Ok(Val::Int(v))
    }
    fn visit_u64<E>(self, v: u64) -> Result<Val<'de>, E> {
        Ok(Val::UInt(v))
    }
    fn visit_f64<E>(self, v: f64) -> Result<Val<'de>, E> {
        Ok(Val::Float(v))
    }
    fn visit_borrowed_str<E>(self, v: &'de str) -> Result<Val<'de>, E> {
        Ok(Val::Str(Cow::Borrowed(v)))
    }
    fn visit_str<E>(self, v: &str) -> Result<Val<'de>, E> {
        Ok(Val::Str(Cow::Owned(v.to_owned())))
    }
    fn visit_string<E>(self, v: String) -> Result<Val<'de>, E> {
        Ok(Val::Str(Cow::Owned(v)))
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Val<'de>, A::Error> {
        let first = seq.next_element_seed(ValSeed)?;
        let nonempty = first.is_some();
        while seq.next_element::<IgnoredAny>()?.is_some() {}
        Ok(Val::Seq { nonempty, first: first.map(Box::new) })
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Val<'de>, A::Error> {
        let mut nonempty = false;
        while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {
            nonempty = true;
        }
        Ok(Val::Map { nonempty })
    }
}

struct ValSeed;

impl<'de> DeserializeSeed<'de> for ValSeed {
    type Value = Val<'de>;
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Val<'de>, D::Error> {
        d.deserialize_any(ValVisitor)
    }
}

/// Object keys, borrowed when they contain no escapes.
struct Key<'de>(Cow<'de, str>);

impl<'de> de::Deserialize<'de> for Key<'de> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct KeyVisitor;
        impl<'de> Visitor<'de> for KeyVisitor {
            type Value = Key<'de>;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("an object key")
            }
            fn visit_borrowed_str<E>(self, v: &'de str) -> Result<Key<'de>, E> {
                Ok(Key(Cow::Borrowed(v)))
            }
            fn visit_str<E>(self, v: &str) -> Result<Key<'de>, E> {
                Ok(Key(Cow::Owned(v.to_owned())))
            }
            fn visit_string<E>(self, v: String) -> Result<Key<'de>, E> {
                Ok(Key(Cow::Owned(v)))
            }
        }
        d.deserialize_str(KeyVisitor)
    }
}

struct RowSeed<'n, const N: usize>(&'n [&'n str; N]);

impl<'de, const N: usize> DeserializeSeed<'de> for RowSeed<'_, N> {
    type Value = [Option<Val<'de>>; N];

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
        struct RowVisitor<'n, const N: usize>(&'n [&'n str; N]);
        impl<'de, const N: usize> Visitor<'de> for RowVisitor<'_, N> {
            type Value = [Option<Val<'de>>; N];
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("a JSON object")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut values: [Option<Val<'de>>; N] = std::array::from_fn(|_| None);
                while let Some(Key(key)) = map.next_key::<Key<'de>>()? {
                    match self.0.iter().position(|name| *name == key) {
                        Some(i) => values[i] = Some(map.next_value_seed(ValSeed)?),
                        None => {
                            map.next_value::<IgnoredAny>()?;
                        }
                    }
                }
                Ok(values)
            }
        }
        d.deserialize_map(RowVisitor(self.0))
    }
}

/// Parses one line as a JSON object and returns the named fields.
/// A JSON null is returned as `Some(Val::Null)`, an absent key as `None`.
pub fn parse_row<'a, const N: usize>(line: &'a [u8], names: &[&str; N]) -> Result<[Option<Val<'a>>; N], serde_json::Error> {
    let mut de = serde_json::Deserializer::from_slice(line);
    let values = RowSeed(names).deserialize(&mut de)?;
    de.end()?;
    Ok(values)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_named_fields_last_wins() {
        let line = br#"{"a":"x","skip":{"n":[1,2]},"b":null,"a":"y","c":["s1","s2"],"d":true}"#;
        let [a, b, c, d, e] = parse_row(line, &["a", "b", "c", "d", "e"]).unwrap();
        assert_eq!(a, Some(Val::Str("y".into())));
        assert_eq!(b, Some(Val::Null));
        assert_eq!(
            c,
            Some(Val::Seq { nonempty: true, first: Some(Box::new(Val::Str("s1".into()))) })
        );
        assert_eq!(d, Some(Val::Bool(true)));
        assert_eq!(e, None);
    }

    #[test]
    fn rejects_invalid_lines() {
        assert!(parse_row(b"", &["a"]).is_err());
        assert!(parse_row(b"[1]", &["a"]).is_err());
        assert!(parse_row(b"{\"a\":1} x", &["a"]).is_err());
        assert!(parse_row(b"{\"a\":1}\r", &["a"]).is_ok());
    }

    #[test]
    fn escaped_strings_are_decoded() {
        let [a] = parse_row(br#"{"a":"x\ty"}"#, &["a"]).unwrap();
        assert_eq!(field_str(&a), Some("x\ty"));
    }
}
