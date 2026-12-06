use std::fmt;

use serde::{
    Deserialize, Deserializer,
    de::{Error as _, MapAccess, SeqAccess, Visitor},
};
use serde_json::{Map, Number, Value};

use crate::{Error, Result};

// serde_json::Value normally keeps the last duplicate key. Never interpret an
// ambiguous signed document differently from the service that produced it.
struct Unique(Value);

impl<'de> Deserialize<'de> for Unique {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        struct Json;
        impl<'de> Visitor<'de> for Json {
            type Value = Unique;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("JSON without duplicate keys")
            }
            fn visit_map<A: MapAccess<'de>>(
                self,
                mut a: A,
            ) -> std::result::Result<Unique, A::Error> {
                let mut m = Map::new();
                while let Some(k) = a.next_key::<String>()? {
                    if m.contains_key(&k) {
                        return Err(A::Error::custom("duplicate key"));
                    }
                    m.insert(k, a.next_value::<Unique>()?.0);
                }
                Ok(Unique(Value::Object(m)))
            }
            fn visit_seq<A: SeqAccess<'de>>(
                self,
                mut a: A,
            ) -> std::result::Result<Unique, A::Error> {
                let mut v = Vec::new();
                while let Some(el) = a.next_element::<Unique>()? {
                    v.push(el.0);
                }
                Ok(Unique(Value::Array(v)))
            }
            fn visit_unit<E>(self) -> std::result::Result<Unique, E> {
                Ok(Unique(Value::Null))
            }
            fn visit_bool<E>(self, v: bool) -> std::result::Result<Unique, E> {
                Ok(Unique(v.into()))
            }
            fn visit_str<E>(self, v: &str) -> std::result::Result<Unique, E> {
                Ok(Unique(v.into()))
            }
            fn visit_i64<E>(self, v: i64) -> std::result::Result<Unique, E> {
                Ok(Unique(v.into()))
            }
            fn visit_u64<E>(self, v: u64) -> std::result::Result<Unique, E> {
                Ok(Unique(v.into()))
            }
            fn visit_f64<E: serde::de::Error>(self, v: f64) -> std::result::Result<Unique, E> {
                Number::from_f64(v)
                    .map(|n| Unique(Value::Number(n)))
                    .ok_or_else(|| E::custom("invalid number"))
            }
        }
        d.deserialize_any(Json)
    }
}

pub(crate) fn value(bytes: &[u8]) -> Result<Value> {
    serde_json::from_slice::<Unique>(bytes)
        .map(|v| v.0)
        .map_err(|_| Error::Invalid("expected JSON without duplicate keys"))
}

pub(crate) fn object(bytes: &[u8]) -> Result<Value> {
    match value(bytes)? {
        v @ Value::Object(_) => Ok(v),
        _ => Err(Error::Invalid(
            "expected a JSON object without duplicate keys",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn duplicate_decoded_keys_are_rejected_even_inside_arrays() {
        for document in [
            r#"{"event":1,"event":2}"#,
            r#"{"builds":[{"id":"one","\u0069d":"two"}]}"#,
        ] {
            assert!(
                matches!(object(document.as_bytes()), Err(Error::Invalid(_))),
                "{document}"
            );
        }
    }

    #[test]
    fn independent_objects_can_reuse_keys_without_losing_scalar_types() {
        let raw = br#"{"rows":[{"v":-1},{"v":18446744073709551615},{"v":1.5},{"v":null},{"v":true},{"v":"001"}]}"#;
        assert_eq!(
            object(raw).unwrap(),
            json!({"rows":[
                {"v":-1},{"v":u64::MAX},{"v":1.5},{"v":null},{"v":true},{"v":"001"}
            ]})
        );
    }

    #[test]
    fn accepts_one_complete_object_not_a_scalar_array_or_stream() {
        assert_eq!(object(b"  {} \n").unwrap(), json!({}));
        for raw in ["null", "[]", "false", "{} {}", "{"] {
            assert!(
                matches!(object(raw.as_bytes()), Err(Error::Invalid(_))),
                "{raw}"
            );
        }
    }
}
