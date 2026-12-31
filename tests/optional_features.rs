#[cfg(feature = "http")]
mod http_tests {
    use cookiejar::{CookieError, CookieJar, Origin, RequestInfo, SharedCookieJar, Timestamp};
    use http::header::{COOKIE, HeaderMap, HeaderValue, SET_COOKIE};
    use http::Uri;

    #[test]
    fn http_header_map_and_uri_roundtrip() {
        let mut jar = CookieJar::new();
        let now = Timestamp::from_unix_secs(1_700_000_000);

        let mut resp_headers = HeaderMap::new();
        resp_headers.append(SET_COOKIE, HeaderValue::from_static("locale=en; Path=/"));
        resp_headers.append(
            SET_COOKIE,
            HeaderValue::from_static("sid=xyz; Path=/; Secure; HttpOnly"),
        );
        // Non-UTF-8 Set-Cookie value is reported as a failure without aborting valid headers.
        resp_headers.append(SET_COOKIE, HeaderValue::from_bytes(&[0xFF, 0xFE]).unwrap());

        let uri: Uri = "https://app.example.com/login".parse().unwrap();
        let report = jar.store_from_http_uri(&resp_headers, &uri, now).unwrap();
        assert_eq!(report.stored, 2);
        assert_eq!(report.failed(), 1);
        assert_eq!(report.failures[0].error, CookieError::BadValue);

        let mut out_headers = HeaderMap::new();
        let next_uri: Uri = "https://app.example.com/dashboard".parse().unwrap();
        assert!(jar
            .apply_to_http_headers_for_uri(&mut out_headers, &next_uri, now)
            .unwrap());
        assert_eq!(
            out_headers.get(COOKIE).unwrap().to_str().unwrap(),
            "locale=en; sid=xyz"
        );

        // SharedCookieJar http integration.
        let shared = SharedCookieJar::from_jar(jar);
        let mut shared_headers = HeaderMap::new();
        let req = RequestInfo::get(Origin::https("app.example.com", "/dashboard"));
        assert!(shared
            .apply_to_http_headers_at(&mut shared_headers, &req, now)
            .unwrap());
        assert_eq!(
            shared_headers.get(COOKIE).unwrap().to_str().unwrap(),
            "locale=en; sid=xyz"
        );
    }
}

#[cfg(feature = "serde")]
mod serde_tests {
    use cookiejar::{
        Cookie, CookieJar, CookieKey, CookiePriority, JarConfig, JarLimits, Origin, ParseMode,
        SameSite, Timestamp,
    };
    use serde::{Serialize, Serializer, ser};

    #[test]
    fn serde_traits_implemented_on_public_types() {
        fn assert_serde<T: serde::Serialize + serde::de::DeserializeOwned>() {}
        assert_serde::<Timestamp>();
        assert_serde::<SameSite>();
        assert_serde::<CookiePriority>();
        assert_serde::<ParseMode>();
        assert_serde::<JarLimits>();
        assert_serde::<JarConfig>();
        assert_serde::<CookieKey>();
        assert_serde::<Cookie>();
        assert_serde::<CookieJar>();
    }

    /// Minimal serializer that rejects non-string map keys (like JSON / TOML do),
    /// verifying that `CookieJar` serializes cleanly to string-keyed formats.
    struct JsonKeyCompatVerifier;

    #[derive(Debug)]
    struct VerifyErr(String);

    impl std::fmt::Display for VerifyErr {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str(&self.0)
        }
    }
    impl std::error::Error for VerifyErr {}
    impl ser::Error for VerifyErr {
        fn custom<T: std::fmt::Display>(msg: T) -> Self {
            Self(msg.to_string())
        }
    }

    struct StringKeyOnly;
    impl Serializer for StringKeyOnly {
        type Ok = ();
        type Error = VerifyErr;
        type SerializeSeq = ser::Impossible<(), VerifyErr>;
        type SerializeTuple = ser::Impossible<(), VerifyErr>;
        type SerializeTupleStruct = ser::Impossible<(), VerifyErr>;
        type SerializeTupleVariant = ser::Impossible<(), VerifyErr>;
        type SerializeMap = ser::Impossible<(), VerifyErr>;
        type SerializeStruct = ser::Impossible<(), VerifyErr>;
        type SerializeStructVariant = ser::Impossible<(), VerifyErr>;

        fn serialize_str(self, _v: &str) -> Result<(), VerifyErr> {
            Ok(())
        }
        fn serialize_bool(self, _: bool) -> Result<(), VerifyErr> {
            Err(VerifyErr("non-string map key: bool".into()))
        }
        fn serialize_i8(self, _: i8) -> Result<(), VerifyErr> {
            Err(VerifyErr("non-string map key".into()))
        }
        fn serialize_i16(self, _: i16) -> Result<(), VerifyErr> {
            Err(VerifyErr("non-string map key".into()))
        }
        fn serialize_i32(self, _: i32) -> Result<(), VerifyErr> {
            Err(VerifyErr("non-string map key".into()))
        }
        fn serialize_i64(self, _: i64) -> Result<(), VerifyErr> {
            Err(VerifyErr("non-string map key".into()))
        }
        fn serialize_u8(self, _: u8) -> Result<(), VerifyErr> {
            Err(VerifyErr("non-string map key".into()))
        }
        fn serialize_u16(self, _: u16) -> Result<(), VerifyErr> {
            Err(VerifyErr("non-string map key".into()))
        }
        fn serialize_u32(self, _: u32) -> Result<(), VerifyErr> {
            Err(VerifyErr("non-string map key".into()))
        }
        fn serialize_u64(self, _: u64) -> Result<(), VerifyErr> {
            Err(VerifyErr("non-string map key".into()))
        }
        fn serialize_f32(self, _: f32) -> Result<(), VerifyErr> {
            Err(VerifyErr("non-string map key".into()))
        }
        fn serialize_f64(self, _: f64) -> Result<(), VerifyErr> {
            Err(VerifyErr("non-string map key".into()))
        }
        fn serialize_char(self, _: char) -> Result<(), VerifyErr> {
            Err(VerifyErr("non-string map key".into()))
        }
        fn serialize_bytes(self, _: &[u8]) -> Result<(), VerifyErr> {
            Err(VerifyErr("non-string map key".into()))
        }
        fn serialize_none(self) -> Result<(), VerifyErr> {
            Err(VerifyErr("non-string map key".into()))
        }
        fn serialize_some<T: ?Sized + Serialize>(self, _: &T) -> Result<(), VerifyErr> {
            Err(VerifyErr("non-string map key".into()))
        }
        fn serialize_unit(self) -> Result<(), VerifyErr> {
            Err(VerifyErr("non-string map key".into()))
        }
        fn serialize_unit_struct(self, _: &'static str) -> Result<(), VerifyErr> {
            Err(VerifyErr("non-string map key".into()))
        }
        fn serialize_unit_variant(self, _: &'static str, _: u32, _: &'static str) -> Result<(), VerifyErr> {
            Ok(())
        }
        fn serialize_newtype_struct<T: ?Sized + Serialize>(self, _: &'static str, v: &T) -> Result<(), VerifyErr> {
            v.serialize(self)
        }
        fn serialize_newtype_variant<T: ?Sized + Serialize>(self, _: &'static str, _: u32, _: &'static str, _: &T) -> Result<(), VerifyErr> {
            Err(VerifyErr("non-string map key".into()))
        }
        fn serialize_seq(self, _: Option<usize>) -> Result<Self::SerializeSeq, VerifyErr> {
            Err(VerifyErr("non-string map key".into()))
        }
        fn serialize_tuple(self, _: usize) -> Result<Self::SerializeTuple, VerifyErr> {
            Err(VerifyErr("non-string map key".into()))
        }
        fn serialize_tuple_struct(self, _: &'static str, _: usize) -> Result<Self::SerializeTupleStruct, VerifyErr> {
            Err(VerifyErr("non-string map key".into()))
        }
        fn serialize_tuple_variant(self, _: &'static str, _: u32, _: &'static str, _: usize) -> Result<Self::SerializeTupleVariant, VerifyErr> {
            Err(VerifyErr("non-string map key".into()))
        }
        fn serialize_map(self, _: Option<usize>) -> Result<Self::SerializeMap, VerifyErr> {
            Err(VerifyErr("non-string map key".into()))
        }
        fn serialize_struct(self, name: &'static str, _: usize) -> Result<Self::SerializeStruct, VerifyErr> {
            Err(VerifyErr(format!("struct map key `{name}` breaks JSON/TOML")))
        }
        fn serialize_struct_variant(self, _: &'static str, _: u32, _: &'static str, _: usize) -> Result<Self::SerializeStructVariant, VerifyErr> {
            Err(VerifyErr("non-string map key".into()))
        }
    }

    impl ser::SerializeSeq for JsonKeyCompatVerifier {
        type Ok = ();
        type Error = VerifyErr;
        fn serialize_element<T: ?Sized + Serialize>(&mut self, v: &T) -> Result<(), VerifyErr> {
            v.serialize(JsonKeyCompatVerifier)
        }
        fn end(self) -> Result<(), VerifyErr> {
            Ok(())
        }
    }
    impl ser::SerializeTuple for JsonKeyCompatVerifier {
        type Ok = ();
        type Error = VerifyErr;
        fn serialize_element<T: ?Sized + Serialize>(&mut self, v: &T) -> Result<(), VerifyErr> {
            v.serialize(JsonKeyCompatVerifier)
        }
        fn end(self) -> Result<(), VerifyErr> {
            Ok(())
        }
    }
    impl ser::SerializeTupleStruct for JsonKeyCompatVerifier {
        type Ok = ();
        type Error = VerifyErr;
        fn serialize_field<T: ?Sized + Serialize>(&mut self, v: &T) -> Result<(), VerifyErr> {
            v.serialize(JsonKeyCompatVerifier)
        }
        fn end(self) -> Result<(), VerifyErr> {
            Ok(())
        }
    }
    impl ser::SerializeTupleVariant for JsonKeyCompatVerifier {
        type Ok = ();
        type Error = VerifyErr;
        fn serialize_field<T: ?Sized + Serialize>(&mut self, v: &T) -> Result<(), VerifyErr> {
            v.serialize(JsonKeyCompatVerifier)
        }
        fn end(self) -> Result<(), VerifyErr> {
            Ok(())
        }
    }
    impl ser::SerializeMap for JsonKeyCompatVerifier {
        type Ok = ();
        type Error = VerifyErr;
        fn serialize_key<T: ?Sized + Serialize>(&mut self, key: &T) -> Result<(), VerifyErr> {
            key.serialize(StringKeyOnly)
        }
        fn serialize_value<T: ?Sized + Serialize>(&mut self, v: &T) -> Result<(), VerifyErr> {
            v.serialize(JsonKeyCompatVerifier)
        }
        fn end(self) -> Result<(), VerifyErr> {
            Ok(())
        }
    }
    impl ser::SerializeStruct for JsonKeyCompatVerifier {
        type Ok = ();
        type Error = VerifyErr;
        fn serialize_field<T: ?Sized + Serialize>(&mut self, _: &'static str, v: &T) -> Result<(), VerifyErr> {
            v.serialize(JsonKeyCompatVerifier)
        }
        fn end(self) -> Result<(), VerifyErr> {
            Ok(())
        }
    }
    impl ser::SerializeStructVariant for JsonKeyCompatVerifier {
        type Ok = ();
        type Error = VerifyErr;
        fn serialize_field<T: ?Sized + Serialize>(&mut self, _: &'static str, v: &T) -> Result<(), VerifyErr> {
            v.serialize(JsonKeyCompatVerifier)
        }
        fn end(self) -> Result<(), VerifyErr> {
            Ok(())
        }
    }

    impl Serializer for JsonKeyCompatVerifier {
        type Ok = ();
        type Error = VerifyErr;
        type SerializeSeq = Self;
        type SerializeTuple = Self;
        type SerializeTupleStruct = Self;
        type SerializeTupleVariant = Self;
        type SerializeMap = Self;
        type SerializeStruct = Self;
        type SerializeStructVariant = Self;

        fn serialize_bool(self, _: bool) -> Result<(), VerifyErr> { Ok(()) }
        fn serialize_i8(self, _: i8) -> Result<(), VerifyErr> { Ok(()) }
        fn serialize_i16(self, _: i16) -> Result<(), VerifyErr> { Ok(()) }
        fn serialize_i32(self, _: i32) -> Result<(), VerifyErr> { Ok(()) }
        fn serialize_i64(self, _: i64) -> Result<(), VerifyErr> { Ok(()) }
        fn serialize_u8(self, _: u8) -> Result<(), VerifyErr> { Ok(()) }
        fn serialize_u16(self, _: u16) -> Result<(), VerifyErr> { Ok(()) }
        fn serialize_u32(self, _: u32) -> Result<(), VerifyErr> { Ok(()) }
        fn serialize_u64(self, _: u64) -> Result<(), VerifyErr> { Ok(()) }
        fn serialize_f32(self, _: f32) -> Result<(), VerifyErr> { Ok(()) }
        fn serialize_f64(self, _: f64) -> Result<(), VerifyErr> { Ok(()) }
        fn serialize_char(self, _: char) -> Result<(), VerifyErr> { Ok(()) }
        fn serialize_str(self, _: &str) -> Result<(), VerifyErr> { Ok(()) }
        fn serialize_bytes(self, _: &[u8]) -> Result<(), VerifyErr> { Ok(()) }
        fn serialize_none(self) -> Result<(), VerifyErr> { Ok(()) }
        fn serialize_some<T: ?Sized + Serialize>(self, v: &T) -> Result<(), VerifyErr> { v.serialize(self) }
        fn serialize_unit(self) -> Result<(), VerifyErr> { Ok(()) }
        fn serialize_unit_struct(self, _: &'static str) -> Result<(), VerifyErr> { Ok(()) }
        fn serialize_unit_variant(self, _: &'static str, _: u32, _: &'static str) -> Result<(), VerifyErr> { Ok(()) }
        fn serialize_newtype_struct<T: ?Sized + Serialize>(self, _: &'static str, v: &T) -> Result<(), VerifyErr> { v.serialize(self) }
        fn serialize_newtype_variant<T: ?Sized + Serialize>(self, _: &'static str, _: u32, _: &'static str, v: &T) -> Result<(), VerifyErr> { v.serialize(self) }
        fn serialize_seq(self, _: Option<usize>) -> Result<Self::SerializeSeq, VerifyErr> { Ok(self) }
        fn serialize_tuple(self, _: usize) -> Result<Self::SerializeTuple, VerifyErr> { Ok(self) }
        fn serialize_tuple_struct(self, _: &'static str, _: usize) -> Result<Self::SerializeTupleStruct, VerifyErr> { Ok(self) }
        fn serialize_tuple_variant(self, _: &'static str, _: u32, _: &'static str, _: usize) -> Result<Self::SerializeTupleVariant, VerifyErr> { Ok(self) }
        fn serialize_map(self, _: Option<usize>) -> Result<Self::SerializeMap, VerifyErr> { Ok(self) }
        fn serialize_struct(self, _: &'static str, _: usize) -> Result<Self::SerializeStruct, VerifyErr> { Ok(self) }
        fn serialize_struct_variant(self, _: &'static str, _: u32, _: &'static str, _: usize) -> Result<Self::SerializeStructVariant, VerifyErr> { Ok(self) }
    }

    #[test]
    fn cookie_jar_serializes_without_struct_map_keys() {
        let mut jar = CookieJar::new();
        jar.store_set_cookie(
            "sid=1; Path=/; Secure",
            &Origin::https("example.com", "/"),
            Timestamp::from_unix_secs(1_700_000_000),
        )
        .unwrap();
        jar.serialize(JsonKeyCompatVerifier).unwrap();
    }
}
