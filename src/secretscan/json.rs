//! The JSON string walk (SECRET-07): visits the decoded string values of a JSON body one at a time,
//! without building a value tree (a tree of a hostile 10 MiB body needs hundreds of MiB).

use super::entropy::{NameClass, name_class};
use serde::de::{DeserializeSeed, IgnoredAny, MapAccess, SeqAccess, Visitor};

/// Nesting deeper than this is skipped, below `serde_json`'s own limit of 128.
pub(crate) const MAX_JSON_DEPTH: usize = 64;

/// One string value of the body, with what the walk knows about it.
pub(crate) struct Str<'a> {
    pub text: &'a str,
    /// The class of the key the string is the value of (`Other` for an array element).
    pub class: NameClass,
    /// An object member (not an array element or a top-level string).
    pub member: bool,
    /// Where the text lies in the body: only for a string without an escape, which the parser hands
    /// over as a slice of the body.
    pub range: Option<std::ops::Range<usize>>,
}

/// What `walk_members` left unread.
pub(crate) struct Walked {
    /// Nesting beyond `MAX_JSON_DEPTH` was skipped.
    pub deep: bool,
    /// A parse error ended the walk before the end of input.
    pub malformed: bool,
}

/// Calls `on_string` with every string value of `body`, in document order. Each key is classified (`name_class`) as it is
/// visited and its text dropped. `serde_json` hands a string without an escape over as a slice of the
/// body (`visit_borrowed_str`), delivered with its byte range; the decoded text of the others lives in
/// its scratch buffer, one string at a time. Successive top-level values (NDJSON, concatenated
/// JSON) are all visited, until the end of input; one UTF-8 byte-order mark at the start is skipped.
/// A parse error ends the walk and sets `malformed`: what was visited stays.
pub(crate) fn walk_members(body: &[u8], on_string: impl FnMut(Str<'_>)) -> Walked {
    let mut walk = Walk { on_string, partial: false, base: body.as_ptr() as usize };
    let mut rest = body.strip_prefix(b"\xef\xbb\xbf").unwrap_or(body);
    let mut malformed = false;
    // each value consumes input, so the loop ends
    loop {
        let space = rest.iter().take_while(|b| matches!(b, b' ' | b'\t' | b'\n' | b'\r')).count();
        rest = &rest[space..];
        if rest.is_empty() {
            break;
        }
        // one deserializer per value: `Deserializer::end` would compute a line number from the
        // start at each value, which is quadratic in a body of many small values
        let mut de = serde_json::Deserializer::from_slice(rest);
        if (Node { depth: 0, class: NameClass::Other, member: false, walk: &mut walk }).deserialize(&mut de).is_err() {
            malformed = true;
            break;
        }
        let read = de.into_iter::<IgnoredAny>().byte_offset();
        rest = &rest[read..];
    }
    Walked { deep: walk.partial, malformed }
}

/// The strings that hold an escape, as the raw pass cannot read them: `walk_members` without the
/// borrowed ones.
#[cfg(test)]
pub(crate) fn walk_strings(body: &[u8], mut on_string: impl FnMut(&str)) -> bool {
    walk_members(body, |s| {
        if s.range.is_none() {
            on_string(s.text);
        }
    })
    .deep
}

struct Walk<F> {
    on_string: F,
    partial: bool,
    /// Address of the first byte of the body, to turn a borrowed slice into a range.
    base: usize,
}

struct Node<'w, F> {
    depth: usize,
    class: NameClass,
    member: bool,
    walk: &'w mut Walk<F>,
}

impl<'de, F: FnMut(Str<'_>)> DeserializeSeed<'de> for Node<'_, F> {
    type Value = ();
    fn deserialize<D: serde::Deserializer<'de>>(self, de: D) -> Result<(), D::Error> {
        de.deserialize_any(self)
    }
}

/// Reads an object key and keeps only its class.
struct KeyClass;

impl<'de> DeserializeSeed<'de> for KeyClass {
    type Value = NameClass;
    fn deserialize<D: serde::Deserializer<'de>>(self, de: D) -> Result<NameClass, D::Error> {
        de.deserialize_str(self)
    }
}

impl Visitor<'_> for KeyClass {
    type Value = NameClass;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("an object key")
    }

    fn visit_str<E>(self, key: &str) -> Result<NameClass, E> {
        Ok(name_class(key))
    }
}

impl<'de, F: FnMut(Str<'_>)> Visitor<'de> for Node<'_, F> {
    type Value = ();

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("any JSON value")
    }

    fn visit_borrowed_str<E>(self, text: &'de str) -> Result<(), E> {
        let start = (text.as_ptr() as usize).wrapping_sub(self.walk.base);
        (self.walk.on_string)(Str { text, class: self.class, member: self.member, range: Some(start..start + text.len()) });
        Ok(())
    }

    fn visit_str<E>(self, text: &str) -> Result<(), E> {
        (self.walk.on_string)(Str { text, class: self.class, member: self.member, range: None });
        Ok(())
    }

    fn visit_bool<E>(self, _: bool) -> Result<(), E> {
        Ok(())
    }

    fn visit_i64<E>(self, _: i64) -> Result<(), E> {
        Ok(())
    }

    fn visit_u64<E>(self, _: u64) -> Result<(), E> {
        Ok(())
    }

    fn visit_f64<E>(self, _: f64) -> Result<(), E> {
        Ok(())
    }

    fn visit_unit<E>(self) -> Result<(), E> {
        Ok(())
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        if self.depth >= MAX_JSON_DEPTH {
            self.walk.partial = true;
            while seq.next_element::<IgnoredAny>()?.is_some() {}
            return Ok(());
        }
        while seq.next_element_seed(Node { depth: self.depth + 1, class: NameClass::Other, member: false, walk: &mut *self.walk })?.is_some() {}
        Ok(())
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        if self.depth >= MAX_JSON_DEPTH {
            self.walk.partial = true;
            while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
            return Ok(());
        }
        while let Some(class) = map.next_key_seed(KeyClass)? {
            map.next_value_seed(Node { depth: self.depth + 1, class, member: true, walk: &mut *self.walk })?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secretscan::entropy::NameClass;

    fn delivered(body: &str) -> (Vec<String>, bool) {
        let mut out = Vec::new();
        let partial = walk_strings(body.as_bytes(), |text| out.push(text.to_owned()));
        (out, partial)
    }

    #[test]
    fn a_parse_error_is_told_apart_from_the_depth_cap_and_the_end_of_input() {
        let walked = |body: &str| {
            let w = walk_members(body.as_bytes(), |_| {});
            (w.deep, w.malformed)
        };
        for body in ["", " \t\r\n", "\u{feff}", "\u{feff} \n", r#"{"a":"b"}"#, "{\"a\":1}\n{\"a\":2}\n", "[1] \t\r\n ", "1 2 \"x\"", "\u{feff}{\"a\":1}"] {
            assert_eq!(walked(body), (false, false), "{body:?}");
        }
        assert_eq!(walked(&format!("{}{}", "[".repeat(1000), "]".repeat(1000))), (true, false));
        for body in [")]}',\n{\"a\":\"b\"}", "{\"a\":\"b\"", "\"abc", "var a = 1;", "{\"a\":1}\n{", " \u{feff}{}", "\u{feff}\u{feff}{}"] {
            assert_eq!(walked(body), (false, true), "{body:?}");
        }
    }

    #[test]
    fn only_strings_with_an_escape_are_delivered_in_document_order() {
        // serde_json hands a string without an escape over as a slice of the body (`visit_borrowed_str`),
        // which the raw pass already covered; one with an escape is decoded into its scratch buffer.
        // Keys are skipped whether or not they hold an escape.
        let body = r#"{"plain":"p","k\u0065y":"first\u0021","list":["no escape","a\nb",{"inner":"c\td"}],"last":"\u00e9"}"#;
        let (strings, partial) = delivered(body);
        assert_eq!(strings, ["first!", "a\nb", "c\td", "\u{e9}"]);
        assert!(!partial);
    }

    #[test]
    fn the_walk_sees_the_string_values_of_a_value_tree() {
        // Every string value of the parsed tree is either skipped as borrowed (no backslash in its
        // raw form) or delivered, never lost.
        let body = r#"{"a":["x","y\n",{"b":"z","c":"\u0041"}],"d":"e","e\n":"f"}"#;
        let tree: serde_json::Value = serde_json::from_str(body).unwrap();
        fn collect(value: &serde_json::Value, out: &mut Vec<String>) {
            match value {
                serde_json::Value::String(text) => out.push(text.clone()),
                serde_json::Value::Array(items) => items.iter().for_each(|item| collect(item, out)),
                serde_json::Value::Object(map) => map.values().for_each(|item| collect(item, out)),
                _ => {}
            }
        }
        let mut all = Vec::new();
        collect(&tree, &mut all);
        let escaped: Vec<String> = all
            .into_iter()
            .filter(|text| text.chars().any(|c| c.is_control() || !c.is_ascii()) || text == "A")
            .collect();
        let (strings, _) = delivered(body);
        assert_eq!(strings, escaped);
    }

    #[test]
    fn nesting_deeper_than_the_cap_is_skipped_and_sets_the_partial_flag() {
        let nested = |levels: usize| format!("{}\"a\\nb\"{}", "[".repeat(levels), "]".repeat(levels));
        let (strings, partial) = delivered(&nested(MAX_JSON_DEPTH));
        assert_eq!((strings.len(), partial), (1, false), "a string inside the cap is delivered");
        let (strings, partial) = delivered(&nested(MAX_JSON_DEPTH + 1));
        assert_eq!((strings.len(), partial), (0, true), "a string beyond the cap is skipped");
        // far beyond the parser's own limit: still no panic, still partial
        let (strings, partial) = delivered(&nested(1000));
        assert_eq!((strings.len(), partial), (0, true));
    }

    #[test]
    fn successive_top_level_values_are_all_walked() {
        // NDJSON and concatenated JSON: every top-level value is visited, in order
        let (strings, partial) = delivered("{\"a\":\"one\\n\"}\n[\"two\\n\"]\n\"three\\n\"\n");
        assert_eq!(strings, ["one\n", "two\n", "three\n"]);
        assert!(!partial);
        // a parse error in a later value ends the walk quietly, keeping what was visited, and the
        // value after it is not reached
        let (strings, partial) = delivered("{\"a\":\"one\\n\"}\n{\"b\":\"two\\n\" x}\n\"never\\n\"");
        assert_eq!(strings, ["one\n", "two\n"]);
        assert!(!partial);
    }

    #[test]
    fn a_parse_error_ends_the_walk_without_the_partial_flag() {
        let (strings, partial) = delivered(r#"{"a":"x\ny","b":"z\n"#);
        assert_eq!(strings, ["x\ny"]);
        assert!(!partial, "the raw pass is the fallback for a body that is not JSON");
        let (strings, partial) = delivered("not json at all\n");
        assert!(strings.is_empty() && !partial);
    }

    fn members(body: &str) -> Vec<(String, NameClass, bool, bool)> {
        let mut out = Vec::new();
        walk_members(body.as_bytes(), |s| {
            // a delivered range always holds exactly the text
            if let Some(range) = &s.range {
                assert_eq!(&body[range.clone()], s.text);
            }
            out.push((s.text.to_owned(), s.class, s.member, s.range.is_some()));
        });
        out
    }

    #[test]
    fn every_string_is_delivered_with_the_class_of_its_key_and_a_range_when_borrowed() {
        let body = r#"{"apiKey":"abc","list":["x","y\n"],"csrfToken":"z","plain":"q","auth\u0054oken":"e\n","tok":{"password":"p"}}"#;
        use NameClass::*;
        assert_eq!(members(body), [
            ("abc".to_owned(), Named, true, true),
            ("x".to_owned(), Other, false, true),
            ("y\n".to_owned(), Other, false, false),
            ("z".to_owned(), Excluded, true, true),
            ("q".to_owned(), Other, true, true),
            // an escaped key is classified decoded: authToken
            ("e\n".to_owned(), Named, true, false),
            // the class is the key of the string itself, not of an enclosing member
            ("p".to_owned(), Named, true, true),
        ]);
    }

    #[test]
    fn a_top_level_string_is_an_element() {
        assert_eq!(members("\"abc\""), [("abc".to_owned(), NameClass::Other, false, true)]);
    }
}
