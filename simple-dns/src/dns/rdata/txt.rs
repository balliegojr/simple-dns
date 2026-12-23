use crate::CharacterString;
use crate::{
    dns::{Wire, WireParse, WireWrite, WireWriter, MAX_CHARACTER_STRING_LENGTH},
    lib::{vec, FromUtf8Error, String, Vec},
};
use crate::{ParsingOptions, WritingOptions};

use super::RR;

/// Represents a TXT Resource Record
#[derive(Debug, PartialEq, Eq, Hash, Clone)]
pub struct TXT<'a> {
    strings: Vec<CharacterString<'a>>,
    size: usize,
}

impl RR for TXT<'_> {
    const TYPE_CODE: u16 = 16;
}

impl Default for TXT<'_> {
    fn default() -> Self {
        Self::new()
    }
}

impl<'a> TXT<'a> {
    /// Creates a new empty TXT Record
    pub fn new() -> Self {
        Self {
            strings: vec![],
            size: 0,
        }
    }

    /// Add `char_string` to this TXT record as a validated [`CharacterString`](`CharacterString`)
    pub fn add_string(&mut self, char_string: &'a str) -> crate::Result<()> {
        self.add_char_string(char_string.try_into()?);
        Ok(())
    }

    /// Add `char_string` to this TXT record
    pub fn add_char_string(&mut self, char_string: CharacterString<'a>) {
        self.size += char_string.len();
        self.strings.push(char_string);
    }

    /// Add `char_string` to this TXT record as a validated [`CharacterString`](`CharacterString`), consuming and returning Self
    pub fn with_string(mut self, char_string: &'a str) -> crate::Result<Self> {
        self.add_char_string(char_string.try_into()?);
        Ok(self)
    }

    /// Add `char_string` to this TXT record, consuming and returning Self
    pub fn with_char_string(mut self, char_string: CharacterString<'a>) -> Self {
        self.add_char_string(char_string);
        self
    }

    /// Returns parsed attributes from this TXT Record as bytes, valid formats are:
    /// - key=value
    /// - key=
    /// - key
    pub fn iter_raw(&self) -> impl Iterator<Item = (&[u8], Option<&[u8]>)> {
        self.strings.iter().filter_map(|char_str| {
            let mut splited = char_str.data.splitn(2, |c| *c == b'=');
            let key = splited.next()?;
            if key.is_empty() {
                return None;
            }
            let value = splited.next();
            Some((key, value))
        })
    }

    /// Add a key/value attribute to this TXT record per RFC 6763 Section 6.
    ///
    /// The `key` must be non-empty printable US-ASCII (`0x20..=0x7E`) excluding `=`.
    /// The optional `value` may contain arbitrary binary bytes, as long as the combined
    /// `key=value` fits within a 255-byte [`CharacterString`].
    pub fn add_attribute(&mut self, key: &str, value: Option<&[u8]>) -> crate::Result<()> {
        if key.is_empty() || !key.bytes().all(|b| (0x20..=0x7E).contains(&b) && b != b'=') {
            return Err(crate::SimpleDnsError::InvalidCharacterString);
        }

        let total_len = key.len() + value.map_or(0, |v| 1 + v.len());
        if total_len > MAX_CHARACTER_STRING_LENGTH {
            return Err(crate::SimpleDnsError::InvalidCharacterString);
        }

        let mut data = Vec::with_capacity(total_len);
        data.extend_from_slice(key.as_bytes());
        if let Some(value) = value {
            data.push(b'=');
            data.extend_from_slice(value);
        }

        self.add_char_string(CharacterString::new(&data)?.into_owned());
        Ok(())
    }

    /// Add a key/value attribute to this TXT record, consuming and returning `Self`.
    pub fn with_attribute(mut self, key: &str, value: Option<&[u8]>) -> crate::Result<Self> {
        self.add_attribute(key, value)?;
        Ok(self)
    }

    // FIXME: remove the std feature once the HashMap is sorted out
    /// Returns parsed attributes from this TXT Record, valid formats are:
    /// - key=value
    /// - key=
    /// - key
    ///
    /// If a key is duplicated, only the first one will be considered (case-insensitive per RFC 6763 Section 6.4)
    #[cfg(feature = "std")]
    pub fn attributes(&self) -> crate::lib::HashMap<String, Option<String>> {
        let mut attributes = crate::lib::HashMap::new();
        let iter = self.iter_raw().filter_map(|(key, value)| {
            let key = match crate::lib::str::from_utf8(key) {
                Ok(key) => key.to_ascii_lowercase(),
                Err(_) => return None,
            };

            let value = match value {
                Some(value) if !value.is_empty() => match crate::lib::str::from_utf8(value) {
                    Ok(v) => Some(v.to_owned()),
                    Err(_) => Some(String::new()),
                },
                Some(_) => Some(String::new()),
                _ => None,
            };

            Some((key, value))
        });

        for (key, value) in iter {
            attributes.entry(key).or_insert(value);
        }

        attributes
    }

    /// Similar to [`attributes()`](TXT::attributes) but it parses the full TXT record as a single string,
    /// instead of expecting each attribute to be a separate [`CharacterString`](`CharacterString`)
    #[cfg(feature = "std")]
    pub fn long_attributes(self) -> crate::Result<crate::lib::HashMap<String, Option<String>>> {
        let mut attributes = crate::lib::HashMap::new();

        let full_string: String = match self.try_into() {
            Ok(string) => string,
            Err(err) => return Err(crate::SimpleDnsError::InvalidUtf8String(err)),
        };

        let parts = full_string.split(';');

        for part in parts {
            let key_value = part.splitn(2, '=').collect::<Vec<&str>>();

            let key = key_value[0];

            let value = match key_value.len() > 1 {
                true => Some(key_value[1].to_owned()),
                _ => None,
            };

            if !key.is_empty() {
                attributes.entry(key.to_owned()).or_insert(value);
            }
        }

        Ok(attributes)
    }

    /// Transforms the inner data into its owned type
    pub fn into_owned<'b>(self) -> TXT<'b> {
        TXT {
            strings: self.strings.into_iter().map(|s| s.into_owned()).collect(),
            size: self.size,
        }
    }
}

#[cfg(feature = "std")]
impl TryFrom<crate::lib::HashMap<String, Option<String>>> for TXT<'_> {
    type Error = crate::SimpleDnsError;

    fn try_from(value: crate::lib::HashMap<String, Option<String>>) -> Result<Self, Self::Error> {
        let mut txt = TXT::new();
        for (key, value) in value {
            match value {
                Some(value) => {
                    txt.add_char_string(format!("{key}={value}").try_into()?);
                }
                None => txt.add_char_string(key.try_into()?),
            }
        }
        Ok(txt)
    }
}

impl<'a> TryFrom<&'a str> for TXT<'a> {
    type Error = crate::SimpleDnsError;

    fn try_from(value: &'a str) -> Result<Self, Self::Error> {
        let mut txt = TXT::new();
        for v in value.as_bytes().chunks(MAX_CHARACTER_STRING_LENGTH - 1) {
            txt.add_char_string(CharacterString::new(v)?);
        }
        Ok(txt)
    }
}

impl<'a> TryFrom<TXT<'a>> for String {
    type Error = FromUtf8Error;

    fn try_from(val: TXT<'a>) -> Result<Self, Self::Error> {
        let init = Vec::with_capacity(val.len());

        let bytes = val.strings.into_iter().fold(init, |mut acc, val| {
            acc.extend(val.data.as_ref());
            acc
        });
        String::from_utf8(bytes)
    }
}

impl<'a> WireParse<'a> for TXT<'a> {
    fn parse(
        data: &mut crate::bytes_buffer::BytesBuffer<'a>,
        options: &mut ParsingOptions,
    ) -> crate::Result<Self>
    where
        Self: Sized,
    {
        let mut strings = Vec::new();
        let mut size = 0;

        while data.has_remaining() {
            let char_str = CharacterString::parse(data, options)?;
            size += char_str.len();
            strings.push(char_str);
        }

        Ok(Self { strings, size })
    }
}

impl<'a> WireWrite<'a> for TXT<'a> {
    fn write_to<W: WireWriter<'a>>(
        &'a self,
        out: &mut W,
        options: &WritingOptions,
    ) -> crate::Result<()> {
        if self.strings.is_empty() {
            out.write_all(&[0])?;
        } else {
            for string in &self.strings {
                string.write_to(out, options)?;
            }
        }
        Ok(())
    }
}

impl<'a> Wire<'a> for TXT<'a> {
    const MINIMUM_LEN: usize = 1;

    fn len(&self) -> usize {
        if self.strings.is_empty() {
            Self::MINIMUM_LEN
        } else {
            self.size
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::Plain;
    use crate::lib::Error;

    #[test]
    pub fn parse_and_write_txt() -> Result<(), crate::lib::Box<dyn Error>> {
        let mut out = vec![];
        let txt = TXT::new()
            .with_char_string("version=0.1".try_into()?)
            .with_char_string("proto=123".try_into()?);

        txt.write_to(&mut Plain(&mut out), &Default::default())?;
        assert_eq!(out.len(), txt.len());

        let txt2 = TXT::parse(&mut out[..].into(), &mut Default::default())?;
        assert_eq!(2, txt2.strings.len());
        assert_eq!(txt.strings[0], txt2.strings[0]);
        assert_eq!(txt.strings[1], txt2.strings[1]);

        Ok(())
    }

    #[test]
    pub fn iter_raw() -> Result<(), crate::lib::Box<dyn Error>> {
        let txt = TXT::new()
            .with_string("version=0.1")?
            .with_string("flag")?
            .with_string("with_eq=eq=")?
            .with_string("version=dup")?
            .with_string("empty=")?;

        assert_eq!(
            txt.iter_raw().collect::<Vec<_>>(),
            vec![
                ("version".as_bytes(), Some("0.1".as_bytes())),
                ("flag".as_bytes(), None),
                ("with_eq".as_bytes(), Some("eq=".as_bytes())),
                ("version".as_bytes(), Some("dup".as_bytes())),
                ("empty".as_bytes(), Some("".as_bytes()))
            ]
        );
        Ok(())
    }

    #[test]
    #[cfg(feature = "std")]
    pub fn get_attributes() -> Result<(), Box<dyn Error>> {
        let attributes = TXT::new()
            .with_string("version=0.1")?
            .with_string("flag")?
            .with_string("with_eq=eq=")?
            .with_string("version=dup")?
            .with_string("empty=")?
            .attributes();

        assert_eq!(4, attributes.len());
        assert_eq!(Some("0.1".to_owned()), attributes["version"]);
        assert_eq!(Some("eq=".to_owned()), attributes["with_eq"]);
        assert_eq!(Some(String::new()), attributes["empty"]);
        assert_eq!(None, attributes["flag"]);

        Ok(())
    }

    #[test]
    #[cfg(feature = "std")]
    fn parse_sample() -> Result<(), Box<dyn std::error::Error>> {
        use crate::{rdata::RData, ResourceRecord};
        let sample_file = std::fs::read("samples/zonefile/TXT.sample")?;

        let sample_rdata = match ResourceRecord::parse(
            &mut sample_file[..].into(),
            &mut Default::default(),
        )?
        .rdata
        {
            RData::TXT(rdata) => rdata,
            _ => unreachable!(),
        };

        let strings = vec!["\"foo\nbar\"".try_into()?];
        assert_eq!(sample_rdata.strings, strings);

        Ok(())
    }

    #[test]
    fn write_and_parse_large_txt() -> Result<(), crate::lib::Box<dyn Error>> {
        let string = "X".repeat(1000);
        let txt: TXT = string.as_str().try_into()?;

        let mut bytes = Vec::new();
        assert!(txt
            .write_to(&mut Plain(&mut bytes), &Default::default())
            .is_ok());

        let parsed_txt = TXT::parse(&mut bytes[..].into(), &mut Default::default())?;
        let parsed_string: String = parsed_txt.try_into()?;

        assert_eq!(parsed_string, string);

        Ok(())
    }

    #[test]
    #[cfg(feature = "std")]
    fn write_and_parse_large_attributes() -> Result<(), Box<dyn Error>> {
        let big_value = "f".repeat(1000);

        let string = format!("foo={big_value};;flag;bar={big_value}");
        let txt: TXT = string.as_str().try_into()?;
        let attributes = txt.long_attributes()?;

        assert_eq!(Some(big_value.to_owned()), attributes["bar"]);

        Ok(())
    }

    #[test]
    #[cfg(feature = "std")]
    fn long_attributes_preserves_multibyte_utf8() -> Result<(), Box<dyn Error>> {
        // U+043B ('л') and U+043D ('н') have low bytes 0x3B (';') and 0x3D ('=').
        let txt: TXT = "note=луна;имян=Иван".try_into()?;
        let attributes = txt.long_attributes()?;

        assert_eq!(2, attributes.len());
        assert_eq!(Some("луна".to_owned()), attributes["note"]);
        assert_eq!(Some("Иван".to_owned()), attributes["имян"]);

        Ok(())
    }

    #[test]
    #[cfg(feature = "std")]
    fn test_rfc6763_empty_keys_and_case_insensitivity() -> Result<(), Box<dyn Error>> {
        let txt = TXT::new()
            .with_char_string(CharacterString::new(b"").unwrap())
            .with_char_string(CharacterString::new(b"=ignored").unwrap())
            .with_string("Vers=1")?
            .with_string("vers=2")?
            .with_string("PATH=/test")?;

        let raw: Vec<_> = txt.iter_raw().collect();
        assert_eq!(3, raw.len());
        assert_eq!(b"Vers", raw[0].0);
        assert_eq!(Some(b"1".as_slice()), raw[0].1);

        let attrs = txt.attributes();
        assert_eq!(2, attrs.len());
        assert_eq!(Some("1".to_owned()), attrs["vers"]);
        assert_eq!(Some("/test".to_owned()), attrs["path"]);

        Ok(())
    }

    #[cfg(feature = "std")]
    #[test]
    fn test_add_attribute() -> Result<(), Box<dyn Error>> {
        let mut txt = TXT::new();
        txt.add_attribute("binary", Some(&[0x00, 0xFF, 0xFE]))?;
        txt.add_attribute("flag", None)?;

        let raw: Vec<_> = txt.iter_raw().collect();
        assert_eq!(2, raw.len());
        assert_eq!(b"binary", raw[0].0);
        assert_eq!(Some(&[0x00, 0xFF, 0xFE][..]), raw[0].1);
        assert_eq!(b"flag", raw[1].0);
        assert_eq!(None, raw[1].1);

        assert!(txt.clone().with_attribute("", None).is_err());
        assert!(txt.with_attribute("bad=key", None).is_err());

        Ok(())
    }

    #[test]
    #[cfg(feature = "std")]
    fn parse_spf_sample() {
        use crate::{dns::test_utils::sample_rdata, rdata::RData};

        let RData::SPF(rdata) = sample_rdata("SPF") else {
            unreachable!()
        };
        assert_eq!(1, rdata.iter_raw().count());
    }

    #[test]
    #[cfg(feature = "std")]
    fn parse_resinfo_sample() {
        use crate::{dns::test_utils::sample_rdata, rdata::RData};

        let RData::RESINFO(rdata) = sample_rdata("RESINFO") else {
            unreachable!()
        };
        assert_eq!(3, rdata.iter_raw().count());
    }

    #[test]
    fn truncated_spf_is_rejected() {
        use crate::dns::test_utils::{answer, assert_rejected};

        assert_rejected(&answer(99, &[2, b'a']));
    }

    #[test]
    fn truncated_resinfo_is_rejected() {
        use crate::dns::test_utils::{answer, assert_rejected};

        assert_rejected(&answer(261, &[2, b'a']));
    }
}
