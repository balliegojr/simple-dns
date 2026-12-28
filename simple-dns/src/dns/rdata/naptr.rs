use crate::{
    bytes_buffer::BytesBuffer,
    dns::{CharacterString, Name, Wire, WireParse, WireWrite, WireWriter},
};
use crate::{ParsingOptions, WritingOptions};

use super::RR;

/// RFC 3403: Used to map a domain name to a set of services. The fields determine
///           the order of processing, specify the protocol and service to be used,
///           and transform the original domain name into a new domain name or URI.

#[derive(Debug, PartialEq, Eq, Hash, Clone)]
pub struct NAPTR<'a> {
    /// Order in which NAPTR records must be processed
    pub order: u16,
    /// Order in which NAPTR records with equal Order values should be processed
    pub preference: u16,
    /// Control rewriting and interpretation of the fields in the record
    pub flags: CharacterString<'a>,
    /// Service Parameters applicable to this this delegation path
    pub services: CharacterString<'a>,
    /// Regular expression applied to original string from client
    pub regexp: CharacterString<'a>,
    /// Next domain-name to query for
    pub replacement: Name<'a>,
}

impl RR for NAPTR<'_> {
    const TYPE_CODE: u16 = 35;
}

impl NAPTR<'_> {
    /// Transforms the inner data into it owned type
    pub fn into_owned<'b>(self) -> NAPTR<'b> {
        NAPTR {
            order: self.order,
            preference: self.preference,
            flags: self.flags.into_owned(),
            services: self.services.into_owned(),
            regexp: self.regexp.into_owned(),
            replacement: self.replacement.into_owned(),
        }
    }
}

impl<'a> WireParse<'a> for NAPTR<'a> {
    fn parse(data: &mut BytesBuffer<'a>, options: &mut ParsingOptions) -> crate::Result<Self>
    where
        Self: Sized,
    {
        let order = data.get_u16()?;
        let preference = data.get_u16()?;
        let flags = CharacterString::parse(data, options)?;
        let services = CharacterString::parse(data, options)?;
        let regexp = CharacterString::parse(data, options)?;
        let replacement = Name::parse(data, options)?;

        Ok(Self {
            order,
            preference,
            flags,
            services,
            regexp,
            replacement,
        })
    }
}

impl<'a> WireWrite<'a> for NAPTR<'a> {
    fn write_to<W: WireWriter<'a>>(
        &'a self,
        out: &mut W,
        options: &WritingOptions,
    ) -> crate::Result<()> {
        out.write_all(&self.order.to_be_bytes())?;
        out.write_all(&self.preference.to_be_bytes())?;
        self.flags.write_to(out, options)?;
        self.services.write_to(out, options)?;
        self.regexp.write_to(out, options)?;
        self.replacement
            .write_to(out, &options.disable_compression())
    }
}

impl<'a> Wire<'a> for NAPTR<'a> {
    const MINIMUM_LEN: usize = 4;

    fn len(&self) -> usize {
        self.flags.len()
            + self.services.len()
            + self.regexp.len()
            + self.replacement.len()
            + Self::MINIMUM_LEN
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::Plain;
    use crate::lib::{ToString, Vec};

    #[test]
    fn parse_and_write_naptr() {
        let naptr = NAPTR {
            order: 0,
            preference: 1,
            flags: CharacterString::new(b"123abc").unwrap(),
            services: CharacterString::new(b"test").unwrap(),
            regexp: CharacterString::new(b"@\\w+\\.\\w{2,3}(\\.\\w{2,3})?").unwrap(),
            replacement: Name::new("e.exchange.com").unwrap(),
        };

        let mut data = Vec::new();
        assert!(naptr
            .write_to(&mut Plain(&mut data), &Default::default())
            .is_ok());

        let naptr = NAPTR::parse(&mut data[..].into(), &mut Default::default());
        assert!(naptr.is_ok());
        let naptr = naptr.unwrap();

        assert_eq!(data.len(), naptr.len());
        assert_eq!(0, naptr.order);
        assert_eq!(1, naptr.preference);
        assert_eq!("123abc", naptr.flags.to_string());
        assert_eq!("test", naptr.services.to_string());
        assert_eq!("@\\w+\\.\\w{2,3}(\\.\\w{2,3})?", naptr.regexp.to_string());
        assert_eq!("e.exchange.com", naptr.replacement.to_string());
    }

    #[test]
    fn naptr_replacement_is_not_compressed() {
        use crate::dns::wire::test_utils::assert_name_is_not_compressed;

        let name = Name::new_unchecked("host.example.com");
        let rdata = NAPTR {
            order: 1,
            preference: 2,
            flags: "s".try_into().unwrap(),
            services: "sip".try_into().unwrap(),
            regexp: "".try_into().unwrap(),
            replacement: name.clone(),
        };
        assert_name_is_not_compressed(&rdata, &name);
    }
}
