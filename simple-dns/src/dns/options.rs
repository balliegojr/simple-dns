//! Options that change how a packet is parsed and written

/// Options used to parse a packet, see [`Packet::parse_with`](crate::Packet::parse_with)
///
/// By default, the packet is parsed as DNS, and there is no practical limit on the compression
/// pointers followed across all of its names.
///
/// ```
/// use simple_dns::{Packet, ParsingOptions};
///
/// let bytes = Packet::new_query(0).build_bytes_vec().unwrap();
/// let options = ParsingOptions::new().mdns(true).with_budget(100);
/// assert!(Packet::parse_with(&bytes, options).is_ok());
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsingOptions {
    /// Parse the packet as multicast DNS, [RFC 6762](https://tools.ietf.org/html/rfc6762)
    pub(crate) mdns: bool,
    /// How many compression pointers can be followed, counted across all the names of a packet
    pub(crate) ptr_budget: usize,
    /// Fail to parse a name which has a compression pointer
    pub(crate) prevent_compression: bool,
}

impl Default for ParsingOptions {
    fn default() -> Self {
        Self {
            mdns: false,
            ptr_budget: u32::MAX as usize,
            prevent_compression: false,
        }
    }
}

impl ParsingOptions {
    /// Construct a ParsingOptions with default values
    pub fn new() -> Self {
        Self::default()
    }

    /// Set whether to parse the packet as multicast DNS,
    /// [RFC 6762](https://tools.ietf.org/html/rfc6762)
    pub fn mdns(mut self, value: bool) -> Self {
        self.mdns = value;
        self
    }

    /// Fail to parse a name which has a compression pointer
    pub(crate) fn prevent_compression(mut self) -> Self {
        self.prevent_compression = true;
        self
    }

    /// Follow at most `ptr_budget` compression pointers across all names
    pub fn with_budget(mut self, ptr_budget: usize) -> Self {
        self.ptr_budget = ptr_budget;
        self
    }

    /// Follow at most 4 * `packet_len` compression pointers across all names, the limit that
    /// [`Packet::parse`](crate::Packet::parse) applies
    pub fn with_derived_budget(mut self, packet_len: usize) -> Self {
        const MAX_POINTERS_PER_BYTE: usize = 4;
        self.ptr_budget = packet_len.saturating_mul(MAX_POINTERS_PER_BYTE);
        self
    }
}

/// Options used to write a packet, see [`Packet::write_to_with`](crate::Packet::write_to_with)
///
/// By default, the packet is written as DNS, without compression.
///
/// ```
/// use simple_dns::{Packet, WritingOptions};
///
/// let options = WritingOptions::new().compression(true).mdns(true);
/// assert!(Packet::new_query(0).build_bytes_vec_with(options).is_ok());
/// ```
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WritingOptions {
    /// Write the packet as multicast DNS, [RFC 6762](https://tools.ietf.org/html/rfc6762)
    pub(crate) mdns: bool,
    /// Compress names
    pub(crate) compression: bool,
}

impl WritingOptions {
    /// Construct a WritingOptions with default values
    pub fn new() -> Self {
        Self::default()
    }

    /// Set whether to write the packet as multicast DNS,
    /// [RFC 6762](https://tools.ietf.org/html/rfc6762)
    pub fn mdns(mut self, value: bool) -> Self {
        self.mdns = value;
        self
    }

    /// Set whether to compress names
    pub fn compression(mut self, value: bool) -> Self {
        self.compression = value;
        self
    }

    /// Returns a copy of these options with compression disabled, unless writing mDNS, which
    /// allows compressing more names than DNS does, see RFC 6762 section 18.14
    pub(crate) fn disable_compression_if_dns(self) -> Self {
        if self.mdns {
            self
        } else {
            self.compression(false)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_options_are_plain_dns() {
        let parsing = ParsingOptions::default();
        assert!(!parsing.mdns);
        assert_eq!(u32::MAX as usize, parsing.ptr_budget);

        let writing = WritingOptions::default();
        assert!(!writing.mdns);
        assert!(!writing.compression);
    }
}
