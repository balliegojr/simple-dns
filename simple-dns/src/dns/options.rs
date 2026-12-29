//! Options that change how a packet is parsed and written

/// Options used to parse a packet, see [`Packet::parse_with`](crate::Packet::parse_with)
///
/// ```
/// # use simple_dns::ParsingOptions;
/// let options = ParsingOptions::default().mdns().with_budget(100);
/// assert!(options.mdns);
/// assert_eq!(100, options.ptr_budget);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsingOptions {
    /// Parse the packet as multicast DNS, [RFC 6762](https://tools.ietf.org/html/rfc6762)
    pub mdns: bool,
    /// How many compression pointers can be followed, counted across all the names of a packet
    pub ptr_budget: usize,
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
    /// Parse the packet as multicast DNS
    pub fn mdns(mut self) -> Self {
        self.mdns = true;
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

    /// Follow at most 4 * `ptr_budget` compression pointers across all names
    pub fn with_derived_budget(mut self, packet_len: usize) -> Self {
        const MAX_POINTERS_PER_BYTE: usize = 4;
        self.ptr_budget = packet_len.saturating_mul(MAX_POINTERS_PER_BYTE);
        self
    }
}

/// Options used to write a packet, see [`Packet::write_to_with`](crate::Packet::write_to_with)
///
/// ```
/// # use simple_dns::WritingOptions;
/// let options = WritingOptions::default().with_compression().mdns();
/// assert!(options.compression && options.mdns);
/// ```
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WritingOptions {
    /// Write the packet as multicast DNS, [RFC 6762](https://tools.ietf.org/html/rfc6762)
    pub mdns: bool,
    /// Compress names
    pub compression: bool,
}

impl WritingOptions {
    /// Write the packet as multicast DNS
    pub fn mdns(mut self) -> Self {
        self.mdns = true;
        self
    }

    /// Compress names
    pub fn with_compression(mut self) -> Self {
        self.compression = true;
        self
    }

    /// Returns a copy of these options with compression disabled, for the names that must be
    /// written in full
    pub(crate) fn disable_compression(mut self) -> Self {
        self.compression = false;
        self
    }

    /// Returns a copy of these options with compression disabled, unless writing mDNS, which
    /// allows compressing more names than DNS does, see RFC 6762 section 18.14
    pub(crate) fn disable_compression_if_dns(self) -> Self {
        if self.mdns {
            self
        } else {
            self.disable_compression()
        }
    }
}
