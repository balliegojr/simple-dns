use crate::lib::fmt::{Display, Formatter, Result};
use crate::lib::{Error, FromUtf8Error, TryFromSliceError};

/// Error types for SimpleDns
#[derive(Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SimpleDnsError {
    /// Invalid value for QCLASS type
    InvalidQClass(u16),
    /// Service Name doesn't follow RFC rules
    InvalidServiceName,
    /// Service Name Label doesn't follow RFC rules
    InvalidServiceLabel,
    /// Character String doesn't follow RFC rules
    InvalidCharacterString,
    /// Provided data is not valid for a header
    InvalidHeaderData,
    /// Provided data is not valid for a DNS Packet
    InvalidDnsPacket,
    /// Attempted to perform an invalid operation
    AttemptedInvalidOperation,
    /// Incomplete dns packet, should try again after more data available
    InsufficientData,
    /// Failed to write the packet to the provided buffer
    FailedToWrite,
    /// Invalid utf8 string
    InvalidUtf8String(FromUtf8Error),
    /// The names of a packet follow more compression pointers than the parser allows
    NameDecodeLimitExceeded,
    /// A DNS message with OPCODE 0 has more than one question, see RFC 9619
    ///
    /// Such a message is malformed. If it was a query, a server must reply with
    /// [`RCODE::FormatError`](crate::RCODE::FormatError), using the ID given by
    /// [`header_buffer::id`](crate::header_buffer::id). Do not reply if it was a response.
    ///
    /// ```
    /// use simple_dns::{header_buffer, Packet, PacketFlag, SimpleDnsError, RCODE};
    ///
    /// fn format_error_reply(message: &[u8]) -> simple_dns::Result<Option<Vec<u8>>> {
    ///     match Packet::parse(message) {
    ///         Err(SimpleDnsError::TooManyQuestions)
    ///             if !header_buffer::has_flags(message, PacketFlag::RESPONSE)? =>
    ///         {
    ///             let mut reply = Packet::new_reply(header_buffer::id(message)?);
    ///             *reply.rcode_mut() = RCODE::FormatError;
    ///             reply.build_bytes_vec().map(Some)
    ///         }
    ///         _ => Ok(None),
    ///     }
    /// }
    ///
    /// // A query with ID 7 and two questions
    /// let mut query = *b"\x00\x07\x00\x00\x00\x02\x00\x00\x00\x00\x00\x00";
    /// let reply = format_error_reply(&query)?.expect("a query gets a reply");
    /// assert_eq!(7, header_buffer::id(&reply)?);
    /// assert_eq!(RCODE::FormatError, header_buffer::rcode(&reply)?);
    /// assert!(header_buffer::has_flags(&reply, PacketFlag::RESPONSE)?);
    ///
    /// // The same message as a response gets none
    /// query[2] = 0x80;
    /// assert_eq!(None, format_error_reply(&query)?);
    /// # Ok::<(), SimpleDnsError>(())
    /// ```
    TooManyQuestions,
}

impl From<TryFromSliceError> for SimpleDnsError {
    fn from(_: TryFromSliceError) -> Self {
        Self::InvalidDnsPacket
    }
}

#[cfg(feature = "std")]
impl From<std::io::Error> for SimpleDnsError {
    fn from(_value: std::io::Error) -> Self {
        Self::FailedToWrite
    }
}

impl Error for SimpleDnsError {}

impl Display for SimpleDnsError {
    fn fmt(&self, f: &mut Formatter<'_>) -> Result {
        match self {
            SimpleDnsError::InvalidQClass(qclass) => {
                write!(f, "Provided Qclass is invalid: {qclass}")
            }
            SimpleDnsError::InvalidServiceName => write!(f, "Provided service name is not valid"),
            SimpleDnsError::InvalidServiceLabel => {
                write!(f, "Provied service name contains invalid label")
            }
            SimpleDnsError::InvalidCharacterString => {
                write!(f, "Provided character string is not valid")
            }
            SimpleDnsError::InvalidHeaderData => {
                write!(f, "Provided header information is invalid")
            }
            SimpleDnsError::InvalidDnsPacket => {
                write!(f, "Provided information is not a valid DNS packet")
            }
            SimpleDnsError::AttemptedInvalidOperation => {
                write!(f, "Attempted to perform an invalid operation")
            }
            SimpleDnsError::InsufficientData => write!(f, "Incomplete dns packet"),
            SimpleDnsError::FailedToWrite => {
                write!(f, "Failed to write the packet to provided buffer")
            }
            SimpleDnsError::InvalidUtf8String(e) => {
                write!(f, "Invalid utf8 string: {e}")
            }
            SimpleDnsError::NameDecodeLimitExceeded => {
                write!(
                    f,
                    "Names of the packet follow too many compression pointers"
                )
            }
            SimpleDnsError::TooManyQuestions => {
                write!(f, "A query can not have more than one question")
            }
        }
    }
}
