//! Writers that decide, by their type, how a packet is written

use crate::lib::Write;
use crate::rdata::RData;
use crate::WritingOptions;

/// Destination of the wire format of a packet
pub trait WireWriter<'a>: Write {
    /// Returns the offset where `labels` were already written, if a pointer to them can be used.
    /// Otherwise, returns `None` and the caller must write the first label at the current position
    fn get_ptr(&mut self, labels: &'a [crate::Label<'a>]) -> Option<u16>;

    /// Writes the RDLENGTH followed by the RDATA
    fn write_rdata(&mut self, rdata: &'a RData<'a>, options: &WritingOptions) -> crate::Result<()>;
}
