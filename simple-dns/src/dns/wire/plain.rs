use super::WireWriter;
use crate::WritingOptions;
use crate::{lib::Write, rdata::RData, Label, Wire, WireWrite};

/// Writes without name compression
pub struct Plain<'w, W: Write>(pub &'w mut W);

impl<W: Write> Write for Plain<'_, W> {
    fn write(&mut self, buf: &[u8]) -> crate::Result<usize> {
        self.0.write(buf)
    }

    fn flush(&mut self) -> crate::Result<()> {
        self.0.flush()
    }
}

impl<'a, W: Write> WireWriter<'a> for Plain<'_, W> {
    fn get_ptr(&mut self, _labels: &'a [Label<'a>]) -> Option<u16> {
        None
    }

    fn write_rdata(&mut self, rdata: &'a RData<'a>, options: &WritingOptions) -> crate::Result<()> {
        let len = u16::try_from(rdata.len())
            .map_err(|_| crate::SimpleDnsError::AttemptedInvalidOperation)?;
        self.write_all(&len.to_be_bytes())?;
        rdata.write_to(self, options)
    }
}
