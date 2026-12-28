use super::WireWriter;
use crate::WritingOptions;
use crate::{
    dns::label::ExactLabels,
    lib::{BTreeEntry, BTreeMap, Seek, SeekFrom, Write},
    Label, WireWrite,
};

/// Highest offset that fits in the 14 bits of a compression pointer
pub const MAX_COMPRESSION_OFFSET: u64 = 0b0011_1111_1111_1111;

/// Writes with name compression.
///
/// Offsets are taken from the position of the underlying writer, so the packet must start at
/// position zero
pub struct Compressed<'a, 'w, W: Write + Seek> {
    pub(crate) writer: &'w mut W,
    name_refs: BTreeMap<ExactLabels<'a, 'a>, u16>,
}

impl<'w, W: Write + Seek> Compressed<'_, 'w, W> {
    pub fn new(writer: &'w mut W) -> Self {
        Self {
            writer,
            name_refs: BTreeMap::new(),
        }
    }
}

impl<W: Write + Seek> Write for Compressed<'_, '_, W> {
    #[inline]
    fn write(&mut self, buf: &[u8]) -> crate::Result<usize> {
        self.writer.write(buf)
    }

    #[inline]
    fn write_all(&mut self, buf: &[u8]) -> crate::Result<()> {
        self.writer.write_all(buf)
    }

    #[inline]
    fn flush(&mut self) -> crate::Result<()> {
        self.writer.flush()
    }
}

impl<'a, W: Write + Seek> WireWriter<'a> for Compressed<'a, '_, W> {
    #[inline]
    fn get_ptr(&mut self, labels: &'a [Label<'a>]) -> Option<u16> {
        match self.name_refs.entry(ExactLabels::new(labels)) {
            BTreeEntry::Occupied(e) => Some(*e.get()),
            BTreeEntry::Vacant(e) => {
                // Without a position the labels can't be pointed at, which only costs compression
                if let Ok(position) = self.writer.stream_position() {
                    if position <= MAX_COMPRESSION_OFFSET {
                        e.insert(position as u16);
                    }
                }
                None
            }
        }
    }

    fn write_rdata(
        &mut self,
        rdata: &'a crate::rdata::RData<'a>,
        options: &WritingOptions,
    ) -> crate::Result<()> {
        // The length is only known after the names are compressed, so it is patched afterwards
        let len_position = self.writer.stream_position()?;
        self.write_all(&[0, 0])?;

        rdata.write_to(self, options)?;
        let end = self.writer.stream_position()?;

        let len = u16::try_from(end - len_position - 2)
            .map_err(|_| crate::SimpleDnsError::AttemptedInvalidOperation)?;
        self.writer.seek(SeekFrom::Start(len_position))?;
        self.write_all(&len.to_be_bytes())?;
        self.writer.seek(SeekFrom::Start(end))?;
        Ok(())
    }
}
