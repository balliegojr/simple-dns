use crate::bytes_buffer::BytesBuffer;
use crate::{ParsingOptions, WritingOptions};

mod compressed;
pub use compressed::Compressed;
#[cfg(test)]
pub use compressed::MAX_COMPRESSION_OFFSET;

mod plain;
pub use plain::Plain;

mod wire_writer;
pub use wire_writer::WireWriter;

/// Parts of a dns packet that can be read from wire format
pub(crate) trait WireParse<'a> {
    /// Parse the contents of the data buffer starting at the given `position`
    /// It is necessary to pass the full buffer to this function, to be able to correctly implement name compression
    /// The implementor must `position` to ensure that is at the end of the data just parsed
    fn parse(data: &mut BytesBuffer<'a>, options: &mut ParsingOptions) -> crate::Result<Self>
    where
        Self: Sized;
}

/// Parts of a dns packet that can be written in wire format
pub(crate) trait WireWrite<'a> {
    /// Write this part bytes to the writer. Names are compressed if the writer supports it
    fn write_to<W: WireWriter<'a>>(
        &'a self,
        out: &mut W,
        options: &WritingOptions,
    ) -> crate::Result<()>;
}

/// Represents anything that can be part of a dns packet (Question, Resource Record, RData)
pub(crate) trait Wire<'a>: WireParse<'a> + WireWrite<'a> {
    const MINIMUM_LEN: usize;

    /// Returns the length in bytes of this content
    fn len(&self) -> usize {
        Self::MINIMUM_LEN
    }
}

#[cfg(test)]
pub(crate) mod test_utils {
    use crate::{
        lib::{Cursor, Vec},
        Compressed, WireWrite,
    };

    use super::*;
    use crate::Name;
    use crate::WritingOptions;

    /// Asserts that `name`, which is part of `rdata`, is never compressed, even by a writer that
    /// compresses names, and that no later pointer refers to it
    pub(crate) fn assert_name_is_not_compressed<'a>(
        rdata: &'a impl WireWrite<'a>,
        name: &'a Name<'a>,
    ) {
        let mut full_name = Vec::new();
        name.write_to(&mut Plain(&mut full_name), &Default::default())
            .unwrap();
        let mut plain = Vec::new();
        rdata
            .write_to(&mut Plain(&mut plain), &Default::default())
            .unwrap();
        assert!(plain.windows(full_name.len()).any(|w| w == full_name));

        // The same name was already written, so it could be pointed at
        let mut buf = Cursor::new(Vec::new());
        let mut out = Compressed::new(&mut buf);
        name.write_to(&mut out, &WritingOptions::default().with_compression())
            .unwrap();
        rdata
            .write_to(&mut out, &WritingOptions::default().with_compression())
            .unwrap();
        assert_eq!([&full_name[..], &plain[..]].concat(), buf.into_inner());

        // The name inside the RDATA is not a target for the names that come after it
        let mut buf = Cursor::new(Vec::new());
        let mut out = Compressed::new(&mut buf);
        rdata
            .write_to(&mut out, &WritingOptions::default().with_compression())
            .unwrap();
        name.write_to(&mut out, &WritingOptions::default().with_compression())
            .unwrap();
        assert_eq!([&plain[..], &full_name[..]].concat(), buf.into_inner());
    }
}
