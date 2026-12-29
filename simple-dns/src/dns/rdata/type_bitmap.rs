//! Type bit maps of the NSEC, NSEC3 and CSYNC records, see
//! [RFC 4034 Section 4.1.2](https://datatracker.ietf.org/doc/html/rfc4034#section-4.1.2)
use crate::{
    bytes_buffer::BytesBuffer,
    dns::WireWriter,
    lib::{BTreeMap, Cow, Vec},
};

use super::{NsecTypeBitMap, TYPE};

/// Parses the bit maps which take the rest of the data
pub(super) fn parse<'a>(data: &mut BytesBuffer<'a>) -> crate::Result<Vec<NsecTypeBitMap<'a>>> {
    let mut type_bit_maps = Vec::new();
    let mut prev_window_block = None;

    while data.has_remaining() {
        let window_block = data.get_u8()?;
        if let Some(prev_window_block) = prev_window_block {
            if window_block <= prev_window_block {
                return Err(crate::SimpleDnsError::InvalidDnsPacket);
            }
        }

        prev_window_block = Some(window_block);

        let bitmap_length = data.get_u8()? as usize;
        if bitmap_length == 0 || bitmap_length > 32 {
            return Err(crate::SimpleDnsError::InvalidDnsPacket);
        }

        let bitmap = data.get_slice(bitmap_length)?;

        type_bit_maps.push(NsecTypeBitMap {
            window_block,
            bitmap: Cow::Borrowed(bitmap),
        });
    }

    Ok(type_bit_maps)
}

pub(super) fn write<'a, W: WireWriter<'a>>(
    type_bit_maps: &[NsecTypeBitMap],
    out: &mut W,
) -> crate::Result<()> {
    let mut sorted = type_bit_maps.iter().collect::<Vec<_>>();
    sorted.sort_by_key(|a| a.window_block);

    for record in sorted {
        out.write_all(&[record.window_block])?;
        let len = u8::try_from(record.bitmap.len())
            .map_err(|_| crate::SimpleDnsError::AttemptedInvalidOperation)?;
        out.write_all(&[len])?;
        out.write_all(&record.bitmap)?;
    }

    Ok(())
}

pub(super) fn len(type_bit_maps: &[NsecTypeBitMap]) -> usize {
    // Type Bit Maps Field = ( Window Block # | Bitmap Length | Bitmap )+
    type_bit_maps.iter().map(|el| el.bitmap.len() + 2).sum()
}

pub(super) fn from_types<'a>(types: &[TYPE]) -> Vec<NsecTypeBitMap<'a>> {
    let mut windows: BTreeMap<u8, [u8; 32]> = BTreeMap::new();
    let mut max_bytes: BTreeMap<u8, usize> = BTreeMap::new();

    for &ty in types {
        let type_code = u16::from(ty);
        let window = (type_code / 256) as u8;
        let offset_in_window = (type_code % 256) as usize;
        let byte_idx = offset_in_window / 8;
        let bit_idx = offset_in_window % 8;

        let bitmap = windows.entry(window).or_insert([0u8; 32]);
        bitmap[byte_idx] |= 0x80 >> bit_idx;

        let max_byte = max_bytes.entry(window).or_insert(0);
        if byte_idx > *max_byte {
            *max_byte = byte_idx;
        }
    }

    windows
        .into_iter()
        .map(|(window_block, bitmap)| {
            let len = max_bytes.get(&window_block).copied().unwrap_or(0) + 1;
            NsecTypeBitMap {
                window_block,
                bitmap: Cow::Owned(bitmap[..len].to_vec()),
            }
        })
        .collect()
}

pub(super) fn contains(type_bit_maps: &[NsecTypeBitMap], ty: TYPE) -> bool {
    let type_code = u16::from(ty);
    let window = (type_code / 256) as u8;
    let offset_in_window = (type_code % 256) as usize;
    let byte_idx = offset_in_window / 8;
    let bit_mask = 0x80 >> (offset_in_window % 8);

    type_bit_maps
        .iter()
        .find(|map| map.window_block == window)
        .and_then(|map| map.bitmap.get(byte_idx))
        .is_some_and(|byte| (byte & bit_mask) != 0)
}

pub(super) fn types<'b>(
    type_bit_maps: &'b [NsecTypeBitMap<'_>],
) -> impl Iterator<Item = TYPE> + 'b {
    type_bit_maps.iter().flat_map(|map| {
        let window_base = (map.window_block as u16) * 256;
        map.bitmap
            .iter()
            .enumerate()
            .flat_map(move |(byte_idx, &byte)| {
                (0..8).filter_map(move |bit_idx| {
                    if (byte & (0x80 >> bit_idx)) != 0 {
                        let type_code = window_base + (byte_idx as u16) * 8 + (bit_idx as u16);
                        Some(TYPE::from(type_code))
                    } else {
                        None
                    }
                })
            })
    })
}

pub(super) fn into_owned<'b>(type_bit_maps: Vec<NsecTypeBitMap>) -> Vec<NsecTypeBitMap<'b>> {
    type_bit_maps
        .into_iter()
        .map(|x| NsecTypeBitMap {
            window_block: x.window_block,
            bitmap: x.bitmap.into_owned().into(),
        })
        .collect()
}
