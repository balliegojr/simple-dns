#![no_main]

use libfuzzer_sys::fuzz_target;

use simple_dns::{Packet, ParsingOptions, WritingOptions};

fuzz_target!(|data: &[u8]| {
    // fuzzed code goes here
    for mdns in [false, true] {
        let mut parsing = ParsingOptions::default().with_budget(data.len() * 4);
        parsing.mdns = mdns;
        let writing = WritingOptions {
            mdns,
            ..Default::default()
        };

        let Ok(original) = Packet::parse_with(data, parsing) else {
            continue;
        };

        let compressed = original
            .build_bytes_vec_with(writing.with_compression())
            .unwrap();

        let parsing = parsing.with_budget(compressed.len() * 4);
        if let Ok(decompressed) = Packet::parse_with(&compressed, parsing) {
            let encoded = decompressed.build_bytes_vec_with(writing).unwrap();

            assert_eq!(encoded, original.build_bytes_vec_with(writing).unwrap());
        }
    }
});
