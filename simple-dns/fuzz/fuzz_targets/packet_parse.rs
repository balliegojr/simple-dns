#![no_main]

use libfuzzer_sys::fuzz_target;

use simple_dns::{
    rdata::{EDNSOption, OPTCode},
    Packet, ParsingOptions, WritingOptions,
};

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

        // A decoded option is the same after being encoded and decoded again
        for option in original
            .opt()
            .into_iter()
            .flat_map(|opt| opt.options())
            .flatten()
        {
            let encoded = OPTCode::from(option.clone());
            assert_eq!(EDNSOption::try_from(encoded), Ok(option));
        }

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
