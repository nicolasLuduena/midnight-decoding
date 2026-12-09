#![no_main]

use libfuzzer_sys::fuzz_target;
use midnight_decoding::block::Metadata;

/// Room for the ~118 KiB preprod metadata seed and mutations of it.
const MAX_METADATA_SIZE: usize = 512 * 1024;

fuzz_target!(|data: &[u8]| {
    let Ok(metadata) = Metadata::decode_with_max_size(data, MAX_METADATA_SIZE) else {
        return;
    };

    let _ = metadata.spec_version();
});
