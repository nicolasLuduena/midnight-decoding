//! Real preprod fixtures shared by the block fuzz targets.

use std::sync::OnceLock;

use midnight_decoding::block::Metadata;

/// V14 runtime metadata of Midnight preprod runtime spec version 2001100, the
/// runtime that built the `tests/fixtures/preprod_blocks.json` blocks.
pub fn metadata() -> &'static Metadata {
    static METADATA: OnceLock<Metadata> = OnceLock::new();
    METADATA.get_or_init(|| {
        let text = include_str!("../../tests/fixtures/preprod_metadata.hex").trim();
        let bytes = hex::decode(text.strip_prefix("0x").unwrap_or(text))
            .expect("preprod metadata fixture is hex");
        Metadata::decode(&bytes).expect("preprod metadata fixture decodes")
    })
}
