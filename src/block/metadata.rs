//! A Midnight runtime's metadata, and the extrinsics and runtime events it
//! lets us read.
//!
//! SCALE, the encoding a Substrate chain uses, carries no field names and no
//! type tags. The bytes of an extrinsic make sense only next to the metadata
//! of the runtime that built the block: it lists every type, and so says how
//! to read the call an extrinsic makes, and the events the runtime recorded.

use std::collections::BTreeMap;

use frame_metadata::{META_RESERVED, RuntimeMetadata, RuntimeMetadataPrefixed};
use parity_scale_codec::{Compact, Decode};
use scale_info::{PortableRegistry, TypeDef, TypeDefPrimitive, form::PortableForm};
use scale_value::{Composite, Primitive, Value, ValueDef};
use serde_json::{Map, Value as Json};

use super::{DecodeError, DecodedBlock, bounds};

/// The format version of an extrinsic, in the low 6 bits of its first byte.
const FORMAT_VERSION: u8 = 0b0011_1111;

/// The kind of an extrinsic, in the top 2 bits of its first byte.
mod kind {
    pub const MASK: u8 = 0b1100_0000;
    /// No signature and no transaction extensions: an inherent, or a
    /// Midnight transaction. Formats 4 and 5.
    pub const BARE: u8 = 0b0000_0000;
    /// A signature, then the transaction extensions. Format 4 only.
    pub const SIGNED: u8 = 0b1000_0000;
    /// The version of its transaction extensions, then the extensions, and
    /// no signature. Format 5 only.
    pub const GENERAL: u8 = 0b0100_0000;
}

/// The transaction extension version a signed extrinsic of format 4 uses:
/// format 4 carries no version byte, and metadata version 16 lists its
/// extensions under version 0.
const SIGNED_EXTENSION_VERSION: u8 = 0;

/// The runtime metadata: the types a runtime reads and writes.
#[derive(Debug)]
pub struct Metadata {
    types: PortableRegistry,
    /// The runtime's call enum, which every extrinsic carries one of.
    call_type: u32,
    /// What a signed extrinsic carries before its transaction extensions.
    signature: Signature,
    /// The transaction extensions a signed or general extrinsic carries
    /// before its call.
    extensions: Extensions,
    /// The type of `System.Events`, the runtime events of a block, when the
    /// metadata lists it.
    events_type: Option<u32>,
    /// The runtime's `spec_version` read from the `System.Version` constant,
    /// when present in the metadata.
    spec_version: Option<u32>,
}

/// The types of what a signed extrinsic carries before its transaction
/// extensions: who signed it, and the signature.
#[derive(Debug)]
struct Signature {
    address: u32,
    signature: u32,
}

/// The types of the data of an extrinsic's transaction extensions.
#[derive(Debug)]
enum Extensions {
    /// Metadata versions 14 and 15: the data of every signed extension, as
    /// one type. These versions do not say which extension version that is,
    /// so a general extrinsic cannot be read with them.
    Unversioned(u32),
    /// Metadata version 16: for each transaction extension version, the type
    /// of each extension's data, in the order the extrinsic carries them.
    ByVersion(BTreeMap<u8, Vec<u32>>),
}

/// What an extrinsic does: the pallet and call it names, and the call's
/// arguments.
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Call {
    /// Pallet name as defined in the runtime metadata (e.g., `"Midnight"`).
    pub pallet: String,
    /// Call name within the pallet (e.g., `"send_mn_transaction"`).
    pub name: String,
    /// The arguments, as [`Metadata::extrinsic`] writes them.
    pub args: Map<String, Json>,
}

impl Call {
    /// Returns `true` if this call belongs to `pallet` and has name `name`.
    pub fn is(&self, pallet: &str, name: &str) -> bool {
        self.pallet == pallet && self.name == name
    }
}

/// An extrinsic read with the runtime metadata.
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Extrinsic {
    /// Whether the extrinsic carries a signature. Midnight transactions and
    /// the node's own inherents do not.
    pub signed: bool,
    /// The decoded pallet call.
    pub call: Call,
}

/// The type of the `System.Events` storage value in a metadata version's
/// list of pallets.
macro_rules! events_type {
    ($metadata:expr) => {
        $metadata
            .pallets
            .iter()
            .find(|pallet| pallet.name == "System")
            .and_then(|pallet| pallet.storage.as_ref())
            .and_then(|storage| storage.entries.iter().find(|entry| entry.name == "Events"))
            .and_then(|entry| match &entry.ty {
                frame_metadata::v14::StorageEntryType::Plain(ty) => Some(ty.id),
                _ => None,
            })
    };
}

/// Extracts `System.Version.spec_version` from a metadata version's pallets,
/// when present and decodable within [`bounds`].
macro_rules! spec_version {
    ($metadata:expr) => {
        $metadata
            .pallets
            .iter()
            .find(|pallet| pallet.name == "System")
            .and_then(|pallet| {
                pallet
                    .constants
                    .iter()
                    .find(|constant| constant.name == "Version")
            })
            .and_then(|constant| {
                extract_spec_version(&$metadata.types, constant.ty.id, &constant.value)
            })
    };
}

fn extract_spec_version(types: &PortableRegistry, ty: u32, bytes: &[u8]) -> Option<u32> {
    let mut input = bytes;
    let value = decode_value(types, ty, &mut input).ok()?;
    let ValueDef::Composite(Composite::Named(fields)) = value.value else {
        return None;
    };
    fields
        .iter()
        .find(|(name, _)| name == "spec_version")
        .and_then(|(_, val)| match val.value {
            ValueDef::Primitive(Primitive::U128(v)) => u32::try_from(v).ok(),
            _ => None,
        })
}

/// Values nested at most this deep are decoded on the caller's thread.
///
/// Normal Midnight blocks, events and metadata constants never come close.
const INLINE_MAX_DEPTH: usize = 64;

/// Stack of the thread that decodes values nested deeper than
/// [`INLINE_MAX_DEPTH`], up to [`bounds::MAX_DEPTH`]: 8 MiB, enough for
/// unoptimized debug builds of `scale-decode`.
const DEEP_DECODE_STACK: usize = 8 * 1024 * 1024;

/// The signature of `scale_value::scale::decode_as_type`, which
/// [`decode_value_with`] takes so tests can stand in a decoder that panics.
type ScaleDecoder =
    fn(&mut &[u8], u32, &PortableRegistry) -> Result<Value<u32>, scale_value::scale::DecodeError>;

/// Reads a value of type `ty` from the start of `input` and moves `input` past
/// it, safely: see [`decode_value_with`].
fn decode_value(
    types: &PortableRegistry,
    ty: u32,
    input: &mut &[u8],
) -> Result<Value<u32>, DecodeError> {
    decode_value_with(types, ty, input, |input, ty, types| {
        scale_value::scale::decode_as_type(input, ty, types)
    })
}

/// Reads a value of type `ty` with `decode` from the start of `input`, and
/// moves `input` past it.
///
/// The bytes are checked against [`bounds`] first, so that `scale-value`
/// neither allocates for a length the bytes cannot hold nor nests deep enough
/// to overflow the stack, then decoded as [`decode_contained`] describes.
fn decode_value_with(
    types: &PortableRegistry,
    ty: u32,
    input: &mut &[u8],
    decode: ScaleDecoder,
) -> Result<Value<u32>, DecodeError> {
    let depth = bounds::check_with_depth(types, ty, input)?;

    decode_contained(depth, input, |input| {
        decode(input, ty, types).map_err(|error| DecodeError::Malformed(error.to_string()))
    })
}

/// Reads a value of each of `tys`, one after another, from the start of
/// `input`, and moves `input` past them, keeping none.
///
/// Like [`decode_value`], but all the values are checked against [`bounds`]
/// as one, drawing from one set of budgets, and decoded in one go: inline,
/// or all on one thread with a large stack.
fn skip_values(
    types: &PortableRegistry,
    tys: &[u32],
    input: &mut &[u8],
) -> Result<(), DecodeError> {
    let depth = bounds::check_all_with_depth(types, tys, input)?;

    decode_contained(depth, input, |input| {
        for (place, &ty) in tys.iter().enumerate() {
            scale_value::scale::decode_as_type(input, ty, types)
                .map_err(|error| DecodeError::Malformed(format!("value {place}: {error}")))?;
        }
        Ok(())
    })
}

/// Runs `decode` on `input`, which [`bounds`] found nests values at most
/// `depth` deep, and moves `input` to where `decode` left it.
///
/// Values nested deeper than [`INLINE_MAX_DEPTH`] are decoded on a scoped
/// thread with a [`DEEP_DECODE_STACK`]-byte stack, so a small caller stack
/// cannot overflow inside `scale-decode`. A panic in `decode`, inline or on
/// that thread, is returned as [`DecodeError::Malformed`].
fn decode_contained<T: Send>(
    depth: usize,
    input: &mut &[u8],
    decode: impl FnOnce(&mut &[u8]) -> Result<T, DecodeError> + Send,
) -> Result<T, DecodeError> {
    if depth <= INLINE_MAX_DEPTH {
        return contain_panic("the SCALE value decoder", || decode(input));
    }

    let mut cursor = *input;
    let (decoded, rest) = std::thread::scope(|scope| {
        let handle = std::thread::Builder::new()
            .name("midnight-scale-decode".into())
            .stack_size(DEEP_DECODE_STACK)
            .spawn_scoped(scope, || {
                let decoded = decode(&mut cursor);
                (decoded, cursor)
            })
            .map_err(|error| {
                DecodeError::Malformed(format!("could not start decode thread: {error}"))
            })?;

        handle.join().map_err(|panic| {
            DecodeError::Malformed(format!(
                "the SCALE value decoder panicked on a deeply nested value{}",
                panic_reason(panic.as_ref())
            ))
        })
    })?;

    *input = rest;
    decoded
}

/// Runs `decode` on this thread, returning an unwinding panic in it as
/// [`DecodeError::Malformed`] naming `what` panicked.
fn contain_panic<T>(
    what: &str,
    decode: impl FnOnce() -> Result<T, DecodeError>,
) -> Result<T, DecodeError> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(decode)).unwrap_or_else(|panic| {
        Err(DecodeError::Malformed(format!(
            "{what} panicked{}",
            panic_reason(panic.as_ref())
        )))
    })
}

/// `": <message>"` for a panic payload that is a string, or nothing.
fn panic_reason(panic: &(dyn std::any::Any + Send)) -> String {
    panic
        .downcast_ref::<&str>()
        .map(|text| (*text).to_owned())
        .or_else(|| panic.downcast_ref::<String>().cloned())
        .map(|message| format!(": {message}"))
        .unwrap_or_default()
}

/// The error for runtime metadata of a version this crate does not read.
fn unsupported_version(version: u32) -> DecodeError {
    DecodeError::Malformed(format!(
        "the runtime metadata is version {version}; only versions 14, 15 and 16 are supported"
    ))
}

/// The type of each transaction extension's data, in order, for each
/// transaction extension version metadata version 16 lists.
///
/// Fails with [`DecodeError::Malformed`] when a version names an extension
/// the metadata does not list.
fn extensions_by_version(
    extrinsic: &frame_metadata::v16::ExtrinsicMetadata<PortableForm>,
) -> Result<BTreeMap<u8, Vec<u32>>, DecodeError> {
    extrinsic
        .transaction_extensions_by_version
        .iter()
        .map(|(&version, indexes)| {
            let types = indexes
                .iter()
                .map(|index| {
                    usize::try_from(index.0)
                        .ok()
                        .and_then(|index| extrinsic.transaction_extensions.get(index))
                        .map(|extension| extension.ty.id)
                        .ok_or_else(|| {
                            DecodeError::Malformed(format!(
                                "transaction extension version {version} of the runtime metadata \
                                 names extension {}, but the metadata lists {}",
                                index.0,
                                extrinsic.transaction_extensions.len()
                            ))
                        })
                })
                .collect::<Result<Vec<_>, _>>()?;

            Ok((version, types))
        })
        .collect()
}

pub(super) fn unreadable(what: &str, error: impl std::fmt::Display) -> DecodeError {
    DecodeError::Malformed(format!("{what}: {error}"))
}

/// The type of the parameter called `name` of the type `id`, as metadata
/// version 14 names the parts of an extrinsic.
fn type_param(types: &PortableRegistry, id: u32, name: &str) -> Result<u32, DecodeError> {
    types
        .resolve(id)
        .and_then(|ty| ty.type_params.iter().find(|param| param.name == name))
        .and_then(|param| param.ty)
        .map(|ty| ty.id)
        .ok_or_else(|| {
            DecodeError::Malformed(format!(
                "the runtime metadata does not give the type of an extrinsic's {name}"
            ))
        })
}

/// The pallet, the variant and the variant's fields, of a value of an enum of
/// pallets each wrapping its own enum, as the runtime's call and event enums
/// are.
pub(super) fn pallet_variant(value: &Value<u32>) -> Option<(&str, &str, &Composite<u32>)> {
    let ValueDef::Variant(pallet) = &value.value else {
        return None;
    };

    let Composite::Unnamed(inner) = &pallet.values else {
        return None;
    };

    let ValueDef::Variant(variant) = &inner.first()?.value else {
        return None;
    };

    Some((&pallet.name, &variant.name, &variant.values))
}

impl Metadata {
    /// Decodes the SCALE runtime metadata bytes returned by `state_getMetadata`.
    ///
    /// Metadata versions 14, 15 and 16 are supported. The bytes must hold the
    /// metadata and nothing after it. Fails with [`DecodeError::TooLarge`]
    /// when `bytes` is longer than [`super::DEFAULT_MAX_METADATA_SIZE`]; use
    /// [`Metadata::decode_with_max_size`] to choose the limit.
    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        Self::decode_with_max_size(bytes, super::DEFAULT_MAX_METADATA_SIZE)
    }

    /// Like [`Metadata::decode`], failing with [`DecodeError::TooLarge`]
    /// before decoding anything when `bytes` is longer than `max_size`.
    pub fn decode_with_max_size(bytes: &[u8], max_size: usize) -> Result<Self, DecodeError> {
        super::check_size(bytes, max_size)?;

        // Refuse what is not metadata of a supported version before
        // `frame-metadata` decodes, and allocates for, any of it.
        if bytes.get(..4) != Some(&META_RESERVED.to_le_bytes()[..]) {
            return Err(DecodeError::Malformed(
                "the runtime metadata does not start with the `meta` magic".into(),
            ));
        }

        match bytes.get(4) {
            Some(14..=16) => {}
            Some(version) => {
                return Err(unsupported_version(u32::from(*version)));
            }
            None => {
                return Err(DecodeError::Malformed(
                    "the runtime metadata ends before its version".into(),
                ));
            }
        }

        let mut input = bytes;
        let prefixed = contain_panic("the runtime metadata decoder", || {
            RuntimeMetadataPrefixed::decode(&mut input)
                .map_err(|error| unreadable("cannot read the runtime metadata", error))
        })?;

        if !input.is_empty() {
            return Err(DecodeError::Malformed(format!(
                "{} bytes are left over after the runtime metadata",
                input.len()
            )));
        }

        match prefixed.1 {
            RuntimeMetadata::V14(metadata) => {
                // Version 14 names the parts of an extrinsic only as the
                // parameters of the extrinsic's type.
                let spec_version = spec_version!(metadata);
                let events_type = events_type!(metadata);
                let types = metadata.types;
                let extrinsic = metadata.extrinsic.ty.id;

                Ok(Self {
                    events_type,
                    spec_version,
                    call_type: type_param(&types, extrinsic, "Call")?,
                    signature: Signature {
                        address: type_param(&types, extrinsic, "Address")?,
                        signature: type_param(&types, extrinsic, "Signature")?,
                    },
                    extensions: Extensions::Unversioned(type_param(&types, extrinsic, "Extra")?),
                    types,
                })
            }
            RuntimeMetadata::V15(metadata) => {
                let spec_version = spec_version!(metadata);
                let events_type = events_type!(metadata);
                Ok(Self {
                    events_type,
                    spec_version,
                    call_type: metadata.extrinsic.call_ty.id,
                    signature: Signature {
                        address: metadata.extrinsic.address_ty.id,
                        signature: metadata.extrinsic.signature_ty.id,
                    },
                    extensions: Extensions::Unversioned(metadata.extrinsic.extra_ty.id),
                    types: metadata.types,
                })
            }
            RuntimeMetadata::V16(metadata) => {
                let spec_version = spec_version!(metadata);
                let events_type = events_type!(metadata);
                let extensions = extensions_by_version(&metadata.extrinsic)?;
                Ok(Self {
                    events_type,
                    spec_version,
                    call_type: metadata.extrinsic.call_ty.id,
                    signature: Signature {
                        address: metadata.extrinsic.address_ty.id,
                        signature: metadata.extrinsic.signature_ty.id,
                    },
                    extensions: Extensions::ByVersion(extensions),
                    types: metadata.types,
                })
            }
            other => Err(unsupported_version(other.version())),
        }
    }

    /// Returns the runtime `spec_version` declared by `System.Version` in this
    /// metadata, if present.
    pub fn spec_version(&self) -> Option<u32> {
        self.spec_version
    }

    /// Decodes a complete SCALE-encoded Midnight block using this runtime
    /// metadata.
    ///
    /// Equivalent to [`super::read_block`].
    pub fn decode_block(&self, bytes: &[u8]) -> Result<DecodedBlock, DecodeError> {
        super::read_block(bytes, self)
    }

    /// Reads an extrinsic as a block holds it: its compact length, then the
    /// extrinsic body.
    ///
    /// The call's arguments, like a runtime event's fields, are always an
    /// object: named ones by their names, unnamed ones by their place from
    /// `"0"`, and none at all an empty object. Each value is rendered as JSON:
    ///
    /// - bytes, as a list or a fixed array of `u8`, are lowercase hex;
    /// - integers of up to 32 bits are numbers, wider ones are decimal text;
    ///   a compact integer goes by the width of its type;
    /// - an `Option` is `null` or its value;
    /// - an enum variant without fields is its name, otherwise an object
    ///   with its name as the only key;
    /// - a struct with named fields is an object, one with a single unnamed
    ///   field is that field, one with several is a list;
    /// - lists, arrays and tuples are lists.
    ///
    /// Fails with [`DecodeError::TooLarge`] before decoding anything when
    /// `bytes` is longer than [`super::DEFAULT_MAX_BLOCK_SIZE`]: no extrinsic
    /// is longer than the block that holds it.
    pub fn extrinsic(&self, bytes: &[u8]) -> Result<Extrinsic, DecodeError> {
        super::check_size(bytes, super::DEFAULT_MAX_BLOCK_SIZE)?;
        self.extrinsic_in_block(bytes)
    }

    /// Like [`Metadata::extrinsic`], for an extrinsic of a block whose size
    /// was already checked, perhaps against a limit above the default.
    pub(super) fn extrinsic_in_block(&self, bytes: &[u8]) -> Result<Extrinsic, DecodeError> {
        let mut input = bytes;

        let length = Compact::<u32>::decode(&mut input)
            .map_err(|error| unreadable("an extrinsic has no length", error))?;

        if length.0 as usize != input.len() {
            return Err(DecodeError::Malformed(format!(
                "an extrinsic says it is {} bytes long, but it is {}",
                length.0,
                input.len()
            )));
        }

        let (&first, rest) = input
            .split_first()
            .ok_or_else(|| DecodeError::Malformed("an extrinsic is empty".into()))?;
        input = rest;

        // The first byte is the extrinsic's kind, then its format version.
        // Formats 4 and 5 write a bare extrinsic the same way: that byte,
        // then the call. Format 4 puts a signature and the transaction
        // extensions before the call of a signed one.
        let signed = match (first & kind::MASK, first & FORMAT_VERSION) {
            (kind::BARE, 4 | 5) => false,
            (kind::SIGNED, 4) => {
                for (part, ty) in [
                    ("signer", self.signature.address),
                    ("signature", self.signature.signature),
                ] {
                    self.value(&mut input, ty).map_err(|error| {
                        unreadable(&format!("cannot read an extrinsic's {part}"), error)
                    })?;
                }

                match &self.extensions {
                    Extensions::Unversioned(extra) => {
                        self.value(&mut input, *extra).map_err(|error| {
                            unreadable("cannot read an extrinsic's signed extensions", error)
                        })?;
                    }
                    Extensions::ByVersion(by_version) => {
                        self.transaction_extensions(
                            &mut input,
                            by_version,
                            SIGNED_EXTENSION_VERSION,
                        )?;
                    }
                }

                true
            }
            // Format 5 puts the version of the transaction extensions, then
            // their data, before the call of a general extrinsic. Metadata
            // versions 14 and 15 list one set of extensions and do not say
            // which version it is, so its data cannot be read for sure.
            (kind::GENERAL, 5) => {
                let Extensions::ByVersion(by_version) = &self.extensions else {
                    return Err(DecodeError::Malformed(
                        "a general extrinsic, not supported yet: its transaction extensions \
                         cannot be read with metadata version 14 or 15"
                            .into(),
                    ));
                };

                let (&version, rest) = input.split_first().ok_or_else(|| {
                    DecodeError::Malformed(
                        "a general extrinsic ends before its transaction extension version".into(),
                    )
                })?;
                input = rest;

                self.transaction_extensions(&mut input, by_version, version)?;

                false
            }
            _ => {
                return Err(DecodeError::Malformed(format!(
                    "an extrinsic starts with {first:#04x}, which is not a supported extrinsic \
                     format: bare in format 4 or 5, signed in format 4, or general in format 5"
                )));
            }
        };

        let call = self.last_value(input, self.call_type, "an extrinsic's call")?;

        Ok(Extrinsic {
            signed,
            call: self.call(call)?,
        })
    }

    /// Reads the data of the transaction extensions of `version` from the
    /// start of `input`, and moves `input` past them.
    ///
    /// The extensions are checked against [`bounds`] together, drawing from
    /// one set of budgets, before any is decoded: metadata may list one
    /// extension that takes no bytes many times over, and a fresh budget for
    /// each would let a few bytes of extrinsic make values without end.
    fn transaction_extensions(
        &self,
        input: &mut &[u8],
        by_version: &BTreeMap<u8, Vec<u32>>,
        version: u8,
    ) -> Result<(), DecodeError> {
        let types = by_version.get(&version).ok_or_else(|| {
            DecodeError::Malformed(format!(
                "an extrinsic's transaction extensions are version {version}, which the runtime \
                 metadata does not list"
            ))
        })?;

        skip_values(&self.types, types, input).map_err(|error| {
            unreadable(
                &format!("cannot read an extrinsic's transaction extensions of version {version}"),
                error,
            )
        })
    }

    pub(super) fn events_type(&self) -> Option<u32> {
        self.events_type
    }

    /// Reads a value of type `ty` from the start of `input`, and moves `input`
    /// past it, within [`bounds`], on a large stack when deeply nested, and
    /// with panics in `scale-value` returned as [`DecodeError::Malformed`].
    pub(super) fn value(&self, input: &mut &[u8], ty: u32) -> Result<Value<u32>, DecodeError> {
        decode_value(&self.types, ty, input)
    }

    /// Reads a value of type `ty` that takes all of `input`. `what` names the
    /// value in errors.
    pub(super) fn last_value(
        &self,
        mut input: &[u8],
        ty: u32,
        what: &str,
    ) -> Result<Value<u32>, DecodeError> {
        let value = self
            .value(&mut input, ty)
            .map_err(|error| unreadable(&format!("cannot read {what}"), error))?;

        if !input.is_empty() {
            return Err(DecodeError::Malformed(format!(
                "{} bytes are left over after {what}",
                input.len()
            )));
        }

        Ok(value)
    }

    /// The call in a value of the runtime's call enum: an enum of pallets,
    /// each wrapping that pallet's own enum of calls.
    fn call(&self, value: Value<u32>) -> Result<Call, DecodeError> {
        let (pallet, name, args) = pallet_variant(&value).ok_or_else(|| {
            DecodeError::Malformed("an extrinsic's call is not a pallet's call".into())
        })?;

        Ok(Call {
            pallet: pallet.to_owned(),
            name: name.to_owned(),
            args: self.by_name(args),
        })
    }

    /// The fields of a call or a runtime event as an object, as
    /// [`Metadata::extrinsic`] describes: named fields by their names,
    /// unnamed ones by their place, from `"0"`.
    pub(super) fn by_name(&self, fields: &Composite<u32>) -> Map<String, Json> {
        let mut out = Map::new();
        match fields {
            Composite::Named(fields) => {
                for (name, value) in fields {
                    out.insert(name.clone(), self.json(value));
                }
            }
            Composite::Unnamed(fields) => {
                for (i, value) in fields.iter().enumerate() {
                    out.insert(i.to_string(), self.json(value));
                }
            }
        }
        out
    }

    fn type_def(&self, id: u32) -> Option<&TypeDef<PortableForm>> {
        self.types.resolve(id).map(|ty| &ty.type_def)
    }

    /// A decoded value as JSON, as [`Metadata::extrinsic`] describes.
    fn json(&self, value: &Value<u32>) -> Json {
        match &value.value {
            ValueDef::Primitive(primitive) => self.primitive(primitive, value.context),
            ValueDef::BitSequence(bits) => {
                Json::String(bits.iter().map(|bit| if bit { '1' } else { '0' }).collect())
            }
            ValueDef::Variant(variant) => {
                if self.is_option(value.context) {
                    return match variant.name.as_str() {
                        "None" => Json::Null,
                        _ => self.fields(&variant.values),
                    };
                }

                if variant.values.is_empty() {
                    Json::String(variant.name.clone())
                } else {
                    let mut map = Map::with_capacity(1);
                    map.insert(variant.name.clone(), self.fields(&variant.values));
                    Json::Object(map)
                }
            }
            ValueDef::Composite(composite) => match self.type_def(value.context) {
                Some(TypeDef::Sequence(_) | TypeDef::Array(_) | TypeDef::Tuple(_)) => {
                    let Composite::Unnamed(items) = composite else {
                        return self.fields(composite);
                    };

                    match self.bytes(value.context, items) {
                        Some(bytes) => Json::String(hex::encode(bytes)),
                        None => {
                            let mut arr = Vec::with_capacity(items.len());
                            for item in items {
                                arr.push(self.json(item));
                            }
                            Json::Array(arr)
                        }
                    }
                }
                _ => self.fields(composite),
            },
        }
    }

    /// The fields of a struct or of an enum variant inside a value.
    fn fields(&self, composite: &Composite<u32>) -> Json {
        match composite {
            Composite::Named(fields) => {
                let mut map = Map::new();
                for (name, value) in fields {
                    map.insert(name.clone(), self.json(value));
                }
                Json::Object(map)
            }
            Composite::Unnamed(values) => match values.as_slice() {
                [] => Json::Null,
                [only] => self.json(only),
                many => {
                    let mut arr = Vec::with_capacity(many.len());
                    for value in many {
                        arr.push(self.json(value));
                    }
                    Json::Array(arr)
                }
            },
        }
    }

    /// The bytes of a list, when the list's type is a list or array of `u8`.
    pub(super) fn bytes(&self, list_type: u32, items: &[Value<u32>]) -> Option<Vec<u8>> {
        let element = match self.type_def(list_type)? {
            TypeDef::Sequence(sequence) => sequence.type_param.id,
            TypeDef::Array(array) => array.type_param.id,
            _ => return None,
        };

        if !matches!(
            self.type_def(element)?,
            TypeDef::Primitive(TypeDefPrimitive::U8)
        ) {
            return None;
        }

        items
            .iter()
            .map(|item| match item.value {
                ValueDef::Primitive(Primitive::U128(byte)) => u8::try_from(byte).ok(),
                _ => None,
            })
            .collect()
    }

    fn is_option(&self, id: u32) -> bool {
        self.types
            .resolve(id)
            .is_some_and(|ty| ty.path.segments == ["Option"])
    }

    /// Whether an integer type has at most 32 bits, so that it is written as a
    /// JSON number that any JSON reader reads exactly.
    fn fits_a_json_number(&self, id: u32) -> bool {
        use TypeDefPrimitive::*;

        match self.type_def(id) {
            Some(TypeDef::Compact(compact)) => self.fits_a_json_number(compact.type_param.id),
            Some(TypeDef::Primitive(U8 | U16 | U32 | I8 | I16 | I32)) => true,
            _ => false,
        }
    }

    fn primitive(&self, primitive: &Primitive, type_id: u32) -> Json {
        match primitive {
            Primitive::Bool(value) => Json::Bool(*value),
            Primitive::Char(value) => Json::String(value.to_string()),
            Primitive::String(value) => Json::String(value.clone()),
            Primitive::U128(value) => match u64::try_from(*value) {
                Ok(small) if self.fits_a_json_number(type_id) => Json::from(small),
                _ => Json::String(value.to_string()),
            },
            Primitive::I128(value) => match i64::try_from(*value) {
                Ok(small) if self.fits_a_json_number(type_id) => Json::from(small),
                _ => Json::String(value.to_string()),
            },
            Primitive::U256(bytes) | Primitive::I256(bytes) => Json::String(hex::encode(bytes)),
        }
    }

    #[cfg(test)]
    pub(super) fn from_test_parts(
        types: PortableRegistry,
        call_type: u32,
        events_type: Option<u32>,
        spec_version: Option<u32>,
    ) -> Self {
        Self {
            types,
            call_type,
            signature: Signature {
                address: call_type,
                signature: call_type,
            },
            extensions: Extensions::Unversioned(call_type),
            events_type,
            spec_version,
        }
    }
}

/// Fixtures and helpers shared by the metadata and events unit tests.
#[cfg(test)]
pub(super) mod tests {
    use parity_scale_codec::Encode;
    use scale_info::build::{Fields, Variants};
    use scale_info::{Path, PortableRegistryBuilder, Type};
    use serde_json::{Value as Json, json};

    use super::*;
    use crate::block::{Block, parse_hash};

    /// The SCALE bytes of the Midnight preprod runtime metadata.
    pub(in crate::block) fn preprod_metadata_bytes() -> Vec<u8> {
        let text = include_str!("../../tests/fixtures/preprod_metadata.hex").trim();
        hex::decode(text.strip_prefix("0x").unwrap_or(text)).unwrap()
    }

    /// The metadata of the Midnight preprod runtime, spec version 2001100.
    pub(in crate::block) fn preprod_metadata() -> Metadata {
        Metadata::decode(&preprod_metadata_bytes()).unwrap()
    }

    /// The fixture entry of the preprod block at `height`.
    pub(in crate::block) fn fixture(height: u64) -> Json {
        let blocks: Vec<Json> =
            serde_json::from_str(include_str!("../../tests/fixtures/preprod_blocks.json")).unwrap();

        blocks
            .into_iter()
            .find(|block| block["height"] == height)
            .unwrap()
    }

    /// The value of `System.Events` in the state of the preprod block at
    /// `height`, as a preprod node gives it.
    pub(in crate::block) fn preprod_events(height: u64) -> Vec<u8> {
        let fixture = fixture(height);
        let text = fixture["events"].as_str().unwrap();
        hex::decode(text.strip_prefix("0x").unwrap_or(text)).unwrap()
    }

    /// The preprod block at `height`, as the chain stores it.
    pub(in crate::block) fn raw(height: u64) -> Vec<u8> {
        hex::decode(fixture(height)["raw"].as_str().unwrap()).unwrap()
    }

    pub(in crate::block) fn hash(height: u64) -> [u8; 32] {
        parse_hash(fixture(height)["hash"].as_str().unwrap()).unwrap()
    }

    fn calls(height: u64) -> Vec<Extrinsic> {
        let metadata = preprod_metadata();
        let block = Block::decode(&raw(height)).unwrap();

        block
            .extrinsics
            .iter()
            .map(|extrinsic| metadata.extrinsic(extrinsic).unwrap())
            .collect()
    }

    fn names(extrinsics: &[Extrinsic]) -> Vec<String> {
        extrinsics
            .iter()
            .map(|extrinsic| format!("{}.{}", extrinsic.call.pallet, extrinsic.call.name))
            .collect()
    }

    #[test]
    fn preprod_metadata_exposes_its_spec_version() {
        assert_eq!(preprod_metadata().spec_version(), Some(2_001_100));
    }

    #[test]
    fn a_real_block_reads_back_its_header() {
        let block = Block::decode(&raw(3_379_902)).unwrap();
        let header = &block.header;

        assert_eq!(header.number, 3_379_902);
        assert_eq!(header.hash(), hash(3_379_902));
        assert_eq!(header.parent_hash, hash(3_379_901));
        assert_eq!(
            hex::encode(header.state_root),
            "75af5c4a040769291d800cf943ddeca5c6f30bf32ca8bf6bc712869c12d08b05"
        );
        assert_eq!(
            hex::encode(header.extrinsics_root),
            "b1685348db4e2d44e6344309f61adac51aba2a621584e52e746f6f089c9ec23f"
        );
        assert_eq!(header.runtime_version(), Some(2_001_100));
        assert_eq!(block.extrinsics.len(), 4);
    }

    #[test]
    fn every_fixture_block_reads_back_to_the_same_bytes() {
        for height in 3_379_899..=3_379_903 {
            let block = Block::decode(&raw(height)).unwrap();

            assert_eq!(block.hash(), hash(height), "height {height}");
            assert_eq!(block.encode(), raw(height), "height {height}");
        }
    }

    #[test]
    fn a_real_block_s_extrinsics_read_as_their_calls() {
        let extrinsics = calls(3_379_902);
        let names = names(&extrinsics);

        assert_eq!(names.len(), 4, "{names:?}");
        assert_eq!(names[0], "Timestamp.set");
        assert_eq!(names[3], "Midnight.send_mn_transaction");
        assert!(extrinsics.iter().all(|extrinsic| !extrinsic.signed));
    }

    #[test]
    fn the_timestamp_is_the_aura_slot_times_the_slot_duration() {
        let now = 0x11d3_72bc_u64 * 6000;

        let extrinsics = calls(3_379_902);

        assert_eq!(extrinsics[0].call.args["now"], json!(now.to_string()));
    }

    #[test]
    fn a_midnight_transaction_is_its_bytes_in_hex() {
        let extrinsics = calls(3_379_902);
        let transaction = extrinsics[3].call.args["midnight_tx"].as_str().unwrap();

        assert!(
            transaction.starts_with(&hex::encode("midnight:transaction[v12]")),
            "{}",
            &transaction[..80]
        );
    }

    #[test]
    fn every_fixture_block_s_extrinsics_read() {
        for height in 3_379_899..=3_379_903 {
            let extrinsics = calls(height);

            assert_eq!(names(&extrinsics)[0], "Timestamp.set", "height {height}");
        }
    }

    /// The Timestamp.set extrinsic of block 3379902, in format 4 and signed.
    fn signed_timestamp() -> Vec<u8> {
        let unsigned = Block::decode(&raw(3_379_902)).unwrap().extrinsics.remove(0);
        let call = &unsigned[2..];

        let mut body = vec![0x84];
        body.push(0x00);
        body.extend([0x11; 32]);
        body.push(0x01);
        body.extend([0x22; 64]);
        body.extend(signed_extensions());
        body.extend_from_slice(call);

        let mut extrinsic = vec![];
        Compact(body.len() as u32).encode_to(&mut extrinsic);
        extrinsic.extend(body);
        extrinsic
    }

    fn signed_extensions() -> Vec<u8> {
        let metadata = preprod_metadata();
        let Extensions::Unversioned(extra) = metadata.extensions else {
            panic!("the preprod metadata is version 14");
        };
        let extra = metadata.types.resolve(extra).unwrap();

        let TypeDef::Tuple(extensions) = &extra.type_def else {
            panic!("the extra data is not a tuple: {:?}", extra.type_def);
        };

        extensions
            .fields
            .iter()
            .map(|field| {
                let ty = metadata.types.resolve(field.id).unwrap();
                let name = ty.path.segments.last().unwrap().as_str();

                match name {
                    "CheckMortality" | "CheckNonce" => vec![0x00],
                    "AuthorizeCall" | "CheckNonZeroSender" | "CheckSpecVersion"
                    | "CheckTxVersion" | "CheckGenesis" | "CheckWeight" | "CheckCallFilter"
                    | "CheckThrottle" | "WeightReclaim" => vec![],
                    other => panic!("a signed extension the test does not know: {other}"),
                }
            })
            .collect::<Vec<_>>()
            .concat()
    }

    #[test]
    fn a_signed_extrinsic_reads_as_its_call_and_says_it_is_signed() {
        let extrinsic = preprod_metadata().extrinsic(&signed_timestamp()).unwrap();

        assert!(extrinsic.signed);
        assert_eq!(extrinsic.call.pallet, "Timestamp");
        assert_eq!(extrinsic.call.name, "set");
        assert_eq!(
            extrinsic.call.args["now"],
            json!((0x11d3_72bc_u64 * 6000).to_string())
        );
    }

    #[test]
    fn an_extrinsic_with_the_wrong_length_is_an_error() {
        let mut extrinsic = Block::decode(&raw(3_379_902)).unwrap().extrinsics.remove(0);
        extrinsic.push(0);

        let error = preprod_metadata().extrinsic(&extrinsic).unwrap_err();

        assert!(error.to_string().contains("long"), "{error}");
    }

    #[test]
    fn an_extrinsic_of_an_unknown_format_is_an_error() {
        let error = preprod_metadata()
            .extrinsic(&[0x08, 0x03, 0x00])
            .unwrap_err();

        assert!(error.to_string().contains("0x03"), "{error}");
    }

    fn timestamp_starting_with(first: u8) -> Vec<u8> {
        let mut extrinsic = Block::decode(&raw(3_379_902)).unwrap().extrinsics.remove(0);
        assert_eq!(extrinsic[1], 0x05);
        extrinsic[1] = first;
        extrinsic
    }

    #[test]
    fn a_bare_extrinsic_of_format_4_reads_as_its_call() {
        let extrinsic = preprod_metadata()
            .extrinsic(&timestamp_starting_with(0x04))
            .unwrap();

        assert!(!extrinsic.signed);
        assert_eq!(extrinsic.call.name, "set");
    }

    #[test]
    fn a_general_extrinsic_is_refused_as_not_supported_yet() {
        let mut extrinsic = vec![0x45, 0x00];
        extrinsic.extend_from_slice(&timestamp_starting_with(0x05)[2..]);

        let mut prefixed = vec![];
        Compact(extrinsic.len() as u32).encode_to(&mut prefixed);
        prefixed.extend(extrinsic);

        let error = preprod_metadata().extrinsic(&prefixed).unwrap_err();

        assert!(
            error
                .to_string()
                .contains("general extrinsic, not supported yet"),
            "{error}"
        );
    }

    #[test]
    fn kinds_that_do_not_go_with_their_format_are_an_error() {
        for first in [0x85, 0x44, 0xc4] {
            let error = preprod_metadata()
                .extrinsic(&timestamp_starting_with(first))
                .unwrap_err();

            assert!(
                error.to_string().contains(&format!("{first:#04x}")),
                "{error}"
            );
        }
    }

    #[test]
    fn a_call_cut_short_is_an_error() {
        let extrinsic = Block::decode(&raw(3_379_902)).unwrap().extrinsics.remove(3);

        let mut input = &extrinsic[..];
        let length = Compact::<u32>::decode(&mut input).unwrap().0;
        let mut short = vec![];
        Compact(length - 10).encode_to(&mut short);
        short.extend_from_slice(&input[..input.len() - 10]);

        assert!(preprod_metadata().extrinsic(&short).is_err());
    }

    fn send_mn_transaction_claiming(length: &[u8]) -> Vec<u8> {
        let mut body = vec![0x04, 0x05, 0x00];
        body.extend_from_slice(length);

        let mut extrinsic = vec![];
        Compact(body.len() as u32).encode_to(&mut extrinsic);
        extrinsic.extend(body);
        extrinsic
    }

    #[test]
    fn a_list_length_past_any_memory_is_an_error_not_a_panic() {
        let extrinsic = send_mn_transaction_claiming(&hex::decode("13ffffffffffffff0f").unwrap());
        assert_eq!(extrinsic.len(), 13, "12 bytes and their length");

        let error = preprod_metadata().extrinsic(&extrinsic).unwrap_err();

        assert!(error.to_string().contains("bytes are left"), "{error}");
    }

    #[test]
    fn a_list_length_near_2_pow_32_is_an_error_not_an_allocation() {
        let extrinsic = send_mn_transaction_claiming(&[0x03, 0xff, 0xff, 0xff, 0xff]);

        let error = preprod_metadata().extrinsic(&extrinsic).unwrap_err();

        assert!(error.to_string().contains("4294967295"), "{error}");
    }

    fn named(
        name: &str,
    ) -> scale_info::build::TypeBuilder<PortableForm, scale_info::build::state::PathAssigned> {
        Type::builder_portable().path(Path::from_segments_unchecked([name.to_owned()]))
    }

    fn hand_made(call: impl FnOnce(&mut PortableRegistryBuilder, u32)) -> Metadata {
        let mut types = PortableRegistryBuilder::new();

        let runtime_call = types.next_type_id();
        let utility_call = runtime_call + 1;

        types.register_type(named("RuntimeCall").variant(Variants::new().variant(
            "Utility".into(),
            |variant| {
                variant
                    .index(0)
                    .fields(Fields::unnamed().field_portable(|field| field.ty(utility_call)))
            },
        )));
        call(&mut types, runtime_call);

        Metadata::from_test_parts(types.finish(), runtime_call, None, None)
    }

    fn nesting_metadata() -> Metadata {
        hand_made(|types, runtime_call| {
            types.register_type(
                named("Call").variant(
                    Variants::new()
                        .variant("nest".into(), |variant| {
                            variant.index(0).fields(
                                Fields::named().field_portable(|field| {
                                    field.name("call".into()).ty(runtime_call)
                                }),
                            )
                        })
                        .variant_unit("leaf".into(), 1),
                ),
            );
        })
    }

    fn nested_call(levels: usize) -> Vec<u8> {
        let mut body = vec![0x04];
        body.extend([0x00, 0x00].repeat(levels));
        body.extend([0x00, 0x01]);

        let mut extrinsic = vec![];
        Compact(body.len() as u32).encode_to(&mut extrinsic);
        extrinsic.extend(body);
        extrinsic
    }

    /// Runs `read` on a thread with 2 MiB of stack.
    pub(in crate::block) fn on_a_default_stack<T: Send + 'static>(
        read: impl FnOnce() -> T + Send + 'static,
    ) -> T {
        std::thread::Builder::new()
            .stack_size(2 * 1024 * 1024)
            .spawn(read)
            .unwrap()
            .join()
            .unwrap()
    }

    #[test]
    fn a_call_nested_in_itself_too_deep_is_an_error_not_a_stack_overflow() {
        let error =
            on_a_default_stack(|| nesting_metadata().extrinsic(&nested_call(100_000))).unwrap_err();

        assert!(error.to_string().contains("256 levels"), "{error}");
    }

    #[test]
    fn a_call_nested_up_to_the_limit_reads_on_a_default_stack() {
        let read = on_a_default_stack(|| nesting_metadata().extrinsic(&nested_call(127)));

        let mut args = &read.unwrap().call.args;
        let mut levels = 0;

        while let Some(inner) = args.get("call") {
            levels += 1;
            args = inner["Utility"]["nest"].as_object().unwrap_or(args);

            if inner["Utility"] == json!("leaf") {
                break;
            }
        }

        assert_eq!(levels, 127);

        let error = nesting_metadata().extrinsic(&nested_call(128)).unwrap_err();
        assert!(error.to_string().contains("256 levels"), "{error}");
    }

    #[test]
    fn a_type_whose_only_field_is_itself_is_an_error_not_a_loop() {
        let metadata = hand_made(|types, _| {
            let call = types.next_type_id();
            let looping = call + 1;

            types.register_type(named("Call").variant(Variants::new().variant(
                "call".into(),
                |variant| {
                    variant.index(0).fields(
                        Fields::named().field_portable(|field| field.name("x".into()).ty(looping)),
                    )
                },
            )));
            types.register_type(
                named("Loop")
                    .composite(Fields::unnamed().field_portable(|field| field.ty(looping))),
            );
        });

        let error =
            on_a_default_stack(move || metadata.extrinsic(&[0x0c, 0x04, 0x00, 0x00])).unwrap_err();

        assert!(error.to_string().contains("256 levels"), "{error}");
    }

    #[test]
    fn arrays_of_arrays_of_nothing_are_an_error_not_billions_of_values() {
        let metadata = hand_made(|types, _| {
            let call = types.next_type_id();
            let outer = call + 1;

            types.register_type(named("Call").variant(Variants::new().variant(
                "call".into(),
                |variant| {
                    variant.index(0).fields(
                        Fields::named().field_portable(|field| field.name("x".into()).ty(outer)),
                    )
                },
            )));

            let unit = outer + 3;
            for (id, inner) in [
                (outer, outer + 1),
                (outer + 1, outer + 2),
                (outer + 2, unit),
            ] {
                let registered = types.register_type(Type::new(
                    Path::default(),
                    vec![],
                    scale_info::TypeDefArray::new(1000, inner.into()),
                    vec![],
                ));
                assert_eq!(registered, id);
            }
            types.register_type(Type::new(
                Path::default(),
                vec![],
                scale_info::TypeDefTuple::new_portable(vec![]),
                vec![],
            ));
        });

        let mut body = vec![0x04, 0x00, 0x00];
        body.extend([0; 1000]);
        let mut extrinsic = vec![];
        Compact(body.len() as u32).encode_to(&mut extrinsic);
        extrinsic.extend(body);

        let error = metadata.extrinsic(&extrinsic).unwrap_err();

        assert!(error.to_string().contains("values"), "{error}");
    }

    fn unsigned(call: &[u8]) -> Vec<u8> {
        let mut extrinsic = vec![];
        Compact(call.len() as u32 + 1).encode_to(&mut extrinsic);
        extrinsic.push(0x04);
        extrinsic.extend_from_slice(call);
        extrinsic
    }

    #[test]
    fn a_call_s_unnamed_arguments_are_an_object_of_them_by_place() {
        let metadata = hand_made(|types, _| {
            let call = types.next_type_id();
            let number = call + 1;

            types.register_type(named("Call").variant(Variants::new().variant(
                "pair".into(),
                |variant| {
                    variant.index(0).fields(
                        Fields::unnamed()
                            .field_portable(|field| field.ty(number))
                            .field_portable(|field| field.ty(number)),
                    )
                },
            )));
            types.register_type(Type::new(
                Path::default(),
                vec![],
                TypeDefPrimitive::U32,
                vec![],
            ));
        });

        let extrinsic = metadata
            .extrinsic(&unsigned(&[0x00, 0x00, 1, 0, 0, 0, 2, 0, 0, 0]))
            .unwrap();

        assert_eq!(json!(extrinsic.call.args), json!({ "0": 1, "1": 2 }));
    }

    #[test]
    fn a_call_without_arguments_has_an_empty_object_of_them() {
        let extrinsic = nesting_metadata()
            .extrinsic(&unsigned(&[0x00, 0x01]))
            .unwrap();

        assert_eq!(extrinsic.call.name, "leaf");
        assert_eq!(json!(extrinsic.call.args), json!({}));
    }

    fn arrays_of_empty_tuples(outer: u32, inner: u32) -> Metadata {
        hand_made(|types, _| {
            let call = types.next_type_id();
            let argument = call + 1;

            types.register_type(named("Call").variant(Variants::new().variant(
                "call".into(),
                |variant| {
                    variant.index(0).fields(
                        Fields::named().field_portable(|field| field.name("x".into()).ty(argument)),
                    )
                },
            )));

            for (len, item) in [(outer, argument + 1), (inner, argument + 2)] {
                types.register_type(Type::new(
                    Path::default(),
                    vec![],
                    scale_info::TypeDefArray::new(len, item.into()),
                    vec![],
                ));
            }
            types.register_type(Type::new(
                Path::default(),
                vec![],
                scale_info::TypeDefTuple::new_portable(vec![]),
                vec![],
            ));
        })
    }

    #[test]
    fn many_values_that_take_no_bytes_are_refused_whatever_the_bytes_after_them() {
        let mut call = vec![0x00, 0x00];
        call.extend([0; 10_000]);

        let error = arrays_of_empty_tuples(10_000, 7)
            .extrinsic(&unsigned(&call))
            .unwrap_err();

        assert!(error.to_string().contains("take no bytes"), "{error}");
    }

    #[test]
    fn integers_of_64_bits_are_decimal_text_and_narrower_ones_numbers() {
        use scale_info::TypeDefCompact;

        let metadata = hand_made(|types, _| {
            let call = types.next_type_id();
            let [u8_, u32_, u64_, i64_, compact_u32, compact_u64] =
                [1, 2, 3, 4, 5, 6].map(|i| call + i);

            types.register_type(named("Call").variant(Variants::new().variant(
                "call".into(),
                |variant| {
                    let mut fields = Fields::unnamed();
                    for ty in [u8_, u32_, u64_, i64_, compact_u32, compact_u64] {
                        fields = fields.field_portable(|field| field.ty(ty));
                    }
                    variant.index(0).fields(fields)
                },
            )));

            for primitive in [
                TypeDefPrimitive::U8,
                TypeDefPrimitive::U32,
                TypeDefPrimitive::U64,
                TypeDefPrimitive::I64,
            ] {
                types.register_type(Type::new(Path::default(), vec![], primitive, vec![]));
            }
            for inner in [u32_, u64_] {
                types.register_type(Type::new(
                    Path::default(),
                    vec![],
                    TypeDefCompact::new(inner.into()),
                    vec![],
                ));
            }
        });

        let big = (1u64 << 53) + 1;

        let mut call = vec![0x00, 0x00, 3];
        call.extend(7u32.to_le_bytes());
        call.extend(big.to_le_bytes());
        call.extend((-5i64).to_le_bytes());
        Compact(9u32).encode_to(&mut call);
        Compact(big).encode_to(&mut call);

        let extrinsic = metadata.extrinsic(&unsigned(&call)).unwrap();

        assert_eq!(
            json!(extrinsic.call.args),
            json!({
                "0": 3,
                "1": 7,
                "2": big.to_string(),
                "3": "-5",
                "4": 9,
                "5": big.to_string(),
            })
        );
    }

    #[test]
    fn bytes_that_are_not_metadata_are_an_error() {
        let error = Metadata::decode(b"not metadata").err().unwrap();

        assert!(error.to_string().contains("metadata"), "{error}");
    }
}

#[cfg(test)]
mod panic_containment_tests {
    use scale_info::{PortableRegistry, Registry, TypeInfo, meta_type};

    use super::*;

    #[derive(TypeInfo)]
    #[allow(dead_code)]
    enum Nest {
        Deeper(Box<Nest>),
        Leaf,
    }

    /// A registry holding [`Nest`], and the bytes of a [`Nest`] value
    /// `levels` deep: `levels` times `Deeper`, then `Leaf`.
    fn nest(levels: usize) -> (PortableRegistry, u32, Vec<u8>) {
        let mut registry = Registry::new();
        let ty = registry.register_type(&meta_type::<Nest>()).id;
        let mut bytes = vec![0x00; levels];
        bytes.push(0x01);

        (PortableRegistry::from(registry), ty, bytes)
    }

    fn panicking_decoder(
        _: &mut &[u8],
        _: u32,
        _: &PortableRegistry,
    ) -> Result<Value<u32>, scale_value::scale::DecodeError> {
        panic!("upstream decoder bug")
    }

    #[test]
    fn a_shallow_value_whose_decoder_panics_is_malformed_not_a_panic() {
        let (types, ty, bytes) = nest(3);
        let mut input = bytes.as_slice();

        let error = decode_value_with(&types, ty, &mut input, panicking_decoder).unwrap_err();

        assert!(
            matches!(&error, DecodeError::Malformed(why)
                if why.contains("panicked") && why.contains("upstream decoder bug")),
            "{error:?}"
        );
    }

    #[test]
    fn a_deeply_nested_value_whose_decoder_panics_is_malformed_not_a_panic() {
        let (types, ty, bytes) = nest(INLINE_MAX_DEPTH + 10);
        let mut input = bytes.as_slice();

        let error = decode_value_with(&types, ty, &mut input, panicking_decoder).unwrap_err();

        assert!(
            matches!(&error, DecodeError::Malformed(why)
                if why.contains("panicked") && why.contains("upstream decoder bug")),
            "{error:?}"
        );
    }

    fn decoder_panicking_with_its_thread_name(
        _: &mut &[u8],
        _: u32,
        _: &PortableRegistry,
    ) -> Result<Value<u32>, scale_value::scale::DecodeError> {
        panic!("on thread {:?}", std::thread::current().name())
    }

    /// The panic message of [`decoder_panicking_with_its_thread_name`] on a
    /// value `levels` deep, decoded from a thread named `caller`.
    fn thread_decoding(levels: usize) -> String {
        std::thread::Builder::new()
            .name("caller".into())
            .spawn(move || {
                let (types, ty, bytes) = nest(levels);
                let mut input = bytes.as_slice();
                decode_value_with(
                    &types,
                    ty,
                    &mut input,
                    decoder_panicking_with_its_thread_name,
                )
                .unwrap_err()
                .to_string()
            })
            .unwrap()
            .join()
            .unwrap()
    }

    #[test]
    fn a_shallow_value_is_decoded_on_the_caller_s_thread_and_a_deep_one_on_its_own() {
        let shallow = thread_decoding(3);
        assert!(shallow.contains("Some(\"caller\")"), "{shallow}");

        let deep = thread_decoding(INLINE_MAX_DEPTH + 10);
        assert!(deep.contains("Some(\"midnight-scale-decode\")"), "{deep}");
    }

    #[test]
    fn a_value_read_inline_or_on_the_deep_stack_moves_input_past_it() {
        for levels in [3, INLINE_MAX_DEPTH + 10] {
            let (types, ty, mut bytes) = nest(levels);
            bytes.extend([0xaa, 0xbb]);
            let mut input = bytes.as_slice();

            decode_value(&types, ty, &mut input).unwrap();

            assert_eq!(input, [0xaa, 0xbb], "{levels} levels");
        }
    }

    #[test]
    fn a_panic_in_an_upstream_decoder_is_malformed_naming_what_panicked() {
        let string_panic =
            contain_panic::<()>("the runtime metadata decoder", || panic!("boom {}", 42))
                .unwrap_err();
        assert_eq!(
            string_panic,
            DecodeError::Malformed("the runtime metadata decoder panicked: boom 42".into())
        );

        let opaque_panic =
            contain_panic::<()>("the decoder", || std::panic::panic_any(7_u32)).unwrap_err();
        assert_eq!(
            opaque_panic,
            DecodeError::Malformed("the decoder panicked".into())
        );

        assert_eq!(contain_panic("the decoder", || Ok(5)), Ok(5));
    }
}

#[cfg(test)]
mod hardening_tests {
    use super::tests::{preprod_metadata, preprod_metadata_bytes};
    use super::*;

    #[test]
    fn metadata_without_the_meta_magic_is_malformed() {
        let mut bytes = preprod_metadata_bytes();
        bytes[..4].copy_from_slice(b"XXXX");

        let error = Metadata::decode(&bytes).unwrap_err();

        assert!(
            matches!(&error, DecodeError::Malformed(why) if why.contains("magic")),
            "{error:?}"
        );
    }

    #[test]
    fn metadata_of_an_unsupported_version_is_refused_before_it_is_decoded() {
        for version in [13_u8, 17, 255] {
            // The bytes after the version are not metadata of any version: a
            // decoder that read them would fail with a different error.
            let mut bytes = b"meta".to_vec();
            bytes.push(version);
            bytes.extend([0xff; 32]);

            let error = Metadata::decode(&bytes).unwrap_err();

            assert_eq!(
                error,
                DecodeError::Malformed(format!(
                    "the runtime metadata is version {version}; only versions 14, 15 and 16 are \
                     supported"
                )),
            );
        }
    }

    #[test]
    fn an_extrinsic_longer_than_the_default_block_size_is_too_large() {
        let bytes = vec![0_u8; crate::block::DEFAULT_MAX_BLOCK_SIZE + 1];

        let error = preprod_metadata().extrinsic(&bytes).unwrap_err();

        assert_eq!(
            error,
            DecodeError::TooLarge {
                size: crate::block::DEFAULT_MAX_BLOCK_SIZE + 1,
                limit: crate::block::DEFAULT_MAX_BLOCK_SIZE,
            }
        );
    }
}
