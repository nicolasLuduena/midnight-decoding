#![cfg(feature = "block")]

use std::time::{Duration, Instant};

use midnight_decoding::block::{DecodeError, bounds};
use parity_scale_codec::{Compact, Encode};
use scale_info::build::{Fields, Variants};
use scale_info::form::PortableForm;
use scale_info::{
    Path, PortableRegistry, PortableRegistryBuilder, Type, TypeDefArray, TypeDefCompact,
    TypeDefPrimitive, TypeDefSequence, TypeDefTuple,
};
use scale_value::{Composite, Primitive, Value, ValueDef};

const MAX_WALL_TIME: Duration = Duration::from_secs(1);
const TWO_MIB_STACK: usize = 2 * 1024 * 1024;

fn register_unit(builder: &mut PortableRegistryBuilder) -> u32 {
    builder.register_type(Type::new(
        Path::default(),
        vec![],
        TypeDefTuple::new_portable(vec![]),
        vec![],
    ))
}

fn register_primitive(builder: &mut PortableRegistryBuilder, prim: TypeDefPrimitive) -> u32 {
    builder.register_type(Type::new(Path::default(), vec![], prim, vec![]))
}

fn register_array(builder: &mut PortableRegistryBuilder, len: u32, elem: u32) -> u32 {
    builder.register_type(Type::new(
        Path::default(),
        vec![],
        TypeDefArray::new(len, elem.into()),
        vec![],
    ))
}

fn register_sequence(builder: &mut PortableRegistryBuilder, elem: u32) -> u32 {
    builder.register_type(Type::new(
        Path::default(),
        vec![],
        TypeDefSequence::new(elem.into()),
        vec![],
    ))
}

fn register_tuple(builder: &mut PortableRegistryBuilder, fields: Vec<u32>) -> u32 {
    builder.register_type(Type::new(
        Path::default(),
        vec![],
        TypeDefTuple::new_portable(fields.into_iter().map(Into::into).collect::<Vec<_>>()),
        vec![],
    ))
}

fn named(
    name: &str,
) -> scale_info::build::TypeBuilder<PortableForm, scale_info::build::state::PathAssigned> {
    Type::builder_portable().path(Path::from_segments_unchecked([name.to_owned()]))
}

fn register_empty_struct(builder: &mut PortableRegistryBuilder, name: &str) -> u32 {
    builder.register_type(named(name).composite(Fields::unit()))
}

fn check_and_decode(registry: &PortableRegistry, ty: u32, bytes: &[u8]) -> Value<u32> {
    bounds::check(registry, ty, bytes).unwrap_or_else(|err| {
        panic!(
            "bounds::check rejected valid input (ty={ty}, len={}): {err}",
            bytes.len()
        )
    });

    let mut cursor = bytes;
    let decoded = scale_value::scale::decode_as_type(&mut cursor, ty, registry)
        .unwrap_or_else(|err| panic!("scale_value decode failed for valid input (ty={ty}): {err}"));
    assert!(
        cursor.is_empty(),
        "expected all bytes consumed for ty={ty}, {} bytes remained",
        cursor.len()
    );
    decoded
}

fn assert_empty_budget_error(err: DecodeError) {
    let DecodeError::Malformed(msg) = err else {
        panic!("expected DecodeError::Malformed, got {err:?}");
    };
    let expected = format!(
        "more than {} values that take no bytes",
        bounds::MAX_EMPTY_VALUES
    );
    assert!(
        msg.contains(&expected),
        "expected empty-values budget error containing {expected:?}, got {msg:?}"
    );
}

fn assert_max_depth_error(err: DecodeError) {
    let DecodeError::Malformed(msg) = err else {
        panic!("expected DecodeError::Malformed, got {err:?}");
    };
    let expected = format!(
        "a value is nested more than {} levels deep",
        bounds::MAX_DEPTH
    );
    assert!(
        msg.contains(&expected),
        "expected max-depth error containing {expected:?}, got {msg:?}"
    );
}

fn assert_insufficient_bytes_error(err: DecodeError, what: &str, count: u64, left: usize) {
    let DecodeError::Malformed(msg) = err else {
        panic!("expected DecodeError::Malformed, got {err:?}");
    };
    let expected = format!("{what} says it holds {count} items, but only {left} bytes are left");
    assert!(
        msg.contains(&expected),
        "expected insufficient-bytes error containing {expected:?}, got {msg:?}"
    );
}

fn run_on_2mib_stack<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    std::thread::Builder::new()
        .name("zero-sized-bounds-cycle".into())
        .stack_size(TWO_MIB_STACK)
        .spawn(f)
        .expect("spawn 2 MiB stack thread")
        .join()
        .expect("2 MiB stack thread panicked")
}

// ---------------------------------------------------------------------------
// Criterion 1: Valid zero-sized arrays and sequences at end-of-buffer
// ---------------------------------------------------------------------------

#[test]
fn unit_array_at_end_of_buffer_passes_bounds_and_decodes() {
    let mut builder = PortableRegistryBuilder::new();
    let unit = register_unit(&mut builder);
    let array = register_array(&mut builder, 4, unit);
    let registry = builder.finish();

    let decoded = check_and_decode(&registry, array, &[]);
    let ValueDef::Composite(Composite::Unnamed(items)) = decoded.value else {
        panic!(
            "expected unnamed composite for [(); 4], got {:?}",
            decoded.value
        );
    };
    assert_eq!(items.len(), 4);
    for item in items {
        assert!(matches!(
            item.value,
            ValueDef::Composite(Composite::Unnamed(ref fields)) if fields.is_empty()
        ));
    }
}

#[test]
fn unit_sequence_at_end_of_buffer_passes_bounds_and_decodes() {
    let mut builder = PortableRegistryBuilder::new();
    let unit = register_unit(&mut builder);
    let seq = register_sequence(&mut builder, unit);
    let registry = builder.finish();

    for len in [0u32, 1, 4, 100] {
        let bytes = Compact(len).encode();
        let decoded = check_and_decode(&registry, seq, &bytes);
        let ValueDef::Composite(Composite::Unnamed(items)) = decoded.value else {
            panic!(
                "expected unnamed composite for Vec<()>, got {:?}",
                decoded.value
            );
        };
        assert_eq!(items.len(), len as usize);
    }
}

#[test]
fn empty_struct_arrays_and_sequences_at_end_of_buffer_pass_and_decode() {
    let mut builder = PortableRegistryBuilder::new();
    let unit = register_unit(&mut builder);
    let empty_struct = register_empty_struct(&mut builder, "Empty");
    let all_empty_struct = builder.register_type(
        named("AllEmpty").composite(
            Fields::named()
                .field_portable(|f| f.name("unit".into()).ty(unit))
                .field_portable(|f| f.name("marker".into()).ty(empty_struct)),
        ),
    );
    let empty_array = register_array(&mut builder, 4, empty_struct);
    let empty_seq = register_sequence(&mut builder, empty_struct);
    let all_empty_array = register_array(&mut builder, 4, all_empty_struct);
    let all_empty_seq = register_sequence(&mut builder, all_empty_struct);
    let registry = builder.finish();

    let decoded_arr = check_and_decode(&registry, empty_array, &[]);
    assert!(matches!(
        decoded_arr.value,
        ValueDef::Composite(Composite::Unnamed(ref items)) if items.len() == 4
    ));

    let decoded_seq = check_and_decode(&registry, empty_seq, &Compact(4u32).encode());
    assert!(matches!(
        decoded_seq.value,
        ValueDef::Composite(Composite::Unnamed(ref items)) if items.len() == 4
    ));

    let decoded_all_arr = check_and_decode(&registry, all_empty_array, &[]);
    assert!(matches!(
        decoded_all_arr.value,
        ValueDef::Composite(Composite::Unnamed(ref items)) if items.len() == 4
    ));

    let decoded_all_seq = check_and_decode(&registry, all_empty_seq, &Compact(4u32).encode());
    assert!(matches!(
        decoded_all_seq.value,
        ValueDef::Composite(Composite::Unnamed(ref items)) if items.len() == 4
    ));
}

#[test]
fn nested_zero_sized_arrays_and_zero_length_array_elements_pass_and_decode() {
    let mut builder = PortableRegistryBuilder::new();
    let unit = register_unit(&mut builder);
    let u8_ty = register_primitive(&mut builder, TypeDefPrimitive::U8);

    // [[(); 4]; 4]
    let inner_units = register_array(&mut builder, 4, unit);
    let outer_units = register_array(&mut builder, 4, inner_units);

    // [u8; 0] itself takes 0 bytes, so [[u8; 0]; 4] and Vec<[u8; 0]> are valid with 0 element bytes.
    let zero_bytes = register_array(&mut builder, 0, u8_ty);
    let array_of_zero_bytes = register_array(&mut builder, 4, zero_bytes);
    let seq_of_zero_bytes = register_sequence(&mut builder, zero_bytes);
    let registry = builder.finish();

    let decoded_nested = check_and_decode(&registry, outer_units, &[]);
    assert!(matches!(
        decoded_nested.value,
        ValueDef::Composite(Composite::Unnamed(ref items)) if items.len() == 4
    ));

    let decoded_arr = check_and_decode(&registry, array_of_zero_bytes, &[]);
    assert!(matches!(
        decoded_arr.value,
        ValueDef::Composite(Composite::Unnamed(ref items)) if items.len() == 4
    ));

    let decoded_seq = check_and_decode(&registry, seq_of_zero_bytes, &Compact(4u32).encode());
    assert!(matches!(
        decoded_seq.value,
        ValueDef::Composite(Composite::Unnamed(ref items)) if items.len() == 4
    ));
}

#[test]
fn zero_sized_collections_nested_in_structs_with_other_fields_pass_and_decode() {
    let mut builder = PortableRegistryBuilder::new();
    let unit = register_unit(&mut builder);
    let u8_ty = register_primitive(&mut builder, TypeDefPrimitive::U8);
    let u32_ty = register_primitive(&mut builder, TypeDefPrimitive::U32);
    let unit_arr = register_array(&mut builder, 4, unit);
    let unit_seq = register_sequence(&mut builder, unit);

    // struct ArrayThenTag { units: [(); 4], tag: u8 } -> 1 byte total (4 > 1 remaining)
    let array_then_tag = builder.register_type(
        named("ArrayThenTag").composite(
            Fields::named()
                .field_portable(|f| f.name("units".into()).ty(unit_arr))
                .field_portable(|f| f.name("tag".into()).ty(u8_ty)),
        ),
    );
    // struct SeqThenTail { units: Vec<()>, tail: u32 } -> Compact(10) + 4 bytes (10 > 4 remaining)
    let seq_then_tail = builder.register_type(
        named("SeqThenTail").composite(
            Fields::named()
                .field_portable(|f| f.name("units".into()).ty(unit_seq))
                .field_portable(|f| f.name("tail".into()).ty(u32_ty)),
        ),
    );
    // struct HeadThenArray { head: u8, units: [(); 4] } -> 1 byte total (0 remaining at units)
    let head_then_array = builder.register_type(
        named("HeadThenArray").composite(
            Fields::named()
                .field_portable(|f| f.name("head".into()).ty(u8_ty))
                .field_portable(|f| f.name("units".into()).ty(unit_arr)),
        ),
    );
    // struct HeadThenSeq { head: u8, units: Vec<()> } -> 1 byte + Compact(4) (0 remaining)
    let head_then_seq = builder.register_type(
        named("HeadThenSeq").composite(
            Fields::named()
                .field_portable(|f| f.name("head".into()).ty(u8_ty))
                .field_portable(|f| f.name("units".into()).ty(unit_seq)),
        ),
    );
    let registry = builder.finish();

    let decoded = check_and_decode(&registry, array_then_tag, &[0x2a]);
    let ValueDef::Composite(Composite::Named(fields)) = decoded.value else {
        panic!("expected named composite, got {:?}", decoded.value);
    };
    assert_eq!(fields[0].0, "units");
    assert_eq!(fields[1].0, "tag");
    assert_eq!(
        fields[1].1.value,
        ValueDef::Primitive(Primitive::U128(0x2a))
    );

    let mut seq_bytes = Compact(10u32).encode();
    0x1122_3344u32.encode_to(&mut seq_bytes);
    let decoded = check_and_decode(&registry, seq_then_tail, &seq_bytes);
    let ValueDef::Composite(Composite::Named(fields)) = decoded.value else {
        panic!("expected named composite, got {:?}", decoded.value);
    };
    assert!(matches!(
        fields[0].1.value,
        ValueDef::Composite(Composite::Unnamed(ref items)) if items.len() == 10
    ));
    assert_eq!(
        fields[1].1.value,
        ValueDef::Primitive(Primitive::U128(0x1122_3344))
    );

    let decoded = check_and_decode(&registry, head_then_array, &[0x7f]);
    let ValueDef::Composite(Composite::Named(fields)) = decoded.value else {
        panic!("expected named composite, got {:?}", decoded.value);
    };
    assert_eq!(
        fields[0].1.value,
        ValueDef::Primitive(Primitive::U128(0x7f))
    );
    assert!(matches!(
        fields[1].1.value,
        ValueDef::Composite(Composite::Unnamed(ref items)) if items.len() == 4
    ));

    let mut head_seq_bytes = vec![0x7f];
    Compact(4u32).encode_to(&mut head_seq_bytes);
    let decoded = check_and_decode(&registry, head_then_seq, &head_seq_bytes);
    let ValueDef::Composite(Composite::Named(fields)) = decoded.value else {
        panic!("expected named composite, got {:?}", decoded.value);
    };
    assert_eq!(
        fields[0].1.value,
        ValueDef::Primitive(Primitive::U128(0x7f))
    );
    assert!(matches!(
        fields[1].1.value,
        ValueDef::Composite(Composite::Unnamed(ref items)) if items.len() == 4
    ));
}

#[test]
fn sequence_of_unit_sequences_with_exact_bytes_passes_and_decodes() {
    let mut builder = PortableRegistryBuilder::new();
    let unit = register_unit(&mut builder);
    let inner_seq = register_sequence(&mut builder, unit);
    let outer_seq = register_sequence(&mut builder, inner_seq);
    let registry = builder.finish();

    // Outer length 3, inner lengths [4, 0, 5] -> exact 4-byte encoding, 0 bytes after last length.
    let mut bytes = Compact(3u32).encode();
    Compact(4u32).encode_to(&mut bytes);
    Compact(0u32).encode_to(&mut bytes);
    Compact(5u32).encode_to(&mut bytes);

    let decoded = check_and_decode(&registry, outer_seq, &bytes);
    let ValueDef::Composite(Composite::Unnamed(outer)) = decoded.value else {
        panic!("expected unnamed composite, got {:?}", decoded.value);
    };
    let lengths: Vec<usize> = outer
        .iter()
        .map(|inner| match &inner.value {
            ValueDef::Composite(Composite::Unnamed(items)) => items.len(),
            other => panic!("expected inner sequence, got {other:?}"),
        })
        .collect();
    assert_eq!(lengths, vec![4, 0, 5]);
}

// ---------------------------------------------------------------------------
// Criterion 2: Forged huge zero-sized counts fail in O(1) with MAX_EMPTY_VALUES
// ---------------------------------------------------------------------------

#[test]
fn forged_huge_unit_sequence_fails_immediately_with_empty_budget_error() {
    let mut builder = PortableRegistryBuilder::new();
    let unit = register_unit(&mut builder);
    let empty_struct = register_empty_struct(&mut builder, "Empty");
    let unit_seq = register_sequence(&mut builder, unit);
    let empty_seq = register_sequence(&mut builder, empty_struct);
    let registry = builder.finish();

    let cases: Vec<(&str, u32, Vec<u8>)> = vec![
        ("Vec<()> len=u32::MAX", unit_seq, Compact(u32::MAX).encode()),
        ("Vec<()> len=u64::MAX", unit_seq, Compact(u64::MAX).encode()),
        ("Vec<()> len=2000", unit_seq, Compact(2000u32).encode()),
        ("Vec<()> len=u32::MAX with trailing padding", unit_seq, {
            let mut buf = Compact(u32::MAX).encode();
            buf.resize(buf.len() + 4096, 0);
            buf
        }),
        (
            "Vec<Empty> len=u32::MAX",
            empty_seq,
            Compact(u32::MAX).encode(),
        ),
    ];

    for (label, ty, bytes) in cases {
        let start = Instant::now();
        let err =
            bounds::check(&registry, ty, &bytes).expect_err(&format!("{label} must be rejected"));
        let elapsed = start.elapsed();

        assert!(
            elapsed < MAX_WALL_TIME,
            "{label} took too long ({elapsed:?}); expected O(1) rejection"
        );
        assert_empty_budget_error(err);
    }
}

#[test]
fn forged_huge_unit_array_fails_immediately_with_empty_budget_error() {
    let mut builder = PortableRegistryBuilder::new();
    let unit = register_unit(&mut builder);
    let empty_struct = register_empty_struct(&mut builder, "Empty");
    let array_2000 = register_array(&mut builder, 2000, unit);
    let array_max = register_array(&mut builder, u32::MAX, unit);
    let empty_array_2000 = register_array(&mut builder, 2000, empty_struct);
    let registry = builder.finish();

    let padding = vec![0u8; 4096];
    let cases: [(&str, u32, &[u8]); 4] = [
        ("[(); 2000] empty buffer", array_2000, &[]),
        ("[(); 2000] padded buffer", array_2000, &padding),
        ("[(); u32::MAX] empty buffer", array_max, &[]),
        ("[Empty; 2000] empty buffer", empty_array_2000, &[]),
    ];

    for (label, ty, bytes) in cases {
        let start = Instant::now();
        let err =
            bounds::check(&registry, ty, bytes).expect_err(&format!("{label} must be rejected"));
        let elapsed = start.elapsed();

        assert!(
            elapsed < MAX_WALL_TIME,
            "{label} took too long ({elapsed:?}); expected O(1) rejection"
        );
        assert_empty_budget_error(err);
    }
}

#[test]
fn nested_zero_sized_arrays_exceeding_empty_budget_fail_quickly() {
    let mut builder = PortableRegistryBuilder::new();
    let unit = register_unit(&mut builder);
    let inner = register_array(&mut builder, 1000, unit);
    let outer = register_array(&mut builder, 1000, inner);
    let registry = builder.finish();

    let padding = vec![0u8; 2048];
    for (label, bytes) in [
        ("[[(); 1000]; 1000] empty buffer", &[][..]),
        ("[[(); 1000]; 1000] padded buffer", &padding[..]),
    ] {
        let start = Instant::now();
        let err =
            bounds::check(&registry, outer, bytes).expect_err(&format!("{label} must be rejected"));
        let elapsed = start.elapsed();

        assert!(
            elapsed < MAX_WALL_TIME,
            "{label} took too long ({elapsed:?}); expected immediate budget rejection"
        );
        assert_empty_budget_error(err);
    }
}

#[test]
fn multiple_zero_sized_sequences_in_one_value_share_empty_budget() {
    let mut builder = PortableRegistryBuilder::new();
    let unit = register_unit(&mut builder);
    let seq = register_sequence(&mut builder, unit);
    let pair = builder.register_type(
        named("Pair").composite(
            Fields::named()
                .field_portable(|f| f.name("a".into()).ty(seq))
                .field_portable(|f| f.name("b".into()).ty(seq)),
        ),
    );
    let registry = builder.finish();

    // 200 + 200 = 400 empty elements, well within MAX_EMPTY_VALUES (1024).
    let mut ok_bytes = Compact(200u32).encode();
    Compact(200u32).encode_to(&mut ok_bytes);
    let decoded = check_and_decode(&registry, pair, &ok_bytes);
    assert!(matches!(decoded.value, ValueDef::Composite(Composite::Named(ref f)) if f.len() == 2));

    // 600 + 600 = 1200 empty elements, individually < 1024 but combined > MAX_EMPTY_VALUES.
    let mut too_many_bytes = Compact(600u32).encode();
    Compact(600u32).encode_to(&mut too_many_bytes);
    let err = bounds::check(&registry, pair, &too_many_bytes)
        .expect_err("combined empty elements exceeding MAX_EMPTY_VALUES must be rejected");
    assert_empty_budget_error(err);
}

// ---------------------------------------------------------------------------
// Criterion 3: Cyclic zero-sized metadata types hit MAX_DEPTH without stack overflow
// ---------------------------------------------------------------------------

#[test]
fn cyclic_composite_with_array_of_itself_hits_max_depth_on_2mib_stack() {
    let err = run_on_2mib_stack(|| {
        let mut builder = PortableRegistryBuilder::new();
        let loop_ty = builder.next_type_id();
        let arr_ty = loop_ty + 1;

        let registered_loop = builder.register_type(
            named("Loop").composite(Fields::unnamed().field_portable(|f| f.ty(arr_ty))),
        );
        assert_eq!(registered_loop, loop_ty);

        let registered_arr = register_array(&mut builder, 1, loop_ty);
        assert_eq!(registered_arr, arr_ty);

        let registry = builder.finish();
        bounds::check(&registry, loop_ty, &[]).expect_err("cyclic composite-array must fail")
    });

    assert_max_depth_error(err);
}

#[test]
fn cyclic_array_referencing_itself_directly_hits_max_depth_on_2mib_stack() {
    let err = run_on_2mib_stack(|| {
        let mut builder = PortableRegistryBuilder::new();
        let self_arr = builder.next_type_id();
        let registered = register_array(&mut builder, 2, self_arr);
        assert_eq!(registered, self_arr);

        let registry = builder.finish();
        bounds::check(&registry, self_arr, &[]).expect_err("self-referential array must fail")
    });

    assert_max_depth_error(err);
}

#[test]
fn cyclic_sequence_of_zero_sized_self_loop_hits_max_depth_on_2mib_stack() {
    let err = run_on_2mib_stack(|| {
        let mut builder = PortableRegistryBuilder::new();
        let loop_ty = builder.next_type_id();
        let registered_loop = builder.register_type(
            named("SelfLoop").composite(Fields::unnamed().field_portable(|f| f.ty(loop_ty))),
        );
        assert_eq!(registered_loop, loop_ty);

        let seq_of_loop = register_sequence(&mut builder, loop_ty);
        let registry = builder.finish();

        // Sequence of length 1 with 0 trailing bytes: element is a cyclic zero-sized type.
        let bytes = Compact(1u32).encode();
        bounds::check(&registry, seq_of_loop, &bytes)
            .expect_err("sequence of cyclic zero-sized type must fail")
    });

    assert_max_depth_error(err);
}

#[test]
fn mutually_recursive_zero_sized_types_hit_max_depth_on_2mib_stack() {
    let err = run_on_2mib_stack(|| {
        let mut builder = PortableRegistryBuilder::new();
        let ty_a = builder.next_type_id();
        let arr_b = ty_a + 1;
        let ty_b = ty_a + 2;
        let tuple_a = ty_a + 3;

        assert_eq!(
            builder.register_type(
                named("A").composite(Fields::unnamed().field_portable(|f| f.ty(arr_b))),
            ),
            ty_a
        );
        assert_eq!(register_array(&mut builder, 1, ty_b), arr_b);
        assert_eq!(
            builder.register_type(
                named("B").composite(Fields::unnamed().field_portable(|f| f.ty(tuple_a))),
            ),
            ty_b
        );
        assert_eq!(register_tuple(&mut builder, vec![ty_a]), tuple_a);

        let registry = builder.finish();
        bounds::check(&registry, ty_a, &[])
            .expect_err("mutually recursive zero-sized cycle must fail")
    });

    assert_max_depth_error(err);
}

#[test]
fn cyclic_sequence_of_itself_with_deep_input_hits_max_depth_on_2mib_stack() {
    let err = run_on_2mib_stack(|| {
        let mut builder = PortableRegistryBuilder::new();
        let seq_loop = builder.next_type_id();
        let registered = register_sequence(&mut builder, seq_loop);
        assert_eq!(registered, seq_loop);

        let registry = builder.finish();
        // Compact(1) repeated 300 times exceeds MAX_DEPTH (256).
        let bytes = vec![0x04u8; 300];
        bounds::check(&registry, seq_loop, &bytes)
            .expect_err("deeply nested cyclic sequence must fail")
    });

    assert_max_depth_error(err);
}

// ---------------------------------------------------------------------------
// Criterion 4: Non-zero-sized arrays/sequences still reject insufficient bytes
// ---------------------------------------------------------------------------

#[test]
fn non_zero_sized_arrays_with_fewer_remaining_bytes_than_count_are_rejected() {
    let mut builder = PortableRegistryBuilder::new();
    let u8_ty = register_primitive(&mut builder, TypeDefPrimitive::U8);
    let u32_ty = register_primitive(&mut builder, TypeDefPrimitive::U32);
    let arr_u8_4 = register_array(&mut builder, 4, u8_ty);
    let arr_u8_max = register_array(&mut builder, u32::MAX, u8_ty);
    let arr_u32_4 = register_array(&mut builder, 4, u32_ty);
    let registry = builder.finish();

    let err = bounds::check(&registry, arr_u8_4, &[1, 2, 3])
        .expect_err("[u8; 4] with 3 bytes must be rejected");
    assert_insufficient_bytes_error(err, "an array", 4, 3);

    let start = Instant::now();
    let err = bounds::check(&registry, arr_u8_max, &[0u8; 16])
        .expect_err("[u8; u32::MAX] with 16 bytes must be rejected");
    assert!(start.elapsed() < MAX_WALL_TIME);
    assert_insufficient_bytes_error(err, "an array", u64::from(u32::MAX), 16);

    let err = bounds::check(&registry, arr_u32_4, &[0u8; 3])
        .expect_err("[u32; 4] with 3 bytes must be rejected");
    assert_insufficient_bytes_error(err, "an array", 4, 3);
}

#[test]
fn non_zero_sized_sequences_with_fewer_remaining_bytes_than_count_are_rejected() {
    let mut builder = PortableRegistryBuilder::new();
    let u8_ty = register_primitive(&mut builder, TypeDefPrimitive::U8);
    let seq_u8 = register_sequence(&mut builder, u8_ty);
    let registry = builder.finish();

    // Compact(4) followed by only 3 bytes.
    let mut short_bytes = Compact(4u32).encode();
    short_bytes.extend_from_slice(&[1, 2, 3]);
    let err = bounds::check(&registry, seq_u8, &short_bytes)
        .expect_err("Vec<u8> len=4 with 3 bytes must be rejected");
    assert_insufficient_bytes_error(err, "a list", 4, 3);

    // Compact(u32::MAX) with 0 remaining bytes.
    let start = Instant::now();
    let err = bounds::check(&registry, seq_u8, &Compact(u32::MAX).encode())
        .expect_err("Vec<u8> len=u32::MAX with 0 bytes must be rejected");
    assert!(start.elapsed() < MAX_WALL_TIME);
    assert_insufficient_bytes_error(err, "a list", u64::from(u32::MAX), 0);

    // Compact(u64::MAX) with 0 remaining bytes.
    let start = Instant::now();
    let err = bounds::check(&registry, seq_u8, &Compact(u64::MAX).encode())
        .expect_err("Vec<u8> len=u64::MAX with 0 bytes must be rejected");
    assert!(start.elapsed() < MAX_WALL_TIME);
    assert_insufficient_bytes_error(err, "a list", u64::MAX, 0);
}

#[test]
fn non_zero_sized_compound_elements_keep_remaining_bytes_guard() {
    let mut builder = PortableRegistryBuilder::new();
    let unit = register_unit(&mut builder);
    let u8_ty = register_primitive(&mut builder, TypeDefPrimitive::U8);
    let u32_ty = register_primitive(&mut builder, TypeDefPrimitive::U32);
    let str_ty = register_primitive(&mut builder, TypeDefPrimitive::Str);

    // Composite mixing a zero-sized field and a non-zero-sized field.
    let mixed_struct = builder.register_type(
        named("Mixed").composite(
            Fields::named()
                .field_portable(|f| f.name("empty".into()).ty(unit))
                .field_portable(|f| f.name("byte".into()).ty(u8_ty)),
        ),
    );
    // Tuple mixing () and u8.
    let mixed_tuple = register_tuple(&mut builder, vec![unit, u8_ty]);
    // Variant with only unit variants still consumes a 1-byte discriminant.
    let unit_enum = builder.register_type(
        named("UnitEnum").variant(
            Variants::new()
                .variant_unit("A".into(), 0)
                .variant_unit("B".into(), 1),
        ),
    );
    // Sequence of units still consumes >= 1 byte for its compact length prefix.
    let unit_seq = register_sequence(&mut builder, unit);
    // Compact<u32> consumes >= 1 byte.
    let compact_u32 = builder.register_type(Type::new(
        Path::default(),
        vec![],
        TypeDefCompact::new(u32_ty.into()),
        vec![],
    ));

    let arr_mixed = register_array(&mut builder, 4, mixed_struct);
    let seq_mixed = register_sequence(&mut builder, mixed_struct);
    let arr_mixed_tuple = register_array(&mut builder, 4, mixed_tuple);
    let arr_enum = register_array(&mut builder, 4, unit_enum);
    let seq_enum = register_sequence(&mut builder, unit_enum);
    let seq_of_unit_seq = register_sequence(&mut builder, unit_seq);
    let arr_compact = register_array(&mut builder, 4, compact_u32);
    let seq_str = register_sequence(&mut builder, str_ty);
    let registry = builder.finish();

    let three_bytes = [0u8; 3];
    let mut list_4_with_3 = Compact(4u32).encode();
    list_4_with_3.extend_from_slice(&three_bytes);

    for (label, ty) in [
        ("[Mixed; 4]", arr_mixed),
        ("[((), u8); 4]", arr_mixed_tuple),
        ("[UnitEnum; 4]", arr_enum),
        ("[Compact<u32>; 4]", arr_compact),
    ] {
        let err = bounds::check(&registry, ty, &three_bytes)
            .expect_err(&format!("{label} with 3 bytes must be rejected"));
        assert_insufficient_bytes_error(err, "an array", 4, 3);
    }

    for (label, ty) in [
        ("Vec<Mixed>", seq_mixed),
        ("Vec<UnitEnum>", seq_enum),
        ("Vec<Vec<()>>", seq_of_unit_seq),
        ("Vec<String>", seq_str),
    ] {
        let err = bounds::check(&registry, ty, &list_4_with_3)
            .expect_err(&format!("{label} len=4 with 3 bytes must be rejected"));
        assert_insufficient_bytes_error(err, "a list", 4, 3);
    }
}

// ---------------------------------------------------------------------------
// Out-of-scope constants unchanged
// ---------------------------------------------------------------------------

#[test]
fn bounds_constants_remain_unchanged() {
    assert_eq!(bounds::MAX_DEPTH, 256);
    assert_eq!(bounds::MAX_EMPTY_VALUES, 1024);
    assert_eq!(bounds::values_allowed(0), 1024);
    assert_eq!(bounds::values_allowed(100), 1324);
}
