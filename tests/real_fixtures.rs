//! Integration tests against real Midnight network transactions and system
//! transactions covering shapes beyond single-Dust-spend guaranteed calls.

use midnight_decoding::{LedgerVersion, PayloadKind, inspect};

fn unhex(text: &str) -> Vec<u8> {
    hex::decode(text.trim()).unwrap()
}

#[test]
fn inspect_identifies_all_additional_real_fixtures() {
    let cases = [
        (
            include_str!("fixtures/devnet_system_distribute_reserve_ledger_8.hex"),
            PayloadKind::SystemTransaction(LedgerVersion::V8),
            "c17745ff792c0645d8ce1b3a2e12db032c8c59c94f85efad1f0422943eb2114b",
        ),
        (
            include_str!("fixtures/devnet_system_distribute_night_ledger_8.hex"),
            PayloadKind::SystemTransaction(LedgerVersion::V8),
            "8e5bb10c4c0f04a4f4fc6c0195ed4d899239946ed31f960a9a5055b031776c0e",
        ),
        (
            include_str!("fixtures/devnet_system_overwrite_parameters_ledger_8.hex"),
            PayloadKind::SystemTransaction(LedgerVersion::V8),
            "d38909e63c2a12ea9fbfcb012531abb09ff7cdeece616ff2bafd596f5dde7d4a",
        ),
        (
            include_str!("fixtures/devnet_system_cnight_dust_update_ledger_8.hex"),
            PayloadKind::SystemTransaction(LedgerVersion::V8),
            "9213014400b54606c5cf8d37ca0e0f58e64cf1b1d1044da074013dec6317815e",
        ),
        (
            include_str!("fixtures/devnet_claim_rewards_ledger_8.hex"),
            PayloadKind::Transaction(LedgerVersion::V8),
            "8421e23d1eeae7317cece707fceefa26ae384024758811d3fda1ee5f25a79968",
        ),
        (
            include_str!("fixtures/devnet_unshielded_transfer_ledger_8.hex"),
            PayloadKind::Transaction(LedgerVersion::V8),
            "e0837efd92f9c3286278cad7222181835e63c736a0d7ac83d1b51b6ada82ed15",
        ),
        (
            include_str!("fixtures/preprod_shielded_offer_ledger_8.hex"),
            PayloadKind::Transaction(LedgerVersion::V8),
            "6a1005eecf695a8f950e8f8e74de0c6336daf55448326bf0db0b3b55c089ad0b",
        ),
        (
            include_str!("fixtures/devnet_dust_registrations_ledger_8.hex"),
            PayloadKind::Transaction(LedgerVersion::V8),
            "e438e230f05c45fb510b9a84ebf5c1745c663ee764d4f6e2fbe1cf3b78dc3f81",
        ),
        (
            include_str!("fixtures/preprod_fallible_call_multi_dust_ledger_9.hex"),
            PayloadKind::Transaction(LedgerVersion::V9),
            "94b0f3d178988a93f362a78b3556f45dedfabd53595ca1bb6ce143097f5d84a6",
        ),
    ];

    for (raw_hex, expected_kind, expected_hash) in cases {
        let bytes = unhex(raw_hex);
        let info = inspect(&bytes).unwrap();
        assert_eq!(info.kind, expected_kind, "{expected_hash}");
        assert_eq!(hex::encode(info.hash), expected_hash);
    }
}

#[cfg(feature = "ledger-8")]
mod ledger_8 {
    use midnight_decoding::typed::v8;
    use midnight_decoding::{
        ActionKind, CNightGeneratesDustActionType, ClaimKind, ContractEvents, LedgerVersion, Part,
        SystemTransactionKind, TransactionIdentifier, TransactionKind, inspect,
        read_system_transaction, read_transaction,
    };

    use super::unhex;

    #[test]
    fn real_devnet_distribute_reserve_system_transaction_reads_and_decodes() {
        let bytes = unhex(include_str!(
            "fixtures/devnet_system_distribute_reserve_ledger_8.hex"
        ));
        let info = inspect(&bytes).unwrap();
        let stx = read_system_transaction(&bytes).unwrap();

        assert_eq!(stx.hash, info.hash);
        assert_eq!(
            hex::encode(stx.hash),
            "c17745ff792c0645d8ce1b3a2e12db032c8c59c94f85efad1f0422943eb2114b"
        );
        assert_eq!(stx.ledger_version, LedgerVersion::V8);
        assert_eq!(
            stx.kind,
            SystemTransactionKind::DistributeReserve {
                amount: 1_000_000_000_000_000,
            }
        );

        let typed = v8::decode_system_transaction(&bytes).unwrap();
        assert_eq!(typed.transaction_hash().0.0, stx.hash);
        assert!(matches!(
            typed,
            v8::midnight_ledger::structure::SystemTransaction::DistributeReserve(
                1_000_000_000_000_000
            )
        ));
    }

    #[test]
    fn real_devnet_distribute_night_system_transaction_reads_and_decodes() {
        let bytes = unhex(include_str!(
            "fixtures/devnet_system_distribute_night_ledger_8.hex"
        ));
        let info = inspect(&bytes).unwrap();
        let stx = read_system_transaction(&bytes).unwrap();

        assert_eq!(stx.hash, info.hash);
        assert_eq!(
            hex::encode(stx.hash),
            "8e5bb10c4c0f04a4f4fc6c0195ed4d899239946ed31f960a9a5055b031776c0e"
        );
        assert_eq!(stx.ledger_version, LedgerVersion::V8);

        let SystemTransactionKind::DistributeNight {
            claim_kind,
            outputs,
        } = &stx.kind
        else {
            panic!("expected DistributeNight, got {:?}", stx.kind);
        };
        assert_eq!(*claim_kind, ClaimKind::Reward);
        assert_eq!(outputs.len(), 20);
        assert_eq!(
            outputs.iter().map(|o| o.amount).sum::<u128>(),
            1_000_000_000_000_000
        );
        assert_eq!(
            hex::encode(outputs[0].recipient),
            "df51d9685f18b6bcdd712d66123704a674d73dd3948138c86c928c9a92169155"
        );
        assert_eq!(outputs[0].amount, 50_000_000_000_000);
        assert_eq!(
            hex::encode(outputs[0].nonce),
            "188088ddcbb1e36f921ebf498be6205c364fb1d821a337de7e0c4445f30ce9da"
        );
        assert_eq!(
            hex::encode(outputs[19].recipient),
            "f0472b1ed7604c4d784fe27136557317132102db04e673d52341d0609bca2018"
        );
        assert_eq!(outputs[19].amount, 50_000_000_000_000);
        assert_eq!(
            hex::encode(outputs[19].nonce),
            "8af7c70013deacc16251fe86f8bff76dec392160feba5dd343f3c0a5297c3fea"
        );

        let typed = v8::decode_system_transaction(&bytes).unwrap();
        assert_eq!(typed.transaction_hash().0.0, stx.hash);
        assert!(matches!(
            typed,
            v8::midnight_ledger::structure::SystemTransaction::DistributeNight(_, ref outs)
                if outs.len() == 20
        ));
    }

    #[test]
    fn real_devnet_overwrite_parameters_system_transaction_reads_and_decodes() {
        let bytes = unhex(include_str!(
            "fixtures/devnet_system_overwrite_parameters_ledger_8.hex"
        ));
        let info = inspect(&bytes).unwrap();
        let stx = read_system_transaction(&bytes).unwrap();

        assert_eq!(stx.hash, info.hash);
        assert_eq!(
            hex::encode(stx.hash),
            "d38909e63c2a12ea9fbfcb012531abb09ff7cdeece616ff2bafd596f5dde7d4a"
        );
        assert_eq!(stx.ledger_version, LedgerVersion::V8);

        let SystemTransactionKind::OverwriteParameters { parameters } = &stx.kind else {
            panic!("expected OverwriteParameters, got {:?}", stx.kind);
        };
        assert_eq!(parameters.len(), 724);
        assert!(parameters.starts_with(b"midnight:ledger-parameters[v5]:"));

        let typed = v8::decode_system_transaction(&bytes).unwrap();
        assert_eq!(typed.transaction_hash().0.0, stx.hash);
        assert!(matches!(
            typed,
            v8::midnight_ledger::structure::SystemTransaction::OverwriteParameters(_)
        ));
    }

    #[test]
    fn real_devnet_cnight_generates_dust_update_system_transaction_reads_and_decodes() {
        let bytes = unhex(include_str!(
            "fixtures/devnet_system_cnight_dust_update_ledger_8.hex"
        ));
        let info = inspect(&bytes).unwrap();
        let stx = read_system_transaction(&bytes).unwrap();

        assert_eq!(stx.hash, info.hash);
        assert_eq!(
            hex::encode(stx.hash),
            "9213014400b54606c5cf8d37ca0e0f58e64cf1b1d1044da074013dec6317815e"
        );
        assert_eq!(stx.ledger_version, LedgerVersion::V8);

        let SystemTransactionKind::CNightGeneratesDustUpdate { events } = &stx.kind else {
            panic!("expected CNightGeneratesDustUpdate, got {:?}", stx.kind);
        };
        assert_eq!(events.len(), 74);
        assert_eq!(
            events
                .iter()
                .filter(|e| e.action == CNightGeneratesDustActionType::Create)
                .count(),
            57
        );
        assert_eq!(
            events
                .iter()
                .filter(|e| e.action == CNightGeneratesDustActionType::Destroy)
                .count(),
            17
        );
        assert_eq!(events.iter().map(|e| e.value).sum::<u128>(), 13_320);

        assert_eq!(events[0].action, CNightGeneratesDustActionType::Create);
        assert_eq!(events[0].value, 100);
        assert_eq!(events[0].time, 1_770_857_805);
        assert_eq!(
            hex::encode(events[0].owner),
            "2fa19cc5309eec9843204da700e486abb2389eb1893e200e8e93d7836b947f0c"
        );
        assert_eq!(
            hex::encode(events[0].nonce),
            "dd3f32850d899c8712676c69e6930c8ed3a9110f445514af500939d2910ec8ee"
        );

        assert_eq!(events[7].action, CNightGeneratesDustActionType::Destroy);
        assert_eq!(events[7].value, 100);
        assert_eq!(events[7].time, 1_770_858_511);
        assert_eq!(
            hex::encode(events[7].owner),
            "9fd77a5562da3a77435548903cc4d517c61e637a6794fa728695248915b1a746"
        );
        assert_eq!(
            hex::encode(events[7].nonce),
            "d3ca8d51321fdbf9b3d57d7cf2e2c78de2a06d0418e8a85128c9c9539215a7d0"
        );

        let typed = v8::decode_system_transaction(&bytes).unwrap();
        assert_eq!(typed.transaction_hash().0.0, stx.hash);
        assert!(matches!(
            typed,
            v8::midnight_ledger::structure::SystemTransaction::CNightGeneratesDustUpdate {
                ref events
            } if events.len() == 74
        ));
    }

    #[test]
    fn real_devnet_claim_rewards_transaction_reads_its_claim_and_unique_identifier() {
        let bytes = unhex(include_str!("fixtures/devnet_claim_rewards_ledger_8.hex"));
        let info = inspect(&bytes).unwrap();
        let tx = read_transaction(&bytes).unwrap();

        assert_eq!(tx.hash, info.hash);
        assert_eq!(
            hex::encode(tx.hash),
            "8421e23d1eeae7317cece707fceefa26ae384024758811d3fda1ee5f25a79968"
        );
        assert_eq!(tx.ledger_version, LedgerVersion::V8);
        assert_eq!(tx.ttl, None);

        let TransactionKind::ClaimRewards(claim) = &tx.kind else {
            panic!("expected ClaimRewards, got {:?}", tx.kind);
        };
        assert_eq!(claim.kind, ClaimKind::Reward);
        assert_eq!(
            hex::encode(claim.owner),
            "df51d9685f18b6bcdd712d66123704a674d73dd3948138c86c928c9a92169155"
        );
        assert_eq!(claim.value, 50_000_000_000_000);

        assert_eq!(tx.identifiers.len(), 1);
        assert!(matches!(
            tx.identifiers[0],
            TransactionIdentifier::Unique(_)
        ));
        assert_eq!(
            hex::encode(tx.identifiers[0].as_bytes()),
            "49409ad54a4edd6fbf946bd872d3c9b5d658038de56359fd3e0e2da50725ffbd"
        );
        assert!(tx.intents.is_empty());
        assert!(tx.contract_actions.is_empty());
        assert!(tx.unshielded_inputs.is_empty());
        assert!(tx.unshielded_outputs.is_empty());
        assert!(tx.shielded_offers.is_empty());
        assert_eq!(tx.dust_actions.spend_count(), 0);
        assert_eq!(tx.dust_actions.registration_count(), 0);
        assert_eq!(tx.contract_events, ContractEvents::Untyped);
    }

    #[test]
    fn real_devnet_unshielded_transfer_reads_inputs_outputs_and_dust_spend() {
        let bytes = unhex(include_str!(
            "fixtures/devnet_unshielded_transfer_ledger_8.hex"
        ));
        let info = inspect(&bytes).unwrap();
        let tx = read_transaction(&bytes).unwrap();

        assert_eq!(tx.hash, info.hash);
        assert_eq!(
            hex::encode(tx.hash),
            "e0837efd92f9c3286278cad7222181835e63c736a0d7ac83d1b51b6ada82ed15"
        );
        assert_eq!(tx.ledger_version, LedgerVersion::V8);
        assert_eq!(tx.kind, TransactionKind::Standard);
        assert_eq!(tx.ttl, Some(1_789_636_665));
        assert_eq!(tx.intents.len(), 2);
        assert_eq!(
            hex::encode(tx.intents[0].hash),
            "7c845a7b83df91d75e5ac08fc5f0a15026d88f37880b934facfde3e554fb3554"
        );
        assert!(tx.contract_actions.is_empty());
        assert!(tx.shielded_offers.is_empty());

        let night = [0u8; 32];
        assert_eq!(tx.unshielded_inputs.len(), 1);
        let input = &tx.unshielded_inputs[0];
        assert_eq!(input.segment, 1);
        assert_eq!(input.part, Part::Fallible);
        assert_eq!(
            hex::encode(input.owner),
            "486f2877af10a17a29085baf4cc586485fbaf70172866f1fcf30b83681247939"
        );
        assert_eq!(input.token_type, night);
        assert_eq!(input.value, 50_000_000_000_000);
        assert_eq!(
            hex::encode(input.intent_hash),
            "8ee5900bf73b5627d8f868a378b14a1862cda4c1fcba94b6aad78d22e5325f97"
        );
        assert_eq!(input.output_no, 0);

        assert_eq!(tx.unshielded_outputs.len(), 3);
        let expected_outputs = [
            (
                0u32,
                "07013f8aefc1800dc8b99a81d16f37eaf6807d122cd303599bb70c9eb7a5e367",
                5_000_000_000u128,
            ),
            (
                1u32,
                "486f2877af10a17a29085baf4cc586485fbaf70172866f1fcf30b83681247939",
                500_000_000_000u128,
            ),
            (
                2u32,
                "486f2877af10a17a29085baf4cc586485fbaf70172866f1fcf30b83681247939",
                49_495_000_000_000u128,
            ),
        ];
        for (out, (out_no, owner_hex, value)) in tx.unshielded_outputs.iter().zip(expected_outputs)
        {
            assert_eq!(out.segment, 1);
            assert_eq!(out.part, Part::Fallible);
            assert_eq!(out.token_type, night);
            assert_eq!(out.intent_hash, tx.intents[0].hash);
            assert_eq!(out.output_no, out_no);
            assert_eq!(hex::encode(out.owner), owner_hex);
            assert_eq!(out.value, value);
        }

        assert_eq!(tx.dust_actions.spend_count(), 1);
        assert_eq!(tx.dust_actions.fee_offered_by_spends, 300_000_000_000_001);
        assert_eq!(tx.dust_actions.spends[0].segment, 2);
        assert_eq!(tx.dust_actions.spends[0].ctime, 1_789_634_850);
    }

    #[test]
    fn real_preprod_shielded_offer_transaction_reads_inputs_outputs_and_ciphertexts() {
        let bytes = unhex(include_str!("fixtures/preprod_shielded_offer_ledger_8.hex"));
        let info = inspect(&bytes).unwrap();
        let tx = read_transaction(&bytes).unwrap();

        assert_eq!(tx.hash, info.hash);
        assert_eq!(
            hex::encode(tx.hash),
            "6a1005eecf695a8f950e8f8e74de0c6336daf55448326bf0db0b3b55c089ad0b"
        );
        assert_eq!(tx.ledger_version, LedgerVersion::V8);
        assert_eq!(tx.kind, TransactionKind::Standard);
        assert_eq!(tx.ttl, Some(1_775_081_620));
        assert_eq!(tx.identifiers.len(), 5);

        assert_eq!(tx.shielded_offers.len(), 1);
        let offer = &tx.shielded_offers[0];
        assert_eq!(offer.segment, 0);
        assert_eq!(offer.part, Part::Guaranteed);
        assert_eq!(offer.input_count(), 1);
        assert_eq!(offer.output_count(), 2);
        assert_eq!(offer.transient_count(), 0);
        assert!(offer.deltas.is_empty());

        assert_eq!(
            hex::encode(offer.inputs[0].nullifier),
            "513fce37ec656da25def37de68e08a1976388ae219b34d1dfd1cec39929f0667"
        );
        assert_eq!(offer.inputs[0].contract, None);

        assert_eq!(
            hex::encode(offer.outputs[0].commitment),
            "3af3729f9323630fa0d87d6b1ebfbbbb37cb9fb2277e35d2bd41f317e91695e4"
        );
        assert_eq!(
            hex::encode(offer.outputs[1].commitment),
            "fe7b5c22396d3a214ca3795ace626d7ee75db0000ca0ce12e83810c3fb3731b0"
        );
        for output in &offer.outputs {
            assert_eq!(output.contract, None);
            let ct = output.ciphertext.as_deref().unwrap();
            assert_eq!(ct.len(), 265);
            assert!(ct.starts_with(b"midnight:zswap-coin-ciphertext[v1]:"));
        }

        assert_eq!(tx.contract_actions.len(), 1);
        assert_eq!(tx.contract_actions[0].kind, ActionKind::Call);
        assert_eq!(
            tx.contract_actions[0].entry_point.as_deref(),
            Some("increment")
        );
        assert_eq!(
            hex::encode(tx.contract_actions[0].contract),
            "18835f54e98cfbf5c789ef76fb79d4cb0e8d84d627ef1e36cdf27cf3cdbaebb7"
        );
        assert_eq!(tx.dust_actions.spend_count(), 1);
        assert_eq!(tx.dust_actions.fee_offered_by_spends, 1);
    }

    #[test]
    fn real_devnet_dust_registrations_transaction_reads_registrations_and_shielded_deltas() {
        let bytes = unhex(include_str!(
            "fixtures/devnet_dust_registrations_ledger_8.hex"
        ));
        let info = inspect(&bytes).unwrap();
        let tx = read_transaction(&bytes).unwrap();

        assert_eq!(tx.hash, info.hash);
        assert_eq!(
            hex::encode(tx.hash),
            "e438e230f05c45fb510b9a84ebf5c1745c663ee764d4f6e2fbe1cf3b78dc3f81"
        );
        assert_eq!(tx.ledger_version, LedgerVersion::V8);
        assert_eq!(tx.kind, TransactionKind::Standard);
        assert_eq!(tx.ttl, Some(1_754_395_200));
        assert_eq!(tx.intents.len(), 1);
        assert_eq!(tx.identifiers.len(), 29);

        assert_eq!(tx.dust_actions.spend_count(), 0);
        assert_eq!(tx.dust_actions.registration_count(), 4);
        assert_eq!(tx.dust_actions.fee_allowed_from_registrations, 0);

        let expected_regs = [
            (
                "df51d9685f18b6bcdd712d66123704a674d73dd3948138c86c928c9a92169155",
                "8d0aede3509bc560b5d5f52f1a7e7d5017a397a03b971e541c032365b165ba13",
            ),
            (
                "486f2877af10a17a29085baf4cc586485fbaf70172866f1fcf30b83681247939",
                "80e324654ccb1046c4250d55424f8454037c1bc0726342812e06258338bdfc1f",
            ),
            (
                "75829f3e60ab31dd4fc2926f36ceb0be7ee9579fa5bd8807aceba0339dbb0ff5",
                "b2f6f9c205aa0729eb92e061ca3c6c8a3452ad7929efdba60765335e2d7bef10",
            ),
            (
                "f0472b1ed7604c4d784fe27136557317132102db04e673d52341d0609bca2018",
                "911cc2b5382080f184a38edb7da50a0ccffd33b80c34516afee32c34f15d3570",
            ),
        ];
        for (reg, (night_hex, dust_hex)) in tx.dust_actions.registrations.iter().zip(expected_regs)
        {
            assert_eq!(reg.segment, 1);
            assert_eq!(reg.ctime, 1_754_395_200);
            assert_eq!(hex::encode(reg.night_address), night_hex);
            assert_eq!(reg.dust_address.map(hex::encode).as_deref(), Some(dust_hex));
            assert_eq!(reg.allow_fee_payment, 0);
        }

        assert_eq!(tx.shielded_offers.len(), 1);
        let offer = &tx.shielded_offers[0];
        assert_eq!(offer.segment, 0);
        assert_eq!(offer.part, Part::Guaranteed);
        assert_eq!(offer.input_count(), 0);
        assert_eq!(offer.output_count(), 28);
        assert_eq!(offer.transient_count(), 0);
        assert_eq!(offer.deltas.len(), 3);
        assert_eq!(offer.deltas[0].value, -1_000_000_000_000_000);
        assert_eq!(offer.deltas[1].value, -200_000_000_000_000);
        assert_eq!(offer.deltas[2].value, -200_000_000_000_000);
        assert_eq!(
            hex::encode(offer.deltas[1].token_type),
            "0000000000000000000000000000000000000000000000000000000000000001"
        );
    }
}

#[cfg(feature = "ledger-9")]
mod ledger_9 {
    use midnight_decoding::{
        ActionKind, ContractEvents, LedgerVersion, Part, TransactionKind, inspect, read_transaction,
    };

    use super::unhex;

    #[test]
    fn real_preprod_fallible_call_and_multiple_dust_spends_reads_cleanly() {
        let bytes = unhex(include_str!(
            "fixtures/preprod_fallible_call_multi_dust_ledger_9.hex"
        ));
        let info = inspect(&bytes).unwrap();
        let tx = read_transaction(&bytes).unwrap();

        assert_eq!(tx.hash, info.hash);
        assert_eq!(
            hex::encode(tx.hash),
            "94b0f3d178988a93f362a78b3556f45dedfabd53595ca1bb6ce143097f5d84a6"
        );
        assert_eq!(tx.ledger_version, LedgerVersion::V9);
        assert_eq!(tx.kind, TransactionKind::Standard);
        assert_eq!(tx.ttl, Some(1_794_424_419));
        assert_eq!(tx.intents.len(), 2);

        assert_eq!(tx.contract_actions.len(), 1);
        let action = &tx.contract_actions[0];
        assert_eq!(action.segment, 34309);
        assert_eq!(action.parts, vec![Part::Fallible]);
        assert_eq!(action.kind, ActionKind::Call);
        assert_eq!(
            hex::encode(action.contract),
            "3ac0427139f8008df29a7aec1476e7efaca05c69f8dd1a3968edd6cdbe5cd6e4"
        );
        assert_eq!(action.entry_point.as_deref(), Some("settleBatch"));
        assert_eq!(action.unreadable_logs, Some(0));

        assert_eq!(tx.contract_events, ContractEvents::Read(vec![]));
        assert_eq!(tx.unreadable_logs(), Some(0));

        assert_eq!(tx.dust_actions.spend_count(), 3);
        assert_eq!(tx.dust_actions.fee_offered_by_spends, 831_848_732_548_092);
        assert_eq!(
            tx.dust_actions
                .spends
                .iter()
                .map(|s| (s.segment, s.v_fee))
                .collect::<Vec<_>>(),
            vec![
                (1, 7_936_320_000_000),
                (1, 47_617_920_000_000),
                (1, 776_294_492_548_092),
            ]
        );
    }
}
