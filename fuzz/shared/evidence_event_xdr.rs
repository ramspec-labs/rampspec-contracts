// Round-trip checks for evidence event XDR, shared by the
// `evidence_event_xdr` fuzz target and the registry's `event_schema` tests.

use evidence_registry::{EvidencePublished, EvidenceRevoked, EvidenceSuperseded};
use soroban_sdk::{
    Address, BytesN, Env, TryFromVal,
    events::Event,
    xdr::{
        AccountId, ContractEvent, ContractId, Hash, Limits, PublicKey, ReadXdr, ScAddress, ScVal,
        Uint256, WriteXdr,
    },
};

/// Decoding bound for untrusted input. Evidence events nest only a few levels.
const MAX_DEPTH: u32 = 32;

fn decode(bytes: &[u8]) -> Result<ContractEvent, soroban_sdk::xdr::Error> {
    ContractEvent::from_xdr(
        bytes,
        Limits {
            depth: MAX_DEPTH,
            len: bytes.len(),
        },
    )
}

fn encode(event: &ContractEvent) -> Vec<u8> {
    event
        .to_xdr(Limits::none())
        .expect("a decoded event encodes")
}

/// Arbitrary bytes are either rejected or are the one canonical encoding of the
/// event they decode to.
pub fn check_decode(data: &[u8]) {
    if let Ok(event) = decode(data) {
        assert_eq!(encode(&event), data);
    }
}

fn hash(env: &Env, data: &[u8], slot: usize) -> BytesN<32> {
    let mut bytes = [u8::try_from(slot).unwrap_or(u8::MAX); 32];
    for (target, source) in bytes.iter_mut().zip(data.iter().skip(slot * 32)) {
        *target = *source;
    }
    BytesN::from_array(env, &bytes)
}

fn address(env: &Env, data: &[u8], slot: usize) -> Address {
    let bytes = hash(env, data, slot).to_array();
    let address = if bytes[0] & 1 == 0 {
        ScAddress::Contract(ContractId(Hash(bytes)))
    } else {
        ScAddress::Account(AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(bytes))))
    };
    Address::try_from_val(env, &ScVal::Address(address)).expect("a valid address")
}

/// Events can only be emitted by a contract.
fn contract_address(env: &Env, data: &[u8]) -> Address {
    let id = ContractId(Hash(hash(env, data, 0).to_array()));
    let address = ScVal::Address(ScAddress::Contract(id));
    Address::try_from_val(env, &address).expect("a valid address")
}

fn check_event(env: &Env, contract_id: &Address, event: &impl Event) -> ContractEvent {
    let event = event.to_xdr(env, contract_id);
    let encoded = encode(&event);
    let decoded = decode(&encoded).expect("an emitted event decodes");
    assert_eq!(decoded, event);
    assert_eq!(encode(&decoded), encoded);

    // Truncated and extended encodings are never accepted.
    assert!(decode(&encoded[..encoded.len() - 1]).is_err());
    let mut extended = encoded;
    extended.push(0);
    assert!(decode(&extended).is_err());
    event
}

/// Builds each evidence event from `data` and checks its round trip. Returns
/// them in publication, revocation, supersession order.
pub fn evidence_events(env: &Env, data: &[u8]) -> [ContractEvent; 3] {
    let contract_id = contract_address(env, data);
    let id = hash(env, data, 1);
    let account = address(env, data, 2);
    [
        check_event(
            env,
            &contract_id,
            &EvidencePublished {
                id: id.clone(),
                publisher: account.clone(),
                report_hash: hash(env, data, 3),
                target_hash: hash(env, data, 4),
                suite_hash: hash(env, data, 5),
            },
        ),
        check_event(
            env,
            &contract_id,
            &EvidenceRevoked {
                id: id.clone(),
                revoker: account.clone(),
                reason_hash: hash(env, data, 6),
            },
        ),
        check_event(
            env,
            &contract_id,
            &EvidenceSuperseded {
                old_id: id,
                new_id: hash(env, data, 7),
                authorizer: account,
            },
        ),
    ]
}
