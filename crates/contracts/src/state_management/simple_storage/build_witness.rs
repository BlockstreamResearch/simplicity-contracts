use std::collections::HashMap;

use simplex::simplicityhl::simplicity::bitcoin;
use simplex::simplicityhl::value::ValueConstructible;
use simplex::simplicityhl::{
    TemplateProgramWitness, WitnessNameToValueMap, WitnessValues, value::UIntValue,
};

#[must_use]
pub fn build_storage_witness(
    new_value: u64,
    signature: &bitcoin::secp256k1::schnorr::Signature,
) -> WitnessValues {
    WitnessValues::from_map(HashMap::from([
        (
            TemplateProgramWitness::witness_from_str("NEW_VALUE"),
            simplex::simplicityhl::Value::from(UIntValue::U64(new_value)),
        ),
        (
            TemplateProgramWitness::witness_from_str("USER_SIGNATURE"),
            simplex::simplicityhl::Value::byte_array(signature.serialize()),
        ),
    ]))
}
