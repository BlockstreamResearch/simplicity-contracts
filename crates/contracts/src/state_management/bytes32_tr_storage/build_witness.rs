use std::collections::HashMap;

use simplex::simplicityhl::num::U256;
use simplex::simplicityhl::{
    TemplateProgramWitness, WitnessNameToValueMap, WitnessValues, value::UIntValue,
};

#[must_use]
pub fn build_bytes32_tr_witness(state: [u8; 32]) -> WitnessValues {
    WitnessValues::from_map(HashMap::from([(
        TemplateProgramWitness::witness_from_str("STATE"),
        simplex::simplicityhl::Value::from(UIntValue::U256(U256::from_byte_array(state))),
    )]))
}
