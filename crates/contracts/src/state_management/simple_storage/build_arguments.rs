use std::collections::HashMap;

use simplex::simplicityhl::elements::AssetId;
use simplex::simplicityhl::num::U256;
use simplex::simplicityhl::{
    Arguments, TemplateProgramWitness, WitnessNameToValueMap, value::UIntValue,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StorageArguments {
    public_key: [u8; 32],
    slot_asset: String,
}

impl StorageArguments {
    /// Create new storage arguments.
    #[must_use]
    pub const fn new(public_key: [u8; 32], slot_asset: String) -> Self {
        Self {
            public_key,
            slot_asset,
        }
    }

    /// Returns the public key.
    #[must_use]
    pub const fn public_key(&self) -> [u8; 32] {
        self.public_key
    }

    /// Returns the slot asset.
    #[must_use]
    pub const fn slot_asset(&self) -> &String {
        &self.slot_asset
    }
}

/// Build Simplicity arguments for storage program.
///
/// # Panics
/// Panics if the slot asset hex string is invalid.
#[must_use]
pub fn build_storage_arguments(args: &StorageArguments) -> Arguments {
    let slot_id = args
        .slot_asset()
        .parse::<AssetId>()
        .unwrap()
        .to_byte_array();

    Arguments::from_map(HashMap::from([
        (
            TemplateProgramWitness::parameter_from_str("SLOT_ID"),
            simplex::simplicityhl::Value::from(UIntValue::U256(U256::from_byte_array(slot_id))),
        ),
        (
            TemplateProgramWitness::parameter_from_str("USER"),
            simplex::simplicityhl::Value::from(UIntValue::U256(U256::from_byte_array(
                args.public_key,
            ))),
        ),
    ]))
}
