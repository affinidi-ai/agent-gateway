//! Gateways that sign their DIDComm messages with ML-DSA-87 and require it of their peers.

use cucumber::given;

use crate::world::G2gWorld;

#[given(expr = "gateway {int} signs with ML-DSA-87")]
async fn gateway_signs_with_ml_dsa_87(
    world: &mut G2gWorld,
    gw_index: usize,
) {
    world
        .topology
        .plan_mut(gw_index)
        .didcomm
        .get_or_insert_with(Default::default)
        .signing_key_algorithm = Some("mldsa87");
}

#[given(expr = "gateway {int} requires DIDComm signatures")]
async fn gateway_requires_signatures(
    world: &mut G2gWorld,
    gw_index: usize,
) {
    world
        .topology
        .plan_mut(gw_index)
        .didcomm
        .get_or_insert_with(Default::default)
        .require_signature = true;
}
