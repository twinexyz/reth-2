//! Validates execution payload wrt Ethereum Execution Engine API version.

use alloy_rpc_types_engine::ExecutionData;
pub use alloy_rpc_types_engine::{
    ExecutionPayloadEnvelopeV2, ExecutionPayloadEnvelopeV3, ExecutionPayloadEnvelopeV4,
    ExecutionPayloadV1, PayloadAttributes as EthPayloadAttributes,
};
use rayon::prelude::*;
use reth_chainspec::{EthChainSpec, EthereumHardforks};
use reth_engine_primitives::{EngineApiValidator, PayloadValidator};
use reth_ethereum_payload_builder::EthereumExecutionPayloadValidator;
use reth_ethereum_primitives::Block;
use reth_node_api::PayloadTypes;
use reth_payload_primitives::{
    validate_execution_requests, validate_version_specific_fields, EngineApiMessageVersion,
    EngineObjectValidationError, NewPayloadError, PayloadOrAttributes,
};
use reth_primitives_traits::{RecoveredBlock, SignerRecoverable};
use std::sync::Arc;

/// Validator for the ethereum engine API.
#[derive(Debug, Clone)]
pub struct EthereumEngineValidator<ChainSpec = reth_chainspec::ChainSpec> {
    inner: EthereumExecutionPayloadValidator<ChainSpec>,
}

impl<ChainSpec> EthereumEngineValidator<ChainSpec> {
    /// Instantiates a new validator.
    pub const fn new(chain_spec: Arc<ChainSpec>) -> Self {
        Self { inner: EthereumExecutionPayloadValidator::new(chain_spec) }
    }

    /// Returns the chain spec used by the validator.
    #[inline]
    fn chain_spec(&self) -> &ChainSpec {
        self.inner.chain_spec()
    }
}

impl<ChainSpec, Types> PayloadValidator<Types> for EthereumEngineValidator<ChainSpec>
where
    ChainSpec: EthChainSpec + EthereumHardforks + 'static,
    Types: PayloadTypes<ExecutionData = ExecutionData>,
{
    type Block = Block;

    fn ensure_well_formed_payload(
        &self,
        payload: ExecutionData,
    ) -> Result<RecoveredBlock<Self::Block>, NewPayloadError> {
        let sealed_block = self.inner.ensure_well_formed_payload(payload)?;

        // CRITICAL: Parallel signature recovery for 2s block times
        // Collect transactions into a Vec for parallel processing
        let transactions_vec: Vec<_> = sealed_block.body().transactions().collect();
        let tx_count = transactions_vec.len();

        // Skip parallel overhead for small blocks
        if tx_count < 100 {
            return sealed_block.try_recover().map_err(|e| NewPayloadError::Other(e.into()));
        }

        let start = std::time::Instant::now();

        // Parallel signature recovery using rayon
        let recovered_senders: Result<Vec<_>, _> =
            transactions_vec.par_iter().map(|tx| tx.recover_signer()).collect();

        let recovery_time = start.elapsed();

        // Log performance and warn if exceeding budget (150ms for 2s blocks)
        if recovery_time > std::time::Duration::from_millis(150) {
            tracing::warn!(
                target: "engine::validator",
                tx_count = tx_count,
                duration_ms = recovery_time.as_millis(),
                "~! Signature recovery exceeded 150ms budget"
            );
        } else if tx_count > 1000 {
            tracing::debug!(
                target: "engine::validator",
                tx_count = tx_count,
                duration_ms = recovery_time.as_millis(),
                "V Signature recovery completed"
            );
        }

        let senders = recovered_senders.map_err(|e| NewPayloadError::Other(e.into()))?;
        let (block, _hash) = sealed_block.split();
        Ok(RecoveredBlock::new_unhashed(block, senders))
    }
}

impl<ChainSpec, Types> EngineApiValidator<Types> for EthereumEngineValidator<ChainSpec>
where
    ChainSpec: EthChainSpec + EthereumHardforks + 'static,
    Types: PayloadTypes<PayloadAttributes = EthPayloadAttributes, ExecutionData = ExecutionData>,
{
    fn validate_version_specific_fields(
        &self,
        version: EngineApiMessageVersion,
        payload_or_attrs: PayloadOrAttributes<'_, Types::ExecutionData, EthPayloadAttributes>,
    ) -> Result<(), EngineObjectValidationError> {
        payload_or_attrs
            .execution_requests()
            .map(|requests| validate_execution_requests(requests))
            .transpose()?;

        validate_version_specific_fields(self.chain_spec(), version, payload_or_attrs)
    }

    fn ensure_well_formed_attributes(
        &self,
        version: EngineApiMessageVersion,
        attributes: &EthPayloadAttributes,
    ) -> Result<(), EngineObjectValidationError> {
        validate_version_specific_fields(
            self.chain_spec(),
            version,
            PayloadOrAttributes::<Types::ExecutionData, EthPayloadAttributes>::PayloadAttributes(
                attributes,
            ),
        )
    }
}
