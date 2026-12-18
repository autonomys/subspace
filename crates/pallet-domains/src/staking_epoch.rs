//! Staking epoch transition for domain
use crate::bundle_storage_fund::deposit_reserve_for_storage_fund;
use crate::pallet::{
    AccumulatedTreasuryFunds, Deposits, DomainRegistry, DomainStakingSummary,
    LastEpochStakingDistribution, OperatorIdOwner, Operators, PendingSlashes,
    PendingStakingOperationCount, Withdrawals,
};
use crate::staking::{
    DomainEpoch, Error as TransitionError, OperatorStatus, SharePrice, WithdrawalInShares,
    do_cleanup_operator, do_convert_previous_epoch_deposits, do_convert_previous_epoch_withdrawal,
};
use crate::{
    BalanceOf, BlockSlot, Config, DeactivatedOperators, DepositOnHold, DeregisteredOperators,
    DomainChainRewards, ElectionVerificationParams, EpochStartSlot, Event, HoldIdentifier,
    InvalidBundleAuthors, OperatorBundleCountInEpoch, OperatorEpochSharePrice, Pallet,
    bundle_storage_fund,
};
use frame_support::traits::fungible::{Inspect, Mutate, MutateHold};
use frame_support::traits::tokens::{
    DepositConsequence, Fortitude, Precision, Provenance, Restriction,
};
use frame_support::{PalletError, StorageDoubleMap};
use parity_scale_codec::{Decode, DecodeWithMemTracking, Encode};
use scale_info::TypeInfo;
use sp_core::Get;
use sp_domains::offline_operators::{
    E_BASE, LN_1_OVER_TAU_0_5_PERCENT, OFFLINE_SHORTFALL_FRACTION,
    operator_expected_bundles_in_epoch,
};
use sp_domains::{DomainId, EpochIndex, OperatorId, OperatorRewardSource};
use sp_runtime::traits::{CheckedAdd, CheckedSub, One, Zero};
use sp_runtime::{Perquintill, SaturatedConversion, Saturating};
use sp_std::collections::btree_map::BTreeMap;
use sp_std::collections::btree_set::BTreeSet;

#[derive(TypeInfo, Encode, Decode, PalletError, Debug, PartialEq, DecodeWithMemTracking)]
pub enum Error {
    FinalizeDomainEpochStaking(TransitionError),
    OperatorRewardStaking(TransitionError),
}

pub(crate) struct EpochTransitionResult {
    pub rewarded_operator_count: u32,
    pub finalized_operator_count: u32,
    pub completed_epoch_index: EpochIndex,
}

/// Finalizes the domain's current epoch and begins the next epoch.
/// Returns true of the epoch indeed was finished and the number of operator processed.
pub(crate) fn do_finalize_domain_current_epoch<T: Config>(
    domain_id: DomainId,
) -> Result<EpochTransitionResult, Error> {
    // Reset pending staking operation count to 0
    PendingStakingOperationCount::<T>::set(domain_id, 0);

    // re stake operator's tax from the rewards
    let OperatorTakeRewardTaxResult {
        rewarded_operator_count,
        operators_with_self_deposits,
    } = operator_take_reward_tax_and_stake::<T>(domain_id)?;

    // finalize any withdrawals and then deposits
    let (completed_epoch_index, finalized_operator_count) =
        do_finalize_domain_epoch_staking::<T>(domain_id, operators_with_self_deposits)?;

    Ok(EpochTransitionResult {
        rewarded_operator_count,
        finalized_operator_count,
        completed_epoch_index,
    })
}

/// Result holding after `operator_take_reward_tax_and_stake`
pub(crate) struct OperatorTakeRewardTaxResult {
    rewarded_operator_count: u32,
    operators_with_self_deposits: BTreeSet<OperatorId>,
}

/// Operator takes `NominationTax` of the current epoch rewards and stake them.
pub(crate) fn operator_take_reward_tax_and_stake<T: Config>(
    domain_id: DomainId,
) -> Result<OperatorTakeRewardTaxResult, Error> {
    let mut rewarded_operator_count = 0;
    // a list of operators got rewarded this epoch and their nomination_tax > 0
    // so they take nomination_tax from the rewards and does a self deposit.
    // this will lead to `deposits_in_epoch` for the operator
    // which is same as a nominator deposits to this operator.
    let mut operators_with_self_deposits = BTreeSet::new();
    DomainStakingSummary::<T>::try_mutate(domain_id, |maybe_domain_stake_summary| {
        let stake_summary = maybe_domain_stake_summary
            .as_mut()
            .ok_or(TransitionError::DomainNotInitialized)?;

        let mut to_treasury = BalanceOf::<T>::zero();
        let mut maybe_reward_per_operator = None;

        let domain_rewards = DomainChainRewards::<T>::take(domain_id);
        // active operators are the operators who received rewards in the epoch
        // since they are the ones who got rewarded the protocol fees through XDM
        // once the ER that held this reward is confirmed.
        // This is also inline with how we reward operators once a ER is confirmed and block fees
        // distributed to operators who are part of the confirmed ER.
        let active_operator_count = stake_summary.current_epoch_rewards.len() as u64;
        match (active_operator_count > 0, !domain_rewards.is_zero()) {
            // active operators exist and rewards are non-zero
            (true, true) => {
                let reward_per_operator = Perquintill::from_rational(1, active_operator_count).mul_floor(domain_rewards);
                let total_allocated_rewards = reward_per_operator.saturating_mul(BalanceOf::<T>::from(active_operator_count));
                maybe_reward_per_operator = Some(reward_per_operator);
                to_treasury = domain_rewards.saturating_sub(total_allocated_rewards);
            }

            // no active operators but non-zero rewards
            (false, true) => {
                to_treasury = domain_rewards
            }

            // other cases are irrelevant here
            _ => {}
        }


        while let Some((operator_id, mut reward)) = stake_summary.current_epoch_rewards.pop_first() {
            reward = reward.saturating_add(maybe_reward_per_operator.unwrap_or_default());
            Operators::<T>::try_mutate(operator_id, |maybe_operator| {
                let operator = match maybe_operator.as_mut() {
                    // It is possible that operator may have de registered and unlocked by the time they
                    // got rewards, in this case, move the reward to the treasury
                    None => {
                        to_treasury += reward;
                        return Ok(());
                    }
                    // Move the reward of slashed and pending slash operator to the treasury
                    // but do not include operators who are marked invalid bundle authors yet
                    // as they are not proven until er that marked them as invalid is confirmed.
                    Some(operator) if matches!(*operator.status::<T>(operator_id), OperatorStatus::Slashed | OperatorStatus::PendingSlash) => {
                        to_treasury += reward;
                        return Ok(());
                    }
                    Some(operator) => operator,
                };

                if let Some(reward_per_operator) = maybe_reward_per_operator {
                    Pallet::<T>::deposit_event(Event::OperatorRewarded {
                        source: OperatorRewardSource::XDMProtocolFees,
                        operator_id,
                        reward: reward_per_operator,
                    });
                }

                // calculate operator tax, mint the balance, and stake them
                let operator_tax_amount = operator.nomination_tax.mul_floor(reward);
                if !operator_tax_amount.is_zero() {
                    let nominator_id = OperatorIdOwner::<T>::get(operator_id)
                        .ok_or(TransitionError::MissingOperatorOwner)?;
                    T::Currency::mint_into(&nominator_id, operator_tax_amount)
                        .map_err(|_| TransitionError::MintBalance)?;

                    // Reserve for the bundle storage fund
                    let operator_tax_deposit =
                        deposit_reserve_for_storage_fund::<T>(operator_id, &nominator_id, operator_tax_amount)
                            .map_err(TransitionError::BundleStorageFund)?;

                    crate::staking::hold_deposit::<T>(
                        &nominator_id,
                        operator_id,
                        operator_tax_deposit.staking,
                    )?;

                    // increment total deposit for operator pool within this epoch
                    operator.deposits_in_epoch = operator
                        .deposits_in_epoch
                        .checked_add(&operator_tax_deposit.staking)
                        .ok_or(TransitionError::BalanceOverflow)?;

                    // Increase total storage fee deposit as there is new deposit to the storage fund
                    operator.total_storage_fee_deposit = operator
                        .total_storage_fee_deposit
                        .checked_add(&operator_tax_deposit.storage_fee_deposit)
                        .ok_or(TransitionError::BalanceOverflow)?;

                    let current_domain_epoch = (domain_id, stake_summary.current_epoch_index).into();
                    crate::staking::do_calculate_previous_epoch_deposit_shares_and_add_new_deposit::<T>(
                        operator_id,
                        nominator_id,
                        current_domain_epoch,
                        operator_tax_deposit,
                        None,
                    )?;

                    Pallet::<T>::deposit_event(Event::OperatorTaxCollected {
                        operator_id,
                        tax: operator_tax_amount,
                    });

                    operators_with_self_deposits.insert(operator_id);
                }

                // Add the remaining rewards to the operator's `current_total_stake` which increases the
                // share price of the staking pool and as a way to distribute the reward to the nominator
                let rewards = reward
                    .checked_sub(&operator_tax_amount)
                    .ok_or(TransitionError::BalanceUnderflow)?;

                operator.current_total_stake = operator
                    .current_total_stake
                    .checked_add(&rewards)
                    .ok_or(TransitionError::BalanceOverflow)?;

                rewarded_operator_count += 1;

                Ok(())
            })?;
        }

        mint_into_treasury::<T>(to_treasury)?;

        Ok(())
    })
        .map_err(Error::OperatorRewardStaking)?;

    Ok(OperatorTakeRewardTaxResult {
        rewarded_operator_count,
        operators_with_self_deposits,
    })
}

pub(crate) fn do_finalize_domain_epoch_staking<T: Config>(
    domain_id: DomainId,
    operators_with_self_deposits: BTreeSet<OperatorId>,
) -> Result<(EpochIndex, u32), Error> {
    let mut finalized_operator_count = 0;
    DomainStakingSummary::<T>::try_mutate(domain_id, |maybe_stake_summary| {
        let stake_summary = maybe_stake_summary
            .as_mut()
            .ok_or(TransitionError::DomainNotInitialized)?;

        let previous_epoch = stake_summary.current_epoch_index;
        let next_epoch = previous_epoch
            .checked_add(One::one())
            .ok_or(TransitionError::EpochOverflow)?;

        let mut total_domain_stake = BalanceOf::<T>::zero();
        let mut current_operators = BTreeMap::new();
        let mut next_operators = BTreeSet::new();
        let current_slot = T::BlockSlot::current_slot();
        let total_epoch_slots = EpochStartSlot::<T>::get()
            .map(|start_slot| current_slot - start_slot + 1)
            .unwrap_or_default();
        let epoch_total_stake = stake_summary.current_total_stake;
        // Take bundle counts only for this domain's current-epoch operators.
        // OperatorBundleCountInEpoch is a global map across all domains, so drain()
        // would remove other domains' counts. take() reads and removes per-operator.
        let operators_total_bundle_count: BTreeMap<_, _> = stake_summary
            .current_operators
            .keys()
            .map(|op_id| (*op_id, OperatorBundleCountInEpoch::<T>::take(op_id)))
            .collect();
        let bundle_slot_probability = DomainRegistry::<T>::get(domain_id)
            .ok_or(TransitionError::DomainNotInitialized)?
            .domain_config
            .bundle_slot_probability;
        for next_operator_id in &stake_summary.next_operators {
            // If an operator is pending to slash then similar to the slashed operator it should not be added
            // into the `next_operators/current_operators` and we should not `do_finalize_operator_epoch_staking`
            // for it.
            if Pallet::<T>::is_operator_pending_to_slash(domain_id, *next_operator_id) {
                continue;
            }

            // check operator performance in the previous epoch if the operator was part of the previous epoch set
            // if they are not part of the previous epoch set, their performance will be checked in the next epoch.
            if let Some(operator_stake) = stake_summary.current_operators.get(next_operator_id) {
                // Bundle count is 0 for operators who never submitted a bundle in this epoch,
                // since take() on ValueQuery returns 0 for missing entries.
                let bundle_count = operators_total_bundle_count
                    .get(next_operator_id)
                    .copied()
                    .unwrap_or(0);

                let maybe_operator_epoch_expectations = operator_expected_bundles_in_epoch(
                    total_epoch_slots.into(),
                    (*operator_stake).saturated_into(),
                    epoch_total_stake.saturated_into(),
                    bundle_slot_probability,
                    LN_1_OVER_TAU_0_5_PERCENT,
                    E_BASE,
                    OFFLINE_SHORTFALL_FRACTION,
                );

                // Two-gate check: operator must fail BOTH the Chernoff statistical threshold
                // AND the shortfall policy threshold to be flagged as offline.
                if let Some(operator_epoch_expectations) = maybe_operator_epoch_expectations
                    && bundle_count < operator_epoch_expectations.min_required_bundles
                    && bundle_count < operator_epoch_expectations.shortfall_threshold
                {
                    Pallet::<T>::deposit_event(Event::OperatorOffline {
                        operator_id: *next_operator_id,
                        domain_id,
                        submitted_bundles: bundle_count,
                        expectations: operator_epoch_expectations,
                    });
                };
            }

            let (operator_stake, stake_changed) = do_finalize_operator_epoch_staking::<T>(
                domain_id,
                *next_operator_id,
                previous_epoch,
                true,
            )?;

            total_domain_stake = total_domain_stake
                .checked_add(&operator_stake)
                .ok_or(TransitionError::BalanceOverflow)?;
            current_operators.insert(*next_operator_id, operator_stake);
            next_operators.insert(*next_operator_id);

            if stake_changed {
                finalized_operator_count += 1;
            }
        }

        // set epoch start slot
        EpochStartSlot::<T>::put(current_slot);

        // we finalized the operators who are in the next operator set.
        // But there will be deposits/withdrawals for operators who are not part of the next operator set.
        // So they need to have share price for the previous epoch
        //  - Deregistered operators who got new deposits/withdrawals before they de-registered.
        //  - Deactivated operators who got new deposits/withdrawals before they were deactivated.
        //  - Deactivated operators who got new withdrawals after they were deactivated.
        //  - InvalidBundle authors can have deposits or withdrawals before they are marked invalid.
        //  - Any operator who received rewards in the previous epoch
        let mut operators_to_calculate_share_price = operators_with_self_deposits;
        // include invalid bundle authors
        operators_to_calculate_share_price.extend(InvalidBundleAuthors::<T>::take(domain_id));
        // include operators who de-registered in this epoch
        operators_to_calculate_share_price.extend(DeregisteredOperators::<T>::take(domain_id));
        // include operators who we deactivated in this epoch
        operators_to_calculate_share_price.extend(DeactivatedOperators::<T>::take(domain_id));
        // exclude operators who have already been processed as they are in next operator set.
        operators_to_calculate_share_price.retain(|&x| !stake_summary.next_operators.contains(&x));

        for operator_id in operators_to_calculate_share_price {
            if let Some(operator) = Operators::<T>::get(operator_id) {
                if matches!(
                    *operator.status::<T>(operator_id),
                    OperatorStatus::Slashed | OperatorStatus::PendingSlash
                ) {
                    // operator is either slashed.
                    // no need to calculate share price for them
                    continue;
                }

                let (_, stake_changed) = do_finalize_operator_epoch_staking::<T>(
                    domain_id,
                    operator_id,
                    previous_epoch,
                    false,
                )?;

                if stake_changed {
                    finalized_operator_count += 1;
                }
            }
        }

        let election_verification_params = ElectionVerificationParams {
            operators: stake_summary.current_operators.clone(),
            total_domain_stake: stake_summary.current_total_stake,
        };

        LastEpochStakingDistribution::<T>::insert(domain_id, election_verification_params);

        stake_summary.current_epoch_index = next_epoch;
        stake_summary.current_total_stake = total_domain_stake;
        stake_summary.current_operators = current_operators;
        stake_summary.next_operators = next_operators;

        Ok((previous_epoch, finalized_operator_count))
    })
    .map_err(Error::FinalizeDomainEpochStaking)
}

/// Finalize the epoch for the operator
///
/// Return the new total stake of the operator and a bool indicate if its total stake
/// is changed due to deposit/withdraw/reward happened in the previous epoch
pub(crate) fn do_finalize_operator_epoch_staking<T: Config>(
    domain_id: DomainId,
    operator_id: OperatorId,
    previous_epoch: EpochIndex,
    check_status: bool,
) -> Result<(BalanceOf<T>, bool), TransitionError> {
    let mut operator = match Operators::<T>::get(operator_id) {
        Some(op) => op,
        None => return Err(TransitionError::UnknownOperator),
    };

    if check_status && *operator.status::<T>(operator_id) != OperatorStatus::Registered {
        return Err(TransitionError::OperatorNotRegistered);
    }

    // if there are no deposits, withdrawals, and epoch rewards for this operator
    // then short-circuit and return early.
    if operator.deposits_in_epoch.is_zero() && operator.withdrawals_in_epoch.is_zero() {
        return Ok((operator.current_total_stake, false));
    }

    let mut total_stake = operator.current_total_stake;
    let mut total_shares = operator.current_total_shares;
    let share_price = SharePrice::new::<T>(total_shares, total_stake)?;

    // calculate and subtract total withdrew shares from previous epoch
    if !operator.withdrawals_in_epoch.is_zero() {
        let withdraw_stake = share_price.shares_to_stake::<T>(operator.withdrawals_in_epoch);
        total_stake = total_stake
            .checked_sub(&withdraw_stake)
            .ok_or(TransitionError::BalanceUnderflow)?;
        total_shares = total_shares
            .checked_sub(&operator.withdrawals_in_epoch)
            .ok_or(TransitionError::ShareUnderflow)?;

        operator.withdrawals_in_epoch = Zero::zero();
    };

    // calculate and add total deposits from the previous epoch
    if !operator.deposits_in_epoch.is_zero() {
        let deposited_shares = share_price.stake_to_shares::<T>(operator.deposits_in_epoch);
        total_stake = total_stake
            .checked_add(&operator.deposits_in_epoch)
            .ok_or(TransitionError::BalanceOverflow)?;
        total_shares = total_shares
            .checked_add(&deposited_shares)
            .ok_or(TransitionError::ShareOverflow)?;

        operator.deposits_in_epoch = Zero::zero();
    };

    // update operator pool epoch share price
    // TODO: once we have reference counting, we do not need to
    //  store this for every epoch for every operator but instead
    //  store only those share prices of operators which has either a deposit or withdraw
    OperatorEpochSharePrice::<T>::insert(
        operator_id,
        DomainEpoch::from((domain_id, previous_epoch)),
        share_price,
    );

    // update operator state
    operator.current_total_shares = total_shares;
    operator.current_total_stake = total_stake;
    Operators::<T>::set(operator_id, Some(operator));

    Ok((total_stake, true))
}

pub(crate) fn mint_funds<T: Config>(
    account_id: &T::AccountId,
    amount_to_mint: BalanceOf<T>,
) -> Result<(), TransitionError> {
    if !amount_to_mint.is_zero() {
        T::Currency::mint_into(account_id, amount_to_mint)
            .map_err(|_| TransitionError::MintBalance)?;
    }

    Ok(())
}

pub(crate) fn mint_into_treasury<T: Config>(amount: BalanceOf<T>) -> Result<(), TransitionError> {
    if amount.is_zero() {
        return Ok(());
    }

    let total_funds = AccumulatedTreasuryFunds::<T>::get()
        .checked_add(&amount)
        .ok_or(TransitionError::BalanceOverflow)?;

    match T::Currency::can_deposit(&T::TreasuryAccount::get(), total_funds, Provenance::Minted) {
        // Deposit is possible, so we mint the funds into treasury.
        DepositConsequence::Success => {
            T::Currency::mint_into(&T::TreasuryAccount::get(), total_funds)
                .map_err(|_| TransitionError::MintBalance)?;
            AccumulatedTreasuryFunds::<T>::kill();
        }
        // Deposit cannot be done to treasury, so hold the funds until we can.
        _ => AccumulatedTreasuryFunds::<T>::set(total_funds),
    }
    Ok(())
}

/// Slashes any pending slashed operators.
/// At max slashes the `max_nominator_count` under given operator
pub(crate) fn do_slash_operator<T: Config>(
    domain_id: DomainId,
    max_nominator_count: u32,
) -> Result<u32, TransitionError> {
    let mut slashed_nominator_count = 0u32;
    let (operator_id, slashed_operators) = match PendingSlashes::<T>::get(domain_id) {
        None => return Ok(0),
        Some(mut slashed_operators) => match slashed_operators.pop_first() {
            None => {
                PendingSlashes::<T>::remove(domain_id);
                return Ok(0);
            }
            Some(operator_id) => (operator_id, slashed_operators),
        },
    };

    let current_domain_epoch_index = DomainStakingSummary::<T>::get(domain_id)
        .ok_or(TransitionError::DomainNotInitialized)?
        .current_epoch_index;

    Operators::<T>::try_mutate_exists(operator_id, |maybe_operator| {
        // take the operator so this operator info is removed once we slash the operator.
        let mut operator = maybe_operator
            .take()
            .ok_or(TransitionError::UnknownOperator)?;

        let staked_hold_id = T::HoldIdentifier::staking_staked();

        let mut total_stake = operator.current_total_stake;
        let mut total_shares = operator.current_total_shares;
        // There is no share price when only pending deposits are left.
        let maybe_share_price = if total_shares.is_zero() || total_stake.is_zero() {
            None
        } else {
            Some(SharePrice::new::<T>(total_shares, total_stake)?)
        };

        let mut total_storage_fee_deposit = operator.total_storage_fee_deposit;

        // transfer all the staked funds to the treasury account
        // any gains will be minted to treasury account
        for (nominator_id, mut deposit) in Deposits::<T>::drain_prefix(operator_id) {
            let locked_amount = DepositOnHold::<T>::take((operator_id, nominator_id.clone()));

            // convert any previous epoch deposits
            match do_convert_previous_epoch_deposits::<T>(
                operator_id,
                &mut deposit,
                current_domain_epoch_index,
            ) {
                // Share price may be missing if there is deposit happen in the same epoch as slash
                Ok(()) | Err(TransitionError::MissingOperatorEpochSharePrice) => {}
                Err(err) => return Err(err),
            }

            // there maybe some withdrawals that are initiated in this epoch where operator was slash
            // then collect and include them to find the final stake amount
            let (
                amount_ready_to_withdraw,
                withdraw_storage_fee_on_hold,
                shares_withdrew_in_current_epoch,
            ) = Withdrawals::<T>::take(operator_id, nominator_id.clone())
                .map(|mut withdrawal| {
                    match do_convert_previous_epoch_withdrawal::<T>(
                        operator_id,
                        &mut withdrawal,
                        current_domain_epoch_index,
                    ) {
                        // Share price may be missing if there is withdrawal happen in the same epoch as slash
                        Ok(()) | Err(TransitionError::MissingOperatorEpochSharePrice) => {}
                        Err(err) => return Err(err),
                    }
                    Ok((
                        withdrawal.total_withdrawal_amount,
                        withdrawal.total_storage_fee_withdrawal,
                        withdrawal
                            .withdrawal_in_shares
                            .map(|WithdrawalInShares { shares, .. }| shares)
                            .unwrap_or_default(),
                    ))
                })
                .unwrap_or(Ok((Zero::zero(), Zero::zero(), Zero::zero())))?;

            // include all the known shares and shares that were withdrawn in the current epoch
            let nominator_shares = deposit
                .known
                .shares
                .checked_add(&shares_withdrew_in_current_epoch)
                .ok_or(TransitionError::ShareOverflow)?;
            total_shares = total_shares
                .checked_sub(&nominator_shares)
                .ok_or(TransitionError::ShareOverflow)?;

            // current staked amount
            let nominator_staked_amount = match &maybe_share_price {
                _ if nominator_shares.is_zero() => Zero::zero(),
                Some(share_price) => share_price.shares_to_stake::<T>(nominator_shares),
                None => return Err(TransitionError::ZeroSharePrice),
            };
            total_stake = total_stake
                .checked_sub(&nominator_staked_amount)
                .ok_or(TransitionError::BalanceOverflow)?;

            let pending_deposit = deposit
                .pending
                .map(|pending_deposit| pending_deposit.amount)
                .unwrap_or_default();

            // do not slash the deposit that is not staked yet
            let amount_to_slash_in_holding = locked_amount.saturating_sub(pending_deposit);
            // Release at most what remains of this operator's own hold entry.
            let amount_to_release = locked_amount.saturating_sub(amount_to_slash_in_holding);

            T::Currency::transfer_on_hold(
                &staked_hold_id,
                &nominator_id,
                &T::TreasuryAccount::get(),
                amount_to_slash_in_holding,
                Precision::Exact,
                Restriction::Free,
                Fortitude::Force,
            )
            .map_err(|_| TransitionError::RemoveLock)?;

            // release rest of the deposited un staked amount back to nominator
            T::Currency::release(
                &staked_hold_id,
                &nominator_id,
                amount_to_release,
                Precision::BestEffort,
            )
            .map_err(|_| TransitionError::RemoveLock)?;

            // these are nominator rewards that will be minted to treasury
            // include amount ready to be withdrawn to calculate the final reward
            let nominator_reward = nominator_staked_amount
                .checked_add(&amount_ready_to_withdraw)
                .ok_or(TransitionError::BalanceOverflow)?
                .saturating_sub(amount_to_slash_in_holding);

            mint_into_treasury::<T>(nominator_reward)?;

            // Transfer the deposited non-staked storage fee back to nominator
            if let Some(pending_deposit) = deposit.pending {
                let storage_fund_redeem_price = bundle_storage_fund::storage_fund_redeem_price::<T>(
                    operator_id,
                    total_storage_fee_deposit,
                );

                bundle_storage_fund::withdraw_to::<T>(
                    operator_id,
                    &nominator_id,
                    storage_fund_redeem_price.redeem(pending_deposit.storage_fee_deposit),
                )
                .map_err(TransitionError::BundleStorageFund)?;

                total_storage_fee_deposit =
                    total_storage_fee_deposit.saturating_sub(pending_deposit.storage_fee_deposit);
            }

            // Transfer all the storage fee on withdraw to the treasury
            T::Currency::transfer_on_hold(
                &T::HoldIdentifier::storage_fund_withdrawal(),
                &nominator_id,
                &T::TreasuryAccount::get(),
                withdraw_storage_fee_on_hold,
                Precision::Exact,
                Restriction::Free,
                Fortitude::Force,
            )
            .map_err(|_| TransitionError::RemoveLock)?;

            slashed_nominator_count += 1;
            if slashed_nominator_count >= max_nominator_count {
                break;
            }
        }

        // The operator state is safe to cleanup if there is no entry in `Deposits` and `Withdrawals`
        // which means all nominator (including the operator owner) have been slashed.
        let cleanup_operator = !Deposits::<T>::contains_prefix(operator_id)
            && !Withdrawals::<T>::contains_prefix(operator_id);

        if cleanup_operator {
            do_cleanup_operator::<T>(operator_id, total_stake)?;
            if slashed_operators.is_empty() {
                PendingSlashes::<T>::remove(domain_id);
            } else {
                PendingSlashes::<T>::set(domain_id, Some(slashed_operators));
            }
        } else {
            // set update total shares, total stake and total storage fee deposit for operator
            operator.current_total_shares = total_shares;
            operator.current_total_stake = total_stake;
            operator.total_storage_fee_deposit = total_storage_fee_deposit;
            *maybe_operator = Some(operator);
        }

        Ok(slashed_nominator_count)
    })
}

#[cfg(test)]
mod tests {
    use crate::bundle_storage_fund::STORAGE_FEE_RESERVE;
    use crate::mock::{HoldIdentifierWrapper, RuntimeOrigin, Test};
    use crate::pallet::{
        DepositOnHold, Deposits, DomainStakingSummary, HeadDomainNumber,
        LastEpochStakingDistribution, OperatorIdOwner, Operators, Withdrawals,
    };
    use crate::staking::tests::{Share, register_operator};
    use crate::staking::{
        DomainEpoch, Error as TransitionError, Error, do_deregister_operator,
        do_mark_operators_as_slashed, do_nominate_operator, do_reward_operators,
        do_unlock_nominator, do_withdraw_stake,
    };
    use crate::staking_epoch::{
        do_finalize_domain_current_epoch, do_slash_operator, operator_take_reward_tax_and_stake,
    };
    use crate::tests::new_test_ext;
    use crate::{
        BalanceOf, Config, HoldIdentifier, InvalidBundleAuthors, MAX_NOMINATORS_TO_SLASH,
        NominatorId, OperatorEpochSharePrice, SlashedReason,
    };
    #[cfg(not(feature = "std"))]
    use alloc::vec;
    use frame_support::traits::fungible::InspectHold;
    use frame_support::{StorageDoubleMap, assert_err, assert_ok};
    use sp_core::Pair;
    use sp_domains::{DomainId, EpochIndex, OperatorId, OperatorPair, OperatorRewardSource};
    use sp_runtime::traits::Zero;
    use sp_runtime::{PerThing, Percent};
    use std::collections::BTreeMap;
    use subspace_runtime_primitives::AI3;

    type Balances = pallet_balances::Pallet<Test>;
    type Domains = crate::Pallet<Test>;

    fn unlock_nominator(
        nominators: Vec<(NominatorId<Test>, BalanceOf<Test>)>,
        pending_deposits: Vec<(NominatorId<Test>, BalanceOf<Test>)>,
        withdrawals: Vec<(NominatorId<Test>, Share)>,
        expected_usable_balances: Vec<(NominatorId<Test>, BalanceOf<Test>)>,
        rewards: BalanceOf<Test>,
    ) {
        let domain_id = DomainId::new(0);
        let operator_account = 1;
        let pair = OperatorPair::from_seed(&[0; 32]);
        let minimum_free_balance = 10 * AI3;
        let mut nominators = BTreeMap::from_iter(
            nominators
                .into_iter()
                .map(|(id, balance)| (id, (balance + minimum_free_balance, balance)))
                .collect::<Vec<(NominatorId<Test>, (BalanceOf<Test>, BalanceOf<Test>))>>(),
        );

        for pending_deposit in &pending_deposits {
            let staked_deposit = nominators
                .get(&pending_deposit.0)
                .cloned()
                .unwrap_or((minimum_free_balance, 0));
            let total_balance = staked_deposit.0 + pending_deposit.1;
            nominators.insert(pending_deposit.0, (total_balance, staked_deposit.1));
        }

        let mut ext = new_test_ext();
        ext.execute_with(|| {
            let (operator_free_balance, operator_stake) =
                nominators.remove(&operator_account).unwrap();
            let (operator_id, _) = register_operator(
                domain_id,
                operator_account,
                operator_free_balance,
                operator_stake,
                10 * AI3,
                pair.public(),
                Default::default(),
                BTreeMap::from_iter(nominators.clone()),
            );

            do_finalize_domain_current_epoch::<Test>(domain_id).unwrap();

            // add pending deposits
            for pending_deposit in &pending_deposits {
                do_nominate_operator::<Test>(operator_id, pending_deposit.0, pending_deposit.1)
                    .unwrap();
            }

            for (nominator_id, shares) in withdrawals {
                do_withdraw_stake::<Test>(operator_id, nominator_id, shares).unwrap();
            }

            if !rewards.is_zero() {
                do_reward_operators::<Test>(
                    domain_id,
                    OperatorRewardSource::Dummy,
                    vec![operator_id].into_iter(),
                    rewards,
                )
                .unwrap()
            }

            // de-register operator
            let head_domain_number = HeadDomainNumber::<Test>::get(domain_id);
            do_deregister_operator::<Test>(operator_account, operator_id).unwrap();

            // After de-register both deposit and withdraw will be rejected
            assert_err!(
                do_nominate_operator::<Test>(operator_id, operator_account, AI3),
                TransitionError::OperatorNotRegistered
            );
            assert_err!(
                do_withdraw_stake::<Test>(operator_id, operator_account, 1),
                TransitionError::OperatorNotRegisterdOrDeactivated
            );

            // finalize and add to pending operator unlocks
            do_finalize_domain_current_epoch::<Test>(domain_id).unwrap();

            // Update `HeadDomainNumber` to ensure unlock success
            HeadDomainNumber::<Test>::set(
                domain_id,
                head_domain_number + <Test as crate::Config>::StakeWithdrawalLockingPeriod::get(),
            );

            for (nominator_id, _) in nominators {
                assert_ok!(do_unlock_nominator::<Test>(operator_id, nominator_id));
            }

            assert_ok!(do_unlock_nominator::<Test>(operator_id, operator_account));

            let hold_id = HoldIdentifierWrapper::staking_staked();
            for (nominator_id, mut expected_usable_balance) in expected_usable_balances {
                expected_usable_balance += minimum_free_balance;
                assert_eq!(Deposits::<Test>::get(operator_id, nominator_id), None);
                assert_eq!(Withdrawals::<Test>::get(operator_id, nominator_id), None);
                assert_eq!(
                    Balances::usable_balance(nominator_id),
                    expected_usable_balance
                );
                assert_eq!(
                    Balances::balance_on_hold(&hold_id, &nominator_id),
                    Zero::zero()
                );
            }

            assert_eq!(Operators::<Test>::get(operator_id), None);
            assert_eq!(OperatorIdOwner::<Test>::get(operator_id), None);
            assert!(!Deposits::<Test>::contains_prefix(operator_id));
            assert!(!Withdrawals::<Test>::contains_prefix(operator_id));
        });
    }

    #[test]
    fn unlock_operator_with_no_rewards() {
        unlock_nominator(
            vec![(1, 150 * AI3), (2, 50 * AI3), (3, 10 * AI3)],
            vec![(2, 10 * AI3), (4, 10 * AI3)],
            vec![(1, 20 * AI3), (2, 10 * AI3)],
            vec![(1, 150 * AI3), (2, 60 * AI3), (3, 10 * AI3), (4, 10 * AI3)],
            0,
        );
    }

    #[test]
    fn unlock_operator_with_rewards() {
        unlock_nominator(
            vec![(1, 150 * AI3), (2, 50 * AI3), (3, 10 * AI3)],
            vec![(2, 10 * AI3), (4, 10 * AI3)],
            vec![(1, 20 * AI3), (2, 10 * AI3)],
            vec![
                (1, 164285714285714285665),
                (2, 64761904761904761879),
                (3, 10952380952380952377),
                (4, 10 * AI3),
            ],
            20 * AI3,
        );
    }

    struct FinalizeDomainParams {
        total_deposit: BalanceOf<Test>,
        rewards: BalanceOf<Test>,
        nominators: Vec<(NominatorId<Test>, <Test as Config>::Share)>,
        deposits: Vec<(NominatorId<Test>, BalanceOf<Test>)>,
    }

    fn finalize_domain_epoch(params: FinalizeDomainParams) {
        let domain_id = DomainId::new(0);
        let operator_account = 0;
        let pair = OperatorPair::from_seed(&[0; 32]);
        let FinalizeDomainParams {
            total_deposit,
            rewards,
            nominators,
            deposits,
        } = params;

        let minimum_free_balance = 10 * AI3;
        let mut nominators = BTreeMap::from_iter(
            nominators
                .into_iter()
                .map(|(id, balance)| (id, (balance + minimum_free_balance, balance)))
                .collect::<Vec<(NominatorId<Test>, (BalanceOf<Test>, BalanceOf<Test>))>>(),
        );

        for deposit in &deposits {
            let values = nominators
                .remove(&deposit.0)
                .unwrap_or((minimum_free_balance, 0));
            nominators.insert(deposit.0, (deposit.1 + values.0, values.1));
        }

        let mut ext = new_test_ext();
        ext.execute_with(|| {
            let (operator_free_balance, operator_stake) =
                nominators.remove(&operator_account).unwrap();
            let (operator_id, _) = register_operator(
                domain_id,
                operator_account,
                operator_free_balance,
                operator_stake,
                10 * AI3,
                pair.public(),
                Default::default(),
                BTreeMap::from_iter(nominators),
            );

            do_finalize_domain_current_epoch::<Test>(domain_id).unwrap();

            let mut total_new_deposit = BalanceOf::<Test>::zero();
            for deposit in &deposits {
                do_nominate_operator::<Test>(operator_id, deposit.0, deposit.1).unwrap();
                total_new_deposit += deposit.1;
            }

            if !rewards.is_zero() {
                do_reward_operators::<Test>(
                    domain_id,
                    OperatorRewardSource::Dummy,
                    vec![operator_id].into_iter(),
                    rewards,
                )
                .unwrap();
            }

            do_finalize_domain_current_epoch::<Test>(domain_id).unwrap();
            for deposit in deposits {
                assert!(Deposits::<Test>::contains_key(operator_id, deposit.0));
                assert!(DepositOnHold::<Test>::contains_key((
                    operator_id,
                    deposit.0
                )));
            }

            // should also store the previous epoch details in-block
            let total_stake = STORAGE_FEE_RESERVE.left_from_one() * total_deposit;
            let election_params = LastEpochStakingDistribution::<Test>::get(domain_id).unwrap();
            assert_eq!(
                election_params.operators,
                BTreeMap::from_iter(vec![(operator_id, total_stake)])
            );
            assert_eq!(election_params.total_domain_stake, total_stake);

            let total_updated_stake = total_deposit + total_new_deposit + rewards;
            let operator = Operators::<Test>::get(operator_id).unwrap();
            assert_eq!(
                operator.current_total_stake + operator.total_storage_fee_deposit,
                total_updated_stake
            );

            let domain_stake_summary = DomainStakingSummary::<Test>::get(domain_id).unwrap();
            assert_eq!(
                domain_stake_summary.current_total_stake,
                total_updated_stake - operator.total_storage_fee_deposit
            );
            // epoch should be 3 since we did 3 epoch transitions
            assert_eq!(domain_stake_summary.current_epoch_index, 3);
        });
    }

    #[test]
    fn finalize_domain_epoch_no_rewards() {
        finalize_domain_epoch(FinalizeDomainParams {
            total_deposit: 210 * AI3,
            rewards: 0,
            nominators: vec![(0, 150 * AI3), (1, 50 * AI3), (2, 10 * AI3)],
            deposits: vec![(1, 50 * AI3), (3, 10 * AI3)],
        })
    }

    #[test]
    fn finalize_domain_epoch_with_rewards() {
        finalize_domain_epoch(FinalizeDomainParams {
            total_deposit: 210 * AI3,
            rewards: 20 * AI3,
            nominators: vec![(0, 150 * AI3), (1, 50 * AI3), (2, 10 * AI3)],
            deposits: vec![(1, 50 * AI3), (3, 10 * AI3)],
        })
    }

    #[test]
    fn operator_tax_and_staking() {
        let domain_id = DomainId::new(0);
        let operator_account = 1;
        let pair = OperatorPair::from_seed(&[0; 32]);
        let operator_rewards = 10 * AI3;
        let mut nominators =
            BTreeMap::from_iter(vec![(1, (110 * AI3, 100 * AI3)), (2, (60 * AI3, 50 * AI3))]);

        let mut ext = new_test_ext();
        ext.execute_with(|| {
            let (operator_free_balance, operator_stake) =
                nominators.remove(&operator_account).unwrap();
            let (operator_id, _) = register_operator(
                domain_id,
                operator_account,
                operator_free_balance,
                operator_stake,
                10 * AI3,
                pair.public(),
                Default::default(),
                BTreeMap::from_iter(nominators),
            );

            do_finalize_domain_current_epoch::<Test>(domain_id).unwrap();

            // 10% tax
            let nomination_tax = Percent::from_parts(10);
            let mut operator = Operators::<Test>::get(operator_id).unwrap();
            let pre_total_stake = operator.current_total_stake;
            let pre_storage_fund_deposit = operator.total_storage_fee_deposit;
            operator.nomination_tax = nomination_tax;
            Operators::<Test>::insert(operator_id, operator);
            let expected_operator_tax = nomination_tax.mul_ceil(operator_rewards);

            do_reward_operators::<Test>(
                domain_id,
                OperatorRewardSource::Dummy,
                vec![operator_id].into_iter(),
                operator_rewards,
            )
            .unwrap();

            operator_take_reward_tax_and_stake::<Test>(domain_id).unwrap();
            let operator = Operators::<Test>::get(operator_id).unwrap();
            let new_storage_fund_deposit =
                operator.total_storage_fee_deposit - pre_storage_fund_deposit;
            assert_eq!(
                operator.current_total_stake - pre_total_stake,
                (10 * AI3 - expected_operator_tax)
            );

            let staking_deposit = Deposits::<Test>::get(operator_id, operator_account)
                .unwrap()
                .pending
                .unwrap()
                .amount;
            assert_eq!(
                staking_deposit + new_storage_fund_deposit,
                expected_operator_tax
            );
            assert_eq!(
                staking_deposit,
                STORAGE_FEE_RESERVE.left_from_one() * expected_operator_tax
            );
            assert_eq!(
                new_storage_fund_deposit,
                STORAGE_FEE_RESERVE * expected_operator_tax
            );
            let domain_stake_summary = DomainStakingSummary::<Test>::get(domain_id).unwrap();
            assert!(domain_stake_summary.current_epoch_rewards.is_empty())
        });
    }

    fn mark_operator_as_invalid_bundle_author(domain_id: DomainId, operator_id: OperatorId) {
        let mut invalid_bundle_authors_in_epoch = InvalidBundleAuthors::<Test>::get(domain_id);
        let mut stake_summary = DomainStakingSummary::<Test>::get(domain_id)
            .ok_or(Error::DomainNotInitialized)
            .unwrap();

        crate::staking::mark_invalid_bundle_author::<Test>(
            operator_id,
            Default::default(),
            &mut stake_summary,
            &mut invalid_bundle_authors_in_epoch,
        )
        .unwrap();

        DomainStakingSummary::<Test>::insert(domain_id, stake_summary);
        InvalidBundleAuthors::<Test>::insert(domain_id, invalid_bundle_authors_in_epoch);
    }

    fn operator_share_price_exists(
        domain_id: DomainId,
        operators: Vec<OperatorId>,
        epoch_index: EpochIndex,
    ) {
        let domain_epoch: DomainEpoch = (domain_id, epoch_index).into();
        for operator_id in operators {
            assert!(OperatorEpochSharePrice::<Test>::contains_key(
                operator_id,
                domain_epoch
            ));
        }
    }

    fn operator_share_price_does_not_exist(
        domain_id: DomainId,
        operators: Vec<OperatorId>,
        epoch_index: EpochIndex,
    ) {
        let domain_epoch: DomainEpoch = (domain_id, epoch_index).into();
        for operator_id in operators {
            assert!(!OperatorEpochSharePrice::<Test>::contains_key(
                operator_id,
                domain_epoch
            ));
        }
    }

    #[test]
    fn operator_share_prices() {
        let domain_id = DomainId::new(0);
        let operators = vec![
            (0, OperatorPair::from_seed(&[0; 32])),
            (1, OperatorPair::from_seed(&[1; 32])),
            (2, OperatorPair::from_seed(&[2; 32])),
            (3, OperatorPair::from_seed(&[3; 32])),
        ];

        let mut ext = new_test_ext();
        let mut operator_id_map = BTreeMap::new();
        ext.execute_with(|| {
            for (operator_account, pair) in operators {
                let (operator_id, _) = register_operator(
                    domain_id,
                    operator_account,
                    200 * AI3,
                    100 * AI3,
                    10 * AI3,
                    pair.public(),
                    Percent::from_parts(10),
                    BTreeMap::default(),
                );

                operator_id_map.insert(operator_account, operator_id);
            }

            let get_current_epoch = || {
                let stake_summary = DomainStakingSummary::<Test>::get(domain_id).unwrap();
                stake_summary.current_epoch_index
            };

            assert_eq!(get_current_epoch(), 1);
            do_finalize_domain_current_epoch::<Test>(domain_id).unwrap();
            assert_eq!(get_current_epoch(), 2);

            // reward operators in the epoch 2
            do_reward_operators::<Test>(
                domain_id,
                OperatorRewardSource::XDMProtocolFees,
                vec![0, 2, 3].into_iter(),
                10 * AI3,
            )
            .unwrap();
            do_finalize_domain_current_epoch::<Test>(domain_id).unwrap();
            operator_share_price_exists(domain_id, vec![0, 2, 3], 2);
            // operator 1 did not receive any rewards nor has any deposits or withdrawals
            operator_share_price_does_not_exist(domain_id, vec![1], 2);
            assert_eq!(get_current_epoch(), 3);

            // mark operator 1 as deactivated, 2 as de-registered, and 3 as Invalid Bundle author
            // they will still receive rewards in epoch 3
            // so they should have share price set as well

            // reward operators in the epoch 3
            do_reward_operators::<Test>(
                domain_id,
                OperatorRewardSource::XDMProtocolFees,
                vec![1, 2, 3].into_iter(),
                10 * AI3,
            )
            .unwrap();

            // deactivate operator 1
            let res = Domains::deactivate_operator(RuntimeOrigin::root(), 1);
            assert_ok!(res);

            // de-register operator 2
            let res = Domains::deregister_operator(RuntimeOrigin::signed(2), 2);
            assert_ok!(res);

            // mark operator 3 as Invalid bundle author
            mark_operator_as_invalid_bundle_author(domain_id, 3);

            // finalize epoch 3
            do_finalize_domain_current_epoch::<Test>(domain_id).unwrap();

            // operator 1, 2, 3 should have share price
            // 1 received epoch rewards and still part of next operators
            // 2, 3 not part of next operators, but they got rewards so they
            // should have the epoch rewards
            operator_share_price_exists(domain_id, vec![1, 2, 3], 3);

            // operator 0 did not receive any rewards nor any deposits or withdrawals
            // so no share price
            operator_share_price_does_not_exist(domain_id, vec![0], 3);

            assert_eq!(get_current_epoch(), 4);
        })
    }

    #[test]
    fn slash_operator_with_underflow() {
        let domain_id = DomainId::new(0);
        let operator_account = 1;
        let pair = OperatorPair::from_seed(&[0; 32]);
        let nominator_account = 2;
        let mut ext = new_test_ext();
        ext.execute_with(|| {
            let (operator_id, _) = register_operator(
                domain_id,
                operator_account,
                600 * AI3, // operator free balance
                483 * AI3, // operator stake
                10 * AI3,  // min nominator stake
                pair.public(),
                Percent::from_percent(60),
                BTreeMap::from_iter([(2, (22 * AI3, 0))]),
            );
            do_finalize_domain_current_epoch::<Test>(domain_id).unwrap();
            do_reward_operators::<Test>(
                domain_id,
                OperatorRewardSource::Dummy,
                vec![operator_id].into_iter(),
                20 * AI3,
            )
            .unwrap();
            do_finalize_domain_current_epoch::<Test>(domain_id).unwrap();
            do_nominate_operator::<Test>(operator_id, nominator_account, 21 * AI3).unwrap();
            do_finalize_domain_current_epoch::<Test>(domain_id).unwrap();
            do_mark_operators_as_slashed::<Test>(
                vec![operator_id],
                SlashedReason::InvalidBundle(0),
            )
            .unwrap();
            do_finalize_domain_current_epoch::<Test>(domain_id).unwrap();
            do_slash_operator::<Test>(domain_id, MAX_NOMINATORS_TO_SLASH).unwrap();
        });
    }

    /// The operator is cleaned up when only pending deposits are left for the next slash batch.
    #[test]
    fn slash_batch_with_only_pending_deposits_left() {
        use crate::pallet::PendingSlashes;
        use frame_support::traits::fungible::Mutate;

        let domain_id = DomainId::new(0);
        let operator_account = 1;
        let pair = OperatorPair::from_seed(&[0; 32]);
        new_test_ext().execute_with(|| {
            let (operator_id, _) = register_operator(
                domain_id,
                operator_account,
                250 * AI3,
                200 * AI3,
                AI3,
                pair.public(),
                Default::default(),
                BTreeMap::new(),
            );
            do_finalize_domain_current_epoch::<Test>(domain_id).unwrap();

            // The owner holds every share, so the second batch only has pending deposits.
            let nominators = 2..(MAX_NOMINATORS_TO_SLASH as u128 + 3);
            for nominator in nominators.clone() {
                Balances::set_balance(&nominator, 150 * AI3);
                do_nominate_operator::<Test>(operator_id, nominator, 10 * AI3).unwrap();
            }

            do_mark_operators_as_slashed::<Test>(
                vec![operator_id],
                SlashedReason::InvalidBundle(1),
            )
            .unwrap();
            assert_ok!(do_slash_operator::<Test>(
                domain_id,
                MAX_NOMINATORS_TO_SLASH
            ));
            assert!(
                Operators::<Test>::get(operator_id)
                    .unwrap()
                    .current_total_shares
                    .is_zero()
            );
            assert_ok!(do_slash_operator::<Test>(
                domain_id,
                MAX_NOMINATORS_TO_SLASH
            ));

            assert_eq!(PendingSlashes::<Test>::get(domain_id), None);
            assert_eq!(Operators::<Test>::get(operator_id), None);
            let hold_id = HoldIdentifierWrapper::staking_staked();
            for nominator in nominators {
                assert_eq!(
                    Balances::balance_on_hold(&hold_id, &nominator),
                    Zero::zero()
                );
                assert_eq!(Balances::usable_balance(nominator), 150 * AI3);
            }
        });
    }

    /// The staked hold is shared by every operator a nominator stakes with, so a slash moves at most the
    /// slashed operator's own hold entry.
    #[test]
    fn slash_only_moves_the_hold_of_the_slashed_operator() {
        use frame_support::traits::fungible::{Mutate, MutateHold};
        use frame_support::traits::tokens::Precision;

        let domain_id = DomainId::new(0);
        let slashed_operator_account = 1;
        let other_operator_account = 3;
        let nominator_account = 2;
        let pair = OperatorPair::from_seed(&[0; 32]);
        new_test_ext().execute_with(|| {
            let (slashed_operator_id, _) = register_operator(
                domain_id,
                slashed_operator_account,
                250 * AI3,
                200 * AI3,
                AI3,
                pair.public(),
                Default::default(),
                BTreeMap::new(),
            );
            let (other_operator_id, _) = register_operator(
                domain_id,
                other_operator_account,
                250 * AI3,
                200 * AI3,
                AI3,
                pair.public(),
                Default::default(),
                BTreeMap::new(),
            );
            Balances::set_balance(&nominator_account, 100 * AI3);
            do_finalize_domain_current_epoch::<Test>(domain_id).unwrap();
            do_nominate_operator::<Test>(other_operator_id, nominator_account, 50 * AI3).unwrap();
            do_finalize_domain_current_epoch::<Test>(domain_id).unwrap();
            do_nominate_operator::<Test>(slashed_operator_id, nominator_account, 5 * AI3).unwrap();

            // A hold that is already smaller than the pending deposit.
            let hold_id = HoldIdentifierWrapper::staking_staked();
            let pending_deposit =
                DepositOnHold::<Test>::take((slashed_operator_id, nominator_account));
            Balances::release(
                &hold_id,
                &nominator_account,
                pending_deposit,
                Precision::Exact,
            )
            .unwrap();
            let other_operator_hold =
                DepositOnHold::<Test>::get((other_operator_id, nominator_account));
            assert_eq!(
                Balances::balance_on_hold(&hold_id, &nominator_account),
                other_operator_hold
            );

            do_mark_operators_as_slashed::<Test>(
                vec![slashed_operator_id],
                SlashedReason::InvalidBundle(1),
            )
            .unwrap();
            assert_ok!(do_slash_operator::<Test>(
                domain_id,
                MAX_NOMINATORS_TO_SLASH
            ));

            assert_eq!(
                Balances::balance_on_hold(&hold_id, &nominator_account),
                other_operator_hold
            );
        });
    }
}
