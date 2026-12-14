// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Ordering rules for explicit request policy stages.

use praxis_core::config::FailureMode;

use super::super::{branch::RejoinTarget, filter::PipelineFilter};
use crate::{FilterError, RequestPolicyStage, any_filter::AnyFilter};

/// Return the configured request stage, if this is an HTTP participant.
fn stage(filter: &PipelineFilter) -> Option<RequestPolicyStage> {
    match &filter.filter {
        AnyFilter::Http(http) => http.request_policy_stage(),
        AnyFilter::Tcp(_) => None,
    }
}

/// Distinguish split policy from an ordinary, unpaired authenticator.
fn explicit_stage(filter: &PipelineFilter) -> bool {
    matches!(
        stage(filter),
        Some(RequestPolicyStage::Resolve | RequestPolicyStage::Authorize | RequestPolicyStage::Dispatch)
    )
}

/// Branches cannot run these request body stages.
fn branch_contains_stage(filters: &[PipelineFilter]) -> bool {
    filters.iter().any(|filter| {
        filter
            .branches
            .iter()
            .any(|branch| branch.filters.iter().any(explicit_stage) || branch_contains_stage(&branch.filters))
    })
}

/// Positions of the stages that make up a split policy chain.
#[derive(Default)]
struct Stages {
    /// The single endpoint authenticator.
    authenticate: Option<usize>,
    /// The first and last alternative resolver positions.
    resolve: Option<(usize, usize)>,
    /// The single authorizer.
    authorize: Option<usize>,
    /// The single dispatcher.
    dispatch: Option<usize>,
}

impl Stages {
    /// Record an ordered stage, rejecting duplicate or optional guards.
    fn record(&mut self, index: usize, filter: &PipelineFilter, stage: RequestPolicyStage) -> Result<(), FilterError> {
        use RequestPolicyStage::{Authenticate, Authorize, Dispatch, Resolve};
        if matches!(filter.failure_mode, FailureMode::Open) {
            return Err(format!("request policy stage {stage:?} must fail closed").into());
        }
        let slot = match stage {
            Authenticate => &mut self.authenticate,
            Authorize => &mut self.authorize,
            Dispatch => &mut self.dispatch,
            Resolve => {
                self.resolve.get_or_insert((index, index)).1 = index;
                return Ok(());
            },
        };
        if !filter.conditions.is_empty() {
            return Err(format!("request policy stage {stage:?} cannot have request conditions").into());
        }
        if slot.replace(index).is_some() {
            return Err(format!("request policy chain has multiple {stage:?} stages").into());
        }
        Ok(())
    }

    /// Return the required stages and verify their relative order.
    fn required(&self) -> Result<(usize, usize, Option<usize>), FilterError> {
        let (Some(authenticate), Some(authorize)) = (self.authenticate, self.authorize) else {
            return Err("request policy chain requires one Authenticate stage and one Authorize stage".into());
        };
        if authenticate >= authorize {
            return Err("request policy chain must Authenticate before Authorize".into());
        }
        match (self.resolve, self.dispatch) {
            (Some(_), None) => return Err("request policy chain with Resolve requires a Dispatch stage".into()),
            (None, Some(_)) => return Err("request policy chain with Dispatch requires a Resolve stage".into()),
            (Some((first, last)), Some(dispatch))
                if !(authenticate < first && last < authorize && authorize < dispatch) =>
            {
                return Err("request policy chain order must be Authenticate, Resolve, Authorize, Dispatch".into());
            },
            _ => {},
        }
        Ok((authenticate, authorize, self.dispatch))
    }
}

/// Reject branches that could bypass or repeat a required stage.
fn validate_rejoins(
    filters: &[PipelineFilter],
    authenticate: usize,
    authorize: usize,
    dispatch: Option<usize>,
) -> Result<(), FilterError> {
    let required = [Some(authenticate), Some(authorize), dispatch];
    let last_stage = dispatch.unwrap_or(authorize);
    for (index, filter) in filters.iter().enumerate() {
        let mut earlier_next_selects_endpoint = false;
        for branch in &filter.branches {
            let skips = match branch.rejoin {
                RejoinTarget::SkipTo(target) => required.iter().flatten().any(|&stage| index < stage && stage < target),
                RejoinTarget::Terminal => {
                    index < last_stage
                        && (earlier_next_selects_endpoint || super::branch_selects_endpoint(&branch.filters))
                },
                RejoinTarget::ReEnter(target) => index >= authenticate && target <= last_stage,
                RejoinTarget::Next => {
                    earlier_next_selects_endpoint |= super::branch_selects_endpoint(&branch.filters);
                    false
                },
            };
            if skips {
                return Err(format!(
                    "branch '{}' can bypass or repeat a required request policy stage",
                    branch.name
                )
                .into());
            }
        }
    }
    Ok(())
}

/// Validate the chain and return the authenticator that must publish its identity.
pub(in crate::pipeline) fn validate(filters: &[PipelineFilter]) -> Result<Option<usize>, FilterError> {
    if branch_contains_stage(filters) {
        return Err("request policy stages must run in the main chain, not in a branch".into());
    }
    if !filters.iter().any(explicit_stage) {
        return Ok(None);
    }
    let mut stages = Stages::default();
    for (index, filter) in filters.iter().enumerate() {
        if let Some(stage) = stage(filter) {
            stages.record(index, filter, stage)?;
        }
    }
    let (authenticate, authorize, dispatch) = stages.required()?;
    validate_rejoins(filters, authenticate, authorize, dispatch)?;
    Ok(Some(authenticate))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{FilterAction, HttpFilter, HttpFilterContext};

    struct Stage(RequestPolicyStage);

    #[async_trait::async_trait]
    impl HttpFilter for Stage {
        fn name(&self) -> &'static str {
            "test-stage"
        }

        fn request_policy_stage(&self) -> Option<RequestPolicyStage> {
            Some(self.0)
        }

        async fn on_request(&self, _ctx: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
            Ok(FilterAction::Continue)
        }
    }

    fn chain(stages: &[RequestPolicyStage]) -> Vec<PipelineFilter> {
        stages
            .iter()
            .enumerate()
            .map(|(index, &stage)| PipelineFilter::new(index, AnyFilter::Http(Box::new(Stage(stage))), vec![], vec![]))
            .collect()
    }

    #[test]
    fn split_request_policy_allows_conditional_resolvers() -> Result<(), FilterError> {
        use RequestPolicyStage::{Authenticate, Authorize, Dispatch, Resolve};
        let mut filters = chain(&[Authenticate, Resolve, Resolve, Authorize, Dispatch]);
        for (filter, host) in filters.iter_mut().skip(1).zip(["weather.test", "calendar.test"]) {
            filter.conditions = serde_yaml::from_str(&format!("- when: {{headers: {{host: {host}}}}}\n"))?;
        }
        assert_eq!(validate(&filters)?, Some(0));
        Ok(())
    }

    #[test]
    fn split_request_policy_rejects_missing_ambiguous_and_reordered_stages() {
        use RequestPolicyStage::{Authenticate, Authorize, Dispatch, Resolve};
        for (stages, message) in [
            (&[Resolve, Authorize, Dispatch][..], "requires one Authenticate"),
            (
                &[Authenticate, Authenticate, Resolve, Authorize, Dispatch],
                "multiple Authenticate",
            ),
            (&[Authenticate, Resolve, Dispatch, Authorize], "chain order"),
            (&[Authenticate, Resolve, Authorize], "requires a Dispatch"),
            (&[Authenticate, Authorize, Dispatch], "requires a Resolve"),
        ] {
            let result = validate(&chain(stages));
            assert!(
                matches!(&result, Err(error) if error.to_string().contains(message)),
                "{stages:?}: {result:?}"
            );
        }
    }

    #[test]
    fn split_request_policy_rejects_a_branch_that_jumps_over_authorize() -> Result<(), FilterError> {
        use RequestPolicyStage::{Authenticate, Authorize, Dispatch, Resolve};

        use super::super::super::branch::ResolvedBranch;
        let mut filters = chain(&[Authenticate, Resolve, Authorize, Dispatch]);
        let resolve = filters.get_mut(1).ok_or("test chain has no resolver")?;
        resolve.branches.push(ResolvedBranch {
            name: "avoid-authz".into(),
            condition: None,
            filters: vec![],
            max_iterations: None,
            rejoin: RejoinTarget::SkipTo(3),
        });
        let result = validate(&filters);
        assert!(
            matches!(&result, Err(error) if error.to_string().contains("avoid-authz")),
            "{result:?}"
        );
        Ok(())
    }

    #[test]
    fn split_request_policy_rejects_skippable_authorization_and_dispatch() -> Result<(), FilterError> {
        use RequestPolicyStage::{Authenticate, Authorize, Dispatch, Resolve};
        for index in [2, 3] {
            let mut filters = chain(&[Authenticate, Resolve, Authorize, Dispatch]);
            let filter = filters.get_mut(index).ok_or("test chain has no guard stage")?;
            filter.conditions = serde_yaml::from_str("- when: {headers: {host: weather.test}}\n")?;
            let result = validate(&filters);
            assert!(
                matches!(&result, Err(error) if error.to_string().contains("cannot have request conditions")),
                "{result:?}"
            );
        }
        Ok(())
    }
}
