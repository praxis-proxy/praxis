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
        #[cfg(feature = "udp-proxy")]
        AnyFilter::Udp(_) => None,
    }
}

/// Branches cannot run these request body stages.
fn branch_contains_stage(filters: &[PipelineFilter]) -> bool {
    filters.iter().any(|filter| {
        filter
            .branches
            .iter()
            .any(|branch| branch.filters.iter().any(|f| stage(f).is_some()) || branch_contains_stage(&branch.filters))
    })
}

/// Positions of the stages that make up a request policy chain.
#[derive(Default)]
struct Stages {
    /// Every resolver position, in chain order.
    resolve: Vec<usize>,
    /// The single, unconditional authorizer.
    authorize: Option<usize>,
}

impl Stages {
    /// Record an ordered stage, rejecting a non-fail-closed or conditional
    /// `Authorize`, or a duplicate `Authorize`.
    fn record(&mut self, index: usize, filter: &PipelineFilter, stage: RequestPolicyStage) -> Result<(), FilterError> {
        if matches!(filter.failure_mode, FailureMode::Open) {
            return Err(format!("request policy stage {stage:?} must fail closed").into());
        }
        match stage {
            RequestPolicyStage::Resolve => {
                self.resolve.push(index);
                Ok(())
            },
            RequestPolicyStage::Authorize => {
                if !filter.conditions.is_empty() {
                    return Err("request policy stage Authorize cannot have request conditions".into());
                }
                if self.authorize.replace(index).is_some() {
                    return Err("request policy chain has multiple Authorize stages".into());
                }
                Ok(())
            },
        }
    }

    /// Return the authorizer position and verify every resolver precedes it.
    fn required(&self) -> Result<usize, FilterError> {
        let Some(authorize) = self.authorize else {
            return Err("request policy chain with a Resolve stage requires an Authorize stage".into());
        };
        if self.resolve.iter().any(|&resolve| resolve >= authorize) {
            return Err("request policy chain must Resolve before Authorize".into());
        }
        Ok(authorize)
    }
}

/// Reject branches that could bypass or repeat a required stage.
fn validate_rejoins(filters: &[PipelineFilter], resolve: &[usize], authorize: usize) -> Result<(), FilterError> {
    for (index, filter) in filters.iter().enumerate() {
        let mut earlier_next_selects_endpoint = false;
        for branch in &filter.branches {
            let skips = match branch.rejoin {
                RejoinTarget::SkipTo(target) => resolve
                    .iter()
                    .chain(std::iter::once(&authorize))
                    .any(|&stage| index < stage && stage < target),
                RejoinTarget::Terminal => {
                    index < authorize
                        && (earlier_next_selects_endpoint || super::branch_selects_endpoint(&branch.filters))
                },
                RejoinTarget::ReEnter(target) => {
                    index >= resolve.first().copied().unwrap_or(authorize) && target <= authorize
                },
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

/// Validate the chain's `Resolve`/`Authorize` stage order.
pub(in crate::pipeline) fn validate(filters: &[PipelineFilter]) -> Result<(), FilterError> {
    if branch_contains_stage(filters) {
        return Err("request policy stages must run in the main chain, not in a branch".into());
    }
    if !filters.iter().any(|filter| stage(filter).is_some()) {
        return Ok(());
    }
    let mut stages = Stages::default();
    for (index, filter) in filters.iter().enumerate() {
        if let Some(stage) = stage(filter) {
            stages.record(index, filter, stage)?;
        }
    }
    let authorize = stages.required()?;
    validate_rejoins(filters, &stages.resolve, authorize)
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
    fn allows_one_or_more_conditional_resolvers_before_an_unconditional_authorize() -> Result<(), FilterError> {
        use RequestPolicyStage::{Authorize, Resolve};
        let mut filters = chain(&[Resolve, Resolve, Authorize]);
        for (filter, host) in filters.iter_mut().take(2).zip(["weather.test", "calendar.test"]) {
            filter.conditions = serde_yaml::from_str(&format!("- when: {{headers: {{host: {host}}}}}\n"))?;
        }
        validate(&filters)
    }

    #[test]
    fn allows_an_authorize_stage_with_no_resolver() -> Result<(), FilterError> {
        validate(&chain(&[RequestPolicyStage::Authorize]))
    }

    #[test]
    fn rejects_missing_ambiguous_and_reordered_stages() {
        use RequestPolicyStage::{Authorize, Resolve};
        for (stages, message) in [
            (&[Resolve][..], "requires an Authorize"),
            (&[Authorize, Authorize], "multiple Authorize"),
            (&[Authorize, Resolve], "chain must Resolve before Authorize"),
        ] {
            let result = validate(&chain(stages));
            assert!(
                matches!(&result, Err(error) if error.to_string().contains(message)),
                "{stages:?}: {result:?}"
            );
        }
    }

    #[test]
    fn rejects_a_branch_that_jumps_over_authorize() -> Result<(), FilterError> {
        use RequestPolicyStage::{Authorize, Resolve};

        use super::super::super::branch::ResolvedBranch;
        let mut filters = chain(&[Resolve, Authorize]);
        filters.push(crate::pipeline::test_filters::noop_filter("upstream"));
        let resolve = filters.first_mut().ok_or("test chain has no resolver")?;
        resolve.branches.push(ResolvedBranch {
            name: "avoid-authz".into(),
            condition: None,
            filters: vec![],
            max_iterations: None,
            rejoin: RejoinTarget::SkipTo(2),
        });
        let result = validate(&filters);
        assert!(
            matches!(&result, Err(error) if error.to_string().contains("avoid-authz")),
            "{result:?}"
        );
        Ok(())
    }

    #[test]
    fn rejects_a_conditional_or_open_authorize() -> Result<(), FilterError> {
        let mut conditional = chain(&[RequestPolicyStage::Authorize]);
        let filter = conditional.first_mut().ok_or("test chain has no authorize stage")?;
        filter.conditions = serde_yaml::from_str("- when: {headers: {host: weather.test}}\n")?;
        let result = validate(&conditional);
        assert!(
            matches!(&result, Err(error) if error.to_string().contains("cannot have request conditions")),
            "{result:?}"
        );

        let mut open = chain(&[RequestPolicyStage::Authorize]);
        let filter = open.first_mut().ok_or("test chain has no authorize stage")?;
        filter.failure_mode = FailureMode::Open;
        let result = validate(&open);
        assert!(
            matches!(&result, Err(error) if error.to_string().contains("must fail closed")),
            "{result:?}"
        );
        Ok(())
    }
}
