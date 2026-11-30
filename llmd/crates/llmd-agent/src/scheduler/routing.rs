//! Disabled local typed route handoff. This is not an execution authority.
use crate::v2::{AuthorizedIntent, ModuleV2, OutputSinkV2};
use crate::BoxFuture;
use llmd_protocol::{v2 as w, ErrorCode};

/// Locally selected module and exact operation kind. No module invocation is
/// possible through this seam until D00 reviews and replaces the disabled gate.
/// The future enabled route must derive typed input from the exact intent, not
/// from an independently supplied operation or model-selected executable.
pub struct DisabledRoute<M: ModuleV2> {
    _module: M,
    kind: w::OperationKind,
}

impl<M: ModuleV2> DisabledRoute<M> {
    pub fn new(module: M, kind: w::OperationKind) -> Self {
        Self {
            _module: module,
            kind,
        }
    }

    pub fn execute<'a>(
        &'a self,
        intent: &'a AuthorizedIntent<'a>,
        _output: &'a dyn OutputSinkV2,
    ) -> BoxFuture<'a, M::Output> {
        Box::pin(async move {
            intent.checkpoint()?;
            if intent.job().request.operation.kind() != self.kind {
                return Err(ErrorCode::Conflict.into());
            }
            Err(ErrorCode::Forbidden.into())
        })
    }
}

/// Exact finite, read-only operation selected by trusted local composition.
/// This is not a grant: the scheduler must acquire a fresh AuthorizedIntent
/// through its normal policy/store path. No wire path selects a module.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StatInput {
    pub root: llmd_protocol::RequestId,
    pub path: String,
}

pub struct FixedStatRoute<'a> {
    exact: w::Operation,
    module: &'a dyn ModuleV2<Input = StatInput, Output = w::OperationResult>,
}

impl<'a> FixedStatRoute<'a> {
    pub fn new(
        input: StatInput,
        module: &'a dyn ModuleV2<Input = StatInput, Output = w::OperationResult>,
    ) -> llmd_protocol::Result<Self> {
        use w::Wire;
        let exact = w::Operation::FilesStat {
            root: input.root,
            path: input.path,
        };
        exact.validate()?;
        Ok(Self { exact, module })
    }

    pub fn matches(&self, op: &w::Operation) -> bool {
        &self.exact == op
    }

    pub fn execute<'b>(
        &'b self,
        intent: &'b AuthorizedIntent<'b>,
        output: &'b dyn OutputSinkV2,
    ) -> BoxFuture<'b, w::OperationResult> {
        Box::pin(async move {
            intent.checkpoint()?;
            let op = &intent.job().request.operation;
            if !self.matches(op) {
                return Err(ErrorCode::Forbidden.into());
            }
            let w::Operation::FilesStat { root, path } = op else {
                return Err(ErrorCode::Forbidden.into());
            };
            let result = self
                .module
                .execute(
                    intent,
                    StatInput {
                        root: root.clone(),
                        path: path.clone(),
                    },
                    output,
                )
                .await?;
            intent.checkpoint()?;
            result.validate_for(op)?;
            Ok(result)
        })
    }
}
