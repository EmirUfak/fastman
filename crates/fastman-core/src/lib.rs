//! Fastman domain, portable local storage, and asynchronous HTTP execution.
//! The core crate has no dependency on GPUI and can be tested headlessly.

pub mod assertions;
pub mod captures;
pub mod chain_runner;
pub mod chain_runtime;
pub mod curl;
pub mod export;
mod format_support;
pub mod http;
pub mod import;
pub mod model;
pub mod openapi;
pub mod portable;
pub mod protocols;
pub mod secrets;
pub mod security;
pub mod storage;
pub mod template;
mod upload;

pub use assertions::{AssertionError, AssertionFailure, evaluate_assertions};
pub use captures::{CaptureError, CaptureFailure, CapturedValue, capture_step_response};
pub use chain_runner::{
    ChainExecutionError, ChainFailure, ChainResponsePreview, ChainRunOptions, ChainStepOutcome,
    ChainStepReport, run_chain, run_chain_with_report, validate_chain_inputs, validate_chain_run,
};
pub use chain_runtime::{ChainRunContext, ChainRunError};
pub use http::{HttpEngine, HttpError, HttpResponse};
pub use model::{
    ApiRequest, AssertionRule, Auth, CHAIN_SCHEMA_VERSION, CaptureRule, CaptureSource,
    ChainCondition, ChainInput, ChainInputTarget, ChainStep, Collection, Environment, Folder,
    HttpBody, JsonValueType, KeyValue, MultipartPart, MultipartValue, NumericComparison, Project,
    RequestChain, RequestProtocol, SecretRef, UploadFile,
};
pub use protocols::{
    ProtocolError, ProtocolLimits, SseEvent, SseOptions, SseSession, SseSessionEvent,
    SseWaitOutcome, WsEvent, WsOptions, WsSession, WsWaitOutcome, redact_secrets,
};
pub use secrets::{
    MemorySecretStore, OsSecretStore, ResolvedVariables, SecretChangePlan, SecretStore,
    SecretStoreError,
};
pub use storage::{ProjectStore, Workspace};
