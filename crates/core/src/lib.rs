mod blueprint;
mod crypto;
mod dashboard;
pub mod diagnostic;
mod manifest;
mod outbox;
mod record;
mod registry;
mod signed_json;
mod wake;
mod worker;

pub use blueprint::{Blueprint, ListenRequest, ManualSubscription, WorkerSubscription};
pub use crypto::{MasterKey, generate_key};
pub use dashboard::{ActivityQuery, ConnectionQuery, Dashboard};
pub use manifest::MAX_MANIFEST_BYTES;
pub use outbox::{AttemptResult, SendAttempt};
pub use registry::{Created, Delivery, DeliveryHeaders, DeliveryTarget, OperatorCreated, Registry};
pub use worker::WorkerQueue;

pub const MAX_BODY: usize = 256 * 1024;
pub(crate) const SCHEMA_VERSION: u32 = 5;
pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("{0}")]
    Invalid(&'static str),
    #[error("listener not found")]
    NotFound,
    #[error("listener is no longer active")]
    Gone,
    #[error("wake profile disabled")]
    WakeDisabled,
    #[error("wake profile run budget exhausted")]
    WakeBudgetExhausted,
    #[error("signature verification failed")]
    Unauthorized,
    #[error("blueprint signing credential unavailable")]
    CredentialUnavailable,
    #[error("worker credential rejected")]
    WorkerUnauthorized,
    #[error("claim is not current")]
    InvalidClaim,
    #[error("not authorized to publish to this destination")]
    PublishForbidden,
    #[error("idempotency key already used for a different publication")]
    PublishConflict,
    #[error("outbox queue limit reached")]
    OutboxFull,
    #[error("outbox message not found")]
    MessageNotFound,
    #[error("listener rate limit reached")]
    RateLimited,
    #[error("payload exceeds 256 KiB")]
    TooLarge,
    #[error("registry operation failed")]
    Database(#[from] rusqlite::Error),
    #[error("registry contains invalid data")]
    Corrupt,
    #[error("secure random source unavailable")]
    Random,
}
