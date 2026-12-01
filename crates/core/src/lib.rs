mod blueprint;
mod crypto;
mod record;
mod registry;
mod worker;

pub use blueprint::{Blueprint, ListenRequest, WorkerSubscription};
pub use crypto::{MasterKey, generate_key};
pub use registry::{Created, Delivery, DeliveryHeaders, DeliveryTarget, Registry};
pub use worker::WorkerQueue;

pub const MAX_BODY: usize = 256 * 1024;
pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("{0}")]
    Invalid(&'static str),
    #[error("listener not found")]
    NotFound,
    #[error("listener is no longer active")]
    Gone,
    #[error("signature verification failed")]
    Unauthorized,
    #[error("worker credential rejected")]
    WorkerUnauthorized,
    #[error("claim is not current")]
    InvalidClaim,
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
