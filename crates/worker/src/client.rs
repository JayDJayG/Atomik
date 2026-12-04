use std::{net::SocketAddr, time::Duration};

use bytes::Bytes;
use http::{HeaderValue, Request, StatusCode, header};
use http_body_util::{BodyExt, Full, Limited};
use hyper_util::{
    client::legacy::{Client, connect::HttpConnector},
    rt::TokioExecutor,
};
use serde::Serialize;
use tokio::time::timeout;

use crate::{
    AckRequest, Claim, ClaimRequest, MAX_LEASE_SECONDS, MAX_WAIT_MS, PublishReceipt,
    PublishRequest, RECORD_VERSION, ReplyRequest,
};

#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    #[error("{0}")]
    Invalid(&'static str),
    #[error("worker credential rejected")]
    Unauthorized,
    #[error("worker has no publish grant for this destination")]
    PublishForbidden,
    #[error("idempotency key already used for a different publication")]
    PublishConflict,
    #[error("lease is no longer valid")]
    LeaseLost,
    #[error("worker service returned HTTP {0}")]
    Status(StatusCode),
    #[error("worker service timed out")]
    Timeout,
    #[error("worker service connection failed")]
    Transport(#[from] hyper_util::client::legacy::Error),
    #[error("invalid worker service response")]
    Json(#[from] serde_json::Error),
}

/// Needs only the loopback worker port and the operator-issued consumer token.
#[derive(Clone)]
pub struct WorkerClient {
    addr: SocketAddr,
    authorization: HeaderValue,
    http: Client<HttpConnector, Full<Bytes>>,
}

impl WorkerClient {
    pub fn new(addr: SocketAddr, token: &str) -> Result<Self, ClientError> {
        if !addr.ip().is_loopback() || addr.port() == 0 {
            return Err(ClientError::Invalid(
                "worker address must be a loopback socket",
            ));
        }
        if !token
            .strip_prefix("wrk_")
            .is_some_and(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            return Err(ClientError::Invalid(
                "expected an operator-issued worker token",
            ));
        }
        let mut authorization = HeaderValue::from_str(&format!("Bearer {token}"))
            .map_err(|_| ClientError::Invalid("invalid token"))?;
        authorization.set_sensitive(true);
        Ok(Self {
            addr,
            authorization,
            http: Client::builder(TokioExecutor::new()).build_http(),
        })
    }

    async fn post(
        &self,
        path: &str,
        body: &impl Serialize,
        wait_ms: u32,
    ) -> Result<(StatusCode, Bytes), ClientError> {
        let request = Request::post(format!("http://{}{path}", self.addr))
            .header(header::AUTHORIZATION, self.authorization.clone())
            .header(header::CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(serde_json::to_vec(body)?)))
            .map_err(|_| ClientError::Invalid("invalid worker request"))?;
        self.send(request, wait_ms).await
    }

    async fn send(
        &self,
        request: Request<Full<Bytes>>,
        wait_ms: u32,
    ) -> Result<(StatusCode, Bytes), ClientError> {
        timeout(Duration::from_millis(u64::from(wait_ms) + 5000), async {
            let response = self.http.request(request).await?;
            let status = response.status();
            if status == StatusCode::UNAUTHORIZED {
                return Err(ClientError::Unauthorized);
            }
            if status == StatusCode::FORBIDDEN {
                return Err(ClientError::PublishForbidden);
            }
            if !status.is_success() && status != StatusCode::CONFLICT {
                return Err(ClientError::Status(status));
            }
            let bytes = Limited::new(response.into_body(), 64 * 1024)
                .collect()
                .await
                .map_err(|_| ClientError::Invalid("incomplete or oversized response"))?
                .to_bytes();
            if status == StatusCode::CONFLICT {
                let info: serde_json::Value = serde_json::from_slice(&bytes)?;
                return Err(if info["code"] == "publish_conflict" {
                    ClientError::PublishConflict
                } else {
                    ClientError::LeaseLost
                });
            }
            Ok((status, bytes))
        })
        .await
        .map_err(|_| ClientError::Timeout)?
    }

    /// Wait up to `wait_ms` (zero to try once). A lease does not authorize an external action.
    pub async fn wait_and_claim(
        &self,
        lease_seconds: u32,
        wait_ms: u32,
    ) -> Result<Option<Claim>, ClientError> {
        self.claim_at("/v1/claims", lease_seconds, wait_ms).await
    }

    /// Unlike ordinary claims, this will never lease an application worker's job.
    pub async fn claim_wake(
        &self,
        lease_seconds: u32,
        wait_ms: u32,
    ) -> Result<Option<Claim>, ClientError> {
        self.claim_at("/v1/wakes/claims", lease_seconds, wait_ms)
            .await
    }

    /// Request a single tool-free launch. Never retry a run on AlreadyIssued.
    pub async fn begin_wake(&self, event_id: &str) -> Result<crate::WakePermit, ClientError> {
        if !event_id.strip_prefix("evt_").is_some_and(|s| {
            s.len() == 20
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        }) {
            return Err(ClientError::Invalid("invalid event ID"));
        }
        let (status, body) = self
            .post(&format!("/v1/wakes/{event_id}/begin"), &(), 0)
            .await?;
        if status != StatusCode::OK {
            return Err(ClientError::Status(status));
        }
        Ok(serde_json::from_slice(&body)?)
    }

    async fn claim_at(
        &self,
        path: &str,
        lease_seconds: u32,
        wait_ms: u32,
    ) -> Result<Option<Claim>, ClientError> {
        if !(1..=MAX_LEASE_SECONDS).contains(&lease_seconds) || wait_ms > MAX_WAIT_MS {
            return Err(ClientError::Invalid(
                "lease must be 1..=300s; wait must be 0..=30000ms",
            ));
        }
        let (status, body) = self
            .post(
                path,
                &ClaimRequest {
                    lease_seconds,
                    wait_ms,
                },
                wait_ms,
            )
            .await?;
        if status == StatusCode::NO_CONTENT {
            return Ok(None);
        }
        if status != StatusCode::OK {
            return Err(ClientError::Status(status));
        }
        let claim: Claim = serde_json::from_slice(&body)?;
        if claim.record.schema_version != RECORD_VERSION {
            return Err(ClientError::Invalid("unsupported event record version"));
        }
        Ok(Some(claim))
    }

    /// Call only after durably recording the outcome keyed by `claim.record.event_id`.
    pub async fn acknowledge(&self, claim: &Claim) -> Result<(), ClientError> {
        let (status, _) = self
            .post(
                "/v1/acks",
                &AckRequest {
                    event_id: claim.record.event_id.clone(),
                    claim_token: claim.claim_token.clone(),
                },
                0,
            )
            .await?;
        if status != StatusCode::NO_CONTENT {
            return Err(ClientError::Status(status));
        }
        Ok(())
    }

    /// Commits the send intent; acceptance is not a delivery acknowledgment.
    pub async fn publish(&self, message: &PublishRequest) -> Result<PublishReceipt, ClientError> {
        self.enqueue("/v1/outbox/messages", message).await
    }

    /// Atomically acknowledges an inbox lease and commits its outgoing reply.
    pub async fn acknowledge_and_publish(
        &self,
        claim: &Claim,
        message: &PublishRequest,
    ) -> Result<PublishReceipt, ClientError> {
        self.enqueue(
            "/v1/outbox/replies",
            &ReplyRequest {
                claim: AckRequest {
                    event_id: claim.record.event_id.clone(),
                    claim_token: claim.claim_token.clone(),
                },
                message: message.clone(),
            },
        )
        .await
    }

    async fn enqueue(
        &self,
        path: &str,
        body: &impl Serialize,
    ) -> Result<PublishReceipt, ClientError> {
        let (status, bytes) = self.post(path, body, 0).await?;
        if status != StatusCode::ACCEPTED {
            return Err(ClientError::Status(status));
        }
        Ok(serde_json::from_slice(&bytes)?)
    }

    pub async fn outbox_receipt(&self, id: &str) -> Result<PublishReceipt, ClientError> {
        if !id.strip_prefix("msg_").is_some_and(|s| {
            s.len() == 20
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        }) {
            return Err(ClientError::Invalid("invalid outbox message ID"));
        }
        let request = Request::get(format!("http://{}/v1/outbox/messages/{id}", self.addr))
            .header(header::AUTHORIZATION, self.authorization.clone())
            .body(Full::new(Bytes::new()))
            .map_err(|_| ClientError::Invalid("invalid receipt request"))?;
        let (status, bytes) = self.send(request, 0).await?;
        if status != StatusCode::OK {
            return Err(ClientError::Status(status));
        }
        Ok(serde_json::from_slice(&bytes)?)
    }
}

#[cfg(test)]
mod tests;
