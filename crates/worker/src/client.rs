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

use crate::{AckRequest, Claim, ClaimRequest, MAX_LEASE_SECONDS, MAX_WAIT_MS, RECORD_VERSION};

#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    #[error("{0}")]
    Invalid(&'static str),
    #[error("worker credential rejected")]
    Unauthorized,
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
        timeout(Duration::from_millis(u64::from(wait_ms) + 5000), async {
            let response = self.http.request(request).await?;
            let status = response.status();
            if status == StatusCode::UNAUTHORIZED {
                return Err(ClientError::Unauthorized);
            }
            if status == StatusCode::CONFLICT {
                return Err(ClientError::LeaseLost);
            }
            if !status.is_success() {
                return Err(ClientError::Status(status));
            }
            let bytes = Limited::new(response.into_body(), 64 * 1024)
                .collect()
                .await
                .map_err(|_| ClientError::Invalid("incomplete or oversized response"))?
                .to_bytes();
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
        if !(1..=MAX_LEASE_SECONDS).contains(&lease_seconds) || wait_ms > MAX_WAIT_MS {
            return Err(ClientError::Invalid(
                "lease must be 1..=300s; wait must be 0..=30000ms",
            ));
        }
        let (status, body) = self
            .post(
                "/v1/claims",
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
}
