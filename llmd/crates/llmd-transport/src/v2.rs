//! v0.2 routes; explicit TLS fixtures or the fixed private Site opt-in.
use super::*;
use llmd_agent::v2::TransportV2;
use llmd_protocol::v2::{self as w, Wire};

impl HttpsTransport {
    async fn exchange_v2<T: Wire, U: Wire>(
        &self,
        route: w::Route,
        request: &w::DeviceRequest<T>,
    ) -> Result<w::DeviceResponse<U>> {
        request.validate_at(self.now())?;
        if request.agent_id != self.agent || !(self.v2_fixture || self.v2_site) {
            return Err(ErrorCode::Forbidden.into());
        }
        let body = w::encode(request)?;
        let budget = Duration::from_millis(
            self.limits
                .total_ms
                .min(request.deadline.saturating_sub(self.now())),
        );
        if budget.is_zero() {
            return Err(ErrorCode::Expired.into());
        }
        let result = timeout_at(
            Instant::now() + budget,
            self.attempt_v2(route, request, &body, budget),
        )
        .await;
        let reply = match result {
            Ok(r) => r,
            Err(_) => Err(Failure::uncertain(ErrorCode::TimedOut, false)),
        };
        if self.now() >= request.deadline {
            return Err(Failure::uncertain(ErrorCode::Expired, false).protocol(route.mutation()));
        }
        reply.map_err(|e| e.protocol(route.mutation()))
    }
    async fn attempt_v2<T: Wire, U: Wire>(
        &self,
        route: w::Route,
        request: &w::DeviceRequest<T>,
        body: &[u8],
        budget: Duration,
    ) -> std::result::Result<w::DeviceResponse<U>, Failure> {
        let bad = |code| Failure::uncertain(code, false);
        let mut url = self.origin.clone();
        url.set_path(route.path());
        let net = |e: reqwest::Error| {
            bad(if e.is_timeout() {
                ErrorCode::TimedOut
            } else {
                ErrorCode::Unavailable
            })
        };
        let mut req = self
            .client
            .post(url)
            .timeout(budget)
            .header(CONTENT_TYPE, "application/json")
            .header(ACCEPT, "application/json")
            .header(ACCEPT_ENCODING, "identity")
            .header(AUTHORIZATION, self.credentials.device.clone());
        if let Some(platform) = self.credentials.platform.as_ref().filter(|_| self.v2_site) {
            req = req.header(PLATFORM_HEADER, platform.clone());
        }
        let mut response = req.body(body.to_vec()).send().await.map_err(net)?;
        let status = response.status().as_u16();
        let h = response.headers();
        let json = h
            .get(CONTENT_TYPE)
            .and_then(|x| x.to_str().ok())
            .is_some_and(|s| {
                s.split(';')
                    .next()
                    .is_some_and(|v| v.trim().eq_ignore_ascii_case("application/json"))
            });
        let encoded = h.get_all(CONTENT_ENCODING).iter().any(|x| {
            !x.to_str()
                .is_ok_and(|s| s.trim().eq_ignore_ascii_case("identity"))
        });
        if !json || encoded {
            return Err(bad(ErrorCode::InvalidRequest));
        }
        if response
            .content_length()
            .is_some_and(|n| n > MAX_JSON_BYTES as u64)
        {
            return Err(bad(ErrorCode::QuotaExceeded));
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(net)? {
            if chunk.len() > MAX_JSON_BYTES - bytes.len() {
                return Err(bad(ErrorCode::QuotaExceeded));
            }
            bytes.extend_from_slice(&chunk);
        }
        if status == 200 {
            let r: w::DeviceResponse<U> = w::decode(&bytes).map_err(|e| bad(e.code))?;
            r.validate_for(request).map_err(|e| bad(e.code))?;
            Ok(r)
        } else {
            let r: w::DeviceResponse<w::ErrorBody> = w::decode(&bytes).map_err(|e| bad(e.code))?;
            r.validate_for(request).map_err(|e| bad(e.code))?;
            if w::error_matches_status(status, r.payload.code) {
                Err(Failure::rejected(r.payload.code))
            } else {
                Err(bad(ErrorCode::Unavailable))
            }
        }
    }
}
fn ambiguous(_: ProtocolError) -> ProtocolError {
    ErrorCode::UnknownOutcome.into()
}
impl TransportV2 for HttpsTransport {
    fn heartbeat_v2(
        &self,
        r: w::DeviceRequest<w::Heartbeat>,
    ) -> BoxFuture<'_, w::DeviceResponse<w::HeartbeatAck>> {
        Box::pin(async move { self.exchange_v2(w::Route::Heartbeat, &r).await })
    }
    fn claim_v2(
        &self,
        r: w::DeviceRequest<w::Claim>,
    ) -> BoxFuture<'_, w::DeviceResponse<w::Claimed>> {
        Box::pin(async move {
            let a: w::DeviceResponse<w::Claimed> = self.exchange_v2(w::Route::Claim, &r).await?;
            a.payload
                .validate_for(&r.agent_id, self.now())
                .map_err(ambiguous)?;
            Ok(a)
        })
    }
    fn events_v2(
        &self,
        r: w::DeviceRequest<w::JobEvent>,
    ) -> BoxFuture<'_, w::DeviceResponse<w::Ack>> {
        Box::pin(async move { self.exchange_v2(w::Route::Events, &r).await })
    }
    fn complete_v2(
        &self,
        r: w::DeviceRequest<w::Completion>,
    ) -> BoxFuture<'_, w::DeviceResponse<w::Ack>> {
        Box::pin(async move { self.exchange_v2(w::Route::Complete, &r).await })
    }
    fn renew_v2(
        &self,
        r: w::DeviceRequest<w::Renew>,
    ) -> BoxFuture<'_, w::DeviceResponse<w::RenewGrant>> {
        Box::pin(async move {
            r.payload.old_lease.validate_at(self.now())?;
            let a: w::DeviceResponse<w::RenewGrant> = self.exchange_v2(w::Route::Renew, &r).await?;
            a.payload.validate_for(&r.payload).map_err(ambiguous)?;
            Ok(a)
        })
    }
    fn receipt_v2(
        &self,
        r: w::DeviceRequest<w::ReceiptQuery>,
    ) -> BoxFuture<'_, w::DeviceResponse<w::ReceiptLookup>> {
        Box::pin(async move {
            let a: w::DeviceResponse<w::ReceiptLookup> =
                self.exchange_v2(w::Route::Receipt, &r).await?;
            if let w::ReceiptLookup::Found(found) = &a.payload {
                found.validate_query(&r)?;
            }
            Ok(a)
        })
    }
    fn reconcile_v2(
        &self,
        r: w::DeviceRequest<w::Reconcile>,
    ) -> BoxFuture<'_, w::DeviceResponse<w::ReconcileAck>> {
        Box::pin(async move {
            let a: w::DeviceResponse<w::ReconcileAck> =
                self.exchange_v2(w::Route::Reconcile, &r).await?;
            a.payload.validate_for(&r.payload).map_err(ambiguous)?;
            Ok(a)
        })
    }
}
