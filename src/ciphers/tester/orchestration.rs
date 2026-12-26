use super::rate_limit::{ResetVerdict, is_connection_reset};
use super::{
    BACKOFF_BASE_DELAY_MS, BACKOFF_MAX_EXPONENT, BATCH_SIZE_MULTIPLIER, RETRY_BACKOFF_SECS,
};
use super::{
    CipherBatchResult, CipherOrder, CipherTestResult, CipherTester, ProtocolCipherSummary, Result,
    TlsConnectionPool,
};
use crate::ciphers::CipherSuite;
use crate::data::cipher_db;
use crate::protocols::Protocol;
use futures::stream::{self, StreamExt};
use std::sync::Arc;

impl CipherTester {
    /// Enumerate a protocol the protocol phase found supported. A server
    /// that negotiates TLS 1.3 but refuses every suite offered with the
    /// classical groups accepts only post-quantum key exchange
    /// (X25519MLKEM768-only), so the enumeration is repeated offering the
    /// ML-KEM groups. Servers that accept a classical group never see the
    /// second pass, so their HelloRetryRequest-free results stay as they are.
    pub async fn test_supported_protocol_ciphers(
        &self,
        protocol: Protocol,
    ) -> Result<ProtocolCipherSummary> {
        let summary = self.test_protocol_ciphers(protocol).await?;
        if protocol != Protocol::TLS13
            || self.tls13_post_quantum_groups
            || !summary.supported_ciphers.is_empty()
            || summary.failed_probes > 0
        {
            return Ok(summary);
        }
        #[rustfmt::skip]
        tracing::info!(event_name = "cipher_test.tls13.post_quantum_retry", protocol = %protocol, reason = "classical_groups_refused", "TLS 1.3 refused every suite with classical groups; retrying with ML-KEM groups");
        let mut post_quantum = self.clone();
        post_quantum.tls13_post_quantum_groups = true;
        post_quantum.test_protocol_ciphers(protocol).await
    }

    pub async fn test_protocol_ciphers(&self, protocol: Protocol) -> Result<ProtocolCipherSummary> {
        if protocol == Protocol::SSLv2 {
            return self.test_sslv2_ciphers().await;
        }
        let (compatible_ciphers, max_concurrent_tests, connection_pool) =
            self.prepare_cipher_batch(protocol)?;

        let probed_count = compatible_ciphers.len();
        let (mut results, enetdown_count, mut failed_probes, silent_closes) = self
            .run_cipher_test_loop(
                &connection_pool,
                compatible_ciphers,
                max_concurrent_tests,
                protocol,
            )
            .await;
        failed_probes += self
            .settle_silent_closes(&connection_pool, protocol, &mut results, silent_closes)
            .await;

        Self::log_recovered_network_errors(enetdown_count);
        Self::log_incomplete_enumeration(protocol, failed_probes, probed_count);

        let mut summary = self.aggregate_results(protocol, results).await?;
        summary.failed_probes = failed_probes;
        Ok(summary)
    }

    /// Probes that errored are neither accepted nor rejected suites: the
    /// enumeration is incomplete (typically connection limits or SMTP
    /// "454 too many new TLS sessions" rate limiting on mail servers).
    fn log_incomplete_enumeration(protocol: Protocol, failed_probes: usize, probed_count: usize) {
        if failed_probes > 0 {
            #[rustfmt::skip]
            tracing::warn!(event_name = "cipher_test.enumeration_incomplete", protocol = %protocol, failed_probes, probed_count, outcome = "partial", "Cipher enumeration incomplete: some probes failed");
        }
    }

    /// Probes the server ended with a clean close right after the
    /// ClientHello. Schannel (Exchange Online, IIS) refuses a suite it does
    /// not share this way instead of with an alert, and sslscan, testssl.sh
    /// and SSL Labs read any hello without a ServerHello as "not offered".
    /// A server that closes every hello (rate limiting, a dead backend) must
    /// not look like one that offers nothing, so the closes count as
    /// refusals only when the server accepted a suite in this enumeration
    /// and still completes a handshake with it now (the known-good
    /// baseline); otherwise they stay failed probes. Resets, timeouts and
    /// connect failures never reach this path.
    async fn settle_silent_closes(
        &self,
        connection_pool: &Option<Arc<TlsConnectionPool>>,
        protocol: Protocol,
        results: &mut Vec<CipherTestResult>,
        silent_closes: Vec<CipherSuite>,
    ) -> usize {
        if silent_closes.is_empty() {
            return 0;
        }
        let Some(baseline) = results
            .iter()
            .find(|r| r.supported)
            .map(|r| r.cipher.clone())
        else {
            #[rustfmt::skip]
            tracing::debug!(event_name = "cipher_test.silent_close.unconfirmed", protocol = %protocol, closed_probes = silent_closes.len(), reason = "no_accepted_suite", outcome = "failed", "Server closed cipher probes without an alert and accepted no suite");
            return silent_closes.len();
        };
        let pool = connection_pool.as_ref();
        match self
            .test_cipher_handshake_only(&baseline, protocol, pool)
            .await
        {
            Ok((true, _)) => {
                #[rustfmt::skip]
                tracing::debug!(event_name = "cipher_test.silent_close.refusals", protocol = %protocol, closed_probes = silent_closes.len(), baseline_cipher = %baseline.hexcode, outcome = "not_supported", "Server closed cipher probes without an alert; counted as refused suites");
                results.extend(silent_closes.into_iter().map(|cipher| CipherTestResult {
                    cipher,
                    supported: false,
                    protocol,
                    server_preference: None,
                    handshake_time_ms: None,
                }));
                0
            }
            baseline_outcome => {
                let error = baseline_outcome.err().map(|error| error.to_string());
                #[rustfmt::skip]
                tracing::debug!(event_name = "cipher_test.silent_close.unconfirmed", protocol = %protocol, closed_probes = silent_closes.len(), baseline_cipher = %baseline.hexcode, reason = "baseline_failed", error = error.as_deref().unwrap_or("baseline suite refused"), outcome = "failed", "Server closed cipher probes without an alert and the known-good suite no longer completes");
                silent_closes.len()
            }
        }
    }

    /// Probes the server reset. A per-client connection limiter (wiz.world
    /// resets every connection past about 30 in ten seconds) resets hellos
    /// for suites it would otherwise accept or refuse with an alert, so a
    /// burst of resets is only a refusal when the same hello is reset again
    /// after a cooldown. The first reset batch decides it with one control
    /// probe: if the reset suite now gets an answer the resets are
    /// throttling, the reset suites are probed again later and probes are
    /// paced (slower each time the limiter trips again); otherwise the
    /// server resets that hello itself and resets stay failed probes, as
    /// before, without further cooldowns. Returns (requeued, failed).
    async fn settle_resets(
        &self,
        connection_pool: &Option<Arc<TlsConnectionPool>>,
        protocol: Protocol,
        mut resets: Vec<CipherSuite>,
        results: &mut Vec<CipherTestResult>,
        retry_queue: &mut Vec<CipherSuite>,
    ) -> (usize, usize) {
        let verdict = self.pacer.verdict();
        if resets.is_empty() || verdict == ResetVerdict::Deterministic {
            return (0, resets.len());
        }
        let backoff = self.pacer.backoff();
        #[rustfmt::skip]
        tracing::debug!(event_name = "cipher_test.reset.cooldown", protocol = %protocol, reset_probes = resets.len(), cooldown_ms = u64::try_from(backoff.cooldown.as_millis()).unwrap_or(u64::MAX), "Server reset cipher probes; waiting before probing again");
        tokio::time::sleep(backoff.cooldown).await;
        if verdict == ResetVerdict::Unknown
            && let Some(control) = resets.pop()
        {
            let pool = connection_pool.as_ref();
            match self
                .test_cipher_handshake_only(&control, protocol, pool)
                .await
            {
                Ok((supported, handshake_time_ms)) => {
                    self.pacer.set_verdict(ResetVerdict::Throttling);
                    results.push(CipherTestResult {
                        cipher: control,
                        supported,
                        protocol,
                        server_preference: None,
                        handshake_time_ms,
                    });
                }
                Err(error) => {
                    self.pacer.set_verdict(ResetVerdict::Deterministic);
                    #[rustfmt::skip]
                    tracing::debug!(event_name = "cipher_test.reset.not_throttling", protocol = %protocol, control_cipher = %control.hexcode, error_code = error.observability_code(), error = %error, outcome = "failed", "Server failed the reset suite again after a cooldown; resets stay failed probes");
                    return (0, resets.len() + 1);
                }
            }
        }
        let interval = self.pacer.slow_down();
        #[rustfmt::skip]
        tracing::warn!(event_name = "cipher_test.rate_limited", protocol = %protocol, reset_probes = resets.len(), probe_interval_ms = u64::try_from(interval.as_millis()).unwrap_or(u64::MAX), outcome = "retrying", "Server resets connections past a connection rate; pacing cipher probes and retrying the reset suites");
        let requeued = resets.len();
        retry_queue.extend(resets);
        (requeued, 0)
    }

    fn log_recovered_network_errors(enetdown_count: usize) {
        if enetdown_count > 0 {
            #[rustfmt::skip]
            tracing::info!(event_name = "cipher_test.network_errors_recovered", recovered_errors = enetdown_count, "Recovered network errors with adaptive backoff");
        }
    }

    async fn run_cipher_test_loop(
        &self,
        connection_pool: &Option<Arc<TlsConnectionPool>>,
        mut cipher_queue: Vec<CipherSuite>,
        mut max_concurrent_tests: usize,
        protocol: Protocol,
    ) -> (Vec<CipherTestResult>, usize, usize, Vec<CipherSuite>) {
        let mut results: Vec<CipherTestResult> = Vec::new();
        let mut silent_closes: Vec<CipherSuite> = Vec::new();
        let mut enetdown_count = 0;
        let mut failed_probes = 0;
        let mut current_batch_size = max_concurrent_tests;
        let mut retry_queue: Vec<CipherSuite> = Vec::new();
        let max_enetdown_retries = 3;
        let mut retry_round = 0;
        // Suites whose probes failed: probed again once the server is found
        // to serve one connection at a time (their probes waited behind the
        // others), at its pace.
        let mut failed_suites: Vec<CipherSuite> = Vec::new();
        // No more probes at once than a server serving one connection at a
        // time answers within the probe timeout, at the handshake time the
        // scan measured: more would only queue behind each other and time
        // out, and leave it a backlog of abandoned connections.
        let handshake_cap = crate::utils::target_addrs::first_socket_addr(&self.target)
            .map_or(usize::MAX, |addr| {
                self.pacer.handshakes_within(addr, self.read_timeout)
            });
        if handshake_cap < max_concurrent_tests {
            #[rustfmt::skip]
            tracing::debug!(event_name = "cipher_test.concurrency.handshake_time_cap", protocol = %protocol, previous_concurrency = max_concurrent_tests, concurrency = handshake_cap, "Slow handshakes: probing fewer suites at once");
            max_concurrent_tests = handshake_cap;
        }
        // A target found gone gets no further probe.
        if self.liveness.is_lost() {
            return (results, 0, cipher_queue.len(), silent_closes);
        }
        if self.pacer.sessions_blocked()
            && self
                .sessions_still_blocked(connection_pool, protocol, &cipher_queue)
                .await
        {
            // The probed suite's connection was counted when the block
            // turned it away (or refused its session); the rest are never
            // sent.
            self.pacer.probes_turned_away(cipher_queue.len() - 1);
            return (results, 0, cipher_queue.len(), silent_closes);
        }

        while (!cipher_queue.is_empty() || !retry_queue.is_empty())
            && Self::continue_retry_loop_if_needed(
                &mut cipher_queue,
                &mut retry_queue,
                &mut retry_round,
                max_enetdown_retries,
            )
            .await
        {
            if let Some(adaptive) = &self.adaptive {
                let adaptive_max = adaptive.max_concurrency().max(1);
                if adaptive_max != max_concurrent_tests {
                    max_concurrent_tests = adaptive_max;
                    current_batch_size = current_batch_size.min(max_concurrent_tests);
                }
            }
            max_concurrent_tests = max_concurrent_tests
                .min(self.pacer.session_cap())
                .min(handshake_cap);
            current_batch_size = current_batch_size.min(max_concurrent_tests);

            let batch_size = current_batch_size * BATCH_SIZE_MULTIPLIER;
            let batch: Vec<_> = cipher_queue
                .drain(..cipher_queue.len().min(batch_size))
                .collect();
            if batch.is_empty() {
                break;
            }

            let batch_results = Self::execute_cipher_batch(
                self,
                connection_pool,
                batch,
                protocol,
                current_batch_size,
            )
            .await;

            let mut resets = Vec::new();
            let mut refusals = Vec::new();
            let (batch_enetdown, batch_other_errors) = Self::process_batch_errors(
                batch_results,
                protocol,
                &mut results,
                (&mut retry_queue, &mut failed_suites),
                &mut silent_closes,
                (&mut resets, &mut refusals),
            );
            let (requeued_resets, failed_resets) = self
                .settle_resets(
                    connection_pool,
                    protocol,
                    resets,
                    &mut results,
                    &mut retry_queue,
                )
                .await;
            let (requeued_refusals, failed_refusals) = self
                .settle_session_refusals(
                    connection_pool,
                    protocol,
                    refusals,
                    &mut results,
                    (&mut retry_queue, &mut silent_closes),
                )
                .await;

            enetdown_count += batch_enetdown;
            failed_probes += batch_other_errors + failed_resets + failed_refusals;
            if self.pacer.sessions_blocked() {
                failed_probes += cipher_queue.len();
                self.pacer.probes_turned_away(cipher_queue.len());
                break;
            }
            // Probes of the batch failed: count it toward the target's
            // recheck, which stops a target found gone and finds a server
            // that serves one connection at a time (it answered some probes
            // of the batch while the others waited for it).
            let batch_failed = batch_other_errors + failed_resets + failed_refusals;
            let paced = self.pacer.service_epoch();
            self.liveness
                .finished("cipher_batch", batch_failed > 0)
                .await;
            if self.liveness.is_lost() {
                failed_probes += cipher_queue.len() + retry_queue.len();
                retry_queue.clear();
                break;
            }
            if self.pacer.service_epoch() != paced && !failed_suites.is_empty() {
                #[rustfmt::skip]
                tracing::debug!(event_name = "cipher_test.failed_probes_requeued", protocol = %protocol, suites = failed_suites.len(), outcome = "retrying", "Server serves one connection at a time; probing the suites whose probes failed again at its pace");
                failed_probes -= failed_suites.len();
                cipher_queue.append(&mut failed_suites);
            }

            current_batch_size = Self::adjust_concurrency(
                batch_enetdown + requeued_resets + requeued_refusals,
                batch_other_errors + failed_resets + failed_refusals,
                current_batch_size,
                max_concurrent_tests,
            )
            .await;
            if requeued_refusals > 0 {
                self.pacer.cap_sessions(current_batch_size);
            }
        }

        // Ciphers still queued for retry when the retry budget ran out were
        // never answered either.
        failed_probes += retry_queue.len();

        (results, enetdown_count, failed_probes, silent_closes)
    }

    /// Swap retry queue into cipher queue for a new retry round.
    /// Returns `false` if max retries have been exceeded. The check runs
    /// BEFORE incrementing so that `max_retries=N` permits N genuine retry
    /// rounds (previous `+= 1; >= N` sequence executed only N-1 retries).
    async fn prepare_retry_round(
        cipher_queue: &mut Vec<CipherSuite>,
        retry_queue: &mut Vec<CipherSuite>,
        retry_round: &mut usize,
        max_retries: usize,
    ) -> bool {
        if *retry_round >= max_retries {
            #[rustfmt::skip]
            tracing::warn!(event_name = "cipher_test.retry_exhausted", max_retries, untested_cipher_count = retry_queue.len(), "Cipher retries exhausted");
            return false;
        }
        *retry_round += 1;
        let count = retry_queue.len();
        *cipher_queue = std::mem::take(retry_queue);
        #[rustfmt::skip]
        tracing::info!(event_name = "cipher_test.retry_started", cipher_count = count, retry_round = *retry_round, max_retries, "Retrying ciphers after network errors");
        tokio::time::sleep(std::time::Duration::from_secs(RETRY_BACKOFF_SECS)).await;
        true
    }

    async fn continue_retry_loop_if_needed(
        cipher_queue: &mut Vec<CipherSuite>,
        retry_queue: &mut Vec<CipherSuite>,
        retry_round: &mut usize,
        max_retries: usize,
    ) -> bool {
        if cipher_queue.is_empty() && !retry_queue.is_empty() {
            Self::prepare_retry_round(cipher_queue, retry_queue, retry_round, max_retries).await
        } else {
            true
        }
    }

    fn prepare_cipher_batch(
        &self,
        protocol: Protocol,
    ) -> Result<(Vec<CipherSuite>, usize, Option<Arc<TlsConnectionPool>>)> {
        let ciphers = if self.test_all_ciphers {
            cipher_db()?.get_all_ciphers()
        } else {
            cipher_db()?.get_recommended_ciphers()
        };

        let mut compatible_ciphers: Vec<CipherSuite> = Vec::new();
        for cipher in ciphers {
            if !self.is_cipher_compatible_with_protocol(&cipher, protocol) {
                continue;
            }
            if Self::cipher_hexcode_is_offerable(&cipher.hexcode)? {
                compatible_ciphers.push(cipher);
            }
        }

        let mut max_concurrent_tests = self.max_concurrent_tests.max(1);
        if let Some(adaptive) = &self.adaptive {
            max_concurrent_tests = adaptive.max_concurrency().max(1);
        }

        #[rustfmt::skip]
        tracing::debug!(event_name = "cipher_test.batch_prepared", protocol = ?protocol, cipher_count = compatible_ciphers.len(), max_concurrent_tests, connection_pool_size = self.connection_pool_size, "Prepared cipher test batch");

        let connection_pool = match self.target.socket_addrs().first().copied() {
            Some(addr) if self.connection_pool_size > 0 => Some(Arc::new(TlsConnectionPool::new(
                addr,
                self.connection_pool_size.min(max_concurrent_tests),
                self.connect_timeout,
                self.retry_config.clone(),
            ))),
            Some(_) => None, // connection_pool_size is 0
            None => {
                #[rustfmt::skip]
                tracing::warn!(event_name = "cipher_test.connection_pool.disabled", reason = "no_socket_addresses", "Connection pool disabled");
                None
            }
        };

        Ok((compatible_ciphers, max_concurrent_tests, connection_pool))
    }

    fn cipher_hexcode_is_offerable(hexcode: &str) -> Result<bool> {
        match u32::from_str_radix(hexcode, 16) {
            // TLS ClientHello cipher suites are 16-bit (RFC 5246). A six-digit
            // code is an SSLv2 24-bit cipher "kind" (e.g. 0x06,0x00,0x40, or
            // 0x00,0x00,0x00 for NULL-MD5, whose value would fit 16 bits), so
            // the width decides, not the value. Dedicated SSLv2 testers handle
            // these kinds separately.
            Ok(_) => Ok(hexcode.len() <= 4),
            Err(error) => Err(crate::TlsError::ParseError {
                message: format!("Invalid cipher hexcode '{hexcode}': {error}"),
            }),
        }
    }

    async fn execute_cipher_batch(
        tester: &CipherTester,
        connection_pool: &Option<Arc<TlsConnectionPool>>,
        batch: Vec<CipherSuite>,
        protocol: Protocol,
        current_batch_size: usize,
    ) -> CipherBatchResult {
        stream::iter(batch)
            .map(|cipher| {
                let tester_clone = tester;
                let pool_clone = connection_pool.clone();
                async move {
                    let result = if let Some(pool) = pool_clone {
                        tester_clone
                            .test_cipher_handshake_only(&cipher, protocol, Some(&pool))
                            .await
                    } else {
                        tester_clone
                            .test_cipher_handshake_only(&cipher, protocol, None)
                            .await
                    };

                    if let Some(sleep_dur) = tester_clone.sleep_duration {
                        tokio::time::sleep(sleep_dur).await;
                    }

                    (cipher, result)
                }
            })
            .buffer_unordered(current_batch_size)
            .collect::<Vec<_>>()
            .await
    }

    fn process_batch_errors(
        batch_results: CipherBatchResult,
        protocol: Protocol,
        results: &mut Vec<CipherTestResult>,
        (retry_queue, failed): (&mut Vec<CipherSuite>, &mut Vec<CipherSuite>),
        silent_closes: &mut Vec<CipherSuite>,
        (resets, refusals): (&mut Vec<CipherSuite>, &mut Vec<CipherSuite>),
    ) -> (usize, usize) {
        let mut batch_enetdown = 0;
        let mut batch_other_errors = 0;

        for (cipher, result) in batch_results {
            match result {
                Ok((supported, handshake_time_ms)) => {
                    results.push(CipherTestResult {
                        cipher,
                        supported,
                        protocol,
                        server_preference: None,
                        handshake_time_ms,
                    });
                }
                Err(e) if super::handshake_io::is_silent_close(&e) => silent_closes.push(cipher),
                Err(e) if is_connection_reset(&e) => resets.push(cipher),
                Err(e) if super::handshake_io::is_session_refusal(&e) => refusals.push(cipher),
                Err(e) => {
                    let err_msg = e.to_string().to_lowercase();
                    if err_msg.contains("network is down")
                        || err_msg.contains("os error 50")   // macOS ENETDOWN
                        || err_msg.contains("os error 100")
                    // Linux ENETDOWN
                    {
                        batch_enetdown += 1;
                        retry_queue.push(cipher);
                    } else {
                        batch_other_errors += 1;
                        failed.push(cipher);
                        #[rustfmt::skip]
                        tracing::debug!(event_name = "cipher_test.failed", error_type = "handshake", error_code = e.observability_code(), error = %e, "Cipher test failed");
                    }
                }
            }
        }

        (batch_enetdown, batch_other_errors)
    }

    async fn adjust_concurrency(
        batch_enetdown: usize,
        batch_other_errors: usize,
        mut current_batch_size: usize,
        max_concurrent_tests: usize,
    ) -> usize {
        if batch_enetdown > 0 {
            let old_size = current_batch_size;
            if current_batch_size <= 1 {
                // Already at minimum — can't reduce further, rely on retry_round limit
                #[rustfmt::skip]
                tracing::warn!(event_name = "cipher_test.concurrency.minimum", "Concurrency is already at minimum; applying retry backoff");
            } else if batch_enetdown > current_batch_size / 2 {
                current_batch_size = (current_batch_size / 3).max(1);
            } else {
                current_batch_size = (current_batch_size / 2).max(1);
            }

            use rand::RngExt;
            let error_level = u32::try_from(batch_enetdown.min(10)).unwrap_or(10);
            let base_delay_ms =
                BACKOFF_BASE_DELAY_MS * 2u64.pow(error_level.min(BACKOFF_MAX_EXPONENT));
            let jitter = rand::rng().random_range(0..=(base_delay_ms / 4));
            let total_delay_ms = base_delay_ms + jitter;

            #[rustfmt::skip]
            tracing::warn!(event_name = "cipher_test.concurrency.reduced", network_error_count = batch_enetdown, previous_concurrency = old_size, concurrency = current_batch_size, backoff_ms = total_delay_ms, "Reduced concurrency after network errors");

            tokio::time::sleep(std::time::Duration::from_millis(total_delay_ms)).await;
        } else if current_batch_size < max_concurrent_tests && batch_other_errors == 0 {
            current_batch_size = (current_batch_size + 1).min(max_concurrent_tests);
            #[rustfmt::skip]
            tracing::debug!(event_name = "cipher_test.concurrency.increased", concurrency = current_batch_size, "Increased concurrency after successful batch");
        }

        if batch_other_errors > 0 {
            #[rustfmt::skip]
            tracing::debug!(event_name = "cipher_test.batch.errors_ignored", error_count = batch_other_errors, "Batch contained errors that were not retried");
        }

        current_batch_size
    }

    async fn aggregate_results(
        &self,
        protocol: Protocol,
        results: Vec<CipherTestResult>,
    ) -> Result<ProtocolCipherSummary> {
        let handshake_times: Vec<u64> =
            results.iter().filter_map(|r| r.handshake_time_ms).collect();
        let avg_handshake_time_ms = average_handshake_time(&handshake_times);

        let supported: Vec<CipherSuite> = results
            .into_iter()
            .filter(|r| r.supported)
            .map(|r| r.cipher)
            .collect();

        // Probes complete concurrently, so the collected order is
        // nondeterministic. Sort by IANA cipher id for stable output across
        // every formatter and reproducible server-preference probing (which
        // offers this list as its baseline "original order").
        let mut supported_with_ids = supported
            .into_iter()
            .map(|cipher| match u16::from_str_radix(&cipher.hexcode, 16) {
                Ok(id) => Ok((id, cipher)),
                Err(e) => Err(crate::TlsError::ParseError {
                    message: format!("Invalid cipher hexcode '{}': {}", cipher.hexcode, e),
                }),
            })
            .collect::<Result<Vec<_>>>()?;
        supported_with_ids.sort_by_key(|(id, _)| *id);
        let supported: Vec<CipherSuite> = supported_with_ids
            .into_iter()
            .map(|(_, cipher)| cipher)
            .collect();

        #[rustfmt::skip]
        tracing::debug!(event_name = "cipher_test.results_aggregated", protocol = ?protocol, supported_cipher_count = supported.len(), "Aggregated cipher test results");

        // Server-preference detection is a best-effort enhancement (cipher
        // ordering). A server that refuses the follow-up probe handshakes must
        // not abort the whole scan — fall back to "no detected ordering".
        // A failed probe leaves the order undetermined, not client-chosen.
        let (cipher_order, server_preference) = match self
            .determine_server_preference(protocol, &supported)
            .await
        {
            Ok(result) => result,
            Err(error) => {
                #[rustfmt::skip]
                    tracing::debug!(event_name = "cipher_test.server_preference.unavailable", protocol = ?protocol, error_type = "server_preference_probe", error = %error, outcome = "undetermined", "Could not determine server cipher preference");
                (CipherOrder::Undetermined, Vec::new())
            }
        };
        let server_ordered = cipher_order == CipherOrder::Server;

        // The preference order only ranks offered suites, which are the
        // supported ones. Without an established server order there is no
        // server-preferred suite; the lowest supported hexcode is not one (it
        // reported e.g. AES128-SHA as Cloudflare's preferred TLS 1.2 suite).
        let preferred_cipher = server_preference.first().and_then(|preferred| {
            supported
                .iter()
                .find(|cipher| cipher.hexcode.eq_ignore_ascii_case(preferred))
                .cloned()
        });

        let counts = self.calculate_cipher_counts(&supported);

        Ok(ProtocolCipherSummary {
            protocol,
            supported_ciphers: supported,
            server_ordered,
            cipher_order,
            server_preference,
            preferred_cipher,
            counts,
            avg_handshake_time_ms,
            failed_probes: 0,
        })
    }
}

pub(super) fn average_handshake_time(handshake_times: &[u64]) -> Option<u64> {
    let count = u64::try_from(handshake_times.len()).ok()?;
    if count == 0 {
        return None;
    }

    Some(
        handshake_times
            .iter()
            .copied()
            .fold(0u64, u64::saturating_add)
            / count,
    )
}

#[cfg(test)]
#[path = "orchestration_coverage_tests.rs"]
mod coverage_tests;

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::super::test_support::make_cipher;
    use super::*;
    use crate::utils::network::Target;
    use std::net::{IpAddr, Ipv4Addr};

    fn dummy_target() -> Target {
        Target::with_ips(
            "localhost".to_string(),
            443,
            vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
        )
        .expect("test target should be valid")
    }

    fn closed_target() -> (Target, std::net::SocketAddr) {
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").expect("fixture port should bind");
        let address = listener.local_addr().expect("fixture port should exist");
        drop(listener);
        let target = Target::with_ips(address.ip().to_string(), address.port(), vec![address.ip()])
            .expect("fixture target should be valid");
        (target, address)
    }

    fn tls12_cipher(hexcode: &str, encryption: &str, bits: u16) -> CipherSuite {
        make_cipher(hexcode, "TLSv1.2", encryption, bits, false, "RSA")
    }

    // --- is_cipher_compatible_with_protocol ---

    #[test]
    fn tls13_cipher_compatible_with_tls13() {
        let tester = CipherTester::new(dummy_target());
        let cipher = make_cipher("1301", "TLS13", "AESGCM", 256, false, "any");
        assert!(tester.is_cipher_compatible_with_protocol(&cipher, Protocol::TLS13));
    }

    #[test]
    fn tls13_cipher_with_versioned_protocol_string() {
        let tester = CipherTester::new(dummy_target());
        let cipher = make_cipher("1302", "TLSv1.3", "CHACHA20", 256, false, "any");
        assert!(tester.is_cipher_compatible_with_protocol(&cipher, Protocol::TLS13));
    }

    #[test]
    fn protocol_compatibility_is_case_insensitive() {
        let tester = CipherTester::new(dummy_target());
        let cipher = make_cipher("1301", "tlsv1.3", "aesgcm", 256, false, "any");
        assert!(tester.is_cipher_compatible_with_protocol(&cipher, Protocol::TLS13));
        assert!(!tester.is_cipher_compatible_with_protocol(&cipher, Protocol::TLS12));
    }

    #[test]
    fn protocol_compatibility_does_not_substring_match_versions() {
        let tester = CipherTester::new(dummy_target());
        let cipher = make_cipher("1301", "TLSv1.30", "AESGCM", 256, false, "any");
        assert!(!tester.is_cipher_compatible_with_protocol(&cipher, Protocol::TLS13));
        assert!(tester.is_cipher_compatible_with_protocol(&cipher, Protocol::TLS12));
    }

    #[test]
    fn tls13_cipher_not_compatible_with_tls12() {
        let tester = CipherTester::new(dummy_target());
        let cipher = make_cipher("1301", "TLS13", "AESGCM", 256, false, "any");
        assert!(!tester.is_cipher_compatible_with_protocol(&cipher, Protocol::TLS12));
    }

    #[test]
    fn tls12_cipher_not_compatible_with_tls13() {
        let tester = CipherTester::new(dummy_target());
        let cipher = tls12_cipher("002F", "AES128-CBC", 128);
        assert!(!tester.is_cipher_compatible_with_protocol(&cipher, Protocol::TLS13));
    }

    #[test]
    fn tls12_cipher_compatible_with_tls12() {
        let tester = CipherTester::new(dummy_target());
        let cipher = tls12_cipher("002F", "AES128-CBC", 128);
        assert!(tester.is_cipher_compatible_with_protocol(&cipher, Protocol::TLS12));
    }

    #[test]
    fn tls12_cipher_not_compatible_with_tls10() {
        let tester = CipherTester::new(dummy_target());
        let cipher = tls12_cipher("002F", "AES128-CBC", 128);
        // TLS 1.2-only ciphers must not be tested against TLS 1.0 — they were never
        // defined for older protocol versions and would pollute cipher support reports.
        assert!(!tester.is_cipher_compatible_with_protocol(&cipher, Protocol::TLS10));
    }

    #[test]
    fn tls12_only_ciphers_are_excluded_from_other_legacy_protocols() {
        let tester = CipherTester::new(dummy_target());
        let cipher = tls12_cipher("002F", "AES128-CBC", 128);

        for protocol in [Protocol::TLS11, Protocol::SSLv3] {
            assert!(!tester.is_cipher_compatible_with_protocol(&cipher, protocol));
        }
    }

    #[test]
    fn sslv2_cipher_compatible_with_sslv2() {
        let tester = CipherTester::new(dummy_target());
        let cipher = make_cipher("0001", "SSLv2", "DES", 56, false, "RSA");
        assert!(tester.is_cipher_compatible_with_protocol(&cipher, Protocol::SSLv2));
    }

    #[test]
    fn sslv2_cipher_not_compatible_with_tls12() {
        let tester = CipherTester::new(dummy_target());
        let cipher = make_cipher("0001", "SSLv2", "DES", 56, false, "RSA");
        assert!(!tester.is_cipher_compatible_with_protocol(&cipher, Protocol::TLS12));
    }

    #[test]
    fn non_sslv2_cipher_not_compatible_with_sslv2() {
        let tester = CipherTester::new(dummy_target());
        let cipher = tls12_cipher("002F", "AES128-CBC", 128);
        assert!(!tester.is_cipher_compatible_with_protocol(&cipher, Protocol::SSLv2));
    }

    // --- calculate_cipher_counts ---

    #[test]
    fn cipher_counts_empty_list() {
        let tester = CipherTester::new(dummy_target());
        let counts = tester.calculate_cipher_counts(&[]);
        assert_eq!(counts.total, 0);
        assert_eq!(counts.null_ciphers, 0);
        assert_eq!(counts.export_ciphers, 0);
        assert_eq!(counts.low_strength, 0);
        assert_eq!(counts.medium_strength, 0);
        assert_eq!(counts.high_strength, 0);
        assert_eq!(counts.forward_secrecy, 0);
        assert_eq!(counts.aead, 0);
    }

    #[test]
    fn cipher_counts_classifies_null() {
        let tester = CipherTester::new(dummy_target());
        let ciphers = vec![make_cipher("0000", "TLSv1.2", "NULL", 0, false, "RSA")];
        let counts = tester.calculate_cipher_counts(&ciphers);
        assert_eq!(counts.total, 1);
        assert_eq!(counts.null_ciphers, 1);
    }

    #[test]
    fn cipher_counts_classifies_export() {
        let tester = CipherTester::new(dummy_target());
        let ciphers = vec![make_cipher("0003", "TLSv1.2", "DES40", 40, true, "RSA")];
        let counts = tester.calculate_cipher_counts(&ciphers);
        assert_eq!(counts.total, 1);
        assert_eq!(counts.export_ciphers, 1);
    }

    #[test]
    fn cipher_counts_classifies_low_strength() {
        let tester = CipherTester::new(dummy_target());
        let ciphers = vec![make_cipher("000A", "TLSv1.2", "DES-CBC", 56, false, "RSA")];
        let counts = tester.calculate_cipher_counts(&ciphers);
        assert_eq!(counts.total, 1);
        assert_eq!(counts.low_strength, 1);
    }

    #[test]
    fn cipher_counts_classifies_medium_strength() {
        let tester = CipherTester::new(dummy_target());
        let ciphers = vec![tls12_cipher("002F", "AES128-CBC", 128)];
        let counts = tester.calculate_cipher_counts(&ciphers);
        assert_eq!(counts.total, 1);
        assert_eq!(counts.medium_strength, 1);
    }

    #[test]
    fn cipher_counts_classifies_high_strength() {
        let tester = CipherTester::new(dummy_target());
        let ciphers = vec![tls12_cipher("009D", "AES256-GCM", 256)];
        let counts = tester.calculate_cipher_counts(&ciphers);
        assert_eq!(counts.total, 1);
        assert_eq!(counts.high_strength, 1);
    }

    #[test]
    fn cipher_counts_forward_secrecy() {
        let tester = CipherTester::new(dummy_target());
        let ciphers = vec![
            make_cipher("C02F", "TLSv1.2", "AES128-GCM", 128, false, "ECDHE"),
            tls12_cipher("002F", "AES128-CBC", 128),
        ];
        let counts = tester.calculate_cipher_counts(&ciphers);
        assert_eq!(counts.forward_secrecy, 1);
    }

    #[tokio::test]
    async fn aggregate_results_rejects_invalid_supported_cipher_hexcode() {
        let tester = CipherTester::new(dummy_target());
        let result = CipherTestResult {
            cipher: tls12_cipher("ZZZZ", "AES128-CBC", 128),
            supported: true,
            protocol: Protocol::TLS12,
            server_preference: None,
            handshake_time_ms: Some(10),
        };

        let err = tester
            .aggregate_results(Protocol::TLS12, vec![result])
            .await
            .expect_err("invalid supported cipher hexcode should fail aggregation");
        assert!(err.to_string().contains("Invalid cipher hexcode"));
    }

    #[tokio::test]
    async fn aggregate_results_saturates_overflowing_handshake_average() {
        let tester = CipherTester::new(dummy_target());
        let results = vec![
            CipherTestResult {
                cipher: tls12_cipher("002F", "AES128-CBC", 128),
                supported: false,
                protocol: Protocol::TLS12,
                server_preference: None,
                handshake_time_ms: Some(u64::MAX),
            },
            CipherTestResult {
                cipher: tls12_cipher("0035", "AES256-CBC", 256),
                supported: false,
                protocol: Protocol::TLS12,
                server_preference: None,
                handshake_time_ms: Some(1),
            },
        ];

        let summary = tester
            .aggregate_results(Protocol::TLS12, results)
            .await
            .expect("aggregation should succeed");

        assert_eq!(summary.avg_handshake_time_ms, Some(u64::MAX / 2));
    }

    #[tokio::test]
    async fn aggregate_results_sorts_supported_ciphers_and_falls_back_without_preference() {
        let (target, _) = closed_target();
        let tester =
            CipherTester::new(target).with_connect_timeout(std::time::Duration::from_millis(100));
        let summary = tester
            .aggregate_results(
                Protocol::TLS12,
                vec![
                    CipherTestResult {
                        cipher: tls12_cipher("0035", "AES256-CBC", 256),
                        supported: true,
                        protocol: Protocol::TLS12,
                        server_preference: None,
                        handshake_time_ms: Some(40),
                    },
                    CipherTestResult {
                        cipher: tls12_cipher("002F", "AES128-CBC", 128),
                        supported: true,
                        protocol: Protocol::TLS12,
                        server_preference: None,
                        handshake_time_ms: Some(20),
                    },
                ],
            )
            .await
            .expect("supported ciphers should aggregate when preference probing fails");

        assert_eq!(summary.supported_ciphers[0].hexcode, "002F");
        assert_eq!(summary.supported_ciphers[1].hexcode, "0035");
        // The order probes failed: undetermined, not "client chooses".
        assert_eq!(summary.cipher_order, CipherOrder::Undetermined);
        assert!(!summary.server_ordered);
        assert!(summary.preferred_cipher.is_none());
        assert_eq!(summary.avg_handshake_time_ms, Some(30));
    }

    #[tokio::test]
    async fn execute_cipher_batch_handles_pooled_and_direct_connections() {
        let (target, address) = closed_target();
        let tester = CipherTester::new(target)
            .with_connect_timeout(std::time::Duration::from_millis(100))
            .with_sleep(std::time::Duration::from_millis(1));
        let cipher = tls12_cipher("002F", "AES128-CBC", 128);
        let pool = Some(Arc::new(TlsConnectionPool::new(
            address,
            1,
            std::time::Duration::from_millis(100),
            None,
        )));

        for connection_pool in [None, pool] {
            let results = CipherTester::execute_cipher_batch(
                &tester,
                &connection_pool,
                vec![cipher.clone()],
                Protocol::TLS12,
                1,
            )
            .await;

            assert_eq!(results.len(), 1);
            assert!(results[0].1.is_err());
        }
    }

    #[tokio::test]
    async fn run_cipher_test_loop_processes_a_failed_cipher_batch() {
        let (target, _) = closed_target();
        let tester = CipherTester::new(target)
            .with_connect_timeout(std::time::Duration::from_millis(100))
            .with_max_concurrent_tests(1);

        let (results, network_errors, failed_probes, silent_closes) = tester
            .run_cipher_test_loop(
                &None,
                vec![tls12_cipher("002F", "AES128-CBC", 128)],
                1,
                Protocol::TLS12,
            )
            .await;

        assert!(results.is_empty());
        assert_eq!(network_errors, 0);
        assert_eq!(failed_probes, 1);
        assert!(silent_closes.is_empty());
    }

    #[tokio::test]
    async fn test_protocol_ciphers_counts_failed_probes_instead_of_dropping_them() {
        // Every probe errors (closed port), as when a mail server answers
        // STARTTLS with "454 too many new TLS sessions": none of them may be
        // read as "suite not supported" without saying so.
        let (target, _) = closed_target();
        let tester =
            CipherTester::new(target).with_connect_timeout(std::time::Duration::from_millis(100));
        let probed = cipher_db()
            .unwrap()
            .get_recommended_ciphers()
            .into_iter()
            .filter(|cipher| tester.is_cipher_compatible_with_protocol(cipher, Protocol::TLS13))
            .count();

        let summary = tester
            .test_protocol_ciphers(Protocol::TLS13)
            .await
            .expect("failed probes must not fail the protocol");

        assert!(summary.supported_ciphers.is_empty());
        assert!(probed > 0);
        assert_eq!(summary.failed_probes, probed);
    }

    /// A server whose handshakes take long gets no more probes at once
    /// than it answers within the probe timeout one at a time; and once a
    /// recheck finds it serves one connection at a time, the suites whose
    /// probes failed so far are probed again at its pace (once: failing
    /// again, they count as failed probes).
    #[tokio::test]
    async fn a_serial_server_is_probed_within_its_handshake_time_and_failures_are_retried() {
        let (target, _) = closed_target();
        let addr = crate::utils::target_addrs::first_socket_addr(&target).unwrap();
        let tester = CipherTester::new(target)
            .with_connect_timeout(std::time::Duration::from_millis(100))
            .with_read_timeout(std::time::Duration::from_millis(150));
        let pacer = tester.pacer.clone();
        // Paced 100 ms apart once found serial.
        pacer.handshake_answered(addr, std::time::Duration::from_millis(100), 0);
        let checks = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let check: crate::utils::target_liveness::LivenessCheck = Arc::new({
            let pacer = pacer.clone();
            let checks = checks.clone();
            move |_alone| {
                checks.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                // The recheck's answer waited behind the scan's connections.
                pacer.handshake_answered(addr, std::time::Duration::from_secs(5), pacer.opened());
                Box::pin(async { Ok(()) })
            }
        });
        let tester = tester.with_liveness_check(check);
        let suites: Vec<_> = ["002F", "0035", "003C", "003D", "009C", "009D"]
            .into_iter()
            .map(|hexcode| tls12_cipher(hexcode, "AES-CBC", 128))
            .collect();

        let (logs, guard) = crate::test_tracing::capture_json_logs();
        let (results, _, failed_probes, _) = tester
            .run_cipher_test_loop(&None, suites, 10, Protocol::TLS12)
            .await;
        drop(guard);

        assert!(results.is_empty());
        assert_eq!(failed_probes, 6, "each suite counted once");
        assert_eq!(checks.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(pacer.service_epoch(), 1);
        let logs = String::from_utf8(logs.lock().unwrap().clone()).unwrap();
        let events: Vec<serde_json::Value> = logs
            .lines()
            .filter_map(|line| serde_json::from_str(line).ok())
            .collect();
        let event = |name: &str| {
            events
                .iter()
                .find(|event| event["fields"]["event_name"] == name)
                .unwrap_or_else(|| panic!("{name} not logged: {logs}"))
                .clone()
        };
        let capped = event("cipher_test.concurrency.handshake_time_cap");
        assert_eq!(capped["fields"]["previous_concurrency"], 10);
        assert_eq!(capped["fields"]["concurrency"], 1);
        let requeued = event("cipher_test.failed_probes_requeued");
        assert_eq!(requeued["level"], "DEBUG");
        assert_eq!(requeued["fields"]["suites"], 6);
    }

    #[tokio::test]
    async fn run_cipher_test_loop_stops_if_given_an_empty_batch_size() {
        let tester = CipherTester::new(dummy_target());

        let (results, network_errors, failed_probes, silent_closes) = tester
            .run_cipher_test_loop(
                &None,
                vec![tls12_cipher("002F", "AES128-CBC", 128)],
                0,
                Protocol::TLS12,
            )
            .await;

        assert!(results.is_empty());
        assert_eq!(network_errors, 0);
        assert_eq!(failed_probes, 0);
        assert!(silent_closes.is_empty());
    }

    #[tokio::test]
    async fn run_cipher_test_loop_applies_adaptive_concurrency_before_batching() {
        let (target, _) = closed_target();
        let adaptive = Arc::new(crate::utils::adaptive::AdaptiveController::new(
            std::time::Duration::from_secs(1),
            std::time::Duration::from_secs(1),
            std::time::Duration::from_millis(10),
            std::time::Duration::from_millis(100),
            1,
            2,
        ));
        let tester = CipherTester::new(target)
            .with_connect_timeout(std::time::Duration::from_millis(100))
            .with_adaptive(Some(adaptive));

        let (results, network_errors, failed_probes, silent_closes) = tester
            .run_cipher_test_loop(
                &None,
                vec![tls12_cipher("002F", "AES128-CBC", 128)],
                4,
                Protocol::TLS12,
            )
            .await;

        assert!(results.is_empty());
        assert_eq!(network_errors, 0);
        assert_eq!(failed_probes, 1);
        assert!(silent_closes.is_empty());
    }

    #[test]
    fn cipher_counts_tls13_always_forward_secrecy() {
        let tester = CipherTester::new(dummy_target());
        let ciphers = vec![make_cipher("1301", "TLSv1.3", "AESGCM", 256, false, "any")];
        let counts = tester.calculate_cipher_counts(&ciphers);
        assert_eq!(counts.forward_secrecy, 1);
    }

    #[test]
    fn cipher_counts_aead() {
        let tester = CipherTester::new(dummy_target());
        let ciphers = vec![
            tls12_cipher("009C", "AES128-GCM", 128),
            tls12_cipher("CCA8", "CHACHA20-POLY1305", 256),
            tls12_cipher("C09C", "AES128-CCM", 128),
            tls12_cipher("002F", "AES128-CBC", 128), // not AEAD
        ];
        let counts = tester.calculate_cipher_counts(&ciphers);
        assert_eq!(counts.aead, 3);
    }

    #[test]
    fn prepare_cipher_batch_filters_protocols_and_respects_pool_settings() {
        let tester = CipherTester::new(dummy_target()).with_max_concurrent_tests(4);
        let (recommended, concurrency, pool) = tester
            .prepare_cipher_batch(Protocol::TLS12)
            .expect("recommended TLS 1.2 ciphers should load");

        assert!(!recommended.is_empty());
        assert_eq!(concurrency, 4);
        assert!(pool.is_some());
        assert!(recommended.iter().all(|cipher| {
            tester.is_cipher_compatible_with_protocol(cipher, Protocol::TLS12)
                && u16::from_str_radix(&cipher.hexcode, 16).is_ok()
        }));

        let all_ciphers = CipherTester::new(dummy_target())
            .test_all(true)
            .with_connection_pool_size(0);
        let (all, _, pool) = all_ciphers
            .prepare_cipher_batch(Protocol::TLS12)
            .expect("all TLS 1.2 ciphers should load");
        assert!(all.len() >= recommended.len());
        assert!(pool.is_none());
    }

    #[test]
    fn cipher_hexcode_validation_distinguishes_tls_wide_and_invalid_values() {
        assert!(CipherTester::cipher_hexcode_is_offerable("c02f").unwrap());
        assert!(!CipherTester::cipher_hexcode_is_offerable("060040").unwrap());
        assert!(!CipherTester::cipher_hexcode_is_offerable("000000").unwrap());
        assert!(CipherTester::cipher_hexcode_is_offerable("not-hex").is_err());
    }

    #[tokio::test]
    async fn test_protocol_ciphers_aggregates_refused_loopback_probes() {
        let (target, _) = closed_target();
        let tester = CipherTester::new(target)
            .with_connect_timeout(std::time::Duration::from_millis(100))
            .with_max_concurrent_tests(1)
            .with_connection_pool_size(0);

        let summary = tester
            .test_protocol_ciphers(Protocol::TLS12)
            .await
            .expect("refused probes should produce an empty summary");

        assert_eq!(summary.protocol, Protocol::TLS12);
        assert!(summary.supported_ciphers.is_empty());
        assert!(!summary.server_ordered);
        assert!(summary.server_preference.is_empty());
        assert!(summary.preferred_cipher.is_none());
        assert!(summary.avg_handshake_time_ms.is_none());
    }

    #[tokio::test]
    async fn adjust_concurrency_reduces_recovers_and_honors_minimum() {
        assert_eq!(CipherTester::adjust_concurrency(3, 0, 10, 20).await, 5);
        assert_eq!(CipherTester::adjust_concurrency(8, 0, 10, 20).await, 3);
        assert_eq!(CipherTester::adjust_concurrency(1, 0, 1, 1).await, 1);
        assert_eq!(CipherTester::adjust_concurrency(0, 0, 2, 4).await, 3);
        assert_eq!(CipherTester::adjust_concurrency(0, 2, 2, 4).await, 2);
    }

    #[test]
    fn cipher_counts_mixed_suite() {
        let tester = CipherTester::new(dummy_target());
        let ciphers = vec![
            make_cipher("0000", "TLSv1.2", "NULL", 0, false, "RSA"),
            make_cipher("0003", "TLSv1.2", "DES40", 40, true, "RSA"),
            make_cipher("000A", "TLSv1.2", "DES-CBC", 56, false, "RSA"),
            tls12_cipher("002F", "AES128-CBC", 128),
            tls12_cipher("009D", "AES256-GCM", 256),
        ];
        let counts = tester.calculate_cipher_counts(&ciphers);
        assert_eq!(counts.total, 5);
        assert_eq!(counts.null_ciphers, 1);
        assert_eq!(counts.export_ciphers, 1);
        assert_eq!(counts.low_strength, 1);
        assert_eq!(counts.medium_strength, 1);
        assert_eq!(counts.high_strength, 1);
    }

    // --- batch size constants ---

    #[test]
    fn batch_size_multiplier_is_positive() {
        let multiplier = BATCH_SIZE_MULTIPLIER;
        assert!(multiplier > 0);
    }

    #[test]
    fn batch_size_calculation() {
        // Verify the batch size formula used in test_protocol_ciphers:
        // batch_size = current_batch_size * BATCH_SIZE_MULTIPLIER
        let concurrent = 10usize;
        let batch_size = concurrent * BATCH_SIZE_MULTIPLIER;
        assert_eq!(batch_size, concurrent * 5);
    }

    #[test]
    fn batch_drain_with_fewer_ciphers_than_batch_size() {
        // Simulates the drain logic: cipher_queue.drain(..cipher_queue.len().min(batch_size))
        let mut queue = vec![1, 2, 3];
        let batch_size = 50;
        let batch: Vec<_> = queue.drain(..queue.len().min(batch_size)).collect();
        assert_eq!(batch.len(), 3);
        assert!(queue.is_empty());
    }

    #[test]
    fn batch_drain_with_more_ciphers_than_batch_size() {
        let mut queue: Vec<i32> = (0..100).collect();
        let batch_size = 10usize * BATCH_SIZE_MULTIPLIER; // 50
        let batch: Vec<_> = queue.drain(..queue.len().min(batch_size)).collect();
        assert_eq!(batch.len(), 50);
        assert_eq!(queue.len(), 50);
    }

    // --- concurrency reduction logic ---

    #[test]
    fn concurrency_halved_on_minor_enetdown() {
        // When batch_enetdown <= current_batch_size / 2
        let current_batch_size: usize = 10;
        let batch_enetdown: usize = 3;
        let new_size = if batch_enetdown > current_batch_size / 2 {
            (current_batch_size / 3).max(1)
        } else {
            (current_batch_size / 2).max(1)
        };
        assert_eq!(new_size, 5);
    }

    #[test]
    fn concurrency_thirded_on_major_enetdown() {
        // When batch_enetdown > current_batch_size / 2
        let current_batch_size: usize = 10;
        let batch_enetdown: usize = 8;
        let new_size = if batch_enetdown > current_batch_size / 2 {
            (current_batch_size / 3).max(1)
        } else {
            (current_batch_size / 2).max(1)
        };
        assert_eq!(new_size, 3);
    }

    #[test]
    fn concurrency_never_drops_below_one() {
        let current_batch_size: usize = 1;
        let new_size = (current_batch_size / 3).max(1);
        assert_eq!(new_size, 1);
    }

    #[tokio::test]
    async fn prepare_retry_round_allows_full_max_retries() {
        // Regression test for S3: `max_retries=3` must permit 3 retry rounds
        // (rounds 1, 2, 3) — the previous "increment-then-check ge" pattern
        // rejected the third round, allowing only 2.
        //
        // We use `RETRY_BACKOFF_SECS=0` implicitly by not sleeping (test will
        // still take a few seconds at real backoff; keep total iterations low).
        let mut cipher_queue: Vec<CipherSuite> = Vec::new();
        let mut retry_queue: Vec<CipherSuite> = vec![tls12_cipher("0x0001", "AES128", 128)];
        let mut round: usize = 0;

        let r1 =
            CipherTester::prepare_retry_round(&mut cipher_queue, &mut retry_queue, &mut round, 3)
                .await;
        assert!(r1, "round 1 should proceed");
        assert_eq!(round, 1);
        // Simulate the caller re-populating retry_queue for another round.
        retry_queue.push(tls12_cipher("0x0002", "AES128", 128));

        let r2 =
            CipherTester::prepare_retry_round(&mut cipher_queue, &mut retry_queue, &mut round, 3)
                .await;
        assert!(r2, "round 2 should proceed");
        assert_eq!(round, 2);
        retry_queue.push(tls12_cipher("0x0003", "AES128", 128));

        let r3 =
            CipherTester::prepare_retry_round(&mut cipher_queue, &mut retry_queue, &mut round, 3)
                .await;
        assert!(r3, "round 3 should proceed (was rejected before the fix)");
        assert_eq!(round, 3);
        retry_queue.push(tls12_cipher("0x0004", "AES128", 128));

        let r4 =
            CipherTester::prepare_retry_round(&mut cipher_queue, &mut retry_queue, &mut round, 3)
                .await;
        assert!(!r4, "round 4 must be rejected when max_retries=3");
    }
}
