use crate::parser::ProxyEndpoint;
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock, RwLockReadGuard, RwLockWriteGuard};

/// Monotonic identifier assigned to each proxy entry in the pool.
pub type ProxyId = u64;

/// Lightweight handle to a pooled proxy endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyEntry {
    pub id: ProxyId,
    pub endpoint: ProxyEndpoint,
}

/// Outcome of a health probe for a single proxy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HealthUpdate {
    pub healthy: bool,
    pub exit_ip: Option<String>,
    pub latency_ms: u64,
    pub last_error: Option<String>,
}

/// Credential-redacted status view for a single proxy exposed on the admin API.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProxyStatusView {
    pub endpoint: String,
    pub healthy: bool,
    pub exit_ip: Option<String>,
    pub udp_supported: Option<bool>,
    pub last_check_ms: Option<u64>,
    pub last_error: Option<String>,
}

/// Point-in-time summary of the proxy pool exposed on `/status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PoolStatusSnapshot {
    pub total: usize,
    pub healthy: usize,
    pub unhealthy: usize,
    pub proxies: Vec<ProxyStatusView>,
}

#[derive(Debug)]
struct InternalProxy {
    id: ProxyId,
    endpoint: ProxyEndpoint,
    healthy: bool,
    exit_ip: Option<String>,
    udp_supported: Option<bool>,
    last_check_ms: Option<u64>,
    last_error: Option<String>,
}

impl InternalProxy {
    fn new(id: ProxyId, endpoint: ProxyEndpoint) -> Self {
        Self {
            id,
            endpoint,
            healthy: false,
            exit_ip: None,
            udp_supported: None,
            last_check_ms: None,
            last_error: None,
        }
    }

    fn to_entry(&self) -> ProxyEntry {
        ProxyEntry {
            id: self.id,
            endpoint: self.endpoint.clone(),
        }
    }
}

#[derive(Debug)]
struct PoolInner {
    proxies: Vec<InternalProxy>,
}

#[derive(Debug)]
struct PoolState {
    inner: RwLock<PoolInner>,
    rr_counter: AtomicUsize,
    next_id: AtomicU64,
}

/// Thread-safe shared proxy pool supporting round-robin selection, health/UDP state, and hot-reload reconciliation.
#[derive(Debug, Clone)]
pub struct ProxyPool {
    state: Arc<PoolState>,
}

impl ProxyPool {
    /// Create a new pool with all initial endpoints marked unhealthy until probed.
    pub fn new(initial: Vec<ProxyEndpoint>) -> Self {
        let next_id = AtomicU64::new(1);
        let mut seen = HashSet::with_capacity(initial.len());
        let mut proxies = Vec::with_capacity(initial.len());

        for endpoint in initial {
            if seen.insert(endpoint.clone()) {
                let id = next_id.fetch_add(1, Ordering::Relaxed);
                proxies.push(InternalProxy::new(id, endpoint));
            }
        }

        Self {
            state: Arc::new(PoolState {
                inner: RwLock::new(PoolInner { proxies }),
                rr_counter: AtomicUsize::new(0),
                next_id,
            }),
        }
    }

    /// Return all proxy entries currently in the pool in configured order.
    pub fn all_entries(&self) -> Vec<ProxyEntry> {
        let inner = self.read_inner();
        inner.proxies.iter().map(InternalProxy::to_entry).collect()
    }

    /// Return the number of currently healthy proxies.
    pub fn healthy_count(&self) -> usize {
        let inner = self.read_inner();
        inner.proxies.iter().filter(|p| p.healthy).count()
    }

    /// Select up to `max_count` unique healthy proxies in round-robin ring order.
    pub fn next_healthy_candidates(&self, max_count: usize) -> Vec<ProxyEntry> {
        self.select_candidates(Some(max_count), |p| p.healthy)
    }

    /// Select all healthy proxies that have not been marked UDP-unsupported in round-robin ring order.
    pub fn next_udp_candidates(&self) -> Vec<ProxyEntry> {
        self.select_candidates(None, |p| p.healthy && p.udp_supported != Some(false))
    }

    /// Apply a health check result for `id`, resetting `udp_supported` on recovery from unhealthy.
    pub fn update_health(&self, id: ProxyId, update: HealthUpdate) {
        let mut inner = self.write_inner();
        if let Some(proxy) = inner.proxies.iter_mut().find(|p| p.id == id) {
            // Re-probe UDP capability after an unhealthy period since upstream behavior may have changed.
            let recovered = !proxy.healthy && update.healthy;
            proxy.healthy = update.healthy;
            proxy.exit_ip = update.exit_ip;
            proxy.last_check_ms = Some(update.latency_ms);
            proxy.last_error = update.last_error;
            if recovered {
                proxy.udp_supported = None;
            }
        }
    }

    /// Immediately evict `id` from healthy rotation with an error reason.
    pub fn mark_unhealthy(&self, id: ProxyId, reason: String) {
        let mut inner = self.write_inner();
        if let Some(proxy) = inner.proxies.iter_mut().find(|p| p.id == id) {
            proxy.healthy = false;
            proxy.last_error = Some(reason);
        }
    }

    /// Record whether `id` supports SOCKS5 UDP ASSOCIATE.
    pub fn set_udp_supported(&self, id: ProxyId, supported: bool) {
        let mut inner = self.write_inner();
        if let Some(proxy) = inner.proxies.iter_mut().find(|p| p.id == id) {
            proxy.udp_supported = Some(supported);
        }
    }

    /// Reconcile the pool against a reloaded endpoint list, preserving existing state and returning newly added entries.
    pub fn reconcile_endpoints(&self, next: Vec<ProxyEndpoint>) -> Vec<ProxyEntry> {
        let mut inner = self.write_inner();
        let mut existing: HashMap<ProxyEndpoint, InternalProxy> = inner
            .proxies
            .drain(..)
            .map(|p| (p.endpoint.clone(), p))
            .collect();

        let mut seen = HashSet::with_capacity(next.len());
        let mut updated = Vec::with_capacity(next.len());
        let mut added = Vec::new();

        for endpoint in next {
            if !seen.insert(endpoint.clone()) {
                continue;
            }
            if let Some(old) = existing.remove(&endpoint) {
                updated.push(old);
            } else {
                let id = self.alloc_id();
                let entry = ProxyEntry {
                    id,
                    endpoint: endpoint.clone(),
                };
                updated.push(InternalProxy::new(id, endpoint));
                added.push(entry);
            }
        }

        inner.proxies = updated;
        added
    }

    /// Capture a credential-redacted status snapshot of the entire pool.
    pub fn status_snapshot(&self) -> PoolStatusSnapshot {
        let inner = self.read_inner();
        let total = inner.proxies.len();
        let mut healthy = 0;
        let proxies = inner
            .proxies
            .iter()
            .map(|p| {
                if p.healthy {
                    healthy += 1;
                }
                ProxyStatusView {
                    endpoint: p.endpoint.endpoint_label(),
                    healthy: p.healthy,
                    exit_ip: p.exit_ip.clone(),
                    udp_supported: p.udp_supported,
                    last_check_ms: p.last_check_ms,
                    last_error: p.last_error.clone(),
                }
            })
            .collect();

        PoolStatusSnapshot {
            total,
            healthy,
            unhealthy: total - healthy,
            proxies,
        }
    }

    fn select_candidates(
        &self,
        max_count: Option<usize>,
        predicate: impl Fn(&InternalProxy) -> bool,
    ) -> Vec<ProxyEntry> {
        if max_count == Some(0) {
            return Vec::new();
        }
        let inner = self.read_inner();
        let matching: Vec<&InternalProxy> = inner.proxies.iter().filter(|p| predicate(p)).collect();
        if matching.is_empty() {
            return Vec::new();
        }
        let len = matching.len();
        let take = max_count.map_or(len, |m| m.min(len));
        let start = self.state.rr_counter.fetch_add(1, Ordering::Relaxed) % len;
        (0..take)
            .map(|offset| matching[(start + offset) % len].to_entry())
            .collect()
    }

    fn alloc_id(&self) -> ProxyId {
        self.state.next_id.fetch_add(1, Ordering::Relaxed)
    }

    fn read_inner(&self) -> RwLockReadGuard<'_, PoolInner> {
        self.state
            .inner
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn write_inner(&self) -> RwLockWriteGuard<'_, PoolInner> {
        self.state
            .inner
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::parse_proxy_str;

    fn ep(line: &str) -> ProxyEndpoint {
        parse_proxy_str(line).endpoints.into_iter().next().unwrap()
    }

    #[test]
    fn test_round_robin_rotates_evenly_across_healthy_only() {
        let pool = ProxyPool::new(vec![
            ep("10.0.0.1:1080"),
            ep("10.0.0.2:1080"),
            ep("10.0.0.3:1080"),
        ]);
        let entries = pool.all_entries();
        assert_eq!(entries.len(), 3);

        pool.update_health(
            entries[0].id,
            HealthUpdate {
                healthy: true,
                exit_ip: Some("1.1.1.1".to_string()),
                latency_ms: 10,
                last_error: None,
            },
        );
        pool.update_health(
            entries[1].id,
            HealthUpdate {
                healthy: false,
                exit_ip: None,
                latency_ms: 15,
                last_error: Some("dial failed".to_string()),
            },
        );
        pool.update_health(
            entries[2].id,
            HealthUpdate {
                healthy: true,
                exit_ip: Some("3.3.3.3".to_string()),
                latency_ms: 12,
                last_error: None,
            },
        );

        let picks: Vec<ProxyId> = (0..4)
            .map(|_| {
                let batch = pool.next_healthy_candidates(1);
                assert_eq!(batch.len(), 1);
                batch[0].id
            })
            .collect();
        assert_eq!(
            picks,
            vec![entries[0].id, entries[2].id, entries[0].id, entries[2].id]
        );

        let batch3 = pool.next_healthy_candidates(3);
        assert_eq!(batch3.len(), 2);
        assert_eq!(
            batch3.iter().map(|e| e.id).collect::<Vec<_>>(),
            vec![entries[0].id, entries[2].id]
        );
    }

    #[test]
    fn test_mark_unhealthy_evicts_immediately_and_recovery_resets_udp() {
        let pool = ProxyPool::new(vec![ep("10.0.0.1:1080"), ep("10.0.0.2:1080")]);
        let entries = pool.all_entries();
        let id0 = entries[0].id;
        let id1 = entries[1].id;

        for id in [id0, id1] {
            pool.update_health(
                id,
                HealthUpdate {
                    healthy: true,
                    exit_ip: Some("1.2.3.4".to_string()),
                    latency_ms: 20,
                    last_error: None,
                },
            );
        }

        // Excluding id0 from UDP keeps it in TCP/healthy candidates.
        pool.set_udp_supported(id0, false);
        let healthy_ids: Vec<ProxyId> = pool
            .next_healthy_candidates(2)
            .into_iter()
            .map(|e| e.id)
            .collect();
        assert_eq!(healthy_ids.len(), 2);
        assert!(healthy_ids.contains(&id0));
        assert!(healthy_ids.contains(&id1));

        let udp_ids: Vec<ProxyId> = pool
            .next_udp_candidates()
            .into_iter()
            .map(|e| e.id)
            .collect();
        assert_eq!(udp_ids, vec![id1]);

        // Marking id0 unhealthy evicts it immediately from healthy candidates.
        pool.mark_unhealthy(id0, "relay connect failed".to_string());
        assert_eq!(pool.healthy_count(), 1);
        let after_evict: Vec<ProxyId> = pool
            .next_healthy_candidates(2)
            .into_iter()
            .map(|e| e.id)
            .collect();
        assert_eq!(after_evict, vec![id1]);

        // Recovering id0 resets udp_supported back to None so it re-enters UDP candidates.
        pool.update_health(
            id0,
            HealthUpdate {
                healthy: true,
                exit_ip: Some("1.2.3.4".to_string()),
                latency_ms: 25,
                last_error: None,
            },
        );
        let snap = pool.status_snapshot();
        assert_eq!(snap.proxies[0].udp_supported, None);
        let udp_after_recovery: Vec<ProxyId> = pool
            .next_udp_candidates()
            .into_iter()
            .map(|e| e.id)
            .collect();
        assert_eq!(udp_after_recovery.len(), 2);
        assert!(udp_after_recovery.contains(&id0));
        assert!(udp_after_recovery.contains(&id1));
    }

    #[test]
    fn test_reconcile_preserves_existing_state_removes_deleted_returns_new() {
        let ep_a = ep("10.0.0.1:1080");
        let ep_b = ep("10.0.0.2:1080");
        let ep_c = ep("10.0.0.3:1080");

        let pool = ProxyPool::new(vec![ep_a.clone(), ep_b.clone()]);
        let initial_entries = pool.all_entries();
        let id_a = initial_entries[0].id;

        pool.update_health(
            id_a,
            HealthUpdate {
                healthy: true,
                exit_ip: Some("1.2.3.4".to_string()),
                latency_ms: 15,
                last_error: None,
            },
        );
        pool.set_udp_supported(id_a, true);

        let added = pool.reconcile_endpoints(vec![ep_a.clone(), ep_c.clone()]);
        assert_eq!(added.len(), 1);
        assert_eq!(added[0].endpoint, ep_c);

        let current = pool.all_entries();
        assert_eq!(current.len(), 2);
        assert_eq!(current[0].id, id_a);
        assert_eq!(current[0].endpoint, ep_a);
        assert_eq!(current[1].id, added[0].id);
        assert_eq!(current[1].endpoint, ep_c);

        let snap = pool.status_snapshot();
        assert_eq!(snap.total, 2);
        assert_eq!(snap.healthy, 1);
        assert_eq!(snap.unhealthy, 1);

        assert_eq!(snap.proxies[0].endpoint, "10.0.0.1:1080");
        assert!(snap.proxies[0].healthy);
        assert_eq!(snap.proxies[0].exit_ip.as_deref(), Some("1.2.3.4"));
        assert_eq!(snap.proxies[0].udp_supported, Some(true));

        assert_eq!(snap.proxies[1].endpoint, "10.0.0.3:1080");
        assert!(!snap.proxies[1].healthy);
        assert_eq!(snap.proxies[1].exit_ip, None);
        assert_eq!(snap.proxies[1].udp_supported, None);
    }

    #[test]
    fn test_status_snapshot_redacts_credentials() {
        let pool = ProxyPool::new(vec![ep("socks5://secretuser:secretpass@1.2.3.4:1080")]);
        let json = serde_json::to_string(&pool.status_snapshot()).unwrap();

        assert!(json.contains("1.2.3.4:1080"));
        assert!(!json.contains("secretuser"));
        assert!(!json.contains("secretpass"));
    }

    #[test]
    fn test_empty_pool_and_steady_health_preserves_udp_supported() {
        let empty = ProxyPool::new(vec![]);
        assert_eq!(empty.healthy_count(), 0);
        assert!(empty.next_healthy_candidates(3).is_empty());
        assert!(empty.next_udp_candidates().is_empty());
        assert_eq!(
            empty.status_snapshot(),
            PoolStatusSnapshot {
                total: 0,
                healthy: 0,
                unhealthy: 0,
                proxies: vec![],
            }
        );

        let pool = ProxyPool::new(vec![ep("10.0.0.1:1080")]);
        let id = pool.all_entries()[0].id;
        assert!(pool.next_healthy_candidates(0).is_empty());

        pool.update_health(
            id,
            HealthUpdate {
                healthy: true,
                exit_ip: Some("1.1.1.1".to_string()),
                latency_ms: 10,
                last_error: None,
            },
        );
        pool.set_udp_supported(id, false);
        // Periodic health check staying healthy must preserve udp_supported = Some(false).
        pool.update_health(
            id,
            HealthUpdate {
                healthy: true,
                exit_ip: Some("1.1.1.1".to_string()),
                latency_ms: 11,
                last_error: None,
            },
        );
        assert_eq!(pool.status_snapshot().proxies[0].udp_supported, Some(false));
    }
}
