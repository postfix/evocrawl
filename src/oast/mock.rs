//! In-memory `MockCollaborator` test double (OAST-01, determinism).
//!
//! Net-free: `mint` is a seeded-ChaCha, run-scoped token generator (no network); `poll` returns a
//! scripted inbox. It carries every P46 test and every family's positive/negative correlation case
//! (families 47–51) deterministically, with no real collaborator server.

use std::sync::Mutex;

use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha8Rng;

use super::{Collaborator, Interaction, MintedToken};
use crate::capability::CapabilityStatus;

/// A deterministic, net-free collaborator for tests. Mints run-scoped unguessable tokens from a
/// seeded `ChaCha8Rng` + a per-instance run nonce (so two instances never mint colliding tokens, and
/// a stale prior-run token never correlates — `[RT:H1]`); `poll` drains a scripted inbox.
pub struct MockCollaborator {
    domain: String,
    run_nonce: String,
    rng: Mutex<ChaCha8Rng>,
    /// Scripted interactions returned by `poll` (drained on each call so a bounded poll loop
    /// terminates). Empty ⇒ the "fired but no interaction ⇒ NotObserved" negative case.
    inbox: Mutex<Vec<Interaction>>,
    status: CapabilityStatus,
}

impl MockCollaborator {
    /// A usable (`Supported`) mock with an empty inbox: `domain`, deterministic `seed`, and a
    /// `run_nonce` distinguishing this run's tokens from any other.
    pub fn new(domain: impl Into<String>, seed: u64) -> Self {
        Self {
            domain: domain.into(),
            run_nonce: format!("{seed:04x}"),
            rng: Mutex::new(ChaCha8Rng::seed_from_u64(seed)),
            inbox: Mutex::new(Vec::new()),
            status: CapabilityStatus::Supported,
        }
    }

    /// Script the interactions `poll` will return (the collaborator "observed" these callbacks).
    pub fn with_interactions(mut self, interactions: Vec<Interaction>) -> Self {
        *self.inbox.get_mut().expect("mock inbox") = interactions;
        self
    }

    /// Force an `Unavailable` status (models "no collaborator reachable"). The drain then reports OOB
    /// families `Unavailable` — never `PolicyBlocked`, never clean (`[RT:M5]`).
    pub fn unavailable(mut self) -> Self {
        self.status = CapabilityStatus::Unavailable;
        self
    }

    /// Push one interaction onto the scripted inbox (builder-free mutation for test setup).
    pub fn push_interaction(&self, interaction: Interaction) {
        self.inbox.lock().expect("mock inbox").push(interaction);
    }
}

impl Collaborator for MockCollaborator {
    fn domain(&self) -> &str {
        &self.domain
    }

    fn mint(&self) -> MintedToken {
        // A run-scoped, unguessable token: run nonce + a fresh 64-bit seeded-ChaCha nonce, hex. Sync,
        // deterministic given the seed + call order, and net-free.
        let nonce: u64 = self.rng.lock().expect("mock rng").random();
        let token = format!("{}{nonce:016x}", self.run_nonce);
        let host = format!("{token}.{}", self.domain);
        MintedToken { token, host }
    }

    fn register<'a>(
        &'a self,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = anyhow::Result<()>> + Send + 'a>> {
        Box::pin(async { Ok(()) })
    }

    fn poll<'a>(
        &'a self,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = anyhow::Result<Vec<Interaction>>> + Send + 'a>,
    > {
        Box::pin(async move {
            let drained = std::mem::take(&mut *self.inbox.lock().expect("mock inbox"));
            Ok(drained)
        })
    }

    fn deregister<'a>(
        &'a self,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = anyhow::Result<()>> + Send + 'a>> {
        Box::pin(async { Ok(()) })
    }

    fn status(&self) -> CapabilityStatus {
        self.status
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oast::InteractionProtocol;

    #[test]
    fn mint_is_deterministic_and_run_scoped() {
        let a1 = MockCollaborator::new("oast.example", 1);
        let a2 = MockCollaborator::new("oast.example", 1);
        // Same seed ⇒ same mint sequence (deterministic).
        assert_eq!(a1.mint(), a2.mint());
        // Different seed ⇒ different run nonce ⇒ tokens never collide across runs ([RT:H1]).
        let b = MockCollaborator::new("oast.example", 2);
        assert_ne!(a1.mint().token, b.mint().token);
    }

    #[test]
    fn mint_host_is_token_dot_domain() {
        let c = MockCollaborator::new("oast.example", 7);
        let m = c.mint();
        assert_eq!(m.host, format!("{}.oast.example", m.token));
    }

    #[tokio::test]
    async fn poll_drains_scripted_inbox_once() {
        let c = MockCollaborator::new("oast.example", 3).with_interactions(vec![Interaction {
            token: "tok".into(),
            protocol: InteractionProtocol::Http,
            source: None,
            raw: "GET /tok".into(),
        }]);
        assert_eq!(c.poll().await.unwrap().len(), 1);
        assert_eq!(c.poll().await.unwrap().len(), 0, "inbox drains once");
    }
}
