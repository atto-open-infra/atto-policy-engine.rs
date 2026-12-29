//! Local release-policy reference model, not a cryptographic authorization service.
//! Only a trusted host may construct this Authority and supply authenticated identities,
//! verified evidence receipts, trusted time and current fence observations.
#![forbid(unsafe_code)]
use std::collections::BTreeSet;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Release {
    pub repository: u64,
    pub revision: [u8; 20],
    pub artifact: [u8; 32],
    pub target: String,
    pub policy: [u8; 32],
    pub epoch: u64,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Evidence {
    pub repository: u64,
    pub revision: [u8; 20],
    pub artifact: [u8; 32],
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    InvalidConfiguration,
    WrongIdentity,
    EvidenceMismatch,
    PolicyMismatch,
    InvalidExpiry,
    Expired,
    StaleEpoch,
    Replay,
    ScopeMismatch,
    Exhausted,
}
/// Deliberately private fields and no Clone: issuance is the only safe constructor.
/// The nonce ledger is process-local; production must persist it with the deploy intent.
#[derive(Debug)]
pub struct Grant {
    authority: u64,
    release: Release,
    expires: u64,
    nonce: u64,
}
pub struct Authority {
    id: u64,
    builder: u64,
    verifier: u64,
    approver: u64,
    deployer: u64,
    policy: [u8; 32],
    next_nonce: u64,
    consumed: BTreeSet<u64>,
}
impl Authority {
    pub fn new(
        id: u64,
        builder: u64,
        verifier: u64,
        approver: u64,
        deployer: u64,
        policy: [u8; 32],
    ) -> Result<Self, Error> {
        let roles: BTreeSet<_> = [builder, verifier, approver, deployer]
            .into_iter()
            .collect();
        if id == 0 || roles.contains(&0) || roles.len() != 4 || policy == [0; 32] {
            return Err(Error::InvalidConfiguration);
        }
        Ok(Self {
            id,
            builder,
            verifier,
            approver,
            deployer,
            policy,
            next_nonce: 0,
            consumed: BTreeSet::new(),
        })
    }
    /// Caller must have authenticated both evidence issuer and independent approver.
    /// This function checks binding, not signatures or the truth of test evidence.
    pub fn authorize(
        &mut self,
        evidence_issuer: u64,
        requester: u64,
        evidence: &Evidence,
        release: Release,
        now: u64,
        expires: u64,
    ) -> Result<Grant, Error> {
        if evidence_issuer != self.verifier
            || requester != self.approver
            || requester == self.builder
        {
            return Err(Error::WrongIdentity);
        }
        if release.repository == 0
            || release.target.is_empty()
            || release.epoch == 0
            || release.artifact == [0; 32]
            || release.revision == [0; 20]
            || evidence.repository != release.repository
            || evidence.revision != release.revision
            || evidence.artifact != release.artifact
        {
            return Err(Error::EvidenceMismatch);
        }
        if release.policy != self.policy {
            return Err(Error::PolicyMismatch);
        }
        if expires <= now {
            return Err(Error::InvalidExpiry);
        }
        let nonce = self.next_nonce.checked_add(1).ok_or(Error::Exhausted)?;
        self.next_nonce = nonce;
        Ok(Grant {
            authority: self.id,
            release,
            expires,
            nonce,
        })
    }
    /// Checks the grant against the requested deployment and consumes it locally.
    /// Production must atomically check the authoritative fence, persist consumption
    /// and enqueue an idempotent deployment intent; this model does not deploy.
    pub fn consume(
        &mut self,
        identity: u64,
        grant: &Grant,
        requested: &Release,
        current_epoch: u64,
        now: u64,
    ) -> Result<(), Error> {
        if identity != self.deployer || grant.authority != self.id {
            return Err(Error::WrongIdentity);
        }
        if grant.release.policy != self.policy || requested.policy != self.policy {
            return Err(Error::PolicyMismatch);
        }
        if grant.release != *requested {
            return Err(Error::ScopeMismatch);
        }
        if now >= grant.expires {
            return Err(Error::Expired);
        }
        if current_epoch == 0 || current_epoch != requested.epoch {
            return Err(Error::StaleEpoch);
        }
        if !self.consumed.insert(grant.nonce) {
            return Err(Error::Replay);
        }
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn fixture() -> (Authority, Evidence, Release) {
        (
            Authority::new(9, 1, 2, 3, 4, [5; 32]).unwrap(),
            Evidence {
                repository: 1,
                revision: [2; 20],
                artifact: [3; 32],
            },
            Release {
                repository: 1,
                revision: [2; 20],
                artifact: [3; 32],
                target: "staging".into(),
                policy: [5; 32],
                epoch: 7,
            },
        )
    }
    #[test]
    fn separation_and_evidence_binding() {
        assert!(matches!(
            Authority::new(9, 1, 1, 3, 4, [5; 32]),
            Err(Error::InvalidConfiguration)
        ));
        let (mut a, e, mut r) = fixture();
        assert!(matches!(
            a.authorize(2, 1, &e, r.clone(), 0, 10),
            Err(Error::WrongIdentity)
        ));
        assert!(matches!(
            a.authorize(1, 3, &e, r.clone(), 0, 10),
            Err(Error::WrongIdentity)
        ));
        r.artifact = [9; 32];
        assert!(matches!(
            a.authorize(2, 3, &e, r, 0, 10),
            Err(Error::EvidenceMismatch)
        ));
    }
    #[test]
    fn target_policy_expiry_epoch_and_replay() {
        let (mut a, e, r) = fixture();
        let grant = a.authorize(2, 3, &e, r.clone(), 0, 10).unwrap();
        let mut other = r.clone();
        other.target = "production".into();
        assert_eq!(
            a.consume(4, &grant, &other, 7, 1),
            Err(Error::ScopeMismatch)
        );
        other = r.clone();
        other.policy = [8; 32];
        assert_eq!(
            a.consume(4, &grant, &other, 7, 1),
            Err(Error::PolicyMismatch)
        );
        assert_eq!(a.consume(1, &grant, &r, 7, 1), Err(Error::WrongIdentity));
        assert_eq!(a.consume(4, &grant, &r, 8, 1), Err(Error::StaleEpoch));
        assert_eq!(a.consume(4, &grant, &r, 7, 10), Err(Error::Expired));
        assert_eq!(a.consume(4, &grant, &r, 7, 1), Ok(()));
        assert_eq!(a.consume(4, &grant, &r, 7, 2), Err(Error::Replay));
    }
}
