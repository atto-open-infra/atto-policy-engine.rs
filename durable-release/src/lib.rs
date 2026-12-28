//! Native reference for an independently governed Atto release-authority actor.
//! No deploy effect. Only trusted service may administer keys, clock and epoch.
#![forbid(unsafe_code)]
use ed25519_dalek::{Signature, VerifyingKey};
use rusqlite::{params,Connection,OptionalExtension,TransactionBehavior};
use std::{path::Path,time::Duration};
#[derive(Debug)]
pub enum Error { Sql(rusqlite::Error), Invalid, Scope, Signature, Expired, Replay, Stale, ClockRollback, Configuration }
impl From<rusqlite::Error> for Error{fn from(e:rusqlite::Error)->Self{Self::Sql(e)}}
type Result<T>=std::result::Result<T,Error>;
#[derive(Clone,Debug,PartialEq,Eq)]
pub struct Evidence {
    pub repository:i64, pub revision:[u8;20], pub artifact:[u8;32],
    pub test_evidence:[u8;32], pub policy:[u8;32],
}
#[derive(Clone,Debug,PartialEq,Eq)]
pub struct Release {
    pub evidence:Evidence, pub target:String, pub epoch:i64, pub expires:i64, pub nonce:[u8;32],
}
#[derive(Clone)]
pub struct Configuration {
    pub authority:[u8;32], pub repository:i64, pub policy:[u8;32],
    pub target:String, pub verifier:VerifyingKey, pub approver:VerifyingKey,
}
pub fn evidence_message(authority:&[u8;32],e:&Evidence)->Vec<u8>{
    let mut b=b"atto-ci-passing-evidence-v1\0".to_vec(); b.extend(authority);
    b.extend(e.repository.to_be_bytes()); b.extend(e.revision); b.extend(e.artifact);
    b.extend(e.test_evidence); b.extend(e.policy); b
}
pub fn approval_message(authority:&[u8;32],r:&Release)->Vec<u8>{
    let mut b=b"atto-ci-independent-approval-v1\0".to_vec();
    b.extend(evidence_message(authority,&r.evidence)); b.extend((r.target.len() as u64).to_be_bytes());
    b.extend(r.target.as_bytes()); b.extend(r.epoch.to_be_bytes()); b.extend(r.expires.to_be_bytes());
    b.extend(r.nonce); b
}
pub struct Authority { db:Connection,cfg:Configuration }
impl Authority {
    pub fn open(path:impl AsRef<Path>,cfg:Configuration)->Result<Self>{
        if cfg.authority==[0;32] || cfg.repository<=0 || cfg.policy==[0;32] ||
           !valid_target(&cfg.target) || cfg.verifier==cfg.approver ||
           cfg.verifier.is_weak() || cfg.approver.is_weak() {return Err(Error::Configuration);}
        let mut db=Connection::open(path)?; db.busy_timeout(Duration::from_secs(5))?;
        let mode:String=db.query_row("PRAGMA journal_mode=WAL",[],|r|r.get(0))?;
        if !mode.eq_ignore_ascii_case("wal"){return Err(Error::Configuration);}
        db.execute_batch("PRAGMA synchronous=FULL;
          CREATE TABLE IF NOT EXISTS config(id INTEGER PRIMARY KEY CHECK(id=1), binding BLOB NOT NULL, epoch INTEGER NOT NULL, clock INTEGER NOT NULL);
          CREATE TABLE IF NOT EXISTS intents(nonce BLOB PRIMARY KEY NOT NULL, body BLOB NOT NULL, verifier_sig BLOB NOT NULL, approver_sig BLOB NOT NULL) WITHOUT ROWID;")?;
        let mut binding=b"atto-release-config-v1\0".to_vec();
        binding.extend(cfg.authority); binding.extend(cfg.repository.to_be_bytes()); binding.extend(cfg.policy);
        binding.extend(cfg.verifier.to_bytes()); binding.extend(cfg.approver.to_bytes());
        binding.extend(cfg.target.as_bytes());
        let tx=db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute("INSERT OR IGNORE INTO config VALUES(1,?1,0,0)",[&binding])?;
        let existing:Vec<u8>=tx.query_row("SELECT binding FROM config WHERE id=1",[],|r|r.get(0))?;
        if existing!=binding{return Err(Error::Configuration);}
        tx.commit()?; Ok(Self{db,cfg})
    }
    /// Authorized placement controller only; sink also checks epoch at effect time.
    pub fn advance_epoch(&mut self,epoch:i64)->Result<()>{
        if epoch<=0{return Err(Error::Invalid);}
        let n=self.db.execute("UPDATE config SET epoch=?1 WHERE id=1 AND epoch<?1",[epoch])?;
        if n!=1{return Err(Error::Stale);} Ok(())
    }
    pub fn authorize_and_enqueue(&mut self,r:&Release,verifier_sig:&[u8;64],approver_sig:&[u8;64],now:i64)->Result<()>{
        let e=&r.evidence;
        if e.repository!=self.cfg.repository || e.policy!=self.cfg.policy || r.target!=self.cfg.target {return Err(Error::Scope);}
        if e.revision==[0;20] || e.artifact==[0;32] || e.test_evidence==[0;32] || r.nonce==[0;32] || now<0 || r.epoch<=0 {return Err(Error::Invalid);}
        if r.expires<=now{return Err(Error::Expired);}
        if r.expires>now.checked_add(3600).ok_or(Error::Invalid)? {return Err(Error::Invalid);}
        let body=approval_message(&self.cfg.authority,r);
        self.cfg.verifier.verify_strict(&evidence_message(&self.cfg.authority,e),&Signature::from_bytes(verifier_sig)).map_err(|_|Error::Signature)?;
        self.cfg.approver.verify_strict(&body,&Signature::from_bytes(approver_sig)).map_err(|_|Error::Signature)?;
        let tx=self.db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (epoch,last):(i64,i64)=tx.query_row("SELECT epoch,clock FROM config WHERE id=1",[],|row|Ok((row.get(0)?,row.get(1)?)))?;
        if now<last{return Err(Error::ClockRollback);}
        if r.epoch!=epoch{return Err(Error::Stale);}
        let old:Option<i64>=tx.query_row("SELECT 1 FROM intents WHERE nonce=?1",[&r.nonce[..]],|row|row.get(0)).optional()?;
        if old.is_some(){return Err(Error::Replay);}
        // Nonce consumption IS the journaled intent; there is no crash gap.
        tx.execute("INSERT INTO intents VALUES(?1,?2,?3,?4)",params![&r.nonce[..],body,&verifier_sig[..],&approver_sig[..]])?;
        tx.execute("UPDATE config SET clock=?1 WHERE id=1",[now])?; tx.commit()?; Ok(())
    }
    pub fn intent_count(&self)->Result<i64>{Ok(self.db.query_row("SELECT count(*) FROM intents",[],|r|r.get(0))?)}
}
fn valid_target(s:&str)->bool{!s.is_empty()&&s.len()<=128&&s.bytes().all(|b|b.is_ascii_alphanumeric()||b"-_".contains(&b))}
#[cfg(test)]
mod tests {
    use super::*;use ed25519_dalek::{SigningKey,Signer};
    fn fixture()->(Configuration,SigningKey,SigningKey,Release){
        let v=SigningKey::from_bytes(&[1;32]);let a=SigningKey::from_bytes(&[2;32]);
        let cfg=Configuration{authority:[3;32],repository:7,policy:[4;32],target:"staging".into(),verifier:v.verifying_key(),approver:a.verifying_key()};
        let r=Release{evidence:Evidence{repository:7,revision:[5;20],artifact:[6;32],test_evidence:[7;32],policy:[4;32]},
            target:"staging".into(),epoch:1,expires:100,nonce:[8;32]};(cfg,v,a,r)
    }
    fn sign(c:&Configuration,v:&SigningKey,a:&SigningKey,r:&Release)->([u8;64],[u8;64]){
        (v.sign(&evidence_message(&c.authority,&r.evidence)).to_bytes(),a.sign(&approval_message(&c.authority,r)).to_bytes())
    }
    #[test]fn persistent_replay_and_scope(){
        let d=tempfile::tempdir().unwrap();let path=d.path().join("release.db");
        let(c,v,a,r)=fixture();let (vs,asig)=sign(&c,&v,&a,&r);
        let mut db=Authority::open(&path,c.clone()).unwrap();db.advance_epoch(1).unwrap();
        db.authorize_and_enqueue(&r,&vs,&asig,10).unwrap();drop(db);
        let mut db=Authority::open(&path,c).unwrap();
        assert!(matches!(db.authorize_and_enqueue(&r,&vs,&asig,11),Err(Error::Replay)));
        assert_eq!(db.intent_count().unwrap(),1);
    }
    #[test]fn tamper_and_role_substitution(){
        let d=tempfile::tempdir().unwrap();let(c,v,a,mut r)=fixture();let (vs,asig)=sign(&c,&v,&a,&r);
        let mut db=Authority::open(d.path().join("release.db"),c).unwrap();db.advance_epoch(1).unwrap();
        assert!(matches!(db.authorize_and_enqueue(&r,&asig,&vs,10),Err(Error::Signature)));
        r.evidence.artifact=[9;32];assert!(matches!(db.authorize_and_enqueue(&r,&vs,&asig,10),Err(Error::Signature)));
        r.target="production".into();assert!(matches!(db.authorize_and_enqueue(&r,&vs,&asig,10),Err(Error::Scope)));
        assert_eq!(db.intent_count().unwrap(),0);
    }
    #[test]fn fenced_expired_and_config_drift(){
        let d=tempfile::tempdir().unwrap();let p=d.path().join("release.db");let(mut c,v,a,r)=fixture();let (vs,asig)=sign(&c,&v,&a,&r);
        let mut db=Authority::open(&p,c.clone()).unwrap();db.advance_epoch(2).unwrap();
        assert!(matches!(db.authorize_and_enqueue(&r,&vs,&asig,10),Err(Error::Stale)));
        assert!(matches!(db.authorize_and_enqueue(&r,&vs,&asig,100),Err(Error::Expired)));
        c.policy=[10;32];assert!(matches!(Authority::open(&p,c),Err(Error::Configuration)));
    }
    #[test]fn aborted_insert_does_not_consume_nonce(){
        let d=tempfile::tempdir().unwrap();let(c,v,a,r)=fixture();let(vs,asig)=sign(&c,&v,&a,&r);
        let mut db=Authority::open(d.path().join("release.db"),c).unwrap();db.advance_epoch(1).unwrap();
        db.db.execute_batch("CREATE TRIGGER fault BEFORE INSERT ON intents BEGIN SELECT RAISE(ABORT,'fault'); END;").unwrap();
        assert!(db.authorize_and_enqueue(&r,&vs,&asig,10).is_err());assert_eq!(db.intent_count().unwrap(),0);
        db.db.execute_batch("DROP TRIGGER fault").unwrap();
        db.authorize_and_enqueue(&r,&vs,&asig,10).unwrap();assert_eq!(db.intent_count().unwrap(),1);
    }
}
