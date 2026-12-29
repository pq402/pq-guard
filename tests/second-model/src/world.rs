//! LiteSVM with the built program, throwaway keys made in memory, and a record of every signature made.
use crate::wire::*;
use litesvm::{types::TransactionMetadata, LiteSVM};
use pqcrypto_falcon::falconpadded512 as falcon;
use pqcrypto_traits::sign::{DetachedSignature, PublicKey as _};
use solana_account::Account;
use solana_address::Address;
use solana_clock::Clock;
use solana_instruction::Instruction;
use solana_instruction_error::InstructionError;
use solana_keypair::Keypair;
use solana_message::Message;
use solana_signer::Signer;
use solana_transaction::Transaction;
use solana_transaction_error::TransactionError;
use std::collections::HashMap;

#[derive(Clone)]
pub struct FKey {
    pub pk: Vec<u8>,
    pub sk: falcon::SecretKey,
    pub hash: [u8; 32],
}
pub fn new_fkey() -> FKey {
    let (pk, sk) = falcon::keypair();
    let pk = pk.as_bytes().to_vec();
    let hash = sha(&[&pk]);
    FKey { pk, sk, hash }
}

#[derive(Clone, Debug, PartialEq)]
pub enum Out {
    Ok,
    /// (index of the failing instruction, our code)
    Refused(u8, u32),
    /// Anything else, including runtime errors
    Runtime(String),
}

pub struct World {
    pub svm: LiteSVM,
    pub program: Address,
    pub fkeys: Vec<FKey>,
    pub wallets: Vec<Keypair>,
    /// Ideal signatures: which key signed which digest. A signature that is not here is not valid.
    pub sigs: HashMap<Vec<u8>, (usize, [u8; 32])>,
    pub max_cu: HashMap<u8, u64>,
    pub max_size: HashMap<u8, usize>,
    pub last_logs: Vec<String>,
}
pub const T0: i64 = 1_798_545_600 + 1800; // 2026-12-29 12:30 UTC, in the middle of an hour

pub fn program_id() -> Address {
    Address::new_from_array(sha(&[b"guard-spec program id"]))
}
pub fn wallet(i: usize) -> Keypair {
    Keypair::new_from_array(sha(&[b"guard-spec wallet", &[i as u8]]))
}

impl World {
    pub fn new(so: &[u8], n_fkeys: usize, n_wallets: usize) -> World {
        let program = program_id();
        let mut svm = LiteSVM::new().with_transaction_history(0);
        svm.add_program(program, so).expect("load program");
        let mut w = World {
            svm,
            program,
            fkeys: { static K: std::sync::OnceLock<Vec<FKey>> = std::sync::OnceLock::new(); K.get_or_init(|| (0..8).map(|_| new_fkey()).collect())[..n_fkeys].to_vec() },
            wallets: (0..n_wallets).map(wallet).collect(),
            sigs: HashMap::new(),
            max_cu: HashMap::new(),
            max_size: HashMap::new(),
            last_logs: vec![],
        };
        for i in 0..n_wallets {
            w.fund(w.wallets[i].pubkey(), 1_000_000_000_000);
        }
        w.set_time(T0);
        w
    }
    pub fn fund(&mut self, a: Address, lamports: u64) {
        let mut acc = self.svm.get_account(&a).unwrap_or(Account { lamports: 0, data: vec![], owner: SYSTEM, executable: false, rent_epoch: u64::MAX });
        acc.lamports += lamports;
        self.svm.set_account(a, acc).unwrap();
    }
    pub fn time(&self) -> i64 {
        self.svm.get_sysvar::<Clock>().unix_timestamp
    }
    pub fn set_time(&mut self, t: i64) {
        let mut c: Clock = self.svm.get_sysvar();
        c.unix_timestamp = t;
        c.slot += 1;
        self.svm.set_sysvar(&c);
    }
    pub fn bal(&self, a: &Address) -> u64 {
        self.svm.get_balance(a).unwrap_or(0)
    }
    pub fn data(&self, a: &Address) -> Vec<u8> {
        self.svm.get_account(a).map(|x| x.data).unwrap_or_default()
    }
    pub fn rent(&self, n: usize) -> u64 {
        self.svm.minimum_balance_for_rent_exemption(n)
    }
    pub fn sign(&mut self, key: usize, digest: [u8; 32]) -> Vec<u8> {
        let s = falcon::detached_sign(&digest, &self.fkeys[key].sk).as_bytes().to_vec();
        assert_eq!(s.len(), SIG);
        self.sigs.insert(s.clone(), (key, digest));
        s
    }
    /// Ideal verification: the model never runs Falcon.
    pub fn signed_by(&self, sig: &[u8], hash: &[u8; 32], digest: &[u8; 32]) -> bool {
        self.sigs.get(sig).is_some_and(|(k, d)| self.fkeys[*k].hash == *hash && d == digest)
    }
    /// Sends in one transaction. Wallets that an instruction marks as signer sign, if we have them.
    pub fn send(&mut self, payer: usize, ixs: &[Instruction]) -> Out {
        self.svm.expire_blockhash();
        let mut all = vec![compute_limit(1_400_000)];
        all.extend_from_slice(ixs);
        let msg = Message::new(&all, Some(&self.wallets[payer].pubkey()));
        let mut tx = Transaction::new_unsigned(msg);
        let need = &tx.message.account_keys[..tx.message.header.num_required_signatures as usize];
        let signers: Vec<&Keypair> = need.iter().filter_map(|k| self.wallets.iter().find(|w| w.pubkey() == *k)).collect();
        if signers.len() != need.len() {
            return Out::Runtime("unsignable".into());
        }
        tx.sign(&signers, self.svm.latest_blockhash());
        let size = 1 + 64 * tx.signatures.len() + tx.message.serialize().len();
        let (out, meta) = match self.svm.send_transaction(tx) {
            Ok(m) => (Out::Ok, m),
            Err(f) => (
                match &f.err {
                    TransactionError::InstructionError(i, InstructionError::Custom(c)) if *i > 0 && ixs[*i as usize - 1].program_id == self.program && *c >= 7000 => Out::Refused(*i - 1, *c),
                    e => Out::Runtime(format!("{e:?}")),
                },
                f.meta,
            ),
        };
        self.note(ixs, size, &meta);
        out
    }
    fn note(&mut self, ixs: &[Instruction], size: usize, m: &TransactionMetadata) {
        self.last_logs = m.logs.clone();
        if ixs.len() == 1 && !ixs[0].data.is_empty() && ixs[0].program_id == self.program {
            let t = ixs[0].data[0];
            let e = self.max_cu.entry(t).or_default();
            *e = (*e).max(m.compute_units_consumed);
            let e = self.max_size.entry(t).or_default();
            *e = (*e).max(size);
        }
    }
}
pub fn compute_limit(n: u32) -> Instruction {
    let id: Address = "ComputeBudget111111111111111111111111111111".parse().unwrap();
    let mut data = vec![2];
    data.extend_from_slice(&n.to_le_bytes());
    Instruction { program_id: id, accounts: vec![], data }
}
