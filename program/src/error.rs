//! Why the program said no. Each reason is a custom error, 7100 and up, and one line in the transaction's log, so that a
//! failed transaction can be read in any explorer.
use pinocchio::error::ProgramError;

macro_rules! errors {
    ($($name:ident = $code:literal, $text:literal;)*) => {
        #[repr(u32)]
        #[derive(Clone, Copy)]
        pub enum GuardError { $($name = $code),* }
        impl GuardError {
            fn text(self) -> &'static str { match self { $(GuardError::$name => concat!("REFUSED ", $code, ": ", $text)),* } }
        }
    };
}

errors! {
    BadSignature = 7100, "the Falcon signature is not by the right key for exactly this action";
    WrongNonce = 7101, "this signature was used already, or something else was signed first";
    Expired = 7102, "the signature is out of date";
    ExpiryTooFar = 7103, "the signature's end date is too far ahead";
    WrongAddress = 7104, "an account is not at the address derived for it";
    NotAVault = 7105, "this account is not a vault of this program";
    WrongKeyAccount = 7106, "this key account does not hold the key that has to sign";
    WrongRequest = 7107, "this account is not a request to this vault";
    AlreadyExists = 7108, "this account exists already";
    BadPublicKey = 7109, "these bytes are not a Falcon-512 public key";
    InsufficientFunds = 7110, "the vault does not hold that much above its rent minimum";
    ZeroAmount = 7111, "the amount is zero";
    BadRecipient = 7112, "this address cannot be paid";
    RecipientBelowRent = 7113, "the payment is too small for an account that is still empty";
    WrongNetwork = 7114, "this program was built for a different network";
    NotWritable = 7115, "an account that has to be writable is read-only";
    Overflow = 7116, "a counter cannot go any higher";
    BadRules = 7117, "these rules contradict themselves";
    Stopped = 7118, "the vault is stopped";
    AlreadyStopped = 7119, "the vault is stopped already";
    WrongStopCode = 7120, "this is not the vault's stop code";
    AgentEnded = 7121, "the agent's end date has passed";
    RecipientNotListed = 7122, "the owner has not listed this recipient";
    UnderMinimum = 7123, "the payment is under the owner's minimum per payment";
    OverPayment = 7124, "the payment is over the owner's limit per payment";
    OverDay = 7125, "the payment would go over the owner's limit for 24 hours";
    OverRecipient = 7126, "the payment would go over the owner's limit for this recipient in 24 hours";
    RequestPaid = 7127, "this request was paid already";
    RequestStillOpen = 7128, "this request has not run out yet";
    WrongRefundAccount = 7129, "the rent goes back only to the wallet that paid it";
}

impl From<GuardError> for ProgramError {
    #[cold]
    #[inline(never)]
    fn from(e: GuardError) -> Self {
        let text = e.text();
        #[cfg(target_os = "solana")]
        unsafe { solana_define_syscall::definitions::sol_log_(text.as_ptr(), text.len() as u64) };
        #[cfg(not(target_os = "solana"))]
        let _ = text;
        ProgramError::Custom(e as u32)
    }
}
