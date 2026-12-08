mod sealed {
    pub trait Sealed {}
}

/// PostgreSQL transaction mode carried by a guard.
///
/// This trait is sealed. Use [`ReadOnly`] or [`ReadWrite`].
pub trait TxMode: sealed::Sealed + Send + Sync + 'static {
    /// Static SQL used to begin a transaction of this mode.
    const BEGIN_SQL: &'static str;
    /// Whether this mode starts a PostgreSQL read-only transaction.
    const IS_READ_ONLY: bool;
}

/// Read-only mode, enforced by PostgreSQL.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ReadOnly;

impl sealed::Sealed for ReadOnly {}

impl TxMode for ReadOnly {
    const BEGIN_SQL: &'static str = "BEGIN READ ONLY";
    const IS_READ_ONLY: bool = true;
}

/// Ordinary read-write transaction mode.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ReadWrite;

impl sealed::Sealed for ReadWrite {}

impl TxMode for ReadWrite {
    const BEGIN_SQL: &'static str = "BEGIN";
    const IS_READ_ONLY: bool = false;
}
