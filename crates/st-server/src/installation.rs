//! Installation-wide settings stored in the database (`installation`, one row).

use anyhow::Context as _;
use sqlx::PgPool;
use st_core::DigestSalt;

/// The digest salt every client must use (see `migrations/0007_installation.sql`).
///
/// # Errors
/// The database is unreachable, or the row is missing or malformed (migrations not run).
pub async fn digest_salt(db: &PgPool) -> anyhow::Result<DigestSalt> {
    let bytes: Vec<u8> = sqlx::query_scalar("SELECT digest_salt FROM installation")
        .fetch_one(db)
        .await
        .context("cannot read the installation row (run `migrate`)")?;
    DigestSalt::from_slice(&bytes).context("installation.digest_salt has an invalid length")
}
