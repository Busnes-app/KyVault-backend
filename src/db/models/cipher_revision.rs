//! Hosted only: bounded, immutable copies of a cipher's stored ciphertext from before an overwrite.
//! The server never decrypts them. They count against the tenant's storage.

use chrono::{DateTime, NaiveDateTime, Utc};
use diesel::prelude::*;

use super::{Cipher, CipherId};
use crate::{
    api::EmptyResult,
    db::{DbConn, DbConnInner, schema::cipher_revisions},
    error::MapResult,
};

/// Revisions kept per cipher, newest first. Ids start with the creation time in microseconds, so
/// they order revisions even within one second.
pub const REVISIONS_KEPT: i64 = 5;
/// Revisions older than this are dropped on the cipher's next write.
pub const REVISION_MAX_AGE_SECS: i64 = 30 * 24 * 3600;
/// A write within this window of the newest revision adds none, so the copy from before a burst
/// of edits survives it. Without this, five quick overwrites would push every good copy out.
pub const REVISION_MIN_GAP_SECS: i64 = 24 * 3600;

/// What a hosted save does with the ciphertext it replaces.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub enum RevisionMode {
    /// Keep it, at most once per spacing window.
    #[default]
    WhenDue,
    /// Keep it whatever the window (a step-up-gated restore).
    Always,
    /// Keep nothing and drop the item's revisions, which no longer open (key rotation).
    DropAll,
}

#[derive(Identifiable, Queryable, Insertable)]
#[diesel(table_name = cipher_revisions)]
pub struct CipherRevision {
    pub id: String,
    pub cipher_uuid: CipherId,
    pub tenant_id: String,
    pub created_at: NaiveDateTime,
    pub atype: i32,
    pub name: String,
    pub notes: Option<String>,
    pub fields: Option<String>,
    pub data: String,
    pub password_history: Option<String>,
    pub key: Option<String>,
}

fn ts(secs: i64) -> NaiveDateTime {
    DateTime::from_timestamp(secs, 0).map_or_else(|| Utc::now().naive_utc(), |d| d.naive_utc())
}

impl CipherRevision {
    /// Whether overwriting `old` with `new` changes the stored ciphertext.
    pub fn differs(old: &Cipher, new: &Cipher) -> bool {
        (&old.name, &old.notes, &old.fields, &old.data, &old.password_history, &old.key, old.atype)
            != (&new.name, &new.notes, &new.fields, &new.data, &new.password_history, &new.key, new.atype)
    }

    pub fn storage_bytes(&self) -> i64 {
        let opt = |s: &Option<String>| s.as_deref().map_or(0, str::len);
        let total = self.name.len()
            + opt(&self.notes)
            + opt(&self.fields)
            + self.data.len()
            + opt(&self.password_history)
            + opt(&self.key);
        i64::try_from(total).unwrap_or(i64::MAX)
    }

    /// Whether a write at `now` should keep a copy of `cipher_uuid`'s current state.
    pub fn due_tx(conn: &mut DbConnInner, cipher_uuid: &CipherId, now_ts: i64) -> QueryResult<bool> {
        let newest: Option<NaiveDateTime> = cipher_revisions::table
            .filter(cipher_revisions::cipher_uuid.eq(cipher_uuid))
            .select(diesel::dsl::max(cipher_revisions::created_at))
            .first(conn)?;
        Ok(newest.is_none_or(|t| t.and_utc().timestamp() + REVISION_MIN_GAP_SECS <= now_ts))
    }

    /// Bytes held by `cipher_uuid`'s revisions.
    pub fn held_bytes_tx(conn: &mut DbConnInner, cipher_uuid: &CipherId) -> QueryResult<i64> {
        let held: Vec<Self> =
            cipher_revisions::table.filter(cipher_revisions::cipher_uuid.eq(cipher_uuid)).load(conn)?;
        Ok(held.iter().fold(0i64, |sum, r| sum.saturating_add(r.storage_bytes())))
    }

    /// Bytes `keep_tx` would drop for `cipher_uuid` if it ran at `now_ts`, so admission can count
    /// the net growth of a new revision.
    pub fn pruned_bytes_tx(conn: &mut DbConnInner, cipher_uuid: &CipherId, now_ts: i64) -> QueryResult<i64> {
        let cutoff = ts(now_ts - REVISION_MAX_AGE_SECS);
        let existing: Vec<Self> = cipher_revisions::table
            .filter(cipher_revisions::cipher_uuid.eq(cipher_uuid))
            .order(cipher_revisions::id.desc())
            .load(conn)?;
        // The new revision takes one of the kept places.
        let room = usize::try_from(REVISIONS_KEPT - 1).unwrap_or(0);
        let mut live = 0;
        let mut freed = 0i64;
        for r in existing {
            if r.created_at < cutoff {
                freed = freed.saturating_add(r.storage_bytes());
            } else {
                live += 1;
                if live > room {
                    freed = freed.saturating_add(r.storage_bytes());
                }
            }
        }
        Ok(freed)
    }

    /// Stores `old` as a revision of itself, then drops revisions past the age or count bound.
    pub fn keep_tx(conn: &mut DbConnInner, old: &Cipher, tid: &str, now_ts: i64) -> EmptyResult {
        let row = Self {
            id: format!("{:016x}-{}", Utc::now().timestamp_micros(), crate::util::get_uuid()),
            cipher_uuid: old.uuid.clone(),
            tenant_id: tid.to_owned(),
            created_at: ts(now_ts),
            atype: old.atype,
            name: old.name.clone(),
            notes: old.notes.clone(),
            fields: old.fields.clone(),
            data: old.data.clone(),
            password_history: old.password_history.clone(),
            key: old.key.clone(),
        };
        diesel::insert_into(cipher_revisions::table)
            .values(&row)
            .execute(conn)
            .map(drop)
            .map_res("Error keeping cipher revision")?;
        let mine = || cipher_revisions::table.filter(cipher_revisions::cipher_uuid.eq(&old.uuid));
        diesel::delete(mine().filter(cipher_revisions::created_at.lt(ts(now_ts - REVISION_MAX_AGE_SECS))))
            .execute(conn)
            .map(drop)
            .map_res("Error pruning cipher revisions")?;
        let kept: Vec<String> = mine()
            .order(cipher_revisions::id.desc())
            .select(cipher_revisions::id)
            .load(conn)
            .map_res("Error pruning cipher revisions")?;
        // MySQL has no OFFSET without LIMIT, so the surplus is cut here.
        let stale = kept.into_iter().skip(usize::try_from(REVISIONS_KEPT).unwrap_or(usize::MAX));
        diesel::delete(cipher_revisions::table.filter(cipher_revisions::id.eq_any(stale.collect::<Vec<_>>())))
            .execute(conn)
            .map(drop)
            .map_res("Error pruning cipher revisions")
    }

    /// The item's revisions that are still inside the age bound, newest first. Expired ones stay
    /// hidden until the next write prunes them.
    pub fn live_tx(conn: &mut DbConnInner, cipher_uuid: &CipherId, now_ts: i64) -> QueryResult<Vec<Self>> {
        cipher_revisions::table
            .filter(cipher_revisions::cipher_uuid.eq(cipher_uuid))
            .filter(cipher_revisions::created_at.ge(ts(now_ts - REVISION_MAX_AGE_SECS)))
            .order(cipher_revisions::id.desc())
            .load(conn)
    }

    pub fn find_tx(conn: &mut DbConnInner, id: &str, cipher_uuid: &CipherId, now_ts: i64) -> Option<Self> {
        cipher_revisions::table
            .filter(cipher_revisions::id.eq(id))
            .filter(cipher_revisions::cipher_uuid.eq(cipher_uuid))
            .filter(cipher_revisions::created_at.ge(ts(now_ts - REVISION_MAX_AGE_SECS)))
            .first(conn)
            .ok()
    }

    pub async fn find_by_cipher(cipher_uuid: &CipherId, conn: &DbConn) -> Vec<Self> {
        let cipher_uuid = cipher_uuid.clone();
        conn.run(move |conn| Self::live_tx(conn, &cipher_uuid, Utc::now().timestamp()))
            .await
            .expect("Error loading cipher revisions")
    }

    pub async fn find(id: &str, cipher_uuid: &CipherId, conn: &DbConn) -> Option<Self> {
        let (id, cipher_uuid) = (id.to_owned(), cipher_uuid.clone());
        conn.run(move |conn| Self::find_tx(conn, &id, &cipher_uuid, Utc::now().timestamp())).await
    }

    pub async fn delete_all_by_cipher(cipher_uuid: &CipherId, conn: &DbConn) -> EmptyResult {
        db_run! { conn: {
            diesel::delete(cipher_revisions::table.filter(cipher_revisions::cipher_uuid.eq(cipher_uuid)))
                .execute(conn)
                .map(drop)
                .map_res("Error deleting cipher revisions")
        }}
    }
}
