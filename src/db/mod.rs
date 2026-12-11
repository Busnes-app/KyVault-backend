mod query_logger;

use std::{
    sync::{Arc, OnceLock},
    time::Duration,
};

use diesel::{
    Connection, RunQueryDsl,
    connection::{SimpleConnection, TransactionManager},
    r2d2::{CustomizeConnection, Pool, PooledConnection},
};
use rocket::{
    Request,
    http::Status,
    request::{FromRequest, Outcome},
};
use tokio::{
    sync::{Mutex, OwnedSemaphorePermit, Semaphore},
    time::timeout,
};

use crate::{
    CONFIG,
    error::{Error, MapResult},
};

// These changes are based on Rocket 0.5-rc wrapper of Diesel: https://github.com/SergioBenitez/Rocket/blob/v0.5-rc/contrib/sync_db_pools
// A wrapper around spawn_blocking that propagates panics to the calling code.
pub async fn run_blocking<F, R>(job: F) -> R
where
    F: FnOnce() -> R + Send + 'static,
    R: Send + 'static,
{
    match tokio::task::spawn_blocking(job).await {
        Ok(ret) => ret,
        Err(e) => match e.try_into_panic() {
            Ok(panic) => std::panic::resume_unwind(panic),
            Err(_) => unreachable!("spawn_blocking tasks are never cancelled"),
        },
    }
}

// This is used to generate the main DbConn and DbPool enums, which contain one variant for each database supported
#[derive(diesel::MultiConnection)]
pub enum DbConnInner {
    #[cfg(mysql)]
    Mysql(diesel::mysql::MysqlConnection),
    #[cfg(postgresql)]
    Postgresql(diesel::pg::PgConnection),
    #[cfg(sqlite)]
    Sqlite(diesel::sqlite::SqliteConnection),
}

/// Custom connection manager that implements manual connection establishment
pub struct DbConnManager {
    database_url: String,
}

impl DbConnManager {
    pub fn new(database_url: &str) -> Self {
        Self {
            database_url: database_url.to_owned(),
        }
    }

    fn establish_connection(&self) -> Result<DbConnInner, diesel::r2d2::Error> {
        match DbConnType::from_url(&self.database_url) {
            #[cfg(mysql)]
            Ok(DbConnType::Mysql) => {
                let conn = diesel::mysql::MysqlConnection::establish(&self.database_url)?;
                Ok(DbConnInner::Mysql(conn))
            }
            #[cfg(postgresql)]
            Ok(DbConnType::Postgresql) => {
                let conn = diesel::pg::PgConnection::establish(&self.database_url)?;
                Ok(DbConnInner::Postgresql(conn))
            }
            #[cfg(sqlite)]
            Ok(DbConnType::Sqlite) => {
                let conn = diesel::sqlite::SqliteConnection::establish(&self.database_url)?;
                Ok(DbConnInner::Sqlite(conn))
            }

            Err(e) => Err(diesel::r2d2::Error::ConnectionError(diesel::ConnectionError::InvalidConnectionUrl(
                format!("Unable to estabilsh a connection: {e:?}"),
            ))),
        }
    }
}

impl diesel::r2d2::ManageConnection for DbConnManager {
    type Connection = DbConnInner;
    type Error = diesel::r2d2::Error;

    fn connect(&self) -> Result<Self::Connection, Self::Error> {
        self.establish_connection()
    }

    fn is_valid(&self, conn: &mut Self::Connection) -> Result<(), Self::Error> {
        use diesel::r2d2::R2D2Connection;
        conn.ping().map_err(diesel::r2d2::Error::QueryError)
    }

    fn has_broken(&self, conn: &mut Self::Connection) -> bool {
        use diesel::r2d2::R2D2Connection;
        conn.is_broken()
    }
}

#[derive(Eq, PartialEq)]
pub enum DbConnType {
    #[cfg(mysql)]
    Mysql,
    #[cfg(postgresql)]
    Postgresql,
    #[cfg(sqlite)]
    Sqlite,
}

pub static ACTIVE_DB_TYPE: OnceLock<DbConnType> = OnceLock::new();

pub struct DbConn {
    conn: Arc<Mutex<Option<PooledConnection<DbConnManager>>>>,
    permit: Option<OwnedSemaphorePermit>,
}

#[derive(Debug)]
pub struct DbConnOptions {
    pub init_stmts: String,
}

impl CustomizeConnection<DbConnInner, diesel::r2d2::Error> for DbConnOptions {
    fn on_acquire(&self, conn: &mut DbConnInner) -> Result<(), diesel::r2d2::Error> {
        if !self.init_stmts.is_empty() {
            conn.batch_execute(&self.init_stmts).map_err(diesel::r2d2::Error::QueryError)?;
        }
        Ok(())
    }
}

#[derive(Clone)]
pub struct DbPool {
    // This is an 'Option' so that we can drop the pool in a 'spawn_blocking'.
    pool: Option<Pool<DbConnManager>>,
    semaphore: Arc<Semaphore>,
}

impl Drop for DbConn {
    fn drop(&mut self) {
        let conn = Arc::clone(&self.conn);
        let permit = self.permit.take();

        // Since connection can't be on the stack in an async fn during an
        // await, we have to spawn a new blocking-safe thread...
        tokio::task::spawn_blocking(move || {
            // And then re-enter the runtime to wait on the async mutex, but in a blocking fashion.
            let mut conn = tokio::runtime::Handle::current().block_on(conn.lock_owned());

            if let Some(conn) = conn.take() {
                drop(conn);
            }

            // Drop permit after the connection is dropped
            drop(permit);
        });
    }
}

impl Drop for DbPool {
    fn drop(&mut self) {
        let pool = self.pool.take();
        // Only use spawn_blocking if the Tokio runtime is still available
        // Otherwise the pool will be dropped on the current thread
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn_blocking(move || drop(pool));
        }
    }
}

impl DbPool {
    // For the given database URL, guess its type, run migrations, create pool, and return it
    pub fn from_config() -> Result<Self, Error> {
        let db_url = CONFIG.database_url();
        let conn_type = DbConnType::from_url(&db_url)?;

        // Only set the default instrumentation if the log level is specifically set to either warn, info or debug
        if log_enabled!(target: "vaultwarden::db::query_logger", log::Level::Warn)
            || log_enabled!(target: "vaultwarden::db::query_logger", log::Level::Info)
            || log_enabled!(target: "vaultwarden::db::query_logger", log::Level::Debug)
        {
            drop(diesel::connection::set_default_instrumentation(query_logger::simple_logger));
        }

        match conn_type {
            #[cfg(mysql)]
            DbConnType::Mysql => {
                mysql_migrations::run_migrations(&db_url)?;
            }
            #[cfg(postgresql)]
            DbConnType::Postgresql => {
                postgresql_migrations::run_migrations(&db_url)?;
            }
            #[cfg(sqlite)]
            DbConnType::Sqlite => {
                sqlite_migrations::run_migrations(&db_url)?;
            }
        }

        let max_conns = CONFIG.database_max_conns();
        let manager = DbConnManager::new(&db_url);
        let pool = Pool::builder()
            .max_size(max_conns)
            .min_idle(Some(CONFIG.database_min_conns()))
            .idle_timeout(Some(Duration::from_secs(u64::from(CONFIG.database_idle_timeout()))))
            .connection_timeout(Duration::from_secs(u64::from(CONFIG.database_timeout())))
            .connection_customizer(Box::new(DbConnOptions {
                init_stmts: conn_type.get_init_stmts(),
            }))
            .build(manager)
            .map_res("Failed to create pool")?;

        // Set a global to determine the database more easily throughout the rest of the code
        if ACTIVE_DB_TYPE.set(conn_type).is_err() {
            error!("Tried to set the active database connection type more than once.");
        }

        Ok(DbPool {
            pool: Some(pool),
            semaphore: Arc::new(Semaphore::new(max_conns as usize)),
        })
    }

    // Get a connection from the pool
    pub async fn get(&self) -> Result<DbConn, Error> {
        let duration = Duration::from_secs(u64::from(CONFIG.database_timeout()));
        let permit = match timeout(duration, Arc::clone(&self.semaphore).acquire_owned()).await {
            Ok(p) => p.expect("Semaphore should be open"),
            Err(_) => {
                err!("Timeout waiting for database connection");
            }
        };

        let p = self.pool.as_ref().expect("DbPool.pool should always be Some()");
        let pool = p.clone();
        let c =
            run_blocking(move || pool.get_timeout(duration)).await.map_res("Error retrieving connection from pool")?;
        Ok(DbConn {
            conn: Arc::new(Mutex::new(Some(c))),
            permit: Some(permit),
        })
    }
}

impl DbConnType {
    pub fn from_url(url: &str) -> Result<Self, Error> {
        // Mysql
        if url.len() > 6 && &url[..6] == "mysql:" {
            #[cfg(mysql)]
            return Ok(DbConnType::Mysql);

            #[cfg(not(mysql))]
            err!("`DATABASE_URL` is a MySQL URL, but the 'mysql' feature is not enabled")

        // Postgresql
        } else if url.len() > 11 && (&url[..11] == "postgresql:" || &url[..9] == "postgres:") {
            #[cfg(postgresql)]
            return Ok(DbConnType::Postgresql);

            #[cfg(not(postgresql))]
            err!("`DATABASE_URL` is a PostgreSQL URL, but the 'postgresql' feature is not enabled")

        // Sqlite (explicit)
        } else if url.len() > 7 && &url[..7] == "sqlite:" {
            #[cfg(sqlite)]
            return Ok(DbConnType::Sqlite);

            #[cfg(not(sqlite))]
            err!("`DATABASE_URL` is a SQLite URL, but the 'sqlite' feature is not enabled")
        }

        // No recognized scheme — assume legacy bare-path SQLite, but the database file must already exist.
        // This prevents misconfigured URLs (typos, quoted strings) from silently creating a new empty SQLite database.
        #[cfg(sqlite)]
        {
            if std::path::Path::new(url).exists() {
                return Ok(DbConnType::Sqlite);
            }
            err!(format!(
                "`DATABASE_URL` does not match any known database scheme (mysql://, postgresql://, sqlite://) \
                    and no existing SQLite database was found at '{url}'. \
                    If you intend to use SQLite, use an explicit `sqlite://` scheme in your `DATABASE_URL`. \
                    Otherwise, check your DATABASE_URL for typos or quoting issues."
            ))
        }

        #[cfg(not(sqlite))]
        err!("`DATABASE_URL` does not match any known database scheme (mysql://, postgresql://, sqlite://)")
    }

    pub fn get_init_stmts(&self) -> String {
        let init_stmts = CONFIG.database_conn_init();
        if init_stmts.is_empty() {
            self.default_init_stmts()
        } else {
            init_stmts
        }
    }

    pub fn default_init_stmts(&self) -> String {
        match self {
            #[cfg(mysql)]
            Self::Mysql => String::new(),
            #[cfg(postgresql)]
            Self::Postgresql => String::new(),
            #[cfg(sqlite)]
            Self::Sqlite => "PRAGMA busy_timeout = 5000; PRAGMA synchronous = NORMAL;".to_owned(),
        }
    }
}

impl DbConn {
    /// Takes ownership so cancellation drops the pooled connection rather than leaving an
    /// open transaction accessible to its caller. Diesel discards connections with open transactions.
    pub async fn write_transaction<T>(
        self,
        f: impl AsyncFnOnce(&DbConn) -> Result<T, Error>,
    ) -> Result<(Self, T), Error> {
        type Tx = <DbConnInner as Connection>::TransactionManager;
        self.run(|conn| {
            #[cfg(sqlite)]
            #[allow(irrefutable_let_patterns, reason = "single-variant when only sqlite is compiled in")]
            if let DbConnInner::Sqlite(sqlite) = conn {
                return diesel::connection::AnsiTransactionManager::begin_transaction_sql(sqlite, "BEGIN IMMEDIATE");
            }
            Tx::begin_transaction(conn)
        })
        .await?;
        let result = f(&self).await;
        let commit = result.is_ok();
        self.run(move |conn| {
            if commit {
                Tx::commit_transaction(conn)
            } else {
                Tx::rollback_transaction(conn)
            }
        })
        .await?;
        Ok((self, result?))
    }

    pub async fn run<F, R>(&self, f: F) -> R
    where
        F: FnOnce(&mut DbConnInner) -> R + Send,
        R: Send + 'static,
    {
        let conn = Arc::clone(&self.conn);
        let mut conn = conn.lock_owned().await;
        let conn = conn.as_mut().expect("Internal invariant broken: self.conn is Some");

        // Run blocking can't be used due to the 'static limitation, use block_in_place instead
        tokio::task::block_in_place(move || f(conn))
    }
}

#[macro_export]
macro_rules! db_run {
    ( $conn:ident: $body:block ) => {
        $conn.run(move |$conn| $body).await
    };

    ( $conn:ident: $( $($db:ident),+ $body:block )+ ) => {
        $conn.run(move |$conn| {
            match $conn {
                $($(
                #[cfg($db)]
                pastey::paste!(&mut $crate::db::DbConnInner::[<$db:camel>](ref mut $conn)) => {
                    $body
                },
            )+)+}
        }).await
    };
}

// Write all ToSql<Text, DB> and FromSql<Text, DB> given a serializable/deserializable type.
#[macro_export]
macro_rules! impl_FromToSqlText {
    ($name:ty) => {
        #[cfg(mysql)]
        impl ToSql<Text, diesel::mysql::Mysql> for $name {
            fn to_sql<'b>(&'b self, out: &mut Output<'b, '_, diesel::mysql::Mysql>) -> diesel::serialize::Result {
                serde_json::to_writer(out, self).map(|_| diesel::serialize::IsNull::No).map_err(Into::into)
            }
        }

        #[cfg(postgresql)]
        impl ToSql<Text, diesel::pg::Pg> for $name {
            fn to_sql<'b>(&'b self, out: &mut Output<'b, '_, diesel::pg::Pg>) -> diesel::serialize::Result {
                serde_json::to_writer(out, self).map(|_| diesel::serialize::IsNull::No).map_err(Into::into)
            }
        }

        #[cfg(sqlite)]
        impl ToSql<Text, diesel::sqlite::Sqlite> for $name {
            fn to_sql<'b>(&'b self, out: &mut Output<'b, '_, diesel::sqlite::Sqlite>) -> diesel::serialize::Result {
                serde_json::to_string(self).map_err(Into::into).map(|str| {
                    out.set_value(str);
                    diesel::serialize::IsNull::No
                })
            }
        }

        impl<DB: diesel::backend::Backend> FromSql<Text, DB> for $name
        where
            String: FromSql<Text, DB>,
        {
            fn from_sql(bytes: DB::RawValue<'_>) -> diesel::deserialize::Result<Self> {
                <String as FromSql<Text, DB>>::from_sql(bytes)
                    .and_then(|str| serde_json::from_str(&str).map_err(Into::into))
            }
        }
    };
}

pub mod schema;

// Reexport the models, needs to be after the macros are defined so it can access them
pub mod models;

/// Creates a back-up of the sqlite database
/// MySQL/MariaDB and PostgreSQL are not supported.
#[cfg(sqlite)]
pub fn backup_sqlite() -> Result<String, Error> {
    use diesel::Connection;

    let db_url = CONFIG.database_url();
    if DbConnType::from_url(&CONFIG.database_url()).is_ok_and(|t| t == DbConnType::Sqlite) {
        // Strip the sqlite:// prefix if present to get the raw file path
        let file_path = db_url.strip_prefix("sqlite://").unwrap_or(&db_url);
        // Open a read-only connection for the backup
        let mut conn = diesel::sqlite::SqliteConnection::establish(&format!("sqlite://{file_path}?mode=ro"))?;

        let db_path = std::path::Path::new(file_path).parent().unwrap();
        let backup_file = db_path
            .join(format!("db_{}.sqlite3", chrono::Utc::now().format("%Y%m%d_%H%M%S")))
            .to_string_lossy()
            .into_owned();

        diesel::sql_query("VACUUM INTO ?")
            .bind::<diesel::sql_types::Text, _>(&backup_file)
            .execute(&mut conn)
            .map(|_| ())
            .map_res("VACUUM INTO failed")?;

        Ok(backup_file)
    } else {
        err_silent!("The database type is not SQLite. Backups only works for SQLite databases")
    }
}

#[cfg(not(sqlite))]
pub fn backup_sqlite() -> Result<String, Error> {
    err_silent!("The database type is not SQLite. Backups only works for SQLite databases")
}

/// Get the SQL Server version
pub async fn get_sql_server_version(conn: &DbConn) -> String {
    db_run! { conn:
        postgresql,mysql {
            diesel::select(diesel::dsl::sql::<diesel::sql_types::Text>("version();"))
            .get_result::<String>(conn)
            .unwrap_or_else(|_| "Unknown".to_owned())
        }
        sqlite {
            diesel::select(diesel::dsl::sql::<diesel::sql_types::Text>("sqlite_version();"))
            .get_result::<String>(conn)
            .unwrap_or_else(|_| "Unknown".to_owned())
        }
    }
}

/// Attempts to retrieve a single connection from the managed database pool. If
/// no pool is currently managed, fails with an `InternalServerError` status. If
/// no connections are available, fails with a `ServiceUnavailable` status.
#[rocket::async_trait]
impl<'r> FromRequest<'r> for DbConn {
    type Error = ();

    async fn from_request(request: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        match request.rocket().state::<DbPool>() {
            Some(p) => match p.get().await {
                Ok(dbconn) => Outcome::Success(dbconn),
                _ => Outcome::Error((Status::ServiceUnavailable, ())),
            },
            None => Outcome::Error((Status::InternalServerError, ())),
        }
    }
}

/// In-memory SQLite connection with every migration applied and foreign keys enforced.
#[cfg(all(test, sqlite))]
pub fn test_sqlite_conn() -> DbConnInner {
    test_sqlite_conn_at(":memory:")
}

#[cfg(all(test, any(sqlite, postgresql, mysql)))]
impl DbPool {
    pub fn from_test_url(database_url: &str, init_stmts: String) -> Self {
        let manager = DbConnManager::new(database_url);
        let pool = Pool::builder()
            .max_size(1)
            .min_idle(Some(1))
            .idle_timeout(None)
            .connection_customizer(Box::new(DbConnOptions {
                init_stmts,
            }))
            .build(manager)
            .expect("build test pool");
        Self {
            pool: Some(pool),
            semaphore: Arc::new(Semaphore::new(1)),
        }
    }

    pub async fn get_test(&self) -> DbConn {
        let permit = Arc::clone(&self.semaphore).acquire_owned().await.expect("test semaphore");
        let pool = self.pool.as_ref().expect("DbPool.pool should always be Some()").clone();
        let c = run_blocking(move || pool.get_timeout(Duration::from_secs(30)))
            .await
            .expect("Error retrieving test connection from pool");
        DbConn {
            conn: Arc::new(Mutex::new(Some(c))),
            permit: Some(permit),
        }
    }
}

/// In-memory SQLite pool with every migration applied and foreign keys enforced.
#[cfg(all(test, sqlite))]
pub async fn test_sqlite_pool() -> DbPool {
    use diesel_migrations::MigrationHarness;
    let pool = DbPool::from_test_url("sqlite://:memory:?mode=memory", String::new());
    let conn = pool.get_test().await;
    conn.run(|conn| {
        let sqlite = match conn {
            DbConnInner::Sqlite(sqlite) => sqlite,
            #[cfg(any(mysql, postgresql))]
            _ => unreachable!("expected SQLite"),
        };
        sqlite.run_pending_migrations(sqlite_migrations::MIGRATIONS).expect("run sqlite migrations");
        diesel::sql_query("PRAGMA foreign_keys = ON").execute(conn).expect("enable foreign keys");
    })
    .await;
    pool
}

/// SQLite connection at `url` with migrations applied, foreign keys enforced, and a busy timeout
/// so multi-thread concurrency tests can share a file-backed database.
#[cfg(all(test, sqlite))]
pub fn test_sqlite_conn_at(url: &str) -> DbConnInner {
    use diesel_migrations::MigrationHarness;
    let mut conn = diesel::sqlite::SqliteConnection::establish(url).expect("open sqlite");
    diesel::sql_query("PRAGMA busy_timeout = 5000").execute(&mut conn).expect("set busy_timeout");
    conn.run_pending_migrations(sqlite_migrations::MIGRATIONS).expect("run sqlite migrations");
    diesel::sql_query("PRAGMA foreign_keys = ON").execute(&mut conn).expect("enable foreign keys");
    DbConnInner::Sqlite(conn)
}

/// A database for backend-generic tests: a file-backed SQLite (threads can share it) and, when
/// `KY_TEST_POSTGRES_DSN` / `KY_TEST_MYSQL_DSN` are set, PostgreSQL and MySQL. CI sets both; a
/// CI run (or `KY_TEST_REQUIRE_EXTERNAL_DB=1`) without them fails.
#[cfg(all(test, any(sqlite, postgresql, mysql)))]
#[derive(Clone)]
pub enum TestDb {
    #[cfg(sqlite)]
    Sqlite(String),
    #[cfg(postgresql)]
    Postgresql(String),
    #[cfg(mysql)]
    Mysql(String),
}

#[cfg(all(test, any(sqlite, postgresql, mysql)))]
impl TestDb {
    pub fn all() -> Vec<Self> {
        let mut dbs = Vec::new();
        #[cfg(sqlite)]
        {
            // Migrate one template per test binary and copy it: migrating every test's file kept
            // test threads busy long enough to reorder the CONFIG guard tests.
            static TEMPLATE: OnceLock<std::path::PathBuf> = OnceLock::new();
            let tmp =
                |name: &str| std::env::temp_dir().join(format!("kyvault-{name}-{}.sqlite3", crate::util::get_uuid()));
            let template = TEMPLATE.get_or_init(|| {
                let path = tmp("template");
                drop(test_sqlite_conn_at(&path.display().to_string()));
                path
            });
            let path = tmp("test");
            std::fs::copy(template, &path).expect("copy sqlite template");
            dbs.push(Self::Sqlite(path.display().to_string()));
        }
        #[cfg(any(postgresql, mysql))]
        let require_external =
            std::env::var_os("CI").is_some() || std::env::var("KY_TEST_REQUIRE_EXTERNAL_DB").as_deref() == Ok("1");
        #[cfg(postgresql)]
        match std::env::var("KY_TEST_POSTGRES_DSN") {
            Ok(dsn) => dbs.push(Self::Postgresql(dsn)),
            Err(_) => assert!(!require_external, "CI must set KY_TEST_POSTGRES_DSN"),
        }
        #[cfg(mysql)]
        match std::env::var("KY_TEST_MYSQL_DSN") {
            Ok(dsn) => dbs.push(Self::Mysql(dsn)),
            Err(_) => assert!(!require_external, "CI must set KY_TEST_MYSQL_DSN"),
        }
        dbs
    }

    pub fn open(&self) -> DbConnInner {
        match self {
            #[cfg(sqlite)]
            Self::Sqlite(path) => test_sqlite_conn_at(path),
            #[cfg(postgresql)]
            Self::Postgresql(dsn) => {
                use diesel_migrations::MigrationHarness;
                static MIGRATED: std::sync::Mutex<bool> = std::sync::Mutex::new(false);
                let mut conn = diesel::pg::PgConnection::establish(dsn).expect("connect to KY_TEST_POSTGRES_DSN");
                let mut migrated = MIGRATED.lock().unwrap();
                if !*migrated {
                    conn.run_pending_migrations(postgresql_migrations::MIGRATIONS).expect("run postgresql migrations");
                    *migrated = true;
                }
                DbConnInner::Postgresql(conn)
            }
            #[cfg(mysql)]
            Self::Mysql(dsn) => {
                use diesel_migrations::MigrationHarness;
                static MIGRATED: std::sync::Mutex<bool> = std::sync::Mutex::new(false);
                let mut conn = diesel::mysql::MysqlConnection::establish(dsn).expect("connect to KY_TEST_MYSQL_DSN");
                let mut migrated = MIGRATED.lock().unwrap();
                if !*migrated {
                    diesel::sql_query("SET FOREIGN_KEY_CHECKS = 0")
                        .execute(&mut conn)
                        .expect("disable mysql foreign key checks");
                    conn.run_pending_migrations(mysql_migrations::MIGRATIONS).expect("run mysql migrations");
                    diesel::sql_query("SET FOREIGN_KEY_CHECKS = 1")
                        .execute(&mut conn)
                        .expect("enable mysql foreign key checks");
                    *migrated = true;
                }
                DbConnInner::Mysql(conn)
            }
        }
    }
}

/// Isolated PostgreSQL test schema with all migrations applied; dropped automatically on `Drop`.
#[cfg(all(test, postgresql))]
pub struct TestPgDb {
    dsn: String,
    schema: String,
}

#[cfg(all(test, postgresql))]
impl TestPgDb {
    pub fn create(dsn: &str) -> Self {
        use diesel_migrations::MigrationHarness;
        let schema = format!("kv_test_{}", crate::crypto::generate_id::<8>());
        let mut admin = diesel::pg::PgConnection::establish(dsn).expect("connect postgresql");
        diesel::sql_query(format!("CREATE SCHEMA \"{schema}\"")).execute(&mut admin).expect("create pg schema");
        let db = Self {
            dsn: dsn.to_owned(),
            schema,
        };
        let mut conn = db.connect_raw();
        conn.run_pending_migrations(postgresql_migrations::MIGRATIONS).expect("run postgresql migrations");
        db
    }

    fn connect_raw(&self) -> diesel::pg::PgConnection {
        let mut conn = diesel::pg::PgConnection::establish(&self.dsn).expect("connect postgresql");
        diesel::sql_query(format!("SET search_path TO \"{}\"", self.schema))
            .execute(&mut conn)
            .expect("set pg search_path");
        conn
    }

    pub fn connect(&self) -> DbConnInner {
        DbConnInner::Postgresql(self.connect_raw())
    }

    pub fn pool(&self) -> DbPool {
        DbPool::from_test_url(&self.dsn, format!("SET search_path TO \"{}\"", self.schema))
    }
}

#[cfg(all(test, postgresql))]
impl Drop for TestPgDb {
    fn drop(&mut self) {
        if let Ok(mut admin) = diesel::pg::PgConnection::establish(&self.dsn) {
            drop(diesel::sql_query(format!("DROP SCHEMA IF EXISTS \"{}\" CASCADE", self.schema)).execute(&mut admin));
        }
    }
}

/// Isolated MySQL test database with all migrations applied; dropped automatically on `Drop`.
#[cfg(all(test, mysql))]
pub struct TestMysqlDb {
    admin_dsn: String,
    db_dsn: String,
    database: String,
}

#[cfg(all(test, mysql))]
impl TestMysqlDb {
    pub fn create(dsn: &str) -> Self {
        use diesel_migrations::MigrationHarness;
        let database = format!("kv_test_{}", crate::crypto::generate_id::<8>());
        let mut admin = diesel::mysql::MysqlConnection::establish(dsn).expect("connect mysql");
        diesel::sql_query(format!("CREATE DATABASE `{database}`")).execute(&mut admin).expect("create mysql db");
        let mut parsed = url::Url::parse(dsn).expect("parse mysql dsn");
        parsed.set_path(&format!("/{database}"));
        let db = Self {
            admin_dsn: dsn.to_owned(),
            db_dsn: parsed.into(),
            database,
        };
        let mut conn = db.connect_raw();
        diesel::sql_query("SET FOREIGN_KEY_CHECKS = 0").execute(&mut conn).expect("disable fk checks");
        conn.run_pending_migrations(mysql_migrations::MIGRATIONS).expect("run mysql migrations");
        diesel::sql_query("SET FOREIGN_KEY_CHECKS = 1").execute(&mut conn).expect("enable fk checks");
        db
    }

    fn connect_raw(&self) -> diesel::mysql::MysqlConnection {
        diesel::mysql::MysqlConnection::establish(&self.db_dsn).expect("connect mysql test db")
    }

    pub fn connect(&self) -> DbConnInner {
        DbConnInner::Mysql(self.connect_raw())
    }

    pub fn pool(&self) -> DbPool {
        DbPool::from_test_url(&self.db_dsn, String::new())
    }

    pub fn revert_last_migration(&self) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        use diesel_migrations::MigrationHarness;
        let mut conn = self.connect_raw();
        conn.revert_last_migration(mysql_migrations::MIGRATIONS)?;
        Ok(())
    }

    pub fn run_pending_migrations(&self) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        use diesel_migrations::MigrationHarness;
        let mut conn = self.connect_raw();
        conn.run_pending_migrations(mysql_migrations::MIGRATIONS)?;
        Ok(())
    }
}

#[cfg(all(test, mysql))]
impl Drop for TestMysqlDb {
    fn drop(&mut self) {
        if let Ok(mut admin) = diesel::mysql::MysqlConnection::establish(&self.admin_dsn) {
            drop(diesel::sql_query(format!("DROP DATABASE IF EXISTS `{}`", self.database)).execute(&mut admin));
        }
    }
}

// Embed the migrations from the migrations folder into the application
// This way, the program automatically migrates the database to the latest version
// https://docs.rs/diesel_migrations/*/diesel_migrations/macro.embed_migrations.html
#[cfg(sqlite)]
mod sqlite_migrations {
    use diesel::{Connection, RunQueryDsl};
    use diesel_migrations::{EmbeddedMigrations, MigrationHarness};
    pub const MIGRATIONS: EmbeddedMigrations = embed_migrations!("migrations/sqlite");

    pub fn run_migrations(db_url: &str) -> Result<(), super::Error> {
        // Establish a connection to the sqlite database (this will create a new one, if it does
        // not exist, and exit if there is an error).
        let mut connection = diesel::sqlite::SqliteConnection::establish(db_url)?;

        // Run the migrations after successfully establishing a connection
        // Disable Foreign Key Checks during migration
        // Scoped to a connection.
        diesel::sql_query("PRAGMA foreign_keys = OFF")
            .execute(&mut connection)
            .expect("Failed to disable Foreign Key Checks during migrations");

        // Turn on WAL in SQLite
        if crate::CONFIG.enable_db_wal() {
            diesel::sql_query("PRAGMA journal_mode=wal").execute(&mut connection).expect("Failed to turn on WAL");
        }

        connection.run_pending_migrations(MIGRATIONS).expect("Error running migrations");
        Ok(())
    }
}

#[cfg(mysql)]
mod mysql_migrations {
    use diesel::{Connection, RunQueryDsl};
    use diesel_migrations::{EmbeddedMigrations, MigrationHarness};
    pub const MIGRATIONS: EmbeddedMigrations = embed_migrations!("migrations/mysql");

    pub fn run_migrations(db_url: &str) -> Result<(), super::Error> {
        // Make sure the database is up to date (create if it doesn't exist, or run the migrations)
        let mut connection = diesel::mysql::MysqlConnection::establish(db_url)?;

        // Disable Foreign Key Checks during migration
        // Scoped to a connection/session.
        diesel::sql_query("SET FOREIGN_KEY_CHECKS = 0")
            .execute(&mut connection)
            .expect("Failed to disable Foreign Key Checks during migrations");

        connection.run_pending_migrations(MIGRATIONS).expect("Error running migrations");
        Ok(())
    }
}

#[cfg(postgresql)]
mod postgresql_migrations {
    use diesel::Connection;
    use diesel_migrations::{EmbeddedMigrations, MigrationHarness};
    pub const MIGRATIONS: EmbeddedMigrations = embed_migrations!("migrations/postgresql");

    pub fn run_migrations(db_url: &str) -> Result<(), super::Error> {
        // Make sure the database is up to date (create if it doesn't exist, or run the migrations)
        let mut connection = diesel::pg::PgConnection::establish(db_url)?;

        connection.run_pending_migrations(MIGRATIONS).expect("Error running migrations");
        Ok(())
    }
}

#[cfg(all(test, sqlite))]
mod migration_tests {
    use diesel::Connection;
    use diesel_migrations::MigrationHarness;

    #[test]
    fn sqlite_latest_migration_reverts_and_reapplies() {
        let mut conn = diesel::sqlite::SqliteConnection::establish(":memory:").unwrap();
        conn.run_pending_migrations(super::sqlite_migrations::MIGRATIONS).unwrap();
        conn.revert_last_migration(super::sqlite_migrations::MIGRATIONS).unwrap();
        conn.run_pending_migrations(super::sqlite_migrations::MIGRATIONS).unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn tenant_rows_are_detected_for_the_single_mode_guard() {
        use super::{DbConnInner, DbConnManager, DbPool};
        use crate::db::models::Tenant;

        let pool = DbPool {
            pool: Some(
                super::Pool::builder().max_size(1).build(DbConnManager::new("sqlite://:memory:?mode=memory")).unwrap(),
            ),
            semaphore: std::sync::Arc::new(tokio::sync::Semaphore::new(1)),
        };
        let conn = pool.get().await.unwrap();
        conn.run(|conn| {
            let sqlite = match conn {
                DbConnInner::Sqlite(sqlite) => sqlite,
                #[cfg(any(mysql, postgresql))]
                _ => unreachable!("expected SQLite"),
            };
            sqlite.run_pending_migrations(super::sqlite_migrations::MIGRATIONS).unwrap();
        })
        .await;
        assert!(!Tenant::any_exist(&conn).await.unwrap());
        Tenant::new("org-a".into(), "eu-west-1".into()).save(&conn).await.unwrap();
        assert!(Tenant::any_exist(&conn).await.unwrap());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn failed_attachment_rotation_rolls_back_cipher_and_earlier_attachment() {
        use super::{DbConnInner, DbConnManager, DbPool, schema::attachments};
        use crate::db::models::{Attachment, AttachmentId, Cipher, User};
        use diesel::prelude::*;

        let pool = DbPool {
            pool: Some(
                super::Pool::builder().max_size(1).build(DbConnManager::new("sqlite://:memory:?mode=memory")).unwrap(),
            ),
            semaphore: std::sync::Arc::new(tokio::sync::Semaphore::new(1)),
        };
        let conn = pool.get().await.unwrap();
        conn.run(|conn| {
            let sqlite = match conn {
                DbConnInner::Sqlite(sqlite) => sqlite,
                #[cfg(any(mysql, postgresql))]
                _ => unreachable!("expected SQLite"),
            };
            sqlite.run_pending_migrations(super::sqlite_migrations::MIGRATIONS).unwrap();
            diesel::sql_query("PRAGMA foreign_keys = ON").execute(conn).unwrap();
        })
        .await;

        let mut user = User::new("rotation@example.test", None);
        user.save(&conn).await.unwrap();
        let mut cipher = Cipher::new(1, "login".into());
        cipher.user_uuid = Some(user.uuid);
        cipher.key = Some("old-cipher-key".into());
        cipher.save(&conn).await.unwrap();

        let mut first = Attachment::new(
            AttachmentId("first".into()),
            cipher.uuid.clone(),
            "first".into(),
            1,
            Some("old-first".into()),
        );
        let mut second = Attachment::new(
            AttachmentId("second".into()),
            cipher.uuid.clone(),
            "second".into(),
            1,
            Some("old-second".into()),
        );
        first.save(&conn).await.unwrap();
        second.save(&conn).await.unwrap();
        conn.run(|conn| {
            diesel::sql_query(
                "CREATE TRIGGER refuse_second_rotation BEFORE UPDATE ON attachments WHEN OLD.id = 'second' \
                 BEGIN SELECT RAISE(ABORT, 'test attachment write failed'); END",
            )
            .execute(conn)
            .unwrap();
        })
        .await;

        cipher.key = Some("new-cipher-key".into());
        first.akey = Some("new-first".into());
        second.akey = Some("new-second".into());
        let rotated = [first, second];
        assert!(cipher.save_with_attachments(&rotated, &conn).await.is_err());

        let stored = Cipher::find_by_uuid(&cipher.uuid, &conn).await.unwrap();
        assert_eq!(stored.key.as_deref(), Some("old-cipher-key"), "failed rotation changed the cipher key");
        let stored_keys = conn
            .run(|conn| {
                attachments::table.order(attachments::id).select(attachments::akey).load::<Option<String>>(conn)
            })
            .await
            .unwrap();
        assert_eq!(stored_keys, [Some("old-first".into()), Some("old-second".into())]);

        conn.run(|conn| diesel::sql_query("DROP TRIGGER refuse_second_rotation").execute(conn).unwrap()).await;
        cipher.save_with_attachments(&rotated, &conn).await.unwrap();
        let stored = Cipher::find_by_uuid(&cipher.uuid, &conn).await.unwrap();
        assert_eq!(stored.key.as_deref(), Some("new-cipher-key"));
        for attachment in &rotated {
            let stored = Attachment::find_by_id(&attachment.id, &conn).await.unwrap();
            assert_eq!(stored.akey, attachment.akey);
        }
    }
}
