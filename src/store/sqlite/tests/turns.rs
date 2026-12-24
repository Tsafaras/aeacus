use sqlx::sqlite::SqlitePoolOptions;

use super::*;

/// A write is refused by what the store reads on, however it is run, and taken with a turn.
#[tokio::test]
async fn a_write_without_its_turn_is_refused_the_first_time_it_is_run() {
    // One connection, which has the database to itself.
    let pool = SqlitePoolOptions::new().max_connections(1);
    let store = SqliteStore::new(pool.connect("sqlite::memory:").await.unwrap());
    let made = trace::query("CREATE TABLE things (id INTEGER)");
    made.execute(&store.turn().await.unwrap()).await.unwrap();

    const WRITE: &str = "INSERT INTO things VALUES (1) RETURNING id";
    let count = || trace::query_scalar::<_, i64>("SELECT count(*) FROM things");
    let refused = |error: Error| assert!(matches!(error, Error::InvalidArgument(_)), "{error}");
    refused(trace::query(WRITE).execute(store.reads()).await.unwrap_err());
    refused(trace::query(WRITE).fetch_optional(store.reads()).await.err().unwrap());
    let mut reader = store.reader().await.unwrap();
    refused(trace::query(WRITE).fetch_one(&mut reader).await.err().unwrap());
    // A `WITH` may hold a write: SQLite would run it.
    let hidden = "WITH one AS (SELECT 1) INSERT INTO things SELECT * FROM one";
    refused(trace::query(hidden).execute(&mut reader).await.unwrap_err());
    assert_eq!(count().fetch_one(&mut reader).await.unwrap(), 0);
    drop(reader);

    trace::query(WRITE).execute(&store.turn().await.unwrap()).await.unwrap();
    assert_eq!(count().fetch_one(store.reads()).await.unwrap(), 1);
}
