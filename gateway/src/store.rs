// SPDX-License-Identifier: BSD-3-Clause

//! Everything the gateway remembers, in PostgreSQL: people, the hashes of
//! their keys, the audit, and what each department has used.
//!
//! Nothing of it is held in memory between calls. Each call asks whether its
//! key is good, so a key that is revoked is refused from the next call on.

use std::error::Error as _;
use std::fmt;
use std::future::Future;
use std::time::Duration;

use deadpool_postgres::{
    Manager, ManagerConfig, Object, Pool, PoolError, RecyclingMethod, Runtime, Timeouts,
};
use jiff::civil::Date;
use jiff::Timestamp;
use tokio_postgres::{NoTls, Row};

use crate::keys::{self, NewKey};
use crate::protocol::Usage;

/// Run once each, in this order. A change to the tables is a new one.
const MIGRATIONS: [&str; 1] = [include_str!("../migrations/0001_start.sql")];

/// Held while the tables are brought up to date: any number, the same each
/// time.
const MIGRATING: i64 = 7_305_190_233_612_801;

/// How long the database may take before a call is told to come back later.
const PATIENCE: Duration = Duration::from_secs(5);

/// What went wrong, for the log. It holds no value of a row.
#[derive(Debug)]
pub struct Error(String);

impl Error {
    fn no_answer(within: Duration) -> Error {
        Error(format!("no answer in {} s", within.as_secs()))
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "the database: {}", self.0)
    }
}

impl From<tokio_postgres::Error> for Error {
    fn from(e: tokio_postgres::Error) -> Error {
        if let Some(db) = e.as_db_error() {
            return Error(format!("{} ({})", db.message(), db.code().code()));
        }
        let mut text = e.to_string();
        let mut cause = e.source();
        while let Some(c) = cause {
            text = format!("{text}: {c}");
            cause = c.source();
        }
        Error(text)
    }
}

impl From<PoolError> for Error {
    fn from(e: PoolError) -> Error {
        match e {
            PoolError::Backend(e) => e.into(),
            PoolError::Timeout(_) => Error::no_answer(PATIENCE),
            e => Error(e.to_string()),
        }
    }
}

pub type Result<T> = std::result::Result<T, Error>;

/// What the database says, if it says it soon. One that hangs, or that the
/// network has lost, must not keep a program waiting.
pub async fn soon<T>(asked: impl Future<Output = Result<T>>) -> Result<T> {
    let patience = PATIENCE * 2;
    tokio::time::timeout(patience, asked)
        .await
        .unwrap_or_else(|_| Err(Error::no_answer(patience)))
}

pub struct Store {
    pool: Pool,
}

/// Whose a key is, and whether it is good.
pub struct Caller {
    pub key: i64,
    pub person: i64,
    pub departments: Vec<String>,
    pub ends_at: Timestamp,
    pub revoked_at: Option<Timestamp>,
    pub stopped: bool,
}

/// A call that is let in.
pub struct Begun<'a> {
    pub caller: &'a Caller,
    pub department: &'a str,
    pub month: Date,
    pub operation: &'a str,
    pub streamed: bool,
    pub alias: &'a str,
    pub supplier: &'a str,
    pub model: &'a str,
    /// The estimate of its input, which stands until the call has ended.
    pub input: i64,
}

/// How a call ended.
pub struct Ended {
    pub result: &'static str,
    pub reason: Option<&'static str>,
    pub status: u16,
    pub usage: Usage,
    pub estimated: bool,
    pub took: Duration,
}

/// A call that is not let in.
pub struct Refused<'a> {
    pub caller: Option<&'a Caller>,
    pub department: &'a str,
    pub month: Date,
    pub operation: &'a str,
    pub alias: Option<&'a str>,
    pub reason: &'a str,
    pub status: u16,
}

/// What the login says of someone.
pub struct Identity {
    pub issuer: String,
    pub subject: String,
    pub name: String,
    pub email: String,
    pub departments: Vec<String>,
}

pub struct Person {
    pub id: i64,
    pub name: String,
    pub email: String,
    pub departments: Vec<String>,
    pub signed_in_at: Timestamp,
    pub stopped_at: Option<Timestamp>,
    /// The last key, whether it still works or not.
    pub key: Option<Key>,
    /// Of the month asked for.
    pub tokens: i64,
    pub calls: i64,
}

pub struct Key {
    pub start: String,
    pub made_at: Timestamp,
    pub ends_at: Timestamp,
    pub revoked_at: Option<Timestamp>,
    pub revoked_by: Option<String>,
    pub used_at: Option<Timestamp>,
}

impl Key {
    pub fn is_good(&self) -> bool {
        self.revoked_at.is_none() && self.ends_at > Timestamp::now()
    }
}

/// Which calls of the audit to give. Everything not said matches any.
#[derive(Clone, Default)]
pub struct Filter {
    pub person: Option<i64>,
    pub department: Option<String>,
    pub alias: Option<String>,
    pub result: Option<String>,
    pub from: Option<Timestamp>,
    pub to: Option<Timestamp>,
    /// Only calls with a lower number: the next page.
    pub before: Option<i64>,
}

/// A row of the audit.
pub struct Call {
    pub id: i64,
    pub at: Timestamp,
    pub person: Option<i64>,
    pub name: Option<String>,
    pub email: Option<String>,
    pub key: Option<String>,
    pub department: String,
    pub operation: String,
    pub streamed: bool,
    pub alias: Option<String>,
    pub supplier: Option<String>,
    pub model: Option<String>,
    pub result: String,
    pub reason: Option<String>,
    pub status: Option<i32>,
    pub usage: Usage,
    pub estimated: bool,
    pub took_ms: Option<i64>,
    pub times: i32,
    pub has_content: bool,
}

pub struct Content {
    pub request: Vec<u8>,
    pub answer: Vec<u8>,
    pub cut: bool,
}

/// What an administrator can do to someone.
#[derive(Clone, Copy)]
pub enum Deed {
    RevokeKey,
    Stop,
    /// Lets a stopped person in again.
    Start,
}

/// Something an administrator did.
pub struct Act {
    pub at: Timestamp,
    pub by: Option<String>,
    pub act: String,
    pub person: Option<String>,
    pub call: Option<i64>,
}

const PEOPLE: &str = "
    select p.id, p.name, p.email, p.departments, p.signed_in_at, p.stopped_at,
           k.start, k.made_at, k.ends_at, k.revoked_at, k.revoked_by,
           (select c.at from calls c
             where c.person = p.id and c.key = k.id and c.result <> 'refused'
             order by c.id desc limit 1),
           coalesce(u.tokens, 0), coalesce(u.calls, 0)
      from people p
      left join lateral
           (select * from keys where person = p.id order by id desc limit 1) k on true
      left join lateral
           (select sum(input + output)::bigint as tokens, count(*) as calls
              from calls where person = p.id and month = $1 and result <> 'refused') u on true";

const CALLS: &str = "
    select c.id, c.at, c.person, p.name, p.email, k.start, c.department, c.operation, c.streamed,
           c.alias, c.supplier, c.model, c.result, c.reason, c.status, c.input, c.cached,
           c.output, c.estimated, c.took_ms, c.times,
           exists (select from contents where call = c.id)
      from calls c
      left join people p on p.id = c.person
      left join keys k on k.id = c.key";

impl Store {
    pub fn new(mut to: tokio_postgres::Config) -> Result<Store> {
        // A connection whose other end is gone without a word is given up
        // within a minute or so; the system alone would take hours.
        to.application_name("zerg-gateway")
            .connect_timeout(PATIENCE)
            .keepalives_idle(Duration::from_secs(30))
            .keepalives_interval(Duration::from_secs(10))
            .tcp_user_timeout(Duration::from_secs(30));
        let manager = Manager::from_config(
            to,
            NoTls,
            ManagerConfig {
                recycling_method: RecyclingMethod::Fast,
            },
        );
        let pool = Pool::builder(manager)
            .max_size(16)
            .runtime(Runtime::Tokio1)
            .timeouts(Timeouts {
                wait: Some(PATIENCE),
                create: Some(PATIENCE),
                recycle: Some(PATIENCE),
            })
            .build()
            .map_err(|e| Error(e.to_string()))?;
        Ok(Store { pool })
    }

    async fn client(&self) -> Result<Object> {
        Ok(self.pool.get().await?)
    }

    /// Brings the tables up to date.
    pub async fn migrate(&self) -> Result<()> {
        let mut client = self.client().await?;
        let tx = client.transaction().await?;
        tx.execute("select pg_advisory_xact_lock($1)", &[&MIGRATING])
            .await?;
        tx.batch_execute(
            "create table if not exists migrations
                 (number int primary key, at timestamptz not null default now())",
        )
        .await?;
        let done: i32 = tx
            .query_one("select coalesce(max(number), 0) from migrations", &[])
            .await?
            .get(0);
        if done as usize > MIGRATIONS.len() {
            return Err(Error(
                "its tables are from a newer version of the gateway than this one".into(),
            ));
        }
        for (i, sql) in MIGRATIONS.iter().enumerate().skip(done as usize) {
            tx.batch_execute(sql).await?;
            tx.execute(
                "insert into migrations (number) values ($1)",
                &[&(i as i32 + 1)],
            )
            .await?;
        }
        Ok(tx.commit().await?)
    }

    pub async fn is_there(&self) -> Result<()> {
        self.client().await?.execute("select 1", &[]).await?;
        Ok(())
    }

    // ---- calls ----

    pub async fn caller(&self, hash: &[u8]) -> Result<Option<Caller>> {
        let client = self.client().await?;
        let query = client
            .prepare_cached(
                "select k.id, p.id, p.departments, k.ends_at, k.revoked_at, p.stopped_at is not null
                   from keys k join people p on p.id = k.person
                  where k.hash = $1",
            )
            .await?;
        let row = client.query_opt(&query, &[&hash]).await?;
        Ok(row.map(|r| Caller {
            key: r.get(0),
            person: r.get(1),
            departments: r.get(2),
            ends_at: r.get(3),
            revoked_at: r.get(4),
            stopped: r.get(5),
        }))
    }

    /// The tokens a department has used in a month.
    pub async fn used(&self, department: &str, month: Date) -> Result<i64> {
        let client = self.client().await?;
        let query = client
            .prepare_cached("select tokens from used where department = $1 and month = $2")
            .await?;
        let row = client.query_opt(&query, &[&department, &month]).await?;
        Ok(row.map_or(0, |r| r.get(0)))
    }

    /// Puts a call that is let in into the audit. Its number is what
    /// `finish` ends it by.
    pub async fn begin(&self, c: &Begun<'_>) -> Result<i64> {
        let client = self.client().await?;
        let query = client
            .prepare_cached(
                "insert into calls (person, key, department, month, operation, streamed, alias,
                                    supplier, model, input, result, estimated)
                 values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, 'running', true)
                 returning id",
            )
            .await?;
        let row = client
            .query_one(
                &query,
                &[
                    &c.caller.person,
                    &c.caller.key,
                    &c.department,
                    &c.month,
                    &c.operation,
                    &c.streamed,
                    &c.alias,
                    &c.supplier,
                    &c.model,
                    &c.input,
                ],
            )
            .await?;
        Ok(row.get(0))
    }

    /// Ends a call in the audit and adds its tokens to its department's, both
    /// or neither. Doing it twice counts once.
    pub async fn finish(&self, call: i64, e: &Ended) -> Result<()> {
        let client = self.client().await?;
        let query = client
            .prepare_cached(
                "with ended as (
                     update calls
                        set result = $2, reason = $3, status = $4, input = $5, cached = $6,
                            output = $7, estimated = $8, took_ms = $9
                      where id = $1 and result = 'running'
                  returning department, month, input + output as tokens)
                 insert into used (department, month, tokens)
                 select department, month, tokens from ended where tokens > 0
                     on conflict (department, month)
                     do update set tokens = used.tokens + excluded.tokens",
            )
            .await?;
        client
            .execute(
                &query,
                &[
                    &call,
                    &e.result,
                    &e.reason,
                    &i32::from(e.status),
                    &e.usage.input,
                    &e.usage.cached,
                    &e.usage.output,
                    &e.estimated,
                    &(e.took.as_millis() as i64),
                ],
            )
            .await?;
        Ok(())
    }

    /// Puts a call that is not let in into the audit, or counts it there if
    /// the same was refused within the last minute.
    pub async fn refuse(&self, r: &Refused<'_>) -> Result<i64> {
        let client = self.client().await?;
        let key = r.caller.map(|c| c.key);
        let again = client
            .prepare_cached(
                "update calls set times = times + 1
                  where id = (select id from calls
                               where result = 'refused' and at > now() - interval '1 minute'
                                 and key is not distinct from $1
                                 and alias is not distinct from $2
                                 and reason = $3 and operation = $4
                               order by id desc limit 1)
              returning id",
            )
            .await?;
        let row = client
            .query_opt(&again, &[&key, &r.alias, &r.reason, &r.operation])
            .await?;
        if let Some(row) = row {
            return Ok(row.get(0));
        }
        let query = client
            .prepare_cached(
                "insert into calls (person, key, department, month, operation, alias, result,
                                    reason, status)
                 values ($1, $2, $3, $4, $5, $6, 'refused', $7, $8)
                 returning id",
            )
            .await?;
        let row = client
            .query_one(
                &query,
                &[
                    &r.caller.map(|c| c.person),
                    &key,
                    &r.department,
                    &r.month,
                    &r.operation,
                    &r.alias,
                    &r.reason,
                    &i32::from(r.status),
                ],
            )
            .await?;
        Ok(row.get(0))
    }

    /// Which of these running calls are made with a key that is no longer
    /// good.
    pub async fn stopped(&self, calls: &[i64]) -> Result<Vec<i64>> {
        let client = self.client().await?;
        let query = client
            .prepare_cached(
                "select c.id
                   from calls c join keys k on k.id = c.key join people p on p.id = c.person
                  where c.id = any($1) and (k.revoked_at is not null or p.stopped_at is not null)",
            )
            .await?;
        let rows = client.query(&query, &[&calls]).await?;
        Ok(rows.iter().map(|r| r.get(0)).collect())
    }

    /// Ends the calls that have been running for longer than any may: a
    /// gateway that was killed left them. Their input counts as estimated.
    pub async fn end_lost(&self, longest: Duration) -> Result<u64> {
        let client = self.client().await?;
        let row = client
            .query_one(
                "with ended as (
                     update calls set result = 'interrupted', reason = 'gateway_died'
                      where result = 'running' and at < now() - make_interval(secs => $1)
                  returning department, month, input + output as tokens),
                 added as (
                     insert into used (department, month, tokens)
                     select department, month, sum(tokens)::bigint from ended
                      group by department, month having sum(tokens) > 0
                         on conflict (department, month)
                         do update set tokens = used.tokens + excluded.tokens)
                 select count(*) from ended",
                &[&longest.as_secs_f64()],
            )
            .await?;
        Ok(row.get::<_, i64>(0) as u64)
    }

    pub async fn keep(&self, call: i64, content: &Content) -> Result<()> {
        let client = self.client().await?;
        client
            .execute(
                "insert into contents (call, request, answer, cut) values ($1, $2, $3, $4)
                     on conflict do nothing",
                &[&call, &content.request, &content.answer, &content.cut],
            )
            .await?;
        Ok(())
    }

    /// Forgets what is older than is kept, some at a time so that no lock is
    /// held for long. Says how many rows went.
    pub async fn forget(&self, days: u32, content_days: u32) -> Result<u64> {
        const SOME: i64 = 5000;
        let client = self.client().await?;
        let mut gone = 0;
        for (sql, days) in [
            (
                "delete from contents where call in
                     (select c.id from calls c join contents t on t.call = c.id
                       where c.at < now() - make_interval(days => $1) limit $2)",
                content_days,
            ),
            (
                "delete from calls where id in
                     (select id from calls where at < now() - make_interval(days => $1) limit $2)",
                days,
            ),
        ] {
            loop {
                let n = client.execute(sql, &[&(days as i32), &SOME]).await?;
                gone += n;
                if n < SOME as u64 {
                    break;
                }
            }
        }
        Ok(gone)
    }

    // ---- people and keys ----

    pub async fn signed_in(&self, who: &Identity) -> Result<i64> {
        let client = self.client().await?;
        let row = client
            .query_one(
                "insert into people (issuer, subject, name, email, departments)
                 values ($1, $2, $3, $4, $5)
                     on conflict (issuer, subject) do update
                        set name = excluded.name, email = excluded.email,
                            departments = excluded.departments, signed_in_at = now()
              returning id",
                &[
                    &who.issuer,
                    &who.subject,
                    &who.name,
                    &who.email,
                    &who.departments,
                ],
            )
            .await?;
        Ok(row.get(0))
    }

    pub async fn person(&self, id: i64, month: Date) -> Result<Option<Person>> {
        let client = self.client().await?;
        let sql = format!("{PEOPLE} where p.id = $2");
        let row = client.query_opt(&sql, &[&month, &id]).await?;
        Ok(row.map(|r| person(&r)))
    }

    /// People whose name, address or department has `text` in it, two
    /// hundred at most.
    pub async fn people(&self, text: &str, month: Date) -> Result<Vec<Person>> {
        let client = self.client().await?;
        let sql = format!(
            "{PEOPLE}
              where $2 = '' or strpos(lower(p.name || ' ' || p.email || ' ' ||
                                            array_to_string(p.departments, ' ')), lower($2)) > 0
              order by lower(p.name), p.id limit 200"
        );
        let rows = client.query(&sql, &[&month, &text]).await?;
        Ok(rows.iter().map(person).collect())
    }

    /// Gives a person a new key, which ends the one before. False: the person
    /// is stopped and gets none.
    pub async fn give_key(&self, person: i64, key: &NewKey, days: u32) -> Result<bool> {
        let mut client = self.client().await?;
        let tx = client.transaction().await?;
        // The lock lets one of two requests at once wait for the other.
        let there = tx
            .query_opt(
                "select from people where id = $1 and stopped_at is null for update",
                &[&person],
            )
            .await?;
        if there.is_none() {
            return Ok(false);
        }
        tx.execute(
            "update keys set revoked_at = now(), revoked_by = 'a new key'
              where person = $1 and revoked_at is null",
            &[&person],
        )
        .await?;
        tx.execute(
            "insert into keys (person, start, hash, ends_at)
             values ($1, $2, $3, now() + make_interval(days => $4))",
            &[&person, &key.start, &key.hash, &(days as i32)],
        )
        .await?;
        tx.commit().await?;
        Ok(true)
    }

    /// Revokes a person's own key.
    pub async fn revoke(&self, person: i64) -> Result<()> {
        let client = self.client().await?;
        client
            .execute(
                "update keys set revoked_at = now(), revoked_by = 'its owner'
                  where person = $1 and revoked_at is null",
                &[&person],
            )
            .await?;
        Ok(())
    }

    // ---- for administrators ----

    /// Does something to a person and records who did it, both or neither.
    /// `by` is None on the command line.
    pub async fn administer(&self, by: Option<i64>, deed: Deed, person: i64) -> Result<()> {
        let (act, sql) = match deed {
            Deed::RevokeKey => (
                "revoked the key of",
                "update keys set revoked_at = now(), revoked_by = 'an administrator'
                  where person = $1 and revoked_at is null",
            ),
            Deed::Stop => (
                "stopped",
                "update people set stopped_at = coalesce(stopped_at, now()) where id = $1",
            ),
            Deed::Start => (
                "let in again",
                "update people set stopped_at = null where id = $1",
            ),
        };
        let mut client = self.client().await?;
        let tx = client.transaction().await?;
        tx.execute(sql, &[&person]).await?;
        tx.execute(
            "insert into acts (by, act, person) values ($1, $2, $3)",
            &[&by, &act, &person],
        )
        .await?;
        Ok(tx.commit().await?)
    }

    /// Whose working key this is: their ids and names. `key` is the whole
    /// key or its beginning as the pages show it.
    pub async fn owners(&self, key: &str) -> Result<Vec<(i64, String)>> {
        let client = self.client().await?;
        let rows = client
            .query(
                "select p.id, p.name || ' <' || p.email || '>'
                   from keys k join people p on p.id = k.person
                  where k.revoked_at is null and (k.hash = $1 or k.start = $2)",
                &[&keys::hash(key), &key],
            )
            .await?;
        Ok(rows.iter().map(|r| (r.get(0), r.get(1))).collect())
    }

    /// Each department that someone is in or that has used something this
    /// month: its tokens, and how many people are in it.
    pub async fn departments(&self, month: Date) -> Result<Vec<(String, i64, i64)>> {
        let client = self.client().await?;
        let rows = client
            .query(
                "select coalesce(u.department, m.department), coalesce(u.tokens, 0),
                        coalesce(m.people, 0)
                   from (select department, tokens from used where month = $1) u
                   full join (select department, count(*) as people
                                from people, unnest(departments) as department
                               group by department) m
                     on m.department = u.department",
                &[&month],
            )
            .await?;
        Ok(rows
            .iter()
            .map(|r| (r.get(0), r.get(1), r.get(2)))
            .collect())
    }

    /// Calls of the audit, the newest first.
    pub async fn calls(&self, f: &Filter, limit: i64) -> Result<Vec<Call>> {
        let client = self.client().await?;
        let sql = format!(
            "{CALLS}
              where ($1::bigint is null or c.person = $1)
                and ($2::text is null or c.department = $2)
                and ($3::text is null or c.alias = $3)
                and ($4::text is null or c.result = $4)
                and ($5::timestamptz is null or c.at >= $5)
                and ($6::timestamptz is null or c.at < $6)
                and ($7::bigint is null or c.id < $7)
              order by c.id desc limit $8"
        );
        let rows = client
            .query(
                &sql,
                &[
                    &f.person,
                    &f.department,
                    &f.alias,
                    &f.result,
                    &f.from,
                    &f.to,
                    &f.before,
                    &limit,
                ],
            )
            .await?;
        Ok(rows.iter().map(call).collect())
    }

    pub async fn call(&self, id: i64) -> Result<Option<Call>> {
        let client = self.client().await?;
        let sql = format!("{CALLS} where c.id = $1");
        Ok(client.query_opt(&sql, &[&id]).await?.as_ref().map(call))
    }

    pub async fn content(&self, call: i64) -> Result<Option<Content>> {
        let client = self.client().await?;
        let row = client
            .query_opt(
                "select request, answer, cut from contents where call = $1",
                &[&call],
            )
            .await?;
        Ok(row.map(|r| Content {
            request: r.get(0),
            answer: r.get(1),
            cut: r.get(2),
        }))
    }

    /// Records what an administrator is about to read.
    pub async fn act(
        &self,
        by: i64,
        act: &str,
        person: Option<i64>,
        call: Option<i64>,
    ) -> Result<()> {
        let client = self.client().await?;
        client
            .execute(
                "insert into acts (by, act, person, call) values ($1, $2, $3, $4)",
                &[&by, &act, &person, &call],
            )
            .await?;
        Ok(())
    }

    /// The last five hundred things administrators did, the newest first.
    pub async fn acts(&self) -> Result<Vec<Act>> {
        let client = self.client().await?;
        let rows = client
            .query(
                "select a.at, b.name || ' <' || b.email || '>', a.act,
                        p.name || ' <' || p.email || '>', a.call
                   from acts a left join people b on b.id = a.by
                   left join people p on p.id = a.person
                  order by a.id desc limit 500",
                &[],
            )
            .await?;
        Ok(rows
            .iter()
            .map(|r| Act {
                at: r.get(0),
                by: r.get(1),
                act: r.get(2),
                person: r.get(3),
                call: r.get(4),
            })
            .collect())
    }
}

fn person(r: &Row) -> Person {
    Person {
        id: r.get(0),
        name: r.get(1),
        email: r.get(2),
        departments: r.get(3),
        signed_in_at: r.get(4),
        stopped_at: r.get(5),
        key: r.get::<_, Option<String>>(6).map(|start| Key {
            start,
            made_at: r.get(7),
            ends_at: r.get(8),
            revoked_at: r.get(9),
            revoked_by: r.get(10),
            used_at: r.get(11),
        }),
        tokens: r.get(12),
        calls: r.get(13),
    }
}

fn call(r: &Row) -> Call {
    Call {
        id: r.get(0),
        at: r.get(1),
        person: r.get(2),
        name: r.get(3),
        email: r.get(4),
        key: r.get(5),
        department: r.get(6),
        operation: r.get(7),
        streamed: r.get(8),
        alias: r.get(9),
        supplier: r.get(10),
        model: r.get(11),
        result: r.get(12),
        reason: r.get(13),
        status: r.get(14),
        usage: Usage {
            input: r.get(15),
            cached: r.get(16),
            output: r.get(17),
        },
        estimated: r.get(18),
        took_ms: r.get(19),
        times: r.get(20),
        has_content: r.get(21),
    }
}
