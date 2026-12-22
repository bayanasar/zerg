-- SPDX-License-Identifier: BSD-3-Clause

-- Everyone who has signed in. A person is known by the login's own id for
-- them (`sub`), which stays when the name or the address changes. What else
-- the login said is kept as it was at the last sign-in.
create table people (
    id           bigint generated always as identity primary key,
    issuer       text not null,
    subject      text not null,
    name         text not null,
    email        text not null,
    departments  text[] not null,
    signed_in_at timestamptz not null default now(),
    -- An administrator has stopped the person: no key of theirs works.
    stopped_at   timestamptz,
    unique (issuer, subject)
);

-- The keys given out. A key itself is nowhere: this has its SHA-256, and its
-- first characters to tell it from others.
create table keys (
    id         bigint generated always as identity primary key,
    person     bigint not null references people,
    start      text not null,
    hash       bytea not null unique check (length(hash) = 32),
    made_at    timestamptz not null default now(),
    ends_at    timestamptz not null,
    revoked_at timestamptz,
    revoked_by text check (revoked_by in ('a new key', 'its owner', 'an administrator'))
);

create unique index one_key_a_person on keys (person) where revoked_at is null;

-- The audit: every call, from the moment it is let in. `input` is all of the
-- input, `cached` the part of it the supplier had in its cache. An estimate
-- says so. Refusals of one key for one reason within a minute are one row,
-- counted in `times`, so that a program that goes on trying does not fill
-- the disk.
create table calls (
    id         bigint generated always as identity primary key,
    at         timestamptz not null default now(),
    month      date not null,
    person     bigint references people,
    key        bigint references keys,
    department text not null,
    operation  text not null,
    streamed   boolean not null default false,
    alias      text,
    supplier   text,
    model      text,
    result     text not null
        check (result in ('running', 'ok', 'cut', 'failed', 'interrupted', 'refused')),
    reason     text,
    status     int,
    input      bigint not null default 0,
    cached     bigint not null default 0,
    output     bigint not null default 0,
    estimated  boolean not null default false,
    took_ms    bigint,
    times      int not null default 1
);

create index calls_by_time on calls (at);
create index calls_by_person on calls (person, id);
create index calls_of_a_month on calls (person, month) include (input, output, result);
create index calls_by_department on calls (department, id);
create index calls_running on calls (at) where result = 'running';
create index calls_refused on calls (at) where result = 'refused';

-- What each department has used in a month: the sum of its calls, kept
-- apart so that a quota is checked by reading one row.
create table used (
    department text not null,
    month      date not null,
    tokens     bigint not null,
    primary key (department, month)
);

-- Prompts and answers, only while the configuration says to keep them.
create table contents (
    call    bigint primary key references calls on delete cascade,
    request bytea not null,
    answer  bytea not null,
    -- One of the two was longer than is kept.
    cut     boolean not null
);

-- What administrators did here. `by` is null for the command line. `call` is
-- a number only: the call it names may be forgotten first.
create table acts (
    id     bigint generated always as identity primary key,
    at     timestamptz not null default now(),
    by     bigint references people,
    act    text not null,
    person bigint references people,
    call   bigint
);
