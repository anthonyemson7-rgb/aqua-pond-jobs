create table if not exists users(
  id text primary key, email text unique not null, name text not null,
  pass text not null, role text not null default 'member', created integer not null);
create table if not exists sessions(
  token text primary key, user_id text not null, expires integer not null);
create index if not exists sessions_user on sessions(user_id);
create table if not exists docs(
  col text not null, id text not null, data text not null,
  updated_at integer not null, updated_by text, primary key(col, id));
create table if not exists fails(k text primary key, n integer not null, t integer not null);
