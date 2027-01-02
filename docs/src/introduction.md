# aeacus

A sign-in library for Rust servers. It runs inside your own application (the
**host**), on the host's own database, and gives it ways to sign in, sessions
and an HTTP API.

This book is the specification of what the crate does and holds to. Where to
start:

- **You are adding sign-in to a server**: [Getting started](getting-started.md),
  then [Behaviour to know](behaviour.md).
- **You are writing the app that calls it**: [The API](api.md) and
  [Writing a client](writing-a-client.md).
- **You want to know if it is safe**: [What it holds to](holds.md).
- **You are changing the crate**: [Shape](shape.md) and
  [Working on it](working-on-it.md).
- **A word is new to you**: [the glossary](glossary.md).

Each item's own words are in [the reference](reference.md), built from the code.
