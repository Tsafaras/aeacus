# Shape

```text
core                       framework-free: what every way to sign in shares
 ├─ AuthService            the methods the host named, and what they share: sessions renewed and ended
 │   └─ Core               what a method is given: sign_in (the one way to a session), sign_in_vouched
 │                         (the same, with the rules of linking), add_identity, require_fresh_proof,
 │                         sign_in_client (the one way to a client's token)
 ├─ admin                  the admin's calls
 ├─ input, emails          the checks of what clients send; the e-mails, a file of texts for each language
 ├─ expiry                 what has run out, and when it is deleted
 ├─ logout                 the logout token, for the host's back ends
 ├─ audit                  what an audit entry is, and what it may hold
 └─ ports                  everything outside but the store, each a trait, with what implements it:
     ├─ Mailer             smtp::SmtpMailer, core::ports::LogMailer
     ├─ Clock              core::ports::SystemClock
     ├─ Keys               core::keys::JwkKeys
     ├─ Background         runtime::Spawn: what a request leaves to do once answered
     ├─ LogoutReceiver     logout::HttpLogoutReceiver
     ├─ ClaimsHook         store::postgres::PgFunctionHook, core::allow::AllowList, core::ports::NoHook
     └─ Invitations        store::postgres::PgFunctionHook
methods                    the ways to sign in, each a unit: its name, settings, store trait,
 │                         routes and proof
 ├─ email_code, magic_link, passkeys, oidc, clients
 └─ totp                   the second step
store                      the core's store traits: Users, Identities, Sessions, AuditLog, Expiry
 ├─ postgres, sqlite       each implements them all, and each method's; migrate
 └─ testing                the suite every store must pass
http                       the core's routes and each method's, as an axum Router
cookies                    a session kept in the browser's cookies
```

A method checks its settings when it is made, and brings its routes. A session
comes only from the core: the method hands it a proof, and the core makes the
session. A host's own method is made the same way
([Writing a method](writing-a-method.md)).

## One crate

The crate stays one crate, with a feature for each backend and method. Moving a
public item to another crate after a release breaks every host, so this was
settled first, by splitting the stores out and measuring:

- A host names one crate and follows one release. A store has no use without the
  rest.
- The features already keep a build to what the host uses.
- A split saved little: most of a build is dependencies, and incremental builds
  took the same two seconds.

Look at it again for a third backend, a store someone else maintains, or a part
with a use of its own.
