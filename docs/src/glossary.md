# Glossary

The words this book and the tokens use, in two lists. Each links to where it is told in full.

## The book's own words

| Word | What it means |
|---|---|
| **account** | what someone has at a provider, such as Google. Who they are here is a *user* |
| **client** | of a user: a script or a service that calls the host's API in the user's name, within a *scope* ([Clients](holds/clients.md)). Of the API: the app or the browser that calls it |
| **fresh proof** | a *proof* made while signed in, in the last five minutes unless the host says otherwise. Changing a *way in* needs one ([proving oneself again](holds/users.md#proving-oneself-again)) |
| **hook**, claims hook | the host's own code, asked before an access token is signed: it may add *claims*, or refuse ([the claims hook](behaviour.md#the-claims-hook)) |
| **host** | your application, which the library runs inside |
| **identity** | a *way in*, as the API and the database call it. Its `kind` is `email`, or the *method*'s name |
| **language** | of a user: that of its e-mails, as a tag, such as `el` ([which language](emails.md#which-language)) |
| **method** | one way to sign in, as code: `email_code`, `magic_link`, `passkeys`, `oidc` ([writing one](writing-a-method.md)) |
| **notice** | an e-mail that tells a user of a change to its ways in, or of a sign-in that needs its attention ([what the user is told](holds/users.md#what-the-user-is-told)) |
| **proof** | what shows who someone is, once checked: a right code, an opened link, a passkey's signature |
| **provider** | another service that says who someone is: Google, GitLab, GitHub ([Providers](holds/oidc.md)) |
| **recovery code** | a code good once, in place of the authenticator app's, for who lost it |
| **second step** | a code from an authenticator app, asked after a *way in*. It signs nobody in alone ([The second step](holds/totp.md)) |
| **session** | one sign-in on one device, until it is ended or runs out ([sessions](holds/sessions.md)) |
| **step** | one *proof* as the *session* keeps it: by which method, and when |
| **ticket** | what a *way in* leaves when a *second step* is still to come, to trade with it for a session |
| **user** | a person, as this library knows them |
| **way in** | what a user can sign in with: its address, a passkey, an account at a provider. A code and a link are one way in, the address |

## The standards' words

| Word | What it means |
|---|---|
| **access token** | what the app sends with each request to say who is asking. Signed, and good for a short time ([its claims](access-token.md)) |
| **acr** | Authentication Context Class Reference (OpenID Connect Core section 2): how strong a sign-in was, as one value. Here it says that there was a second step or a passkey |
| **amr** | Authentication Methods References (the same section; RFC 8176): how the user signed in, a value for each *step*, the oldest first ([its values](access-token.md)) |
| **aud**, audience | which services a token is for (RFC 7519 section 4.1.3) |
| **auth_time** | when the user last proved who they are |
| **bearer** | whoever holds the token, which is all it takes to use it (RFC 6750): so it must not leak |
| **claim** | one thing a token says, a name and a value (RFC 7519) |
| **iss**, issuer | who made the token: this server, or a provider |
| **JWKS** | the server's public keys, by which anyone checks a token's signature (RFC 7517) |
| **JWT** | the form of a token: claims in JSON, signed (RFC 7519) |
| **nonce** | a random value sent to a provider that comes back in its ID token, so that an old one can't be used again |
| **OAuth 2.0**, **OpenID Connect** (OIDC) | how one service lets another act for a user (RFC 6749), and how it says who the user is, built on the first |
| **OTP**, **TOTP** | a one-time password: a code good once; and one made from the time, as an authenticator app does (RFC 6238) |
| **passkey** | a key pair kept by a device or a password manager, which signs to prove it is there (WebAuthn): nothing to type, and nothing to steal from the server |
| **PKCE** | proof that whoever trades a code is who asked for it (RFC 7636) |
| **refresh token** | what gets the next access token, good once ([refresh tokens](holds/sessions.md#refresh-tokens)) |
| **scope** | what a token lets its holder do, in short words (RFC 6749 section 3.3) |
| **sid** | the session's id |
| **state** | a random value that ties a provider's answer to the browser that asked (RFC 6749 section 10.12) |
| **sub**, subject | whom a token is about: the user's id |
