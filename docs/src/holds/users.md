# Users and their ways in

- **No password and no anonymous user.** Neither has a setting or a route.
- **One way to a session.** A method checks its proof and hands it to
  `Core::sign_in`, which refuses a banned user, asks the claims hook, signs the
  token, then has the store use the proof up, make the session and write the
  audit entry in one step. A proof is its method's own type, taken only by its
  own routes.
- **A user has one or more ways in, its identities**: its address (kind
  `email`), and those a method owns (kind the method's name). An account at a
  provider is listed with the provider's name (`provider`), found by the issuer
  in its `subject`; it is null once the host no longer names that provider. A
  user is made with its address as the first. The user and an admin can each
  list and remove them (ASVS 6.5.6), but **never the last**, counted by the
  store under the user's lock.

## Signing up

- **Who may sign up is `AuthConfig::sign_up`**, which `GET /settings` says too:
  `public`, anyone (the default); `invitation`,
  [whoever the host says](#by-invitation); `off`, nobody, and only an admin
  makes users.
- **Asking for an e-mail signs up.** An address no user has gets an unconfirmed
  user, and a code or a link that confirms it and signs it in. A user never
  confirmed is deleted by `delete_expired`. A confirmation (`/resend`) signs
  nobody up.
- **So does a provider's verified address** ([below](#linking-an-account)).
- **The claims hook restricts who signs in**, and so who signs up. It is asked
  at every token, renewals too, and before a proof makes or confirms a user, so
  one it refuses is neither. When a second step is required of everyone, that is
  before the ticket: it is told of the token the second step would end in, and
  asked again once that step is made.
- **`core::allow::AllowList` is such a hook**:
  `AllowList::new(&["ann@other.example", "example.com"])` lets in those
  addresses and domains, compared whole in lower case. A subdomain is listed by
  itself. An unconfirmed address is refused; so are an empty list, `*`, and a
  leading or trailing dot, when it is made. `.then(hook)` asks the host's own
  hook after it.

### By invitation

The host says who is invited: `core::ports::Invitations`, given to
`AuthServiceBuilder::invitations`, is asked one question, whether an address may
sign up.

- **It is asked before a user is made**, so an address not invited leaves no
  user, and takes nothing from the hour's allowance of e-mails.
- **It is asked at each request, until the user is confirmed**: each time an
  e-mail is asked for the address, and each time a provider vouches for it. A
  user who signed up and was never confirmed counts as not signed up yet. One
  who is confirmed, or whom an admin made, is never asked about, and is e-mailed
  as where sign-up is `public`.
- **An invitation taken back holds the next request, not the proof.** A code or
  a link e-mailed before is good. Until one is used, the user gets no other
  e-mail, and is left to `delete_expired`. A provider's address is known only as
  its flow ends, so the host is asked then, and not at a second step that
  follows.
- **No answer tells a stranger who is invited.** Asking for an e-mail is
  answered before the host is asked. A provider's address is refused with
  `no_user`, as where sign-up is `off`. The audit log says `not_invited`.
- **If the host fails to say, nobody is signed up.** That is a failure and no
  refusal: an error in the log, and for a provider's address a `server_error`,
  or a 503 when the host can't be asked now.
- **The rest is the host's**: who may invite, how many and for how long, and
  what an invitation is good for. The crate keeps none and sends none. It proves
  the address, and the host then does what its invitation says. The claims hook
  goes on being asked at every token.
- **`invitation` with nothing to ask is refused** when the service is made. So
  is something to ask with `public` or `off`, which would never be asked.

## Asking tells nothing

- **Every well-formed request for an e-mail gets the same 200, to the byte**:
  whether the address has a user, is invited, confirmed or banned, asked too
  soon, or the hour's allowance is spent. The body is the method's terms. A
  malformed request is a 400, about the request alone.
- **Nor does the time it takes.** The answer is made before the address is
  looked at. The rest runs in `core::ports::Background`, on the host's runtime.
  The audit log says what became of each request.
- **A token changes that only for its own user**: a good token, asking for that
  user's own address, asks to [prove the user again](#proving-oneself-again).
  Any other token makes the request anyone's.

## Linking an account

A provider vouches for an account and its address (`Core::sign_in_vouched`). The
account is looked for first, by the issuer and `sub` together (OpenID Connect
Core section 5.7), so one issuer's account never matches another's. If no user
has it:

| The address | What happens |
|---|---|
| not verified, says the provider | never looked up; refused with `no_user` |
| verified, of a user who confirmed it | the account becomes a way in of that user's |
| verified, of a user who never did | the same; and it confirms the address, and removes the sessions and the other ways in the user had, since whoever made it did not own the address |
| verified, of no user, and may sign up | a confirmed user is made, with the address and the account as its ways in |
| verified, of no user, and may not | refused with `no_user` |
| verified, not invited, of a user who signed up and never confirmed it | the same: that one [has not signed up yet](#by-invitation) |

A caller already signed in is only proving itself again, and signs nobody up. It
is all one step of the store, under the user's lock, so of two sign-ins at once
the second finds what the first made.

## Proving oneself again

- **Any route that takes a proof takes it from a user signed in too**, and adds
  it to that session as a step. A provider's counts only if its flow
  [was started for it](oidc.md#proving-a-user-again). A user with a second step
  makes both again.
- **Changing a way in needs a fresh proof** (`Core::require_fresh_proof`; ASVS
  7.5.1): a step made while signed in, at most `AuthConfig::fresh_proof` old
  (five minutes; one to fifteen). The sign-in that opened the session does not
  count, nor a renewal, nor a second step alone. Without one the answer is RFC
  9470 section 3's: a 401 `insufficient_user_authentication`, with `max_age` in
  `WWW-Authenticate`. The admin key needs none.
- **An e-mail to prove oneself again is sent at once.** The address's interval
  is there to keep strangers from an inbox, so it neither holds this request nor
  is moved by it, nor ended by the proof it makes. The hour's allowance does
  hold it ([limits](limits.md#e-mail)).
- **The code or link is taken only with the session that asked for it**
  ([codes](email-code.md#proving-oneself-again)).

## The second step

When the host names one and the user has it, a first step makes no session. It
leaves a ticket: 256 random bits, of which the hash is stored, good for
`AuthConfig::second_step_lifetime` (five minutes; one to ten), and only to be
traded with the second step. A host that keeps the session in cookies keeps the
ticket [in one too](sessions.md#sessions-in-cookies), where no script reads it.
That a user has a second step is told only to whoever passed the first. A way in
that is two factors by itself (a passkey) is asked none.

## What the user is told

**Every way in added or removed**, and every second step and client, and
recovery codes made again, is an audit
entry and an e-mail to the user, which no setting turns off (ASVS 6.3.7), to an
unconfirmed address too. A host with no mail server names
`core::ports::LogMailer`, which sends nothing and logs that it did not, without
the body or the address.

**A suspicious sign-in attempt** is an e-mail of its own (ASVS 6.3.5). Each
event has a setting, and its key in the logs is that of
[its sentence](../emails.md#each-e-mail):

| Event | Sent when | Setting |
|---|---|---|
| `after_failed_tries` | an e-mailed code is right after wrong tries at the same code | `notify_after_failed_tries`: on |
| `after_away` | a session is made, and the last sign-in is older than the setting | `notify_after_away`: 90 days; none, never |
| `second_step_failed` | whoever passed the first step gets the second wrong; the first time in a run | `notify_second_step_failed`: on |
| `new_device` | a session is made on a browser and system none of the user's live sessions is on | `notify_new_device`: on, but silent while `session_device_name` is off |
| `new_address` | a session is made from an address none of them was last used from | `notify_new_address`: off; needs `session_address` |

- ASVS gives no figures: one failed try and ninety days are the crate's own
  choice.
- Each follows a proof that was checked, so a stranger who knows only an address
  causes none.
- A device or an address is compared with the user's other live sessions alone.
  A user with none that kept one is told nothing.
- A code whose tries ran out tells nothing: anyone can ask for one to an
  address, and guess at it. The audit log has it. Such guesses are not counted
  at the user's own code, so they are not told with its sign-in either.
- One sign-in can set off more than one.
- **Every notice is in the user's own language, or in the default one**, never
  in [the request's](../emails.md#which-language).

## Metadata

- **`user_metadata` is held to a size**, whoever writes it, the user or an
  admin: `AuthConfig::max_user_metadata`, 2,048 bytes by default. Measured is
  the whole, once the change is merged, as compact JSON.
- **Why that much.** It is a claim of every access token, unless the claims hook
  leaves it out. At the default, a token is some 3,500 characters, which still
  fits a cookie (4,096 bytes; RFC 6265 section 6.1) and the headers a proxy
  takes. The figure is the crate's own: no standard names one. A host that
  raises it should have its hook leave the claim out.
- **Past it, a change is refused** with a 400 `user_metadata_too_large`, and no
  part of it is saved, nor an audit entry written. The store decides it in the
  step that writes, so changes at once do not pass it together.
- **Only a change to `user_metadata` is held to it.** A user past a limit the
  host has lowered signs in and can be banned as before, and saves metadata
  again once what remains fits.
- **`app_metadata` has no limit**, though it is a claim too: only the host
  writes it.
