# What it holds to: users and their ways in

- **No password, no anonymous user.** There is no setting and no route for either; a password given to
  the admin API is not kept.
- **Sign-up is asking for an e-mail, or a provider's verified address** (`AuthConfig::sign_up`, on by
  default; off, only an admin makes users). A first sign-in with a provider is the linking rules'
  (below). `POST /email-code` or `POST /magic-link` with an address no user has makes one, unconfirmed,
  with the address as its way in, and e-mails it a code or a link to sign in with; using it confirms the
  address and makes the session. A user never confirmed asks again the same way. Nothing in the answer
  differs (below), and the work is the background's. The hour's allowance is taken before the user is
  made, so no request past it makes one, and given back when none is made; the user is made with its interval claimed, and of two
  requests at once for one address, the unique index makes one user and the interval lets one e-mail
  go. A user signed up and never confirmed is deleted by `delete_expired` (below), and its owner can
  sign up again. A confirmation (`/resend`) signs nobody up. The request takes no metadata: a user's
  is its own to set once signed in (`PATCH /me`).
- **Asking for an e-mail tells nothing about the address.** `POST /email-code`, `POST /magic-link` and
  their `/resend` refuse a malformed request (400: what the request is, not whose address it names) and
  give every other the same 200, to the byte: whether the address has a user, whether it is confirmed
  or banned, whether it asked too soon, whether the hour's allowance is spent, whether the mail server
  answered. The body is the method's terms, the same for everyone (below). **Nor does the time it
  takes**: the answer is made before the address is looked at. The calls are not `async`
  (`EmailCode::request`, `MagicLink::request`, and their `resend`); they hand the rest (finding the user,
  the limits, the token saved, the e-mail, the audit entry) to `core::ports::Background`, which the host
  runs on its runtime, since the library starts no task. So no address answers slower than another by a
  query, a write or an SMTP exchange. The limits hold all the same, silently, and the audit log records
  what truly became of each request: that is where to look when someone says no e-mail came. A send
  that fails is logged as an error too. The hour's allowance is never an answer either: it is consulted
  only when an e-mail would be sent, so a refusal would say the address has a user. A request with a
  bearer token is held to all this unless the token is a good one of a user signed in and the address
  that user's own way in, which asks to prove the user again (below): a token missing, malformed,
  expired, of a session ended or a user banned, or with another address, makes the request anyone's,
  answered as above. Another address is never looked up for it, and the bearer check depends on the
  token alone.
- **One way to a session.** A method checks its proof and hands it to `Core::sign_in`, which refuses a
  banned user, signs the token (the hook having its say), and has the proof used up as the session is
  made and its audit entry written, in one step. A method has no other way to a session; its proof is its own type, taken
  only by its own routes, so a proof made for one method is never accepted by another.
- **A second step is asked there, once, for every way in.** When the host names one
  (`AuthServiceBuilder::second_step`) and the user has it, a first step makes no session: the store's
  step that uses the proof up makes a ticket instead (`auth.second_step_tickets`, its token 256 random
  bits of which only the hash is kept), good for `AuthConfig::second_step_lifetime` (five minutes; one
  to ten) and for one thing, being traded with the second step for the session. There is no session
  half made for a host to mistake for a whole one. The session then has both steps, and its role is
  the one the first step's client named. That a user has a second step is told only to whoever passed
  the first. A way in that is two factors by itself (`Proof::factor`: a passkey that verified its
  user) is asked none.
- **A proof can be added to a session that exists.** Any route that takes a proof takes it from a user
  signed in too (above), and `Core::sign_in` adds it to the caller's session as a step marked as made
  while signed in, in the store's step that uses the proof up. If the user has a second step, the
  first again leaves a ticket, bound to the session, and both steps are added together: proving
  oneself again is what signing in is.
- **A user has one or more ways in, its identities** (`auth.identities`, the store's `Identities`): its
  own address (kind `email`, the core's, which both e-mail methods sign in by), and those a method owns
  (kind the method's name: a passkey, an account at a provider), each one user's. A user is made with its
  address as its first. The address stays on the user too (`users.email`, its contact and the token's
  `email`), so that one address is one user by one unique index, and a match by address locks the one
  row that says whether it is confirmed: the row every step that touches the user locks first. A user's
  ways in are listed and removed by the user (`/me/identities`) and by an admin (OWASP ASVS 5.0
  requirement 6.5.6: "any authentication factor (including physical devices) can be revoked in case
  of theft or other loss").
- **Adding or removing a way in needs the user to prove itself again** (`Core::require_fresh_proof`,
  for any method to ask): a step of the session made while signed in, by a way in the user has, at
  most `AuthConfig::fresh_proof` old (five minutes; one to fifteen). The sign-in that opened the
  session does not count, however recent; nor does a renewal, which adds no step; nor does a second
  step alone, which is no way in. OWASP ASVS 5.0 requirement 7.5.1 asks for "full re-authentication
  before allowing modifications to sensitive account attributes which may affect authentication such
  as email address, phone number, MFA configuration, or other information used in account recovery";
  it names no window, and the setting is how long the proof is taken to be for the change. Refused as
  RFC 9470 section 3 says: a 401 `insufficient_user_authentication` with `WWW-Authenticate: Bearer
  error="insufficient_user_authentication", error_description="...", max_age="300"`, for the client to
  have the user prove itself and retry. `max_age` there is "the allowable elapsed time in seconds
  since the last active authentication event"; ours is counted from a proof made while signed in. The
  admin key needs none: the key is the proof.
- **Proving oneself again by e-mail is never kept waiting.** A user signed in asks for a code or a link
  with its token and its own address (`EmailCode::request_again`, `MagicLink::request_again`), and it is
  sent at once, whatever was sent before: a user who has just signed up adds a passkey or turns its
  second step on in the same minute. The address's interval is for requests anyone can make, to keep
  strangers' inboxes quiet and say nothing of who has a user; this one is the user's own, who has proved
  who it is, so it neither waits for the interval, nor claims it, nor moves it (`email_sent_at` is left as
  it was): it can't send an anonymous request sooner, nor hold one back. Its answer is made once the
  e-mail is sent, or refused (below). A code or link sent so is taken only with the session that asked
  for it (`email_codes.session_id`, `magic_link_flows.asked_by`): with no token or any other, it is as
  if it were not there. A token the store failed to look up is no such token: the request is answered as
  the server's failure, and the code or link is left as it was. A code's guessing is held by the user's
  own count of tries instead of the interval (the odds, below). The hour's allowance holds it too.
- **The last way in is never removed.** The store counts and removes under the user's lock: of two
  removals at once, the second counts what the first left.
- **Linking is the core's, once** (`Core::sign_in_vouched`, for a method that vouches for an address, a
  provider; its account is found by itself first, the issuer and `sub` together, OpenID Connect Core
  section 5.7, so one issuer's account never matches another's, RFC 9700 section 4.4):
  - an address the method does not say is verified (OpenID Connect Core section 5.1's `email_verified`)
    is never the user's and is not looked up: refused as a way in no user has, the same to the byte and
    after the same store calls whether or not a user has the address;
  - a verified address matches the user that has it, and the account is added to it as a way in;
  - if that user's address was never confirmed, the method's proof confirms it ("affirmative steps to
    ensure that this e-mail address was controlled by the End-User", section 5.1), and every session
    (with its refresh tokens) and every other way in it had is removed: whoever made the user for an
    address not theirs is locked out, and the owner gets it;
  - a verified address no user has signs a user up when `AuthConfig::sign_up` is on, as an e-mailed
    proof does: the provider's word that it verified the address is that proof (section 5.1). The user
    is made confirmed, with two ways in, the address and the account; whose addresses may sign up is
    the claims hook's to say (below). The audit log says `signed_up`, with the method and the provider; the user is
    sent no notice, since none of its ways in changed. With sign-up off, or for a caller signed in
    (who proves itself again, and is never another user), it is refused: `no_user`, told only to
    whoever proved the account; an unverified address gets the same, sign-up on or off.

  The match, the user made, the confirmation, the removals and the session are one step of the store
  (`Identities::link_identity`), under the user's lock, decided by what holds under it: of two sign-ins
  at once, the second finds the account linked and only signs in, and of two sign-ups at once one
  makes the user and the other, its step having made nothing, finds it and only signs in. The claims
  hook is asked for a new user's claims before that step makes the user.
- **Who may sign up is the claims hook's to restrict.** With `sign_up` on, any account at a provider
  with a verified address becomes a user. A hook that refuses restricts that: it is asked after the
  proof and before anything is made of it, so a user it refuses is never made by a provider, and gets
  no token (an e-mailed code's sign-up leaves only a user never confirmed, which `delete_expired`
  removes). It is asked at every token, so it restricts who signs in as well, renewals included. The
  crate has one ready, `core::allow::AllowList`: `AllowList::new(&["ann@other.example", "example.com"])`
  lets in an address listed, or one whose domain is listed, compared whole in lower case (as the crate
  keeps addresses): `example.com` lets in `bob@example.com`, not `bob@eu.example.com` (a subdomain is
  listed by itself), nor `evil-example.com` or `example.com.evil.org`. Only an address someone proved
  counts (`email_verified`, OpenID Connect Core section 5.1): the core never takes a provider's
  unverified address as a user's, and the list refuses a token whose address was never confirmed. An
  empty list, `*` and a leading or trailing dot are refused when it is made. `.then(hook)` asks the
  host's own hook after it, with the same input: `.hook(Arc::new(AllowList::new(&domains)?.then(mine)))`.
  Its refusal is the hook's (403 `hook_refused`, "This address may not sign in here"), and comes only to
  whoever has just proved the address: it is about the address, the same whether or not it has a user,
  and tells nobody else anything.
- **Every way in added or removed is told**: an audit entry, and an e-mail to the user's address
  (`Notice`, its template the host's and not optional; OWASP ASVS 5.0 requirement 6.3.7: "users are
  notified after updates to authentication details"). The address is told even while unconfirmed: it
  is where its owner learns of a user made for it.

  A host with no mail server (its ways in a provider, or passkeys) names that by name: the notice's
  mailer is `core::ports::LogMailer`, which sends nothing and logs, at `warn`, that an e-mail of this
  subject was not sent. It never logs the body, which a method's e-mail fills with a code or a link, nor
  the address, which is a person's (OWASP ASVS 5.0 requirement 16.2.5, as guidance: "it may not be
  allowed to log certain data, such as credentials"); the audit log's entry of the change names the
  user.
  Named as an e-mail method's mailer by mistake, it leaks nothing: that method's codes and links are
  never delivered, and nobody signs in by it.
- **A suspicious sign-in attempt is told to the user**, by an e-mail of its own template
  (`Notice::attempt`). No standard asks for it; OWASP ASVS 5.0 requirement 6.3.5, which is guidance,
  does: "users are notified of suspicious authentication attempts (successful or unsuccessful). This
  may include authentication attempts from an unusual location or client, partially successful
  authentication (only one of multiple factors), an authentication attempt after a long period of
  inactivity or a successful authentication after several unsuccessful attempts." Each of its examples
  is an event, with a setting of `AuthConfig` that turns it off:

  | `event` | Sent when | Setting, and its default |
  |---|---|---|
  | `after_failed_tries` | an e-mailed code is right after wrong tries at the same code. Not at the second step, whose first wrong try was told as it was made (`second_step_failed`) | `notify_after_failed_tries`: on |
  | `after_away` | a session is made and the user's last sign-in is older than the setting | `notify_after_away`: 90 days; none, never |
  | `second_step_failed` | whoever passed the first step, or is signed in, types a wrong code or recovery code at the second: the first wrong one since a right one or a quiet spell, so once at most in each, however many follow | `notify_second_step_failed`: on |
  | `new_device` | a session is made on a device (`session_device_name`'s browser and system) that none of the user's other live sessions is on | `notify_new_device`: on, and nothing is told while `session_device_name` is off |
  | `new_address` | a session is made from an address that none of the user's other live sessions was last used from | `notify_new_address`: off; refused without `session_address` |

  - **The figures are the crate's own.** 6.3.5 says "several" and "a long period" and names no number:
    any one failed try, and ninety days since the last sign-in (a renewal is not one), are this
    crate's choice, and a host names its own length.
  - **Nobody sets one off without a proof of the user's.** Each follows a proof that was checked: a
    sign-in that succeeded, or a second step tried by whoever passed the first. Someone who knows only
    an address causes no notice, so none says whether an address has a user, and none floods an inbox:
    there is one for a sign-in, and one for a run of wrong codes at the second step.
  - **A new device or address is judged against the user's other live sessions only**, since nothing
    else is remembered: a user with no other session that kept one is told nothing. A device's name is
    what the client says of itself, and an address is no location (a phone's changes often, which is
    why that notice is off by default): where a user signs in from, as a place, is the host's to
    judge, from the audit log's `ip_address` and its own idea of unusual.
  - **A code's tries used up tell nothing.** Anyone who knows the address can type wrong codes at one
    that waits, and it is none of 6.3.5's examples; the audit log has it (`too_many_attempts`).
