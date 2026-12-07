<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Runbook: delivering a user's configuration

This runbook is for the operator. It covers a user's first configuration, every later one, and what to do after a leak or a seizure.

The rules come from design §9.2, §9.4, §9.5, §13.4, §13.5 and §13.6, and from decisions F9–F11. The operator delegated those decisions to the recommended default on 2026-10-15 (§20.2), and revised them on 2026-11-06 with revision 2 of the agreement:
- configurations reach users through the user portal, by subscription link or download (section 11);
- every user has a portal account and pays there;
- a file by the channels of sections 2 to 6 is the backup for when the portal cannot be reached.

Users are asked to accept revision 2 once a build that ships it is installed, and no one is made to (the operator's decision of 2026-11-15, «老用户照旧服务»): a user who keeps revision 1 keeps the service it gave them, free, with files by sections 2 to 6, and is offered the portal once they accept revision 2. Payment, the operator's condition for asking them, is live at the portal since 2026-11-14 (the operator notes of `user-agreement.md`); the portal's own record still waits for the first real order to confirm the live path end to end (its `docs/payments.md`).

**What exists today.**
- `hdiutil`, `tmutil` and `mooringctl user add | alias | agree | export | export-profiles | usage` and `mooringctl portal export` (the `mooringctl` ones since 2026-10-18, the portal's since 2026-11-06 and `user usage` since 2026-11-07, in the development build, which keeps its secrets in the login keychain until M5's data-protection keychain; they need the state that `exit init` will create).
- `mooringctl node apply`, and since 2026-11-12 `apply` and `user forget`. The nightly apply job runs `apply --pending` in its window (design §13.6); it is deployed since 2026-11-13.
- The payment pull, which grants what users buy at the portal (`mooringctl portal connect | payments`; design §9.6, 2026-11-11).
- `mooringctl user make-up`, which gives a user service time or traffic without a payment, to make up an outage, a mistaken cut or ban, or a refund the card can no longer take (section 9; design §9.6, 2026-11-15).
- The portal's commands (`mooring-portal bind | bound-users | import | import-profiles | delete-account | ban | unban`) run on the portal's host.

**What is still to come.**
- `mooringctl user reissue` and `doctor` arrive in M5, and so does the console's rotation tracker.
- After payment went live: the check of each grant at Stripe (design §9.6; draft #59). The card check after a ban is built at the portal (section 10).

Until then this runbook is the procedure they will follow.

`mooringctl` is the one inside the installed app, `~/Applications/Mooring.app/Contents/MacOS/mooringctl`, run from Terminal.app's own shell (`console.md`, section 1): it is the build the daemon runs, so what it stores in the keychain is the daemon's to read.

## 0. Once, before the first user

**On the operator's Mac.** Make one folder for exports, outside iCloud Drive, Desktop and Documents, and keep it out of Time Machine, so that no backup keeps a file after it is deleted (design §12):

```
mkdir -m 700 <exports>
tmutil addexclusion <exports>
tmutil isexcluded <exports>
```

The last command must print `[Excluded]`.

Make a second folder the same way for the ban records (section 10). A ban record is deleted when the service ends, or at once if its ban was a mistake, so no backup may keep a copy:

```
mkdir -m 700 <bans>
tmutil addexclusion <bans>
tmutil isexcluded <bans>
```

**On the portal's host.** Clause 4 of the agreement promises these, so the portal opens to users only when they hold:
- The portal runs on a UK VPS of its own, never on a node or on the Mac.
- TLS ends on that host, at the reverse proxy in front of the portal (the portal's README, "部署前提"): no relay or CDN between the user and that host decrypts the traffic.
- The reverse proxy keeps no access log, compresses nothing under `/sub/`, and passes the client address as the portal's README says. The portal itself keeps client addresses only in memory.
- No backup or host snapshot of the portal's database outlives what clause 4 promises. Keep none, and turn off the provider's automatic snapshots of that host, or keep only one that is deleted on the same schedule. Its database and any backup hold every bound user's credentials: keep them as the export files are kept.
- Deploy the portal at its commit `e0604f2` or a later one, the first that does what clause 4 says of its deletions and its ban list: it erases what it deletes (since `f87ddb8`), and its ban list keeps slow Argon2id digests of the email, not fast ones (since `e0604f2`). Start it on a database it creates: a ban recorded by an earlier commit would not match. Change the database only with the portal's own commands, never with `sqlite3`.
  - A command that deletes or overwrites rows may report that the database stayed busy. Its change is then done but not erased: run `mooring-portal --db <file> erase-deleted` at once.
- Run the portal's commands by hand. Their output names account numbers and Mooring ids, so keep it out of cron jobs, systemd units and mail. The portal's own log names no account (`f87ddb8`).
- The operator's Stripe account accepts bank cards only, never Alipay or WeChat Pay: their merchant rules prohibit VPN and proxy services (Stripe's Alipay terms, stripe.com/legal/alipay), and their records are tied to the user's real name. Its payment links offer the card alone, with Apple Pay, Google Pay and Link off: clause 3's card check needs the card's own fingerprint, and a wallet payment may carry its token's instead (Stripe's API reference for card.fingerprint).
- It shows users a business name and a statement descriptor that say nothing about the service: they appear in the user's bank records.

## 1. Before the first configuration

1. **The user's CFM.**
   - The user runs CFM on an Apple-silicon Mac with macOS 15 or later: CFM is arm64 only from 15.0.
   - The CFM build must be a 0.5-line release that has the mainland China direct switch (F10): CFM 0.5.0 (build 50030, tag `v0.5.0`, released 2026-10-18) or a later 0.5.x. The switch is `d828f92`; 0.5.0 is the first release with it.
   - Do not deliver a configuration to an older CFM. Without the switch, mainland sites fail, because the nodes deny `geoip:cn` and `geosite:cn` (§8.2).
   - If the user needs the public CFM installer in person, AirDrop it from another device. Keep Wi-Fi off on the exit Mac.
2. **Add the user.** First compare the person with the ban records (section 10): their name, and the contact they call from (FaceTime's number or Apple ID, WhatsApp's number, or Telegram's number or username). On any likeness, stop until you have checked. Then `mooringctl user add`, typing the user's label at its prompt (never as an argument, which the shell history keeps), with the client line CFM 0.5 (`Cfm05`). A user without an alias gets one with `user alias <uid>`: files are named after the alias, never the label.
   - A user who will pay at the portal and has not paid yet is added with `mooringctl user add --unpaid` (the operator's decision of 2026-11-14): suspended at expiry from the moment of the add, so no node serves them and the cap does not count them. Once the portal's payment is pulled (every 5 minutes), the apply job's next hourly firing resumes them and applies their nodes, so their nodes serve them within about an hour of paying, with no step of yours (design §9.6, §13.6). The profile bundle withholds them while they are suspended, so the portal offers them their configuration only once a bundle exported after the job resumed them is imported (section 11). Until then the console's Users screen shows them as **Suspended (expired)**, and they count among the suspended users of the console's alerts. One who never pays falls due for revocation three months after the add, as any user three months past their expiry (`revoke.md`, section 4).
   - A user you keep free and limit: once added, `mooringctl user set-quota <uid> --gb <n>` gives them `n` GB per SIM billing cycle, with a warning at 80 % and a suspension at all of it. It is a bookkeeping record: it needs no apply and changes nothing in the user's file. `console.md`, section 6, has the rest, and why such an account should buy no month at the portal.
3. **Hand over the two documents:** [user-onboarding.md](user-onboarding.md) and [user-agreement.md](user-agreement.md).
   - Send the text from each title on. The operator notes in the comment at the top are not for users.
   - They hold no secrets, but they describe the service, so they never cross WeChat, QQ or any other mainland-China service, encrypted or not. Put them in an encrypted image of their own, with its own passphrase, made as in section 4. Deliver it as in section 3 or 4.
   - Say the portal's address on a call: FaceTime Audio, WhatsApp or Telegram, the three the agreement names (its 「通话」). Never write it in a message.
4. **Get the user's acceptance on the call.**
   - On a call (FaceTime Audio, WhatsApp or Telegram), the user says 「我已阅读并同意《Mooring 使用约定》第 N 版」, where N is the revision the build ships (`AgreementVersion::CURRENT`, now 2).
   - Then run `mooringctl user agree <uid>`. It records the revision and the UTC day, and takes neither as an argument. Revision 2 states the abuse guard, so for a user who had not accepted it the record brings them under the guard, and for a user whose credentials a node keeps it is a configuration change: it bumps the generation, and the apply of step 7 covers it with `user add`'s (design §11.8). Take the agreement before applying a new unpaid user as well. This lets the same window stage the credentials and their guarded route. The account stays suspended until payment; the prepared route lets a later hourly resume add only the live clients.
5. **Bind the portal account.** The user registers at the portal and reads out, on the call, the account number (账号编号) its 「账户」 page shows. On the portal's host, run `mooring-portal --db <file> bind --account <number> --user <uid>`. Bind by that number, never by an email address: the portal does not verify addresses (its `docs/security.md` §2).
6. **Payment.** The user buys a month or a traffic pack at the portal, by bank card (since 2026-11-14 the portal sells a prepaid month and two traffic packs, and no auto-renewing month: its `docs/payments.md`). The payment pull grants it once the portal has entered it. The portal holds a paid order for you on its operator pages, with one reason, when anything about it does not match (the payment link, the mode, the amount, the terms, the binding) or its card is on the ban list or could not be checked (for example a wallet payment): pass it there, or refund it. A payment by a card the ban list holds is never entered, and the operator pages refuse to pass it: refund it in the Stripe Dashboard (clause 3), since the portal holds no key that can refund. If it started an auto-renewing month, also cancel that subscription and delete the saved card. Compare the user's payments with the banned users' in the Stripe Dashboard (card, IP address, location, device), and copy nothing of a new user's payments out of Stripe. A payment made through the service reaches Stripe from the line's own address, and every user pays from Safari on a Mac (the guide, section 2), so neither is a likeness.
7. **Apply.** `user add` changed the configuration, so every node the user holds needs `node apply` before the export, and `user add` says for each node what that apply does (§13.6).
   - "adds the user to the running Xray, with no restart": the user took a spare user, and the node runs exactly what this build renders for the deployment: its generation, and the very bundle `node apply` last confirmed there. Run `node apply` at once; no one's connection drops. This needs the node's agent of this build (`node upgrade-agent`) and a first night's apply with it.
   - An unpaid user taking a prepared spare stays unserved until payment.
   - Any other line ("needs a restart", or "also carries" what the node has not applied yet): the change may need a restart, which drops every user's connections on the node for a few seconds. `node apply` never restarts unless you give it `--restart` (the operator's decision of 2026-11-15, design §13.6): without it, the node takes the change only if its running engines take it as they run, and otherwise refuses it, changing nothing, and says what would restart. Then leave it to the nightly apply job at 03:20 China time (19:20 UTC) and deliver after it, or run `node apply --restart` yourself between 03:00 and 03:45 China time (19:00 to 19:45 UTC), before the nodes' 04:00 reboot. While no user is connected, as for the first users before the pilot started, `--restart` at any time.
   - An agent older than this build's cannot be told what it may restart: `node apply` refuses it before uploading anything, and names `node upgrade-agent`.
   - After confirmation, export the bundle and snapshot and import them at the portal (section 11).

## 2. Export a file (the backup)

A file goes to a user only when the portal cannot be reached and the user needs a new configuration.

```
mooringctl user export <uid> --format singbox --out <exports>/<alias>.json
```

- **Format.** Use `--format clash` only if the user asks for YAML.
- **Names.** Name the file, the image and the volume after the user's alias. Never use the label, "Mooring", "VPN" or "proxy".
- **The file.** The command creates it with mode 0600 and never overwrites a file. It warns, and writes the file all the same, when the folder is in iCloud Drive, another cloud folder, the Desktop or Documents, or when Time Machine backs it up: move the file and fix the folder (section 0) before going on.

Refusals and what to do about each:

| Refusal | Meaning | Action |
|---|---|---|
| `UserNotActive` | The user is suspended for a reason other than expiry, being revoked or revoked (a user suspended at expiry, an unpaid one included, is exported) | Resume the user, or stop: a revoked user gets nothing |
| `AgreementNotAccepted` | No agreement record: the user has accepted no revision (a record of any revision is enough) | Hand over the current agreement text, take the acceptance on the call and run `user agree`. When a first covered acceptance stages a route, apply every node named in the file before export, including for a suspended user (design §11.8) |
| `CapabilityUnsupported` | The user's client line does not accept a capability on the profile | Fix the user's client profile |
| `NothingToExport` | The user holds no credentials | Add the user to a node |
| `NodeNotApplied` | A node in the file has not confirmed the current generation | `node apply` that node; if it refuses for a restart, the nightly apply job, or `node apply --restart` in the window |
| `CertNotCurrent` | A node's certificate is not valid now, with one day of margin | Check the Mac's clock first: `sntp time.apple.com` prints its offset. Only if the clock is right, rotate the node (§13.4) |
| Any other `Cert…` | A node's certificate fails the export's checks. The certificate is never re-issued | Rotate the node (§13.4) |
| "reading the user's secrets from the keychain failed" (or `Secret`) | A credential is missing from the Keychain, or the Keychain refused | `mooringctl doctor`, then `user reissue` if needed |
| `Model`, `InvalidTag`, `Encode` | An unknown user, or a defect in Mooring | Check the user id; otherwise stop and record the error: it is a bug, not an operating state |

## 3. Channel A: in person

In person, too, the file goes in the encrypted image of section 4 (steps 1 to 3). Only the way its passphrase reaches the user is different.

- **The image:** send it as step 4 of section 4 says, or carry it on a USB stick. Never put the plain file on a stick: erasing flash memory does not reliably remove a file.
- **The passphrase:** say it there, once, instead of on a call, and spell it if needed. Never write it down. The user must not tick "Remember password in my keychain".
- Watch the import happen.
- **Not by AirDrop.** AirDrop needs the exit Mac's Wi-Fi on, and the Mac's Wi-Fi stays off (`swap-day.md`, section 0.6). Turned on, it joins by itself a network it remembers, unless that network's Auto-Join is off. A network you did not declare as your own (`exit allow-network`) takes the exit down at the next check, at most two seconds later, and every user's connections with it, until the Mac leaves that network (`ForeignNetworkAttached`, design §10.2). The Mac also joins no university network while the exit runs (design P0-2).
- **Not by SSH either.** A session into the exit Mac would be a way in, which the design counts as total compromise (§1.2); one into the user's Mac would need it to accept remote logins. And today no network joins the two Macs: the exit Mac's one network is the M7's, whose Wi-Fi is off (design D-4).

## 4. Channel B: encrypted disk image

1. Draw the passphrase first: six words at random from the EFF long word list (7,776 words, about 77 bits), in lowercase and separated by single spaces.
   - Draw them with five dice per word, or with a cryptographically secure generator. Never let a person choose them.
   - Use a new passphrase for every image.
   - Never write the passphrase in any message, note or file that leaves the Mac.
2. Put only the file in an empty folder under `<exports>`.
3. Create the image:
   ```
   hdiutil create -encryption AES-256 -srcfolder <folder> -volname <alias> <exports>/<alias>.dmg
   ```
   Type the passphrase twice at the prompt. Never use `-passphrase`, which would put the passphrase in the process list and the shell history.
4. Send the image. Whatever server it crosses may keep it, so only the passphrase protects it, and any channel may carry it except those that tie it to the user's real-name identity in mainland China: never WeChat, QQ (QQ Mail included), another mainland-China mail or cloud service, or iMessage to a mainland-China Apple ID. Send no words about the service with it.
5. On an end-to-end encrypted voice call, say the words once, and spell them if needed: FaceTime Audio, a WhatsApp call or a Telegram call (the operator added the last two on 2026-11-15).
   - The call only: never type the words in a chat, WhatsApp's and Telegram's included.
   - WhatsApp and Telegram are blocked in mainland China: a user there reaches them only through a proxy that already works, and otherwise has FaceTime.
   - Never use a WeChat or QQ call, or a carrier call into China.
   - Stay on the call while the user mounts the image and imports the file. The user must not tick "Remember password in my keychain".

## 5. Never

- Screenshots, photos or QR images of an export, or of a subscription link.
- The file's text, a subscription link or any other URI pasted into a chat, a mail or a document.
- iMessage to a mainland-China Apple ID, for anything about the service. GCBD keeps Messages in iCloud for such accounts.
- A plain backup file over any network, including AirDrop. Use the encrypted image for backup delivery. The profile bundle goes to the portal's host only over an encrypted connection (section 11).
- The documents, the portal's address, an account number or any words about the service over WeChat, QQ or another mainland-China service. Messages there arrange a call and nothing else.

## 6. After import

1. **The user's side.**
   - The user checks that CFM's credentials dialog shows every credential stored in the Keychain vault.
   - For a file, the user then ejects the image, deletes the file and the image, empties the Trash, and deletes the message that carried the image. A file downloaded from the portal is deleted the same way.
2. **The operator's side.**
   - Delete the file, the image and the folder under `<exports>`, and the image from any USB stick used for delivery. Delete the profile bundle and the snapshot on both machines once they are imported.
   - Confirm the first bytes on the node in the console's rotation tracker (§15.3).

## 7. New configurations

A user needs a new configuration in four cases:
- after a rotation (§13.4);
- after a `user reissue` (section 8);
- after a new REALITY target (§11.7);
- when the standby arrives (M9).

Export the bundle and import it at the portal (section 11). Then tell each user concerned, on a call, to choose 「更新」 for the profile in CFM, or to download the file again from the portal and import it. CFM does not update a profile by itself. Only when the portal cannot be reached, deliver a file by sections 2 to 6; the user deletes the old profile after importing the new one.

A new agreement revision changes no byte of a configuration and gates no export: a user keeps their service under the revision they accepted (the operator's decision of 2026-11-15), so it needs no new one. At the portal a user is served from their acceptance of revision 2 or a later one (section 11).

In the M8 pilot there is one node, so a blocked node means a rotation and a new configuration for every user. Follow §13.4's single-node order: the new node is applied and every user's configuration exported (the bundle imported at the portal) before the blocked node is retired.

## 8. Leaks and seizures

| What happened | Response |
|---|---|
| A copy outside these rules (a file kept, a copy in a chat, a paste, a screenshot), a lost device, or the file handed to someone else, or the user cannot tell whether it was | `mooringctl user reissue <uid>`: new credentials on every node the user holds. Then `node apply --restart` each of those nodes at once, outside the window if need be, because the old credentials work until the nodes apply. Then export the bundle, import it at the portal, and have that user choose 「更新」 (section 7). The nodes' addresses stay known to whoever holds the copy: a later block is handled by rotation (§13.4) as usual |
| A subscription link that may have leaked: sent, pasted, shown on a screen to someone, photographed, or the user cannot tell | The user regenerates the link at the portal (「重新生成」), or disables it (「停用链接」), at once. A paused link offers only 「停用链接」: the user makes a new one once served again. Whoever had the link may already hold the configuration, so continue as for a copy above. The user imports the new link into CFM and deletes the old profile |
| The user's portal password may have leaked | The user changes it at the portal. That ends every other session and disables the link. Whoever held the password could have generated a link, so continue as for a leaked link |
| The portal's host compromised, or its database or a backup leaked | Every bound user's credentials and the nodes' addresses are out. `user reissue` every user, `node apply --restart` every node at once, export the bundle and import it at a host you trust again, and have every user generate a new link and import it (or download the file again). Rotate the nodes when they are blocked (§13.4) |
| Someone asked the user for the file or the link, and the user refused | Nothing to rotate. Remind the user of clause 2 of the agreement |
| A device seized or inspected by someone else, or the user under pressure | Revoke the user (§13.5) and delete their portal account (section 10). Then rotate every node the user held (§13.4), and update every other user on those nodes (section 7). Serving the person again is a new admission: `user add` and a new acceptance |
| A node cut the user for abuse (clause 3; with the abuse guard) | Review the cut at once, from the node's abuse records. A mistake: lift the cut, and make up the time cut, however short (section 9). Abuse or unlawful activity confirmed: ban, as in the next row |
| You established that the user used the service for unlawful activity or abuse (clause 3) | Ban, as section 10 says: revoke the user (§13.5), write the ban record, then ban the portal account. Nothing is refunded. Rotate the nodes the user held if the activity may draw attention to them (§13.4) |

Record nothing about the incident itself (what happened, where, to whom) in Mooring, a note or a message: the commands record the changes they make.

## 9. Support

- The support channel is a call (FaceTime Audio, WhatsApp or Telegram, as the agreement's clause 5 has it), or a meeting in person.
- In WeChat, QQ or any other chat, WhatsApp's and Telegram's text chats included, the user and the operator only arrange a call: no words about the service, no file, no link, no screenshot.
- On the call, ask what the agreement's clause 5 asks for: when it started, which network, and whether every node fails.
- **Outages (clause 1).** Make up an outage when every node failed for the user, or every user was paused, for 8 hours or more, for a reason on the operator's side.
  - The reasons that count: the Mac, the line, a node, a block (one on the user's carrier or region only counts too), or the line's shared cap.
  - Make it up with more service time than the outage, or extra traffic (the make-up, below).
  - Refund by the outage's time, through Stripe, only if the user insists.
- **A mistaken cut (clauses 1 and 3; with the abuse guard).** Make up every cut the review found mistaken, however short, in the same way: more service time than the user was cut for, from the cut to its lift, or extra traffic. Refund by the time cut only if the user insists.
- **The make-up.** `mooringctl user make-up <uid> --days <n> --reason <why>`, or `--gb <n>` instead of `--days`, with `--reason` `outage`, `mistaken-cut`, `unrefundable` (a refund the card can no longer take) or `mistaken-ban` (section 10).
  - Only for a user who accepted revision 2 of the agreement or a later one: revision 1 names no make-up, so the command refuses a user who accepted only revision 1, or none, before it asks, and the daemon does too (the operator's decision of 2026-11-16). Once such a user has accepted revision 2 (`mooringctl user agree <uid>`), they can be given one.
  - More service time than the outage or the cut lasted is its whole days plus one: `--days 1` for 9 hours, `--days 3` for 2 days and 3 hours.
  - Days start where the user's paid time ends, or at the make-up once it has passed, with the quota of the user's last paid period, as a renewal would; a month bought later starts after them. A user who never had a paid period has no quota to give them, so the daemon refuses days for them: give traffic.
  - `--gb` is in decimal gigabytes (10^9 bytes) and counts in the billing cycle it is given in, and in no other, as a traffic pack does. A user without a quota this cycle has nothing to add it to, so the daemon refuses traffic for them: give days.
  - The command shows what it is to record and asks first: a make-up cannot be undone, and no refund reaches it, but a refund in full of a month before it moves it as much earlier. The daemon records it in the payment ledger, numbered, and it counts as paid time and traffic do: in the console from the daemon's next status, in the nightly apply job, which resumes a user paused at expiry or for quota once it covers them, and at the portal once you export the snapshot again (section 11). No node apply is needed.
  - If the command says that the daemon gave no answer, or it was interrupted after you answered its question, the make-up may have been recorded: `mooringctl portal payments` lists every make-up, so read it before you ask again. If it says that the make-up was recorded but writing the output failed, it was recorded.
- **Refunds.** When the service ends, refund every user's unused days. A refund goes back to the card that paid. Once that card can take no refund, make it up in time or traffic instead (`--reason unrefundable`), except for a payment by a card on the ban list, which is only ever refunded (section 1, step 6). A ban found to be a mistake is made up as section 10 says. Nothing else is compensated or refunded. A refund in full of a granted order takes back what it gave that is not used yet, time and traffic, and nothing already used; a partial refund, such as one by an outage's time, changes nothing (clause 1; design §9.6). The Mac takes a refunded pack back once it knows the user's usage up to the refund, and `mooringctl portal payments` marks a refund that still waits for it.
- **Auto-renewal** (once the portal sells it). The user cancels it on Stripe's customer portal, through the link 「在 Stripe 管理或取消自动续费」 that the portal's subscription page shows a bound account with a renewal, signing in with a one-time code Stripe sends to the payment's email; or the user asks on a call and you cancel it in the Stripe Dashboard. The period already paid runs to its end.

## 10. Requests about the user's records

On the user's request, tell the user what is held about them (clause 4 of the agreement):
- **On the operator's Mac:** the label, the alias, the client line, the policy, the usage history and totals (`mooringctl user usage <uid>` prints them: each node's hourly and daily bins and its monthly, folded and lifetime totals, by id and alias and never the label; the five-minute bins, kept 7 days, are not printed), the last-active time, the status changes, the journal's operator actions that name the user (exports, reissues), the payments pulled from the portal and the make-ups you gave them, the abuse records pulled from the nodes (with the abuse guard; 13 months) and the acceptance.
- **On each node:** the usage bins (48 hours), the monthly totals (until 7 days after the month), the last-active time, the user's row in the Mac report and, with the abuse guard, the abuse records (30 days) and the firewall's per-user connection counts (at most an hour).
- **At the portal** (its schema at `c7dced0`, migrations 1 to 8): the account (number, email, password hash, the registration and password-change times), the sessions (token digests, login and expiry times), the link's token digest and its time, the binding and its time, the latest snapshot record, the CFM profile, the orders (terms, amount and currency, order and payment times, state, the reason one waits for you, whether its card passed the check) with their journal of grants, refunds and disputes, the messages between the user and you (at most the latest 200, and when the user saw yours), and any Mac mini booking. Kept by Stripe's ids, and so not deleted with the account: what Stripe said of each payment (its card check, refunds, dispute) and subscription, until 45 days after the portal heard it and its next settling run, and any payment that matches no order, until it does, is refunded in full or you dismiss it. After a ban, only the email's Argon2id digest, the BLAKE2s-256 digests of the Stripe fingerprints of the cards the user paid with, and the ban's time, until the service ends.
- **After a ban, in the ban record on the operator's Mac:** the label, the contact the calls used, the ban's day, the copies of the user's hourly and daily usage, of their payments and of their abuse records, and what the Stripe Dashboard showed of those payments (IP address, location, device) (below).
- **On the operator's phone and Mac:** the call history with the user in the app you call them with, FaceTime, WhatsApp or Telegram (the contact and the call times), until the revocation. What Apple, WhatsApp and Telegram keep of the calls follows their own rules (clause 4).
- **At Stripe:** the payments, with what the payment page collected (email, cardholder name), the card's brand, last four digits, expiry and country, and the IP address, location and device data Stripe's fraud checks gather; the saved card while auto-renewal runs.

**Revocation for non-payment.** The nightly apply job revokes a user suspended at expiry whose service expired three months before and was not renewed, if they accepted revision 2 or a later one (clause 6 of revision 2; `revoke.md`, section 4); then delete as below. It only reports a user still under revision 1, and never revoke one for it yourself: their service is free, and revision 1 names no such revocation (its expiry pauses the service until you resume it).

**Deletion.**
- When the user is revoked (`mooringctl user revoke <uid>`, `revoke.md`), for leaving or otherwise, first finish what the portal's account still serves (the portal's `docs/payments.md`, "删除账号"):
  - cancel the user's auto-renewal in the Stripe Dashboard;
  - settle any compensation or refund;
  - let the payment pull take the account's paid orders.
- Then delete the user's saved card at Stripe, your call history with them on your phone and Mac, in whichever of FaceTime, WhatsApp and Telegram you called them with (clause 4; an earlier backup keeps its copy until it is deleted or overwritten, as clause 4 says), and their portal account on its host: `mooring-portal --db <file> delete-account --account <number>`. It removes the account with its sessions, binding, snapshot record, profile and link, and the orders go with it.
- **A ban** (clause 3): the same steps, but once the payment pull has taken the account's paid orders, write the ban record (below). Then end with `mooring-portal --db <file> ban --account <number>` instead of `delete-account`, giving it the fingerprints of the cards the account paid with, read in the Stripe Dashboard, one `--card` each; cards found later go in with `ban-cards --email <address> --card <fingerprint>`.
  - It deletes the account as `delete-account` does, and keeps, until the service ends, the digest of the account's email, the digests of the cards' fingerprints and the ban's time, so that email cannot register again. A later payment by one of those cards waits for you on the portal's operator pages (`card_banned`), which refuse to pass it, and is never entered for Mooring to grant: refund it in the Stripe Dashboard. Clause 4 says so.
  - Run `ban`, `ban-cards` and `unban` with the shell's history off (in bash, `set +o history` before them and `set -o history` after): their `--email` and `--card` arguments would otherwise stay in plain text in the host's shell history, which the portal's digests are there to avoid (the portal's `docs/security.md` §11).
  - An email stops only that email, and a card only that card: what keeps a banned person out is the binding by account number on a call (section 1), with the ban records checked before it.
  - Mooring's revocation records no reason, so the ban at the portal is a step of its own.
  - A ban found to be a mistake is undone (clauses 1 and 3):
    - ask the user for their login email on a call, since the ban record does not hold it, then run `unban --email <address>`, which drops the email's digest and the cards' digests with it;
    - delete the ban record;
    - the deleted account does not come back, so the user joins again as a new user (section 1);
    - make up the days unused at the ban once the user, joined again, has paid for a period, which the make-up extends (`mooringctl user make-up <new uid> --days <n> --reason mistaken-ban`, section 9), or refund them if the user insists.
- **The ban record** (clauses 3 and 4).
  - Keep it in `<bans>` (section 0) as plain files, never in Contacts, Notes or any other synced app, until the service ends. Then delete it, with the portal's ban list.
  - It holds:
    - the user's label;
    - the contact the calls used: FaceTime's number or Apple ID, WhatsApp's number, or Telegram's number or username;
    - the ban's day;
    - copies of what the Mac holds of the user's hourly and daily usage (bytes by node and protocol) and of their payments, taken after the last payment pull.
      - For the usage, run `mooringctl user usage <uid>` until its first line says `revoked`, which it says once every node has removed the user, and note the time on that line. Once each node listed as `applied` has a held hourly range covering that time's hour (or the next hour, if the time is in an hour's last minute), write the copy with `mooringctl user usage <uid> --bins-only --out <bans>/<file>`. With the daemon serving, that is a few minutes after the hour.
      - A node keeps its bins for 48 hours after they end (design §11.5). If a node's range does not reach that hour by then, for example because the node cannot be reached, write the copy all the same: its held ranges show the gap.
      - The copy holds whole hours and days only, since five-minute bins are not printed. It names the user by id and alias, never the label. It is a new file with mode 0600, which Mooring never deletes: it is part of the ban record and is deleted with it. Its `retention` field describes the Mac's own history, not the copy.
    - copies of the user's abuse records (with the abuse guard): pull the records of every node that served the user, then copy the user's from the Mac's copy.
    - what the Stripe Dashboard shows of those payments: IP address, location and device. Each payment carries the portal's order number, which Stripe keeps as the Checkout Session's `client_reference_id` (the portal's `docs/payments.md` §2), so they can still be found once the portal's orders are gone.
  - Never write in it the portal login email: that would undo the portal's digest. When the FaceTime Apple ID is that same address, record it as the calls' contact all the same.
  - Never write in it what happened or any evidence (section 8), links or credentials. The abuse records' copy is the one exception, which clause 4 states: it holds each finding's kind and figures, never where or to whom.
- **Recognising a banned person** (clause 4). Compare every new user with the ban records:
  - before `user add` (section 1);
  - at their payments: the card, and the IP address, location and device the Stripe Dashboard shows;
  - while they are served: their hourly and daily usage (`mooringctl user usage <uid>`) and payments, against the copies.

  The line's own address and Safari on a Mac are no likeness (section 1, step 6). A likeness is a reason to check, never a ban by itself: ban only once you have confirmed that it is the same person.
- A user who leaves may ask for the Mac's records to be deleted at once: revoke the user, then `mooringctl user forget <uid>` once the user is `Revoked`, instead of waiting for the 13-month rule (design §15.7), which the nightly apply job carries out otherwise. It removes the label, alias, agreement record and status at once, and the daemon deletes the usage history, the totals, the payment orders and the make-ups at its next tick (`console.md`, section 7); only the bare id stays, for a few weeks, so that a node's late report naming it is dropped. A ban record stays, and the abuse records stay for their 13 months (clause 4). A file you made with `user usage --out`, other than a ban record's copy, and the user's CFM files you exported, are yours to delete: no command deletes them.
- The nodes' records expire on their own schedule (§11.5), Stripe keeps its payment records by its own rules, and Apple, WhatsApp and Telegram what they keep of the calls by theirs; tell the user so.

## 11. The user portal

Design §9.5 and `docs/portal-contract.md` describe the portal's two files. Revision 2 of the agreement covers the portal, so both commands run, and a user's data goes to the portal only once the user has accepted it or a later revision.

- **Name the bound users.** `mooring-portal --db <file> bound-users` on the portal's host prints every user bound to a portal account as one line of `--user <uid>` arguments, in id order; pass that line to both commands below, leaving out of the snapshot's list a user who has not accepted revision 2 or a later one (the profile bundle, below). Every user is bound once registered (section 1); a user not yet bound is not named, and nothing about them goes to the portal.
- **The snapshot.** `mooringctl portal export --user <uid> [--user <uid>...] --out <folder>/snapshot.json` writes the snapshot of the users named; it holds no credentials. Import it with `mooring-portal import` on the portal's host. Export it again whenever a user's status, quota or expiry changes, and often enough that users see their usage: each import replaces the last.
- **The profile bundle.** `mooringctl user export-profiles --user <uid> [--user <uid>...] --out <folder>/profiles.json` writes the profile bundle of the users named, which holds the credentials of every one delivered.
  - Write it into the folder of section 0, copy it to the portal's host over an encrypted connection, import it with `mooring-portal import-profiles`, and delete it on both machines.
  - The command refuses a list with an id no user has, or a user twice, and writes nothing. The portal refuses a bundle that leaves out a bound user and changes nothing; export again with every bound user named. Unbind an account only when it is no longer to be served, since unbinding deletes its profile and its link.
  - A user named who is suspended, being revoked, revoked, or has not accepted revision 2 or a later one is withheld, and the command names each with the reason and what the import does to their subscription link. On import a withheld user has no profile at the portal. Their link follows clause 5 of revision 2 (the operator's decision, 2026-11-06), as the portal's import does since its commit `120ca8a`:
    - A suspension, whatever its reason (quota, expiry, review or yours), only pauses the link. Once you resume the user, the next bundle delivers them again and the same link works: no new link is generated, and the user chooses 「更新」 in CFM. The apply job (design §13.6) lifts a suspension for quota at its nightly run in the next billing cycle, or sooner once a traffic pack, a paid month or a raised quota covers what the user used, and a suspension at expiry at its next hourly firing once a payment runs past it (the operator's decision of 2026-11-14), both within the cap on active users. It never lifts a review's suspension or yours. Export and import the bundle after a user is resumed.
    - A user without an acceptance of revision 2 or a later one, one who keeps revision 1 or a new user before the call, has had nothing sent to the portal, so has no link there: the import offers them nothing until they accept and the next bundle delivers them. The snapshot refuses a user named without that acceptance, so leave them out of `portal export`'s list until they accept. A later revision withholds no one who accepted revision 2, so no link pauses for one (decision F9, as the operator amended it on 2026-11-15).
    - A revocation ends the link for good. For a ban for illegal use, revoke the user here and ban the account at the portal, a separate step there, which also bars it from registering again. The portal never takes a revocation for a ban, since a user who leaves is revoked too.
- **When to export the bundle again:** after every change that changes a user's configuration (section 7), and whenever a user is bound or unbound at the portal, added (once every node is applied), suspended, resumed, revoked, or accepts revision 2 after revision 1 (once every node the user holds is applied: the acceptance brings the user under the abuse guard, design §11.8). CFM does not update a profile by itself: the user chooses 「更新」 for it (section 7).
- **Payment.** Users buy months and traffic packs at the portal through Stripe, by bank card. The payment pull grants them to the user on the Mac, and the next snapshot shows the new expiry and quota. A month runs to its expiry with the billing cycle's quota; renewing early moves the expiry, not the quota. A traffic pack counts only in the billing cycle it is granted in, until that cycle ends: what is left unused does not carry over, and its days are not applied (clause 1). A user paused for quota resumes at the next billing cycle, or once a traffic pack covers what they used over the quota in the current cycle, at the nightly apply job's next run (03:20 Beijing time; clause 5). A smaller pack leaves them paused.
