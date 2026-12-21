# Stiger — Threat Model

**Status:** released. Version 1.0 (build 56) went on the App Store on
2026-12-07, version 1.0.3 (build 60) on 2026-12-11. The text describes
version 1.0 and says, in the place where it matters, what later versions
change. Formats: `open-v2` and `stealth-v4`; earlier builds are in §7. Last
checked against the code on 2026-11-20; on 2026-12-11 only this status and
the clipboard paragraph were brought up to date.

This document says what Stiger protects, what it does not, and how we know.
Read it before you trust the app with anything that matters.

If the app does less than this document says, the app is wrong. If the
document says more than the code or a measurement backs, the document is
wrong. If a decoder written from the specification disagrees with the app,
one of the two has a bug. In each case, please tell us (§6).

The format, a reference decoder and test vectors are public:
<https://github.com/axlerk/stiger-protocol>. Every figure this document
relies on is in the text, with its sample size and date. The record named
beside it is where the run is written down; the records live in the app's
source repository, which is private. A dagger (†) marks what we have not
checked ourselves; §5 lists it all.

## TL;DR

**English.**

- A short text is encrypted and hidden in the least-significant bits of an
  ordinary PNG sticker, which goes through iMessage as a picture.
- With a password, nobody reads the message without it (AES-256-GCM, key
  from the password by PBKDF2-SHA256, 600 000 iterations). The password is
  the whole defence, so make it a long one.
- Stiger does not hide that a sticker was changed. Anyone with the original
  sticker sees it, and a trained detector tells a send on a drawn emoji from
  an untouched one almost every time, and a send on a library sticker
  somewhat better than a coin flip. Messages shows which app sent it. What
  stays hidden is how long an encrypted message is, and which of your
  stickers hold one and which hold nothing: both are changed the same way.
- An unlocked phone in someone else's hands gives everything away: saved
  passwords open the messages, and spyware sees what you see. A password
  that leaks opens every earlier message sent under it.
- Without a password (open mode) anyone can read the message, with Stiger or
  without it. That is for jokes and love notes, not for privacy.

**По-русски.**

- Короткий текст шифруется и прячется в младших битах обычного PNG-стикера,
  который уходит через iMessage как картинка.
- С паролем сообщение без него не прочитать (AES-256-GCM; ключ получается из
  пароля через PBKDF2-SHA256, 600 000 итераций). Вся защита — в пароле, так
  что выбирай длинный.
- Stiger не скрывает, что стикер изменён. Это видит любой, у кого есть
  исходный стикер. Обученный детектор почти всегда замечает изменение на
  нарисованном эмодзи, а на стикере из каталога справляется немногим лучше,
  чем если бы гадал. «Сообщения» показывают, каким приложением стикер
  отправлен. Скрыто другое: длина зашифрованного сообщения и то, в каких
  стикерах оно есть, а в каких нет ничего. Стикер меняется одинаково в обоих
  случаях.
- Разблокированный телефон в чужих руках ничего не скрывает: сохранённые
  пароли открывают сообщения, а шпионская программа видит то же, что и ты.
  Если пароль утёк, им откроются и все сообщения, отправленные с ним раньше.
- Без пароля (открытый режим) сообщение прочтёт кто угодно, со Stiger или
  без него. Такой режим — для шуток и любовных записок; для защиты переписки
  он не годится.

## 1. What Stiger does

Stiger hides a short text (up to 2 KB) in a PNG sticker and sends it through
iMessage. The recipient drags the sticker into Stiger, or copies and pastes
it there, and reads the text. "Sticker" is how the picture looks, not
Apple's sticker API: the carrier goes out as an image attachment, because
Apple's sticker pipeline re-encodes pictures and would destroy the hidden
bits (§3.3, §3.4).

A carrier is a sticker from the app's library, an emoji drawn from Apple's
emoji font, or a picture or sticker pack you import.

**Every send carries the same amount.** A carrier holds a stream of 2 100
bytes, or one bit for every eight opaque pixels when it is too small for
that (`lsb-layer.md` §4): the same in both modes and for every message. The
stream is not written into the pixels bit by bit. The sender looks for a
small set of pixels whose blue value, moved by one, makes a syndrome-trellis
code yield the stream, and prefers textured places (`lsb-layer.md` §6, §7).

Two modes share the layer:

- **Open mode** (`open-v2.md`): free, no password. The stream starts with
  the `STEG` marker, a version and a length, and is read in an order anyone
  can compute.
- **Stealth mode** (`stealth-v4.md`): Pro, a password both people know. The
  stream is a random salt, a keyed marker and the encrypted text, read in an
  order that depends on the password. No marker, no length in clear.

## 2. What it protects

### 2.1 The content

The message is encrypted with AES-256-GCM before it is hidden. The key comes
from your password through PBKDF2-HMAC-SHA256 with 600 000 iterations and a
random 16-byte salt for each message (`stealth-v4.md` §4). Without the
password the hidden bytes look random.

**The password is the whole defence.** The format and the app are public, so
whoever holds a sticker can try passwords as fast as PBKDF2 runs, and
graphics cards run it quickly. The order the pixels are read in also comes
from the password, but with a fixed salt (`stealth-v4.md` §3), so that part
can be prepared once for every Stiger user; each guess then costs one PBKDF2
run per sticker. A short or reused password turns a saved sticker into a
readable one; the app colours the password field by strength and refuses
nothing. For scale: six lowercase letters are about 3 × 10^8 possibilities
(28 bits), four random words from a list of 7 776 about 4 × 10^15 (52 bits).
How many guesses a second an attacker manages depends on their hardware; we
have not measured it†. "Pair in person" avoids the problem: one phone makes
a random 128-bit password and hands it to the other through two QR codes, so
nobody invents or types one.

Why PBKDF2 and not Argon2id, which would cost an attacker more per guess:
PBKDF2 is the only password function in Apple's SDK†, and Argon2id would put
third-party cryptography into the app and into every reference decoder.

### 2.2 Integrity, and one answer for every failure

The GCM tag covers the encrypted message. Change one hidden bit and the
check fails. A wrong password, a message that was changed on the way and a
sticker with no message all get the same answer, on purpose: the screen does
not show whether a particular sticker holds something you cannot open. A
reader without Pro gets one status line for every such case, empty stickers
included.

### 2.3 No app marker in the stream

A stealth message has no magic bytes, no version and no length in clear. It
is a random salt, a keyed marker that differs for every message, and
ciphertext (`stealth-v4.md` §2). A scanner that looks for a known signature
has nothing to match. This is protection against signature scanners, not
against statistics (§3.1). Stock tools (`zsteg`, `StegExpose`) reported
nothing on the earlier engines (2026-10-10, `experiment-steganalysis.md`);
they were not run on this one†.

### 2.4 Open mode

Open mode needs no password. Anyone with Stiger, or with the specification
and its reference decoder, reads the message. The stream starts with the
`STEG` marker, which names the app on purpose. An open message also points
at the encrypted ones next to it: same chat, same app. It is for jokes and
love notes, never for anything that matters, and the composer says so every
time it is about to send one.

### 2.5 Which sends carry a message, and how long it is

This one is Stiger's own. Every sticker that leaves through Stiger is
changed the same way: one with a secret, an open one, and a plain one with
no message at all, which gets a stream of random bytes.

- **The length is hidden** in stealth mode, up to the 2 KB limit: the stream
  is the same size whatever you write, so the number of changed pixels does
  not follow the message.
- **Whether a sticker holds a secret is hidden** from file size and pixel
  statistics: an encrypted send and a plain one compress alike because they
  are made alike, with no padding. An open send is the exception: anyone can
  decode it and see what it is.
- **Nothing of the source file travels.** Every carrier is re-drawn and
  re-encoded on the phone, so the EXIF, location or camera data of a picture
  you imported does not reach the recipient.

| What was compared | Result | n | Date, record |
|---|---|---|---|
| File size, stealth against plain, previous engine | median ratio 1.0000; 0.9992 to 1.0008 for the middle 80 % | 133 stickers | 2026-11-08, `experiment-steganalysis-v2.md` |
| File size per mode, this engine, synthetic pictures | medians within 0.25 %; two sends of one mode differ by about 1.2 % | 40 sends per mode | 2026-11-10, recorded with the engine change |
| A trained detector, plain against stealth, previous engine | at chance; a small real effect cannot be ruled out | 133 stickers | 2026-11-04, `experiment-steganalysis.md` |

The comparison on the library has not been repeated on this engine†. The
price of all this is in §3.1: every Stiger send is a changed sticker, the
plain ones too.

## 3. What it does not protect

### 3.1 That a sticker carries a message

Stiger hides what a message says, how long it is and which sends carry one.
It does not hide that a sticker was changed.

**With the original, always.** Put a sent sticker next to the original and
the changed pixels show, each off by one in blue. The originals are easy to
find: the library ships in the app, and the drawn emoji come from the system
font, so anyone with an iPhone can draw them again†. The comparison shows
that the file went through an embedding tool, not what it says or whether it
holds a secret.

**Without the original, sometimes.** The engine changes few pixels (a median
of 3.9 % of the opaque ones on our 133 carriers, the same in the app and in
our simulation, and up to half on the smallest drawn emoji) and puts them where the picture has texture. What that buys,
measured with detectors trained on stickers of the same kind. AUC: 0.5 is a
coin flip, 1.0 is caught every time (`experiment-steganalysis-v2.md`,
2026-11-08 to 30; `experiment-steganalysis-exact-costs.md`, 2026-12-09).

| Carriers | Test | Result | n |
|---|---|---|---|
| All | The textbook tests for LSB changes (chi-square, RS) | flag 0 or 1 sticker, as on untouched pictures | 133 simulated, 24 through the engine |
| Library stickers | SPAM features, three seeds | AUC 0.55–0.57 | 103, simulated with the app's costs |
| Library stickers | A reduced rich model, one seed | 0.53–0.55 | 103, simulated with the app's costs |
| Textured library stickers | SPAM, one seed | 0.53 | 6, through the engine |
| The flattest, most saturated library stickers | SPAM, one seed | 0.67–0.70 | 8, through the engine |
| Library stickers | The full rich model (SCRM), three seeds | 0.57–0.62 | 103, simulated with the app's costs |
| Drawn emoji | SPAM | 0.99–1.00 | 30 simulated, 10 through the engine |
| Stickers imported from Telegram | SCRM, one seed | 0.97–0.98 | 1000 from 181 public packs, simulated with the app's costs |
| Library stickers after one pass through lossy WebP | SCRM, one seed | 0.83–0.90 | 103, simulated with the app's costs |

- **A send on a drawn emoji should be treated as detectable.** They are
  small and flat, and the stream is most or all of what they can hold. They
  stay as carriers because a library sticker is recognisable as Stiger's on
  sight, and a drawn emoji is not.
- **A send on a picture that has been through lossy compression should be
  treated as detectable too.** That is almost every photo and picture of
  your own. Such a picture gives away any change of this kind, wherever it
  is put: the same library stickers went from 0.57–0.62 to 0.83–0.90 after
  one pass through WebP. Your own pictures and photos were not measured, and
  we expect the same†; stickers imported from Telegram are stored that way
  and were measured (the table above).
- **The library figures come from small detectors and 103 stickers.** A
  detector trained on far more pictures of this kind should do better†.
- **A detector sees "a Stiger send", not "a secret"** (§2.5).

Where a detector works, what is lost is the claim "this sticker carries
nothing", and it is lost for every Stiger send. "Not detected by these
detectors" is not "safe": if your safety depends on a sticker passing for an
untouched one, assume it will not.

### 3.2 The size of the message

In stealth mode the size stays hidden up to the 2 KB limit (§2.5). In open
mode the header states it to anyone who reads the stream.

### 3.3 The file and the "From Stiger" label

A Stiger carrier is an image attachment, not an Apple sticker, and someone
going through the chat, on the phone or in a backup, can see that with no
steganalysis:

| What they see | What it tells them |
|---|---|
| A PNG in an image bubble where a sticker would be usual; a save button beside a received one; an old one archived as an attachment while the emoji around it stay text | That an app which sends pictures as attachments is in use |
| An open carrier | That it is Stiger, and the message |
| A stealth carrier in the same chat as an open one | Probably Stiger too |

On screen a freshly sent carrier is sized to look like Apple's large single
emoji (matched on one screenshot, 2026-10-08). Two people who import the
same public pack get the same pixels before anything is hidden, so their
carriers can be matched across senders; nothing addresses that.

Messages names the app that inserted an attachment: its long-press menu
carries a "From Stiger" item (seen on iOS 26, 2026-05-06,
`experiment-from-stiger-tap.md`), and at times a line under the bubble (same
record). So the chat itself can show which app sent the sticker, even when
the message inside did not survive. "Copy instead of send" (Pro) lets you
paste the sticker yourself instead; whether a pasted sticker shows no such
item has not been checked†.

### 3.4 Transport

Stiger needs the PNG to arrive with every pixel untouched.

| Case | Result | n | Date, record |
|---|---|---|---|
| A carrier as an image attachment, one-to-one chat, iPhone 15 Pro Max (iOS 26.6.2) to iPhone 15 Pro (iOS 27.0.1) | sent and received files identical, both read | 2 | 2026-10-10, `experiment-steganalysis.md` |
| Stealth sends of 3 to 2 048 bytes, iPhone 15 Pro (iOS 27.0.1) to iPhone 12 mini (iOS 18.1) | every text read back exactly; the files were not compared | 6 of 6 in a series, and single sends | 2026-10-14, `experiment-transport-matrix.md` |
| The same picture through Apple's sticker API | re-encoded to HEIC; the hidden bits are gone | observed | May 2026, `experiment-sticker-transport.md` |

Both successful rows were measured on earlier engines, in one direction
each; Low Quality Image Mode and Messages in iCloud were not recorded, and
the "sent" file of the first row is what Messages exports. The file is still
a PNG attachment written the same way, but the round trip between two phones
has not been repeated for version 1.0†. This is observed behaviour, not a
guarantee.

Anything that re-encodes the picture destroys the message: a screenshot,
saving to Photos and sending from there, forwarding to another platform;
Messages may also recompress pictures on some routes, such as group chats†.
Stiger then shows nothing, as for any sticker without a message.

**SMS, MMS and RCS.** Stiger works only where Messages uses iMessage. When a
chat falls back to SMS/MMS or RCS (green bubbles: the other person has no iMessage or has
not turned it on, or "Send as SMS" steps in when iMessage is unavailable), the
sticker leaves as an MMS through the mobile carrier, or over RCS where both
sides use it; neither route was measured with Stiger. MMS has no end-to-end
encryption, so the carrier gets the picture, and carriers commonly shrink or
re-encode MMS images†, which destroys the message. A password still keeps the
text from the carrier if the picture arrives untouched; that it arrives
untouched should not be expected. Seen on 2026-12-20: an MMS picture from a
contact who had not turned on iMessage arrived on an iPhone as the raw text of
the message's layout file (SMIL) instead of the image. To stay on iMessage,
check that the bubbles are blue, and turn off "Send as SMS" in Settings →
Apps → Messages.

### 3.5 Your phone

- **Saved passwords.** Each chat has its own password, and keeping it is
  your choice each time ("Save for this chat"). Saved ones sit, with the
  date each was saved and any name you gave it, in a Keychain item that
  never leaves this phone: no iCloud Keychain, no move to a new phone with a
  backup. It sits in a Keychain group that only Stiger and its extension
  share, so other apps cannot read it; forensic tools on a phone unlocked
  since it was switched on can†. Switching encryption off does not remove
  saved passwords; Forget in Settings → Saved Passwords does. Deleting the
  app leaves the item in place† until Stiger is installed afresh, which
  wipes it.
- **The Face ID lock** is off by default. Off, whoever holds the unlocked
  phone opens every chat that has a saved password by dragging a sticker
  into Stiger. On, the app asks for Face ID or the phone's passcode first:
  that stops a person who does not know the passcode, and nobody else. The
  lock is the app's own check: the Keychain item is not tied to Face ID, and
  the phone hands it to the app whenever it is unlocked. In version 1.0 the
  lock also has gaps when it is on: a link into the app opens Saved
  Passwords and the guide without asking, the About tab opens the guide the
  same way, and the guide's switch turns the lock off, again without asking.
  Version 1.0.1 closes them.
- **Leaving the app.** In version 1.0 nothing covers the screen when you
  leave: the app switcher keeps a picture of it, a revealed message is still
  there when you come back, and it can still be open when you use the
  extension in another chat. Version 1.0.1 covers the reading screen and,
  with the Face ID lock on, clears the message and locks again (checked in a
  simulator, 2026-11-15/16; not on a phone†). The composing screen is not
  covered in either.
- **Keyboard.** A third-party keyboard with Full Access can send what you
  type to its developer. Password fields are marked secure, which should
  bring up the system keyboard†; the message field is an ordinary one.
- **Drafts.** An unfinished message is kept on the phone for up to 72 hours
  so that you do not lose it. The text is encrypted with a key that stays in
  this phone's Keychain; whoever has the unlocked phone and the unlocked app
  reads it.
- **Clipboard.** "Copy instead of send" puts the sticker on the pasteboard
  for you to paste. That copy stays on this phone (Universal Clipboard does
  not relay it) and expires after two minutes; until then other apps on the
  phone can read it. Versions up to 1.0.1 set no expiry. Reading by Paste in the ••• menu
  starts with Messages' own Copy, which Stiger does not control: that copy can reach
  your other devices through Universal Clipboard† and stays until something
  replaces it. Dragging never touches the pasteboard.
- **Spyware and other eyes.** Anything that reads the screen or the keyboard
  sees the message in clear. So does a person looking over your shoulder, a
  screenshot the recipient takes, or VoiceOver reading the text aloud. A
  jailbroken phone protects nothing.
- **Coercion.** Someone who can make you unlock the phone or say the
  password gets the messages. There is no decoy password and no hidden
  second mode.

### 3.6 The recipient's phone and backups

Everything in §3.5 is true of the other phone too, and a careless or
unfriendly recipient is beyond what an app can fix. The sticker stays in
both Messages histories and in their backups; in iCloud that means Apple's
storage, under keys Apple holds unless Advanced Data Protection is on†.
Saved passwords do not travel with a backup to another phone, but a sticker
from a backup plus a password learned some other way is a readable message.

### 3.7 Who talks to whom

Stiger changes nothing about the conversation around the sticker: who wrote
to whom and when is as visible as for any iMessage, and so is the fact that
two people keep exchanging stickers.

### 3.8 Past messages

There is no forward secrecy: a password that leaks opens every message ever
sent under it. Changing that would take a key exchange for every message,
which a sticker cannot carry. Each chat has its own password, so a leak
costs one chat. If you suspect one, set a new password; it protects what
comes next and nothing sent before.

### 3.9 Network requests the app makes

Stiger has no server and no accounts, and its code calls no analytics or
tracking service: it imports Apple's frameworks, nothing else (read
2026-11-20). Purchases go through Apple's App Store. Beyond that, the app
itself reaches the network in these cases.

**Importing a Telegram sticker pack** asks Telegram's servers for that pack:
Telegram sees your IP address and which pack you asked for.

**A map preview reaches Apple Maps only when you ask.** When a revealed text
holds coordinates (an attached location, `geo:`, or a map link with
coordinates in it), version 1.0 and every build before it draw a map preview
at once: Apple's map servers receive the area around the coordinates, from
the recipient's IP, at the moment of reading, and a tap on the map or on the
`geo:` link opens the place in a Safari sheet inside Messages. A later
version shows the coordinates on a card with a "Show map" button and a Copy
button instead. Nothing is requested before the person agrees: a tap on "Show
map" and a tap on the `geo:` link in the text ask the same question (owner,
2026-11-24: one consent for the link and the button). After "Show map"
Apple's map servers receive the area around the coordinates, from the
recipient's IP, at that moment; the message itself is not sent. "Always show
maps" on that question, or the switch in Settings, draws the map as soon as
a message is read. Copy puts the card's digits on this device's pasteboard
only (not Universal Clipboard) and sends nothing. Nothing in the reveal opens
in an in-app browser. Once the map is shown, only the "Open in Maps" button
hands the place on: a tap on the map or on the `geo:` link does nothing more.
A Messages extension cannot open another app (`extensionContext.open` always
opened the containing app, Stypo's measurement on the iPhone 17 simulator,
iOS 27.0, 2026-11-24), so the button opens Stiger with
`stiger://map?ll=<lat>,<lon>` and Stiger opens a `maps.apple.com` address it
builds from those two numbers (`PlaceHopLink`). Stiger shows for a moment on
the way. The app accepts nothing else on that link, so the hop cannot open an
address from a message. A map link from Google, Yandex or Waze opens Apple
Maps at its coordinates, never the sender's address. Any other kind of link
does nothing.

**Attaching a place talks to Apple too, after the same question.** In that
later version "Pick on Map" asks the reader's question first, with the same
"Always show maps" setting; before the answer no map view exists and nothing
is searched. Once the picker is open it loads Apple's map tiles for the area
shown, and typing in its search field sends what is typed to Apple. All of
this comes from the sender's IP. Stiger itself sends the coordinates nowhere:
they become ordinary text in the hidden message. For a message that *is* a
place, the area Apple sees after "Show map" is most of what it says; to keep
a place away from Apple, do not tap "Show map", or send it as plain text, not
as an attached location or a map link.

**Links in a revealed text.** In version 1.0 the links, phone numbers and
addresses in a revealed text are detected, and a long press on a detected
link may load a preview from the sender's address†. Version 1.0.1 shows
plain text.

## 4. At a glance

### 4.1 Guarantees per mode

|  | Open mode | Stealth mode |
|---|---|---|
| Keeps the message unreadable | ❌ | ✅ AES-256-GCM, as strong as the password (§2.1) |
| Notices any change to the message | ❌ | ✅ GCM tag (§2.2) |
| No app marker in the hidden stream | ❌ `STEG` | ✅ (§2.3) |
| Hides the size of the message | ❌ the header states it | ✅ up to the 2 KB limit (§2.5) |
| Hides that the sticker carries a message | ❌ (§3.1) | ❌ with the original, always; without it, see the table of §3.1 |
| Hides which app sent it | ❌ (§3.3) | ❌ (§3.3) |
| Survives iMessage between two iPhones | ✅ measured on earlier engines, not repeated for 1.0 (§3.4) | ✅ same |
| Survives re-encoding, screenshots | ❌ (§3.4) | ❌ (§3.4) |
| Protects earlier messages if the password leaks | — | ❌ (§3.8) |
| Holds on an unlocked or compromised phone | ❌ (§3.5) | ❌ (§3.5) |
| Hides which sends carry a secret | — | ✅ from size and pixel statistics (§2.5) |

### 4.2 Who sees what

| Who | What they see | What stays protected |
|---|---|---|
| **Someone who picks up your unlocked phone** | Stiger among the apps; a chat with stickers sent as pictures; "From Stiger" on a long press (§3.3); every chat with a saved password, if the Face ID lock is off (§3.5) | Stealth messages whose password is not saved |
| **Someone with a copy of the sticker** (a backup, a forward, the other phone) | Open messages in full. With the original, that the sticker was changed; with a trained detector, the same on drawn emoji and flat art (§3.1). Not which sends are secret, nor how long a message is | Stealth content, as long as the password holds (§2.1) |
| **Someone with extraction tools and the unlocked phone** | The saved passwords†, so every chat that has one, earlier messages included (§3.5, §3.8); the Messages history | Chats whose password was never saved, as long as it is strong |
| **Spyware on the phone** | What you see and type | Nothing (§3.5) |

Stiger keeps what a short text says between two iPhones whose owners trust
each other, and keeps the secret sends from standing out among the others.
It is not built to make a sticker pass for an untouched one.

### 4.3 When a message goes out in stealth mode

Three things have to hold: Pro, encryption switched on, and a password for
this chat. Otherwise the message goes out open, and the composer says so
before you send. The app never changes one of the three to make up for
another.

- **One password per chat.** A chat is recognised by identifiers that
  Messages gives the extension. They changed when the app was installed
  again over itself, and survived a TestFlight update (developer installs on
  iOS 27.2 and 26.7.2, 2026-11-02; the update on iOS 27.2, 2026-11-03;
  `experiment-participant-ids.md`). So the link between a saved password and
  its chat can break, and the app does not rely on it alone.
- **Reading tries the chat's own password only.** A reveal tries the chat's
  own password, and reads open mode in the same pass; no other saved
  password is tried by itself. Another one is tried only when you pick it
  from "Saved passwords" on the reading screen, one decode per pick. So a
  message under another saved password opens in any chat after that pick.
- **In version 1.0, reading can move a chat to another password.** When a
  saved password other than the chat's own opens a message, it becomes the
  chat's password without asking: whoever knows any password saved on your
  phone can get a chat moved onto it. In versions 1.0.1 and later a read
  never moves a chat that has its own password: the reading screen says
  that another saved password opened the message. In a chat with no
  password, a saved password you pick from the list and that opens the
  message becomes the chat's password at once, and a switch under the
  message, shown on, takes it back.

## 5. Assumptions and what is unverified

Stiger's claims hold if your password is long and used nowhere else; the
other person got it in person ("Pair in person") or over a channel you
trust; neither phone is jailbroken or runs spyware; Apple's cryptography
(CryptoKit, CommonCrypto, `SecRandomCopyBytes`) is correct and the
primitives hold; and iMessage keeps delivering the sticker unchanged (§3.4),
which is observed behaviour, not Apple's promise.

**† Not checked by us.** Recalled, assumed, inferred, or measured for a
sibling only:

- that iOS keeps Keychain items after an app is deleted, and that extraction
  tools reach them (§3.5): recalled;
- that iOS shows its own keyboard for a secure field (§3.5): set in the
  code, not tested;
- that Apple's SDK has no password function besides PBKDF2 (§2.1): checked
  once, against the iOS 27.2 SDK on 2026-11-10, and no record was kept; how
  fast an attacker guesses: not measured;
- how iCloud protects Messages and backups (§3.6): recalled, not read at the
  source;
- that a local-only pasteboard item stays off Universal Clipboard, and that
  a copy made in Messages travels through it (§3.5): the first is a flag set
  in the code, neither was measured;
- what the app switcher shows on a real phone (§3.5): simulator only;
- whether a pasted sticker shows no "From Stiger" item (§3.3);
- that an App Store update keeps the chat identifiers, as a TestFlight
  update did (§4.3): assumed;
- a round trip between two phones for the current engine (§3.4), stock
  scanners on it (§2.3), and the file-size comparison on the library (§2.5);
- that Messages recompresses pictures on some routes (§3.4): recalled, the
  routes were not tried;
- that carriers shrink or re-encode MMS pictures (§3.4): recalled; no
  Stiger sticker was sent over MMS;
- what a long press on a detected link loads inside Messages (§3.9): not
  measured;
- that the drawn emoji come out the same on every phone of one iOS version
  (§3.1): assumed;
- that a larger or better-trained detector does better (§3.1): expected, not
  run; no research-grade detector was tried.

## 6. How to verify and where to report

Everything needed to check Stiger's claims about the format is in
<https://github.com/axlerk/stiger-protocol>:

| File | What it holds |
|---|---|
| `lsb-layer.md` | From PNG pixels to a byte stream: which pixels, the reading order, the code |
| `open-v2.md`, `stealth-v4.md` | The two modes: framing, key derivation, AES-256-GCM |
| `reference/python/`, `reference/typescript/` | Reference decoders that share no code with the app; the TypeScript one runs in a browser |
| `test-vectors/` | Stickers, passwords and the expected messages, written by the app's engine |

The app's tests check the engine's syndrome-trellis code against the Python
reference bit for bit, and the whole engine against the same vectors. The
Python reference encoder and our simulator place their changes with a port
of the app's cost function; a test holds that port to the app's costs, byte
for byte, on the vectors and on four library stickers. A decoder written from the specification alone
can open a sticker from your own chat without Stiger.

Found a gap between this document and the app, or between the app and the
specification? Open an issue at
<https://github.com/axlerk/stiger-protocol/issues>. For an attack on the
format, write first to hello@onegoodman.studio with `[SECURITY]` in the
subject.

## 7. History

What a holder of old stickers, or of old copies of this document, needs to
know.

| Builds | Until | What the engine did | What it gave away |
|---|---|---|---|
| through 48 (TestFlight beta) | 2026-10-14 | Secret sends rewrote the whole blue bit plane; plain sends were untouched; every file was padded to a common size | Which sends were secret: from the padding (99.2 % balanced accuracy) and from the pixels (98–99 %) |
| 49–53 (never released) | 2026-11-03 | Every send got a full random bit plane; no padding | That a sticker was changed: a textbook test flagged 133 of 133 |
| 54–55 (TestFlight) | 2026-11-08 | The same full plane, written by ±1 | The same to a trained detector (AUC 0.995); the textbook tests no longer |
| 56 onward | now | `open-v2`, `stealth-v4`: a fixed 2 100-byte stream, few changes, placed in texture | §3.1 |

A sticker made by build 55 or earlier does not open in build 56 or later,
and the other way round: it reads as a sticker with nothing in it. Those
files are still in people's chats, and they are recognisable by the table
above. Version 1.0 is build 56; what version 1.0.1 changes is marked where
it applies (§3.5, §3.9, §4.3).

The measurements behind this table are in `experiment-steganalysis.md`
(builds through 55) and `experiment-steganalysis-v2.md`.

## Glossary

| Term | Meaning |
|---|---|
| AES-256-GCM | The cipher: encrypts the message and detects any change to it |
| AUC | A detector's score: 0.5 is a coin flip, 1.0 is caught every time |
| Carrier | The sticker a message is hidden in |
| Forward secrecy | A leaked key does not open earlier messages. Stiger does not have it (§3.8) |
| Least-significant bit | The last bit of a colour value; changing it moves the colour by one step of 255 |
| Open mode / stealth mode | Without a password, readable by anyone, with Stiger or without it / with a password, encrypted |
| PBKDF2 | Turns a password into a key, slowly on purpose (RFC 8018) |
| Plain send | A sticker sent through Stiger with no message; it carries random bytes (§2.5) |
| Steganalysis | Detecting that something is hidden, without reading it |
| Stream | The bytes a carrier holds: 2 100, or fewer on a very small sticker |
| Syndrome-trellis code | A code that lets the sender reach the wanted stream by changing few pixels |
