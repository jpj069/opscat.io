# Release log

What changed for the people who use OpsCat, newest first. Internal work is in the
commit history; this file is for changes you can notice.

## 2026-12-22

### New: privacy, legal notice and support pages

opscat.io now has a [privacy policy](https://opscat.io/privacy) in English and
[German](https://opscat.io/datenschutz), a [legal notice](https://opscat.io/impressum)
and a [support page](https://opscat.io/support). They also cover the OpsCat app
for iPhone.

### Changed: signing in from the app

The sign-in page the iPhone app opens now offers your password or a sign-in link
by e-mail. If you usually sign in with Google, Microsoft or GitHub, choose the
sign-in link. In the browser nothing changes.

## 2026-12-21

### New: starter alert rules

Every organization on the hosted service now starts with twelve alert rules, so
OpsCat e-mails you when something breaks without any setup. Organizations that
already existed get them too.

You are told when:

- a server goes offline, a check fails, a heartbeat is missed or an SNMP device
  stops answering
- a container goes down or a server runs out of memory
- a disk is almost full, filling up fast, read-only or missing
- a certificate is about to expire
- a database or admin port is open to the whole internet

The mails go to the organization's owner. Outages are repeated every six hours
while they last, everything else once a day. If you already had a rule for one of
these events, yours stays and no second one is added. You can change, pause or
delete each rule under **Alert Rules**; a rule you delete does not come back.

### Changed: open database ports are critical

A port that belongs to a database or an admin service (MongoDB, PostgreSQL,
MySQL, Redis, Elasticsearch, the Docker API, Remote Desktop and similar) and can
be reached from the internet is now reported as critical instead of major. All
other unexpected open ports stay major.
