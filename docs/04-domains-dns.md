# Domains & DNS Guide

The **Domains** tab connects MControl to your DNS providers so you can see, edit and automate the DNS records that point at your servers. This guide covers connecting a provider, managing records, how records are matched to servers, what happens to DNS when you change a server's IP, Smart DNS Auto-Failover, and domain expiry tracking.

> **License note.** Saving provider credentials (`POST /api/cloudflare/save`) requires the `domains` feature on your license, and creating or changing failover rules (`POST /api/ops/automation`) requires `fleet_ops`. If the panel returns *"feature ... requires an active Pro license"*, that is the cause. Viewing synced data does not need either.

---

## 1. Overview

| Capability | Cloudflare | ArvanCloud |
| :--- | :---: | :---: |
| Sync zones (domains) and records | Yes | Yes |
| Create / edit / delete records | Yes | Yes |
| Record types in the editor | A, AAAA, CNAME, TXT | A, AAAA, CNAME, TXT |
| Proxy toggle (orange cloud / "cloud") | Yes | Yes (sent as `cloud`) |
| Multi-IP (comma-separated) A records | Stored as entered | Sent as several IPs on one record |
| Auto-sync on a timer | Yes | Yes |
| Smart DNS Auto-Failover | Yes | Yes |
| Replace server IP in linked A records | Yes | Yes |

Both providers are fully independent. You can enable one, the other, or both. Each has its own credentials, its own auto-sync timer and its own "last synced" time. Records from both are shown together in one workspace and labelled with a provider tag.

Data model, as stored by MControl:

- **Zone** — a domain in a provider account (`name`, `status`, `provider`).
- **Record** — one DNS record (`type`, `name`, `content`, `ttl`, `proxied`, plus the zone it belongs to).
- The zone/record list is a **cache** inside MControl. The panel reads from this cache and refreshes it on every sync and after most edits.

---

## 2. Connecting a provider

Open the **Domains** tab. Until a provider is connected, you see two cards side by side: **CLOUDFLARE** and **ARVANCLOUD**. After the first connection, the same settings are available any time through the **DNS Settings** button (top right of the Domains tab), which opens the Cloud DNS settings pane with both providers.

### 2.1 Cloudflare

Cloudflare supports two authentication modes, chosen with the dropdown on the Cloudflare card:

| Mode | Fields | Request headers sent |
| :--- | :--- | :--- |
| **API Token** (recommended) | Cloudflare API Token | `Authorization: Bearer <token>` |
| **Global Key** | Account Email + Global API Key | `X-Auth-Email` and `X-Auth-Key` |

**Creating an API Token**

1. Open the *Cloudflare API Tokens* link shown on the card (`https://dash.cloudflare.com/profile/api-tokens`).
2. Choose **Create Token**.
3. Grant it permission to **Edit zone DNS**, and scope it to **All zones**. The settings pane labels the token field *"API Token (Zone:Read + DNS:Edit)"*, which is the minimum MControl needs: it lists zones and reads, creates, updates and deletes DNS records.
4. Copy the token and paste it into **Cloudflare API Token**.

**Connecting**

1. Pick **API Token** (or **Global Key**).
2. Paste the credentials.
3. Leave **Auto-sync Cloudflare?** ticked if you want background syncing, and choose an interval (see [section 3](#3-syncing-and-auto-sync)).
4. Click **Connect Cloudflare**.

MControl saves the settings and runs a first sync immediately. On success you see a message such as *"Cloudflare settings saved & synced!"* and the workspace appears.

If the credentials are incomplete (empty token, or Global Key mode without both email and key) the sync fails with *"Cloudflare credentials are incomplete"*.

### 2.2 ArvanCloud

1. Open the *ArvanCloud API Keys* link on the card (`https://panel.arvancloud.ir/profile/machine-user`).
2. Create a **Machine User**, then create an **API Key** for it.
3. Copy the key (it looks like `Apikey xxxxxxxx-xxxx-xxxx-...`) and paste it into **ArvanCloud API Key**. MControl automatically adds the `Apikey ` prefix if you paste only the bare key.
4. Choose the auto-sync option and interval.
5. Click **Connect ArvanCloud**.

The page does not list specific Arvan permissions; the key must be able to list domains and manage their DNS records.

### 2.3 Where credentials are stored

- Provider settings are stored **encrypted** in the MControl database (AES-GCM, keyed from the panel's secret key). A legacy plaintext copy, if found, is migrated to encrypted storage and cleared.
- When the panel shows saved secrets they are **masked**. If you save the form again while a secret field still holds the masked value or is blank, the existing secret is kept rather than overwritten.
- To change a token, simply paste the new one and save.

### 2.4 Routing Cloudflare through the Outbound proxy

If your master server cannot reach Cloudflare directly, enable the **Outbound** option for Cloudflare in the Outbound settings (`use_cloudflare`). While the Outbound proxy is active, Cloudflare API calls try it first, then fall back to a direct connection. ArvanCloud calls always go direct.

---

## 3. Syncing and auto-sync

A **sync** downloads all zones and records from a provider and replaces that provider's part of the cache. The other provider's cached data is left untouched.

| Action | Where | What it does |
| :--- | :--- | :--- |
| **Connect / Save** | Provider card | Saves settings, then syncs that provider |
| **↻ Sync** chip | Top bar of the Domains tab (one per connected provider) | Syncs only that provider |
| **Sync Cloudflare / Sync ArvanCloud** | DNS Settings pane | Same as above |
| **Auto-sync** | Background | Re-syncs on the interval you chose |

**Auto-sync intervals** available in the UI: 1, 5, 15, 30 minutes; 1, 3, 6, 12, 24 hours. The backend accepts 1 to 1440 minutes; a missing or invalid value falls back to 60 minutes, and anything above 1440 is capped at 1440.

The background loop wakes every 30 seconds and, for each provider that is **enabled** and has **auto-sync** on, syncs it when the last sync is older than its interval. Failures are logged to the panel log (`[cloudflare] auto-sync warning` / `[arvancloud] auto-sync warning`) and retried on the next pass.

Sync limits worth knowing:

- Cloudflare: up to 20 pages of 50 zones, and up to 10 pages of 500 records per zone.
- ArvanCloud: up to 100 domains and 500 records per domain per request.
- If a single zone's records cannot be fetched during a sync, that zone is still listed but shows no records.

If a provider is disabled, saving it clears that provider's zones and records from the cache.

---

## 4. The Domains workspace

Once at least one provider is connected, the workspace shows:

- **Zone bubbles** — one per domain. Click a bubble to filter to that domain; the title shows the active domain, or *All Domains*.
- **Record list** with a counter badge.
- **Grouped by Domain / Unified List** toggle (when viewing all domains).
- **Type filter** — All Types, A (IPv4), AAAA (IPv6), CNAME, TXT.
- **Search box** — matches domain, IP or server name.
- **Matched Only** — show only records whose IP belongs to a managed server (see [section 5](#5-how-records-are-matched-to-servers)).
- **+ Add DNS Record** button and, in the top bar, **Sort**, **View Layout** (1–4 columns), **Help** and **DNS Settings**.
- Below the list: the **Domain Expire Dates** card and **Smart DNS Auto-Failover Rules** card.

### 4.1 Adding a record

1. Click **+ Add DNS Record**. (If nothing is synced yet you get *"Sync your domains first"*.)
2. Choose the **Zone (Domain)**.
3. Choose the **Type**: A, AAAA, CNAME or TXT.
4. Enter the **Record Name**, for example `ir1.example.com` or `@` for the apex.
5. Optional: use **Quick-Fill IP from Managed Server** to pick one of your servers. Each server offers its IPv4 and, if known, IPv6. Choosing one sets both **Type** and **Content**.
6. Enter **Content** (an IP or a target) and **TTL**.
7. Tick **Proxied through Cloudflare (Orange Cloud)** if wanted.
8. Click **Save Record**.

The zone, type, name and content are required; the request is rejected otherwise.

### 4.2 Editing a record

Open a record to edit it. The **zone cannot be changed** while editing. Changes are written to the provider immediately and the cache is re-synced for that provider. The proxy toggle on a record row sends the same update with the proxy flag flipped.

### 4.3 Deleting records

Deleting asks for confirmation and removes the record from the provider and from the cache. Deletion always goes through the bulk-delete call, even for a single record.

### 4.4 Bulk actions

Tick the checkbox on records (or the *select all* box at the top of the list) and a bulk bar appears:

| Button | Effect |
| :--- | :--- |
| **Proxy ON** | Sets the proxy flag on all selected records |
| **DNS Only** | Clears the proxy flag on all selected records |
| **Delete Selected** | Deletes all selected records |
| **Clear** | Clears the selection |

Bulk calls run up to 8 requests in parallel. Each reports a success and failure count; if every item fails you get the last error, otherwise the result is a partial success such as *"Deleted 5 DNS records (2 failed)"*.

### 4.5 TTL and proxy details

| | Cloudflare | ArvanCloud |
| :--- | :--- | :--- |
| TTL | `1` means **Auto**. A value of 0 or less is sent as `1`. | Minimum is **120**; lower values are raised to 120. |
| Proxy | `proxied` flag | Sent as `cloud` |
| Record name | Full name as entered | Converted to a sub-name relative to the domain; `@`, empty, or the bare domain become `@` |

Record content handling for ArvanCloud:

- **A / AAAA** — the content is split on commas and sent as a list of IPs, so one record can carry several addresses.
- **CNAME** — sent as a host target with `host_header: source`.
- **TXT** — sent as text.

---

## 5. How records are matched to servers

After every load or sync, MControl compares each **A** and **AAAA** record with your managed servers. A server is considered the owner of a record when any IP in the record's content equals the server's saved **host**, **IPv4** or **IPv6** (compared case-insensitively; `N/A` is ignored).

- Content may be a comma-separated list. The first IP in the list that matches a server decides the match.
- A matched record shows the server's name and role next to it and is included when you tick **Matched Only**.
- CNAME and TXT records are never matched.
- The same record can only be attributed to one server (the first match).

Matching is used by the server IP replacement flow and by the failover rule picker.

---

## 6. Changing a server's IP and updating DNS

When you edit a server and give it a **new IP**, MControl can update the linked DNS records for you as part of the same job. In the Edit Server dialog, find the option **Replace IP in linked A domains** (the count of linked records is shown in brackets, and the record names are listed under it).

Key behaviours:

- The option is **unticked by default**, so DNS is never changed by accident. It is disabled if no matching A record exists ("No Cloudflare/Arvan A records pointing to this IP").
- Only **A records** are touched. AAAA, CNAME, TXT and unrelated sub-domains are never modified.
- A record is considered linked when the server it was matched to is this server, or when any IP in its content equals the server's **old host** or **old IPv4**.
- If the cache is empty, MControl runs a sync of the enabled providers first.

### 6.1 All vs Custom

Once the option is ticked, a switch appears:

| Mode | Behaviour |
| :--- | :--- |
| **All** | Every linked A record is updated. |
| **Custom** | A list of the linked A records appears (with provider tag and current IP). Tick the records you want, using **Select all** or **Clear**; a counter shows e.g. `2 / 5 A records selected`. Only ticked records are updated. |

### 6.2 What exactly is written

For each selected record the job writes a new content value, keeping the record's name, type, TTL and proxy setting:

- **Single-IP record** — the content becomes the new IPv4.
- **Multi-IP record** (comma-separated) — only the old server's IP is replaced by the new one. **Sibling IPs are preserved**, and duplicates are removed. This keeps round-robin records intact.
- If a multi-IP record does not contain the old IP, the new IP is added to it rather than replacing anything.

Progress is shown as one step per record (for example *"Update DNS app.example.com (A)"*) with the before and after value. After the writes, the affected provider is re-synced. A failed record is reported as a warning on the job; the rest of the job continues and the final state reads *"Completed with N warning(s)"*.

### 6.3 Replace Server wizard

The separate Replace Server (disaster recovery) action also offers **migrate DNS**. It rewrites every A record that contains the old server's IP so that it points at the destination server's IP, using the same multi-IP-safe logic, and reports the count.

---

## 7. Smart DNS Auto-Failover

Auto-Failover switches a DNS record from a **Primary** server to a **Backup** server when the primary goes offline, and switches back when it recovers. It is configured in the **Smart DNS Auto-Failover Rules** card at the bottom of the Domains workspace.

### 7.1 Creating a rule

1. Sync a provider first. The **DNS Record** list only offers A and AAAA records; if it is empty it shows *"Sync Cloudflare/ArvanCloud first"*.
2. Choose the **DNS Record**.
3. Choose the **Primary Server** and the **Backup Server**. They must be two different servers.
4. Click **+ Add Failover Rule**.

Each rule shows its record, the primary ➔ backup pair, and a badge: **PRIMARY** (normal) or **ON BACKUP** (currently failed over). Use **✕** to delete a rule and **Refresh** to reload the list.

### 7.2 How it works

A background loop checks the rules **every 60 seconds**, using the server status MControl already tracks (`online` / `offline`).

| Condition | Action |
| :--- | :--- |
| Primary is `offline`, rule is not on backup, and the backup is `online` | The record's content is set to the backup server's IP; the rule is marked ON BACKUP |
| Primary is back `online` and the rule is on backup | The record's content is set back to the primary's IP; the rule is marked PRIMARY |

Details:

- A rule only acts when both servers still exist and the rule is enabled (new rules are created enabled).
- For **A** rules the server's host IP is used. For **AAAA** rules the server's IPv6 is used if it has one.
- Failover always writes the record with **proxy off** (DNS only). It uses TTL `1` on Cloudflare and `120` on ArvanCloud.
- There is no separate fail-threshold or cooldown setting for DNS failover: the decision follows the server's online/offline status. (Tunnel healing has its own fail threshold; that is a different feature.)
- When a failover or a failback succeeds, an alert is sent through the Telegram bot, if Telegram alerts are configured. The messages are *"DNS Auto-Failover Triggered"* and *"DNS Failback Restored"*.
- If the DNS call fails, the rule state is not changed, so it is retried on the next pass.

### 7.3 Testing a rule by hand

Each rule row has a button that switches the record manually:

- **Test Backup** — points the record at the backup server now.
- **Restore Primary** — points it back at the primary (shown when the rule is on backup).

A manual switch is recorded as an incident (*"Manual DNS switch"*).

---

## 8. Domain expiry tracking

The **Domain Expire Dates** card (shown when domains are synced) lists the expiry date of every synced domain.

### 8.1 How expiry is looked up

For each domain, MControl asks two sources and uses the first that answers:

| Domain type | Order |
| :--- | :--- |
| `.ir` domains | **WHOIS** (port 43) first, then RDAP |
| Everything else | **RDAP** (`rdap.org`) first, then WHOIS |

- WHOIS uses built-in servers for `.ir`, `.com`, `.net`, `.org`, `.io`, `.xyz`, `.online`, `.site`, `.store`, `.tech`, `.space`, `.fun`, `.de`, `.uk` and `.ru`. Any other extension is resolved through `whois.iana.org`.
- Results are cached for **12 hours**. Click **↻ Check Expiry** to force a fresh lookup.
- RDAP requests go through the GitHub/Outbound SOCKS proxy when that is active.

Each row shows the domain, the expiry date, the registrar when known, and the days left.

### 8.2 Status colours

| Status | Days left | Display |
| :--- | :--- | :--- |
| ok | more than 60 | Normal |
| warn | 31 to 60 | Yellow |
| critical | 1 to 30 | Red |
| expired | 0 or less | Red, shown as *EXPIRED!* |
| unknown | lookup failed | Grey, *RDAP/WHOIS unavailable* |

Two counters at the top of the card summarise how many domains are red (30 days or less) and yellow (60 days or less).

### 8.3 Notifications

When the card loads, the panel raises **in-panel notifications**, once per domain per browser session:

- Red or expired domains: a notification and a toast, *"Domain Expiring Soon"*.
- Yellow domains: a notification, *"Domain Renewal Reminder"*.

Clicking a notification opens the Domains tab. These expiry alerts are produced by the web panel. The backend does not send Telegram messages for domain expiry.

---

## 9. Troubleshooting

| Symptom | Likely cause | What to do |
| :--- | :--- | :--- |
| *Cloudflare credentials are incomplete* | Empty token, or Global Key mode without email and key | Fill the missing fields and save again |
| *Cloudflare: Invalid request headers / Authentication error* | Wrong or expired token; wrong auth mode selected | Recreate the token with Zone read and DNS edit on All zones, or switch the mode dropdown to match |
| Cloudflare syncs but some zones are missing or empty | Token is scoped to specific zones | Edit the token to include all zones you need |
| *ArvanCloud API Key is empty* | Key not saved | Paste the key and save |
| *ArvanCloud HTTP 401 / 403* | Invalid key, or the machine user lacks access | Create a new API key and verify its access in the ArvanCloud panel |
| *Enable Cloudflare and save your API Token first* / *Enable ArvanCloud and save your ArvanCloud API Key first* | Sync pressed while the provider is disabled | Tick the Enable box, save, then sync |
| *Enable Cloudflare or ArvanCloud API first* | Neither provider is enabled | Enable at least one |
| *feature "domains" requires an active Pro license* | License lacks the Domains feature | Check the plan in the License section |
| Cloudflare unreachable from the master | Network blocks the Cloudflare API | Enable the Outbound proxy and turn on its Cloudflare option |
| Record edit fails with a provider message | The provider rejected the value (for example a CNAME that conflicts with another record) | Read the message in the toast and fix the record |
| New or changed record is not visible | Cache not refreshed | Use **↻ Sync** for that provider |
| *Sync your domains first* when adding a record | Cache is empty | Connect or sync a provider |
| A record is not linked to any server | None of its IPs equals a managed server's host, IPv4 or IPv6 | Check the server's IP; refresh the server data |
| "Replace IP in linked A domains" is greyed out | No A record points at this server | Sync DNS first, and check the record content |
| IP replacement left a record unchanged | Record is not type A, was not selected in Custom mode, or the update failed | Check the job steps for a red entry; AAAA and CNAME are never changed |
| Failover rule never triggers | Rule disabled, a server is missing, backup is not `online`, or primary has not been detected `offline` | Check both servers' status; wait for the next 60-second pass |
| Failover rule stays ON BACKUP | Primary is not yet `online`, or the restore DNS call failed | Use **Restore Primary**, and check the Telegram or panel log |
| No Telegram message on failover | Telegram bot not enabled, or no admin ID set | Configure the bot token and admin IDs in the Telegram settings |
| Expiry shows *Unknown* | RDAP and WHOIS both failed or the TLD is not served | Click **↻ Check Expiry** later; some registries limit WHOIS queries |
| Expiry date looks stale | Results are cached for 12 hours | Click **↻ Check Expiry** |

---

## 10. Quick reference

**Typical first-time setup**

1. Domains tab, then connect Cloudflare and/or ArvanCloud.
2. Confirm zones and records appear; check **Matched Only** to see which records belong to your servers.
3. Check **↻ Check Expiry** for expiring domains.
4. Add a failover rule for any record that must stay reachable.

**Before changing a server's IP**

1. Make sure DNS is synced and the provider credentials work.
2. Open Edit Server, enter the new IP and credentials.
3. Tick **Replace IP in linked A domains** and choose **All** or **Custom**.
4. Start the job and watch the per-record steps; fix any warnings afterwards.

**API endpoints used by this tab** (all require a logged-in session)

| Method and path | Purpose |
| :--- | :--- |
| `GET /api/cloudflare/status` | Config (secrets masked), zones, records, server matches |
| `POST /api/cloudflare/save` | Save a provider and sync it |
| `POST /api/cloudflare/sync` | Sync `cloudflare`, `arvan` or all |
| `POST /api/cloudflare/record` | Create a record |
| `PUT /api/cloudflare/record` | Update a record |
| `DELETE /api/cloudflare/record` | Delete a record |
| `POST /api/cloudflare/bulk-delete` | Delete several records |
| `POST /api/cloudflare/bulk-proxy` | Set the proxy flag on several records |
| `GET /api/cloudflare/expiry` | Domain expiry (`?refresh=1` forces a lookup, `?domain=` checks one domain) |
| `GET` / `POST /api/ops/automation` | Read or save failover rules |
| `POST /api/pro/failover/test` | Manually switch a failover rule |
