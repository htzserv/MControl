# 6. Domains and DNS

MControl manages DNS records in **Cloudflare** and **ArvanCloud**. Open the **Domains** tab to see every zone and record.

## Connect a provider

1. Open **Settings** and find the Cloudflare or ArvanCloud section.
2. For Cloudflare, use either a scoped API token with `Zone:DNS:Edit` permission (recommended), or a Global API Key with your account email.
3. For ArvanCloud, enter the API key.
4. Save. The panel syncs zones and records in the background.

Credentials are encrypted in the local database with AES-256-GCM. If the Master is in Iran and the provider API is blocked, API calls go through Master Outbound.

## Filter the records

The **Domains** tab has three zone views: **All**, **Cloudflare**, and **ArvanCloud**. Each zone appears as a bubble with its record count.

Use the filters above the list:

- **Type:** show only `A`, `AAAA`, `CNAME`, and other types.
- **Search:** match a name, address, or server name.
- **Matched Only:** show only records that point to one of your servers.

Each record shows its server tag when it matches a node, for example `IRAN • <server name>`.

## Manage records

- **Edit** changes the name, content, TTL, or type.
- **✕** deletes the record after confirmation.
- **DNS Only / Proxied** toggles the Cloudflare orange cloud. Use **DNS Only** when a certificate must be issued through HTTP-01 or when a tunnel needs the real IP.
- Check several records and use the bulk actions to set proxy on or off, or to delete them together.

## Get an SSL certificate from a record

Every `A`, `AAAA`, and `CNAME` record has a **🔒 Get SSL** button. Click it to issue a certificate for that exact name. When issuance finishes, the zip downloads automatically. See [SSL certificates](07-ssl-certificates.md).

## Server domains

Click the **Domains** badge on a server card to see every DNS record that points to that server's IPv4 or IPv6 address.

## Domain expiry

MControl checks the registration expiry of each root domain through RDAP, with WHOIS as a fallback. Domains close to expiry get an amber or red countdown badge.

## Automatic IP swap

When you replace a server (see [Adding servers](03-adding-servers.md#replace-a-server)), enable the linked domains option. Every matching `A` and `AAAA` record in both providers is updated to the new address, and the cache is refreshed.

## Smart DNS failover

If an uptime monitor confirms sustained downtime on a primary node, the panel can move DNS records to a healthy standby node. Configure this on the monitor and on the records you want to move. See [Monitoring](05-monitoring.md).

Next: [SSL certificates](07-ssl-certificates.md).
