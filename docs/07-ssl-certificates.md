# 7. SSL Certificates

MControl has two separate certificate flows. Knowing which one you need avoids mistakes.

| Flow | Where | Purpose | Result |
| --- | --- | --- | --- |
| **Panel HTTPS** | **Settings ➔ General ➔ Domain SSL** | Secures the MControl panel itself | Certificate is used by the panel after a restart |
| **Get SSL** | **Domains** tab, the **🔒 Get SSL** button on a record, or **Get SSL (.zip)** | Issues a certificate for any DNS name, for example a node or a service | Zip file downloaded to your computer |

Issuing a certificate through **Get SSL** does not change the panel's own certificate.

## Get SSL for a record (one click)

1. Open the **Domains** tab.
2. Find the record, for example `tr.example.com`.
3. Click **🔒 Get SSL**.
4. Wait for the log to finish. The zip downloads automatically.

The zip contains:

- `fullchain.pem`: the certificate chain.
- `cert.pem`: the certificate.
- `privkey.pem`: the private key. Keep this file private.

The same files are also saved on the Master in `/root/cer/<domain>/` as `fullchain.key` and `pem.key`, for services such as Xray, 3x-ui, and Nginx.

## Get SSL for any domain

Click **Get SSL (.zip)** in the **Domains** tab to open the issuance window. Enter a domain, choose a challenge mode, and optionally enter an email. Use this for names that are not in your DNS list.

## Challenge modes

| Mode | How it works | Requirements |
| --- | --- | --- |
| **auto** (default) | Tries DNS-01 first when the domain is in a connected provider. Falls back to HTTP-01. | Provider connected for DNS-01 |
| **dns** | DNS-01 only. MControl creates and removes the `_acme-challenge` TXT record through the provider API. | Provider connected and the zone managed in MControl |
| **http** | HTTP-01 with a standalone web server on port 80 | Port 80 free on the Master, and the name's A record pointing to the Master |

Use **auto** unless you have a reason not to. DNS-01 works without opening port 80, so it is the better choice when port 80 is busy.

## Routing through Master Outbound

If Let's Encrypt is blocked from the Master, enable **Force Master Outbound proxy** in the issuance window. Certificate requests then go through the outbound proxy. If the outbound service is not active, the request tries a direct connection.

## Where files are stored

| Item | Location |
| --- | --- |
| Downloadable bundle | `/root/cer/<domain>/` on the Master |
| Work files during issuance | `<data dir>/cert-work/<domain>/`, overwritten by the next issuance for the same name |
| Panel certificate | `<data dir>/tls.crt` and `tls.key` (used only by panel HTTPS) |

Issuing a certificate for a node or service never overwrites the panel's own certificate.

## Storage Box

Store certificates you need on other servers in the **Storage Box** on the Master. Upload the file, then use **Copy to Servers** to copy it to `/root` (or another path) on any number of nodes. The Storage Box limit is 50 MB per file.

## Panel HTTPS

1. Point the panel domain's DNS record at the Master.
2. Keep port 80 free on the Master.
3. Open **Settings ➔ General ➔ Domain SSL**, enter the domain and email, and click **Issue**. The email defaults to `admin@<domain>`.
4. Restart the panel to use the new certificate.

To use your own certificate, place `tls.crt` and `tls.key` in the data directory and restart. To go back to plain HTTP, use CLI option 9.

## Renewal

Certificates from Let's Encrypt last 90 days. Re-run **Get SSL** for the same name before expiry. After renewal, download the zip again, or use **Copy to Servers**, to update the copies on your nodes.

Next: [Troubleshooting](08-troubleshooting.md).
