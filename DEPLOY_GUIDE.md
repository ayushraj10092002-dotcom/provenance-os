# ProvenanceOS 3-Minute VPS Deploy Guide

Simple step-by-step guide to host **ProvenanceOS** permanently on any fresh Ubuntu / Debian VPS (Hostinger, DigitalOcean, Hetzner, or AWS EC2) — **domain optional**.

---

## Option A: Deploy Instantly with Your VPS IP (No Domain Needed)

Log into your fresh Ubuntu VPS via SSH (`ssh root@YOUR_VPS_IP`) and run these **3 copy-paste commands**:

```bash
# 1. Clone the repository
git clone https://github.com/ayushraj10092002-dotcom/provenance-os.git

# 2. Enter folder
cd provenance-os

# 3. Auto-install Docker, open firewall ports (22/80/443), generate secrets & go live
./scripts/deploy_vps.sh
```

In ~2–3 minutes, the script prints your live URL:

```text
[OK] ProvenanceOS is LIVE at: http://YOUR_VPS_IP
```

Open `http://YOUR_VPS_IP` in your browser! Your SQLite ledger (`provenance.db`) and cryptographic keys persist safely inside the `provenance_data` Docker volume across restarts.

---

## Option B: Attach a Custom Domain Later (Free Automatic HTTPS)

Whenever you buy or connect a domain (for example `provenance.yourdomain.com`):

1. Open your domain registrar DNS settings (Cloudflare, Namecheap, GoDaddy, Hostinger, etc.) and add an **`A` record**:
   - **Name / Host:** `@` (or `provenance` for subdomain)
   - **Value / Points to:** `YOUR_VPS_IP`
2. On your VPS inside `provenance-os/`, run **1 command**:

```bash
./scripts/deploy_vps.sh provenance.yourdomain.com
```

Caddy automatically obtains and renews a free **Let's Encrypt SSL certificate**, updates `CORS_ORIGINS` to `https://provenance.yourdomain.com`, and serves your app at `https://provenance.yourdomain.com`.

---

## Useful VPS Maintenance Commands

```bash
# Check container status & logs
docker compose --env-file .env.prod -f docker-compose.prod.yml ps
docker compose --env-file .env.prod -f docker-compose.prod.yml logs -f

# Take a verified hot backup of the live SQLite ledger -> backups/provenance-backup-<UTC>.tar.gz
./scripts/backup_ledger.sh

# Update after pulling new code
git pull origin main
./scripts/deploy_vps.sh
```
