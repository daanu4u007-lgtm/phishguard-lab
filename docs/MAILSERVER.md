# PC1 Mail Server Setup Guide (Postfix, Dovecot & Roundcube)

This guide sets up **PC1** as an **isolated, lab-only** mail server for the PhishGuard Lab college cybersecurity project. It supports both **Ubuntu 24.04 (Dovecot 2.3)** and **Ubuntu 26.04 (Dovecot 2.4)**.

> **Important:** Keep all lab mail completely off the internet. Postfix must relay only within the lab subnet and never forward mail to external SMTP servers.

---

## 1. Lab Network Plan (Static IPs, One Switch)

| Host | Role | Lab IP | Netmask | Gateway |
| --- | --- | --- | --- | --- |
| PC1 | Mail server (Postfix, Dovecot, Roundcube) | `192.168.50.10` | `255.255.255.0` (`/24`) | *(none)* |
| PC2 | Attacker / sender + harmless demo web page | `192.168.50.20` | `255.255.255.0` (`/24`) | *(none)* |
| PC3 | Victim (Ubuntu) + **PhishGuard Lab only here** | `192.168.50.30` | `255.255.255.0` (`/24`) | *(none on lab NIC)* |

- PC3 has a **second interface** for internet (used only when VirusTotal lookups or `apt` installs are desired).
- Add the lab hostname to `/etc/hosts` on PC1, PC2, and PC3:
  ```text
  192.168.50.10   mail.lab.local
  ```

---

## 2. Create Lab Users on PC1

Create two non-privileged local mail users (`attacker` and `victim`):

```bash
sudo adduser attacker
sudo adduser victim
```

Use strong, unique passwords intended only for the isolated lab.

---

## 3. Generate a Self-Signed Lab TLS Certificate on PC1

PhishGuard Lab verifies TLS by default. Generate a certificate with SAN matching both `mail.lab.local` and `192.168.50.10`:

```bash
sudo tee /etc/ssl/phishguard-lab.cnf >/dev/null <<'EOF'
[req]
default_bits = 2048
prompt = no
default_md = sha256
x509_extensions = v3_req
distinguished_name = dn

[dn]
C = XX
O = PhishGuard College Lab
CN = mail.lab.local

[v3_req]
subjectAltName = @alt_names
basicConstraints = CA:TRUE
keyUsage = digitalSignature, keyEncipherment, keyCertSign

[alt_names]
DNS.1 = mail.lab.local
IP.1 = 192.168.50.10
EOF

sudo openssl req -x509 -nodes -days 365 -newkey rsa:2048 \
  -keyout /etc/ssl/private/phishguard-lab.key \
  -out /etc/ssl/certs/phishguard-lab.crt \
  -config /etc/ssl/phishguard-lab.cnf

sudo chmod 600 /etc/ssl/private/phishguard-lab.key
sudo chmod 644 /etc/ssl/certs/phishguard-lab.crt
```

Copy **only the public certificate** (`/etc/ssl/certs/phishguard-lab.crt`) to PC3 (e.g., `/home/<victim>/phishguard-lab/certs/pc1-lab.crt`) and set `IMAP_CA_CERT` in PhishGuard Settings. Never copy the `.key` file off PC1.

---

## 4. Install Packages on PC1

```bash
sudo apt-get update
sudo apt-get install -y postfix dovecot-imapd apache2 php libapache2-mod-php \
  php-intl php-mbstring php-xml php-curl php-zip php-gd php-sqlite3 roundcube roundcube-sqlite3
```

During Postfix installation prompts:
- General mail configuration type: **Local only** (we configure `lab.local` below)
- System mail name: `mail.lab.local`

During Roundcube prompts:
- Configure database with `dbconfig-common`: **Yes**, choose **sqlite3**.

---

## 5. Configure Postfix (Restricted to Lab Subnet Only)

Edit `/etc/postfix/main.cf` (or apply via `postconf -e`):

```bash
sudo postconf -e "myhostname = mail.lab.local"
sudo postconf -e "mydomain = lab.local"
sudo postconf -e "myorigin = \$mydomain"
sudo postconf -e "mydestination = \$myhostname, localhost.\$mydomain, localhost, \$mydomain"
sudo postconf -e "home_mailbox = Maildir/"
sudo postconf -e "inet_interfaces = 192.168.50.10, 127.0.0.1"
sudo postconf -e "inet_protocols = ipv4"
# Restrict relaying strictly to PC1/PC2/PC3 lab subnet; never send to the internet
sudo postconf -e "mynetworks = 127.0.0.0/8, 192.168.50.0/24"
sudo postconf -e "relayhost ="
sudo postconf -e "smtpd_relay_restrictions = permit_mynetworks, reject_unauth_destination"
sudo postconf -e "smtpd_recipient_restrictions = permit_mynetworks, reject"
sudo postconf -e "default_transport = error:Lab mail is isolated and cannot leave the lab network"
# TLS for SMTP submission
sudo postconf -e "smtpd_tls_cert_file = /etc/ssl/certs/phishguard-lab.crt"
sudo postconf -e "smtpd_tls_key_file = /etc/ssl/private/phishguard-lab.key"
sudo postconf -e "smtpd_tls_security_level = may"
sudo postconf -e "smtpd_tls_auth_only = yes"
```

Allow submission from PC2 inside `/etc/postfix/master.cf` (optional, if Thunderbird on PC2 uses port 587):

```text
submission inet n       -       y       -       -       smtpd
  -o syslog_name=postfix/submission
  -o smtpd_tls_security_level=encrypt
  -o smtpd_sasl_auth_enable=no
  -o smtpd_client_restrictions=permit_mynetworks,reject
```

Restart Postfix:

```bash
sudo systemctl restart postfix
```

---

## 6. Configure Dovecot (Check Your Version First!)

Ubuntu 24.04 ships **Dovecot 2.3**; Ubuntu 26.04 ships **Dovecot 2.4**, which introduced breaking configuration syntax changes. Check your version first:

```bash
dovecot --version
```

### Option A: Dovecot 2.3 (Ubuntu 24.04)

In `/etc/dovecot/conf.d/10-mail.conf`:
```ini
mail_location = maildir:~/Maildir
```

In `/etc/dovecot/conf.d/10-auth.conf`:
```ini
disable_plaintext_auth = yes
auth_mechanisms = plain login
```

In `/etc/dovecot/conf.d/10-ssl.conf`:
```ini
ssl = yes
ssl_cert = </etc/ssl/certs/phishguard-lab.crt
ssl_key = </etc/ssl/private/phishguard-lab.key
ssl_min_protocol = TLSv1.2
```

In `/etc/dovecot/conf.d/10-master.conf`:
```ini
service imap-login {
  inet_listener imap {
    port = 143
  }
  inet_listener imaps {
    port = 993
    ssl = yes
  }
}
```

### Option B: Dovecot 2.4 (Ubuntu 26.04)

Dovecot 2.4 **requires** version headers and updated directive names (no `<` before cert/key paths, `mail_driver`/`mail_path`, `auth_allow_cleartext`, `%{home}` variables, and named `passdb`/`userdb` blocks).

Create `/etc/dovecot/conf.d/99-phishguard-lab.conf` (and verify `/etc/dovecot/dovecot.conf` includes `dovecot_config_version = 2.4.0` and `dovecot_storage_version = 2.4.0`):

```ini
dovecot_config_version = 2.4.0
dovecot_storage_version = 2.4.0

protocols = imap
listen = 192.168.50.10, 127.0.0.1

mail_driver = maildir
mail_path = %{home}/Maildir

auth_allow_cleartext = no
auth_mechanisms = plain login

ssl = yes
ssl_server_cert_file = /etc/ssl/certs/phishguard-lab.crt
ssl_server_key_file = /etc/ssl/private/phishguard-lab.key
ssl_min_protocol = TLSv1.2

passdb pam {
}
userdb passwd {
}

service imap-login {
  inet_listener imap {
    port = 143
  }
  inet_listener imaps {
    port = 993
    ssl = yes
  }
}
```

> **Tip:** Always remove or override conflicting 2.3-style lines (`mail_location`, `disable_plaintext_auth`, `ssl_cert = <...`) if upgrading from an older config. Test before restarting!

Validate and restart Dovecot (both versions):

```bash
sudo doveconf -n
sudo systemctl restart dovecot
sudo systemctl status dovecot --no-pager
```

---

## 7. Configure Roundcube Webmail on PC1

Edit `/etc/roundcube/config.inc.php`:

```php
$config['imap_host'] = 'ssl://mail.lab.local:993';
$config['smtp_host'] = 'tls://mail.lab.local:587';
$config['smtp_user'] = '';
$config['smtp_pass'] = '';
$config['imap_conn_options'] = [
    'ssl' => [
        'verify_peer' => true,
        'verify_peer_name' => true,
        'cafile' => '/etc/ssl/certs/phishguard-lab.crt',
    ],
];
$config['smtp_conn_options'] = [
    'ssl' => [
        'verify_peer' => true,
        'verify_peer_name' => true,
        'cafile' => '/etc/ssl/certs/phishguard-lab.crt',
    ],
];
```

Enable Roundcube alias in Apache (`/etc/apache2/conf-enabled/roundcube.conf`) and restrict access to the lab subnet:

```apache
<Directory /usr/share/roundcube/public_html>
    Require ip 127.0.0.1 192.168.50.0/24
</Directory>
```

Restart Apache:

```bash
sudo systemctl restart apache2
```

Open Roundcube from PC2 or PC3 at `http://192.168.50.10/roundcube` and sign in as `attacker` or `victim`.

---

## 8. Firewall (Optional UFW on PC1)

```bash
sudo ufw allow from 192.168.50.0/24 to any port 25 proto tcp
sudo ufw allow from 192.168.50.0/24 to any port 587 proto tcp
sudo ufw allow from 192.168.50.0/24 to any port 143 proto tcp
sudo ufw allow from 192.168.50.0/24 to any port 993 proto tcp
sudo ufw allow from 192.168.50.0/24 to any port 80 proto tcp
```

---

## 9. Verify From PC3

1. Copy `/etc/ssl/certs/phishguard-lab.crt` from PC1 to PC3 `certs/pc1-lab.crt`.
2. In PhishGuard Settings on PC3:
   - Host: `192.168.50.10` (or `mail.lab.local` if added to `/etc/hosts`)
   - Port: `993`
   - Security: `SSL / TLS`
   - Lab CA / Certificate Path: `/home/<victim>/phishguard-lab/certs/pc1-lab.crt`
   - Username: `victim`
   - Password: *(victim password)*
   - Trusted Auth Server ID: `mail.lab.local` (note: local Postfix does not automatically emit SPF/DKIM/DMARC headers unless OpenSPF/OpenDKIM/OpenDMARC are added, so messages without them will safely display `unverified`).
3. Click **Test IMAP**, or run:
   ```bash
   ./venv/bin/python scripts/test_imap_conn.py
   ```
