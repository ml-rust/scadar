# systemd unit

Install steps, run as root:

1. `useradd --system --home-dir /var/lib/scadar --shell /usr/sbin/nologin scadar`
2. `install -m 0755 scadar /usr/local/bin/scadar`
3. `install -d -m 0750 -o root -g scadar /etc/scadar`, then put `site.yaml`, `catalog.yaml`, and the seed file there. The seed file is mode `0600`, owned by `scadar`.
4. Use absolute paths under `/var/lib/scadar` for `storage.db_path`, `storage.spill.path`, and `auth.store_path`.
5. `scadar check-config /etc/scadar/site.yaml`
6. `install -m 0644 scadar.service /etc/systemd/system/scadar.service`
7. Create the first user as the service user: `sudo -u scadar scadar add-user --config /etc/scadar/site.yaml --user alice --role admin`
8. `systemctl daemon-reload && systemctl enable --now scadar`

Logs go to the journal: `journalctl -u scadar`. See `docs/operations.md` for details.
