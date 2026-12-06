# Troubleshooting: AD login failure

**Symptom.** After configuring the LDAP strategy and running `splunk reload auth`,
every AD user got "Login failed" in Splunk Web. The local admin account kept working.

## Diagnostic path

Each step ruled one cause in or out:

1. **Is the strategy configured on disk?**
   `splunk btool authentication list authentication --debug` → `authType = LDAP`
   from `lab_sh_ldap_auth`. Config on disk was correct.
2. **Is something overriding it?**
   `ls $SPLUNK_HOME/etc/system/local/authentication.conf` → no such file.
   No precedence problem.
3. **Does the login reach splunkd?**
   `grep -iE "splunk.analyst.test|LDAP" splunkd.log` → many `UiAuth ... status=failure`
   lines, but **zero** lines from the LDAP components. Splunk rejected the user
   without ever contacting DC01.
4. **Can Splunk read AD groups?**
   `| rest /services/admin/LDAP-groups splunk_server=local` → 0 rows, although
   `ldapsearch` with the same bind account returned all three groups. AD and the
   bind account were fine.
5. **Does the UI see the strategy?**
   Settings → Authentication Methods → LDAP → the strategy list was **empty**.
   This pointed to visibility, not to LDAP itself.

## Root cause

The app `lab_sh_ldap_auth` had **no metadata**, so its settings were shared at app
level only. The auth system and the settings UI work in system context and could
not see the `lab_ad` strategy (finding F20).

## Fix

```bash
mkdir -p $SPLUNK_HOME/etc/apps/lab_sh_ldap_auth/metadata
cat > $SPLUNK_HOME/etc/apps/lab_sh_ldap_auth/metadata/default.meta <<'EOF'
[]
access = read : [ * ], write : [ admin ]
export = system
EOF
sudo systemctl restart Splunkd
```

After the restart, `lab_ad` appeared in the strategy list and logins succeeded.

## Lessons

- **btool proves the config on disk, not that splunkd uses it.** For authentication, confirm in the UI or via REST.
- **Silence in a log is evidence.** No LDAP lines at all meant the strategy was never called.
- **Don't click "New LDAP" to work around a missing strategy** — it creates a second copy elsewhere and a mismatch later.
- **Set bind passwords through the UI or REST, not with `sed`**, and never print any part of them while checking (F21).

---

## Related: proving LDAPS is actually verified

Turning on `SSLEnabled` is not enough. Splunk ships `ldap.conf` with
`TLS_REQCERT never`, so it accepts any certificate on port 636 (F24). The fix:

```
# $SPLUNK_HOME/etc/openldap/ldap.conf
TLS_REQCERT demand
TLS_CACERT /opt/splunk/etc/auth/lab_certs/lab-root-ca.pem
```

Proof the connection runs only over 636 with a validated certificate — a packet
capture while generating an LDAP query, showing the full TLS session on port 636
and zero packets on 389:

```bash
tcpdump -nn -i any 'host 10.0.20.10 and (tcp port 389 or tcp port 636)' -c 20
```

Note: `ss` never caught the connection, because DC01 ends it with a reset and no
`TIME-WAIT` state remains on the Splunk side. A packet capture settled it.
