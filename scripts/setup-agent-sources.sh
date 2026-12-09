#!/usr/bin/env bash
# Prepare a Linux host so the content in this repo has data to work on:
#   - installs and enables auditd
#   - adds the localfile blocks from config/agent-localfiles.xml that are missing
#   - restarts the Wazuh agent only if the configuration changed
# Idempotent: safe to run again. Run as root.
set -euo pipefail

CONF=/var/ossec/etc/ossec.conf
[[ $EUID -eq 0 ]] || { echo "run as root" >&2; exit 1; }
[[ -f $CONF ]] || { echo "Wazuh agent not found ($CONF)" >&2; exit 1; }

if command -v apt-get >/dev/null; then
  AUTH=/var/log/auth.log; SYS=/var/log/syslog
  dpkg -s auditd >/dev/null 2>&1 || { apt-get update -qq; apt-get install -y -qq auditd; }
else
  AUTH=/var/log/secure; SYS=/var/log/messages
  rpm -q audit >/dev/null 2>&1 || dnf install -y -q audit
fi
systemctl enable --now auditd >/dev/null 2>&1 || service auditd start

changed=0
add_localfile() {   # $1 = log_format, $2 = path
  if grep -q "<location>$2</location>" "$CONF"; then
    echo "  = $2 already collected"
    return
  fi
  [[ $changed -eq 1 ]] || cp -a "$CONF" "$CONF.bak.$(date +%s)"
  local block="  <localfile>\n    <log_format>$1</log_format>\n    <location>$2</location>\n  </localfile>"
  # insert before the last closing tag of the file
  python3 - "$CONF" "$block" <<'PY'
import sys
path, block = sys.argv[1], sys.argv[2].replace("\\n", "\n")
s = open(path).read()
i = s.rfind("</ossec_config>")
open(path, "w").write(s[:i] + block + "\n" + s[i:])
PY
  echo "  + $2 ($1)"
  changed=1
}

echo "localfile entries:"
add_localfile syslog "$AUTH"
add_localfile audit  /var/log/audit/audit.log
add_localfile syslog "$SYS"
[[ -f /var/log/fail2ban.log ]] && add_localfile syslog /var/log/fail2ban.log

if [[ $changed -eq 1 ]]; then
  systemctl restart wazuh-agent
  echo "agent restarted (backup of the old config kept next to it)"
else
  echo "no change, agent not restarted"
fi
